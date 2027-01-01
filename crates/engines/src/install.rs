//! Установка внешних движков Perehod (`docs/formats.md` §6).
//!
//! Этапы [`install_entry`]:
//! 1. Проверка записи манифеста и путей (`InstallLayout`).
//! 2. Проверка идемпотентности: для `exe` — фактический SHA-256 файла; для `zip` —
//!    маркер `.installed` с SHA-256 архива и наличие обязательных файлов.
//! 3. Скачивание через [`Fetcher`] во временный файл в `<data_root>/run/`.
//! 4. Проверка точного размера и SHA-256 ([`verify_file`]).
//! 5. Для `zip` — безопасная распаковка (защита от path traversal/zip-slip,
//!    симлинков, `:`/ADS, лимиты на размер и число файлов), срез `archive_root`
//!    (записи вне `archive_root` отклоняются как `ArchiveUnsafe`), проверка
//!    обязательных файлов, post-install для `zapret`, затем замена каталога
//!    установки через staging. Для `exe` — файл кладётся как `entry`.
//! 6. `LICENSE.txt` с метаданными лицензии из манифеста, если в архиве не было
//!    файла лицензии; маркер `.installed`; удаление временных файлов.
//!
//! Временные файлы и каталоги всегда удаляются (в том числе при ошибке) через
//! RAII-очистку.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use perehod_common::paths::RUN_DIR_NAME;
use perehod_common::{ArchiveKind, EngineEntry, EngineManifest, InstallError, InstallLayout};
use perehod_core::dpi::PROTECTED_DOMAINS;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zip::read::ZipFile;
use zip::ZipArchive;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Максимальный суммарный размер распакованных файлов, байт (200 МиБ).
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 200 * 1024 * 1024;
/// Максимальный размер одного распакованного файла, байт (100 МиБ).
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Максимальное число записей архива (файлы и каталоги).
pub const MAX_ARCHIVE_ENTRIES: usize = 4096;

/// Содержимое `lists/ipset-all.txt` для zapret (режим `none`).
pub const ZAPRET_IPSET_NONE: &str = "203.0.113.113/32\n";
/// Содержимое по умолчанию для `lists/list-general-user.txt`.
///
/// `co.uk` нужен, чтобы DPI-обход применялся к CF-прокси-доменам `tg-ws-proxy`
/// (Flowseal CF proxy использует зону `.co.uk`; без этого ТСПУ обрывает TLS).
pub const ZAPRET_USER_LIST_DEFAULT: &str = "co.uk\n";
/// Заголовок генерируемого `lists/protected-exclude.txt`.
pub const PROTECTED_EXCLUDE_HEADER: &str = "# Perehod protected exclude";
/// Обязательные Lua-файлы zapret относительно каталога движка.
pub const ZAPRET_REQUIRED_LUA: [&str; 3] = [
    "lua/blobs.lua",
    "lua/zapret-lib.lua",
    "lua/zapret-antidpi.lua",
];
/// Имя файла-маркера установленного zip-движка (содержит SHA-256 архива).
pub const INSTALL_MARKER_FILE: &str = ".installed";
/// Имя файла с пином применённого оверлея `winws2.exe` (версия/коммит/SHA-256).
pub const WINWS2_OVERRIDE_FILE: &str = "winws2-override.txt";

/// Имена файлов лицензии, наличие которых в каталоге движка достаточно.
const LICENSE_FILE_NAMES: [&str; 4] = ["LICENSE", "LICENSE.txt", "LICENSE.md", "license.txt"];

/// Флаг `CREATE_NO_WINDOW` для `std::process::Command` на Windows.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка загрузки файла движка (результат [`Fetcher::fetch`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FetchError {
    /// Превышен таймаут загрузки.
    #[error("таймаут загрузки движка")]
    Timeout,
    /// Сетевая ошибка или ошибка запуска загрузчика.
    #[error("сетевая ошибка загрузки движка: {reason}")]
    Transport {
        /// Безопасное описание причины (без URL и секретов).
        reason: String,
    },
    /// Сервер вернул не-2xx HTTP-статус.
    #[error("сервер загрузки вернул HTTP {status}")]
    HttpStatus {
        /// HTTP-статус ответа.
        status: u16,
    },
    /// Ошибка записи загруженного файла на диск.
    #[error("ошибка записи загруженного файла: {reason}")]
    Io {
        /// Безопасное описание ошибки.
        reason: String,
    },
}

impl From<FetchError> for InstallError {
    fn from(error: FetchError) -> Self {
        match error {
            FetchError::Timeout => Self::HttpTimeout,
            FetchError::Transport { .. } => Self::HttpTransport,
            FetchError::HttpStatus { status } => Self::HttpStatus { status },
            FetchError::Io { reason } => Self::Io { reason },
        }
    }
}

/// Источник файлов движков.
///
/// В продакшене — [`SystemCurlFetcher`]; в тестах — mock, отдающий подготовленные
/// байты без сети. Реализация обязана записать тело ответа в `dest`.
pub trait Fetcher {
    /// Скачивает `url` в файл `dest` (перезаписывая его).
    fn fetch(&mut self, url: &str, dest: &Path) -> Result<(), FetchError>;
}

/// Загрузчик через системный `curl.exe` (входит в Windows 10/11).
///
/// Запускает `curl.exe` без окна (`CREATE_NO_WINDOW`) с таймаутами и ограничением
/// протокола только `https` (включая редиректы). Параметры по умолчанию:
/// connect 10 с, всего 300 с, 2 повтора.
#[derive(Debug, Clone)]
pub struct SystemCurlFetcher {
    connect_timeout_secs: u64,
    max_time_secs: u64,
    retries: u32,
}

impl Default for SystemCurlFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemCurlFetcher {
    /// Создаёт загрузчик с параметрами по умолчанию (connect 10 с, всего 300 с, 2 повтора).
    pub fn new() -> Self {
        Self {
            connect_timeout_secs: 10,
            max_time_secs: 300,
            retries: 2,
        }
    }

    /// Задаёт таймауты и число повторов `curl`.
    pub fn with_limits(
        mut self,
        connect_timeout_secs: u64,
        max_time_secs: u64,
        retries: u32,
    ) -> Self {
        self.connect_timeout_secs = connect_timeout_secs;
        self.max_time_secs = max_time_secs;
        self.retries = retries;
        self
    }

    fn build_args(&self, url: &str, dest: &Path) -> Vec<OsString> {
        vec![
            OsString::from("-fsSL"),
            OsString::from("--connect-timeout"),
            OsString::from(self.connect_timeout_secs.to_string()),
            OsString::from("--max-time"),
            OsString::from(self.max_time_secs.to_string()),
            OsString::from("--retry"),
            OsString::from(self.retries.to_string()),
            OsString::from("--proto"),
            OsString::from("=https"),
            OsString::from("--proto-redir"),
            OsString::from("=https"),
            OsString::from("-o"),
            dest.as_os_str().to_os_string(),
            OsString::from("-w"),
            OsString::from("%{http_code}"),
            OsString::from(url),
        ]
    }
}

impl Fetcher for SystemCurlFetcher {
    fn fetch(&mut self, url: &str, dest: &Path) -> Result<(), FetchError> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|error| FetchError::Io {
                reason: format!("не удалось создать каталог для загрузки: {error}"),
            })?;
        }
        let mut command = Command::new("curl.exe");
        command
            .args(self.build_args(url, dest))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let mut child = command.spawn().map_err(|error| FetchError::Transport {
            reason: format!("не удалось запустить curl.exe: {error}"),
        })?;

        // Запас к `--max-time`, чтобы сам `curl` успел завершиться с кодом 28.
        let deadline = Instant::now() + Duration::from_secs(self.max_time_secs.saturating_add(15));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(FetchError::Timeout);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(FetchError::Transport {
                        reason: format!("ошибка ожидания curl.exe: {error}"),
                    });
                }
            }
        };

        let mut stdout = String::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_string(&mut stdout);
        }
        if status.success() {
            return Ok(());
        }
        Err(classify_curl_exit(status.code(), parse_http_code(&stdout)))
    }
}

fn parse_http_code(stdout: &str) -> Option<u16> {
    let code = stdout.trim().parse::<u16>().ok()?;
    (code != 0).then_some(code)
}

fn classify_curl_exit(exit_code: Option<i32>, http_code: Option<u16>) -> FetchError {
    match exit_code {
        Some(28) => FetchError::Timeout,
        Some(22) => match http_code {
            Some(status) if status >= 400 => FetchError::HttpStatus { status },
            _ => FetchError::Transport {
                reason: "curl: HTTP-ошибка без кода статуса".to_owned(),
            },
        },
        Some(code) => FetchError::Transport {
            reason: format!("curl завершился с кодом {code}"),
        },
        None => FetchError::Transport {
            reason: "curl завершился аварийно".to_owned(),
        },
    }
}

/// Считает SHA-256 файла, возвращая hex нижнего регистра (64 символа).
pub fn sha256_file(path: &Path) -> Result<String, InstallError> {
    let mut file = File::open(path).map_err(|error| io_error("открытие файла", &error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error("чтение файла", &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Проверяет точный размер и SHA-256 файла по значениям из манифеста.
///
/// Сначала проверяется размер ([`InstallError::SizeMismatch`]), затем SHA-256
/// ([`InstallError::HashMismatch`]). Файл не изменяется и не удаляется.
pub fn verify_file(
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), InstallError> {
    let metadata =
        fs::metadata(path).map_err(|error| io_error("чтение метаданных файла", &error))?;
    if !metadata.is_file() {
        return Err(InstallError::Io {
            reason: "ожидался файл, но путь не является файлом".to_owned(),
        });
    }
    if metadata.len() != expected_size {
        return Err(InstallError::SizeMismatch);
    }
    let actual = sha256_file(path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(InstallError::HashMismatch);
    }
    Ok(())
}

/// Содержимое генерируемого `lists/protected-exclude.txt`.
///
/// Заголовок-комментарий и protected-домены из [`PROTECTED_DOMAINS`] по одному
/// на строку, в порядке константы, с завершающим переводом строки.
pub fn protected_exclude_content() -> String {
    let mut content = String::new();
    content.push_str(PROTECTED_EXCLUDE_HEADER);
    content.push('\n');
    for domain in PROTECTED_DOMAINS {
        content.push_str(domain);
        content.push('\n');
    }
    content
}

/// Результат [`install_entry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    /// Идентификатор движка из манифеста.
    pub engine_id: String,
    /// Версия движка.
    pub version: String,
    /// Каталог установки (`<data_root>\engines\<id>\<version>`).
    pub install_dir: PathBuf,
    /// Полный путь точки входа движка.
    pub entry_path: PathBuf,
    /// `true`, если корректная установка уже была найдена и загрузка/распаковка пропущены.
    pub already_installed: bool,
    /// Ожидаемый SHA-256 ассета из манифеста.
    pub sha256: String,
    /// Версия применённого оверлея `winws2.exe` (если задан и установлен).
    pub winws2_override_version: Option<String>,
    /// Предупреждение, если оверлей не применён (остался базовый `winws2.exe`).
    pub override_warning: Option<String>,
}

/// Устанавливает движок по записи манифеста.
///
/// Поддерживает `zip` (с `archive_root` или без) и `exe`. Идемпотентна: для `exe`
/// повторная установка проверяет фактический SHA-256 и размер файла; для `zip` —
/// маркер `.installed` с SHA-256 архива и наличие обязательных файлов (включая
/// post-install файлы zapret). При ошибке каталог установки не остаётся
/// частично распакованным, временные файлы удаляются.
pub fn install_entry(
    entry: &EngineEntry,
    fetcher: &mut dyn Fetcher,
    layout: &InstallLayout,
) -> Result<InstallOutcome, InstallError> {
    validate_entry(entry, layout)?;
    let install_dir = layout.engine_dir_for_entry(entry)?;
    let entry_path = layout.entry_path(entry)?;

    let already = match entry.archive {
        ArchiveKind::Exe => exe_already_installed(entry, &entry_path, &install_dir)?,
        ArchiveKind::Zip => zip_already_installed(entry, &install_dir)?,
    };
    if already {
        return Ok(make_outcome(
            entry,
            &install_dir,
            &entry_path,
            true,
            entry
                .winws2_override
                .as_ref()
                .map(|overlay| overlay.version.clone()),
            None,
        ));
    }

    let run_dir = layout.data_root().join(RUN_DIR_NAME);
    fs::create_dir_all(&run_dir).map_err(|error| io_error("создание каталога run", &error))?;
    let token = unique_token();
    let safe_id = file_token(&entry.id);
    let safe_version = file_token(&entry.version);
    let temp_download = run_dir.join(format!("install-{safe_id}-{safe_version}-{token}.part"));
    let _download_guard = CleanupGuard::file(temp_download.clone());

    fetcher
        .fetch(&entry.url, &temp_download)
        .map_err(InstallError::from)?;
    verify_file(&temp_download, entry.size, &entry.sha256)?;

    let mut override_version = None;
    let mut override_warning = None;
    match entry.archive {
        ArchiveKind::Exe => {
            fs::create_dir_all(&install_dir)
                .map_err(|error| io_error("создание каталога движка", &error))?;
            replace_file(&temp_download, &entry_path)?;
            ensure_license_note(&install_dir, entry)?;
            write_marker(&install_dir, &entry.sha256)?;
        }
        ArchiveKind::Zip => {
            let staging_dir = run_dir.join(format!("staging-{safe_id}-{safe_version}-{token}"));
            let _staging_guard = CleanupGuard::dir(staging_dir.clone());
            extract_zip(
                &temp_download,
                &staging_dir,
                entry.archive_root.as_deref(),
                ExtractLimits::default(),
            )?;
            let _ = fs::remove_file(&temp_download);
            validate_extracted(&staging_dir, entry)?;
            if entry.id == "zapret" {
                apply_zapret_post_install(&staging_dir)?;
            }
            if let Some(overlay) = &entry.winws2_override {
                match apply_winws2_override(entry, overlay, fetcher, &run_dir, &token, &staging_dir)
                {
                    Ok(()) => override_version = Some(overlay.version.clone()),
                    Err(error) => {
                        // Fail-open: базовый winws2 из архива остаётся рабочим.
                        override_warning = Some(format!(
                            "оверлей winws2 {} не применён ({error}) — используется базовый winws2 {}",
                            overlay.version, entry.version
                        ));
                    }
                }
            }
            ensure_license_note(&staging_dir, entry)?;
            write_marker(&staging_dir, &entry.sha256)?;
            replace_install_dir(&staging_dir, &install_dir, &run_dir, &token)?;
        }
    }

    Ok(make_outcome(
        entry,
        &install_dir,
        &entry_path,
        false,
        override_version,
        override_warning,
    ))
}

/// Скачивает, проверяет (размер + SHA-256) и атомарно подкладывает оверлей
/// `winws2.exe` в staging-каталог установки zapret; пишет файл-пин
/// [`WINWS2_OVERRIDE_FILE`]. При ошибке staging не меняется (кроме временных
/// файлов, удаляемых RAII).
fn apply_winws2_override(
    entry: &EngineEntry,
    overlay: &perehod_common::Winws2Override,
    fetcher: &mut dyn Fetcher,
    run_dir: &Path,
    token: &str,
    staging_dir: &Path,
) -> Result<(), InstallError> {
    let safe_version = file_token(&overlay.version);
    let temp_download = run_dir.join(format!("override-winws2-{safe_version}-{token}.part"));
    let _cleanup = CleanupGuard::file(temp_download.clone());
    fetcher
        .fetch(&overlay.url, &temp_download)
        .map_err(InstallError::from)?;
    verify_file(&temp_download, overlay.size, &overlay.sha256)?;
    let target = safe_join(staging_dir, &entry.entry)?;
    replace_file(&temp_download, &target)?;
    let pin = format!(
        "winws2.exe overlay {}\ncommit: {}\nsource: {}\nurl: {}\nsha256: {}\nsize: {}\nlicense: {}\n",
        overlay.version,
        overlay.commit,
        entry.source,
        overlay.url,
        overlay.sha256,
        overlay.size,
        entry.license
    );
    write_bytes(&staging_dir.join(WINWS2_OVERRIDE_FILE), pin.as_bytes())?;
    Ok(())
}

/// Устанавливает все движки манифеста последовательно (останавливается на первой ошибке).
///
/// Манифест предварительно проверяется [`EngineManifest::validate`].
pub fn install_manifest(
    manifest: &EngineManifest,
    fetcher: &mut dyn Fetcher,
    layout: &InstallLayout,
) -> Result<Vec<InstallOutcome>, InstallError> {
    manifest.validate()?;
    let mut outcomes = Vec::with_capacity(manifest.engines.len());
    for entry in &manifest.engines {
        outcomes.push(install_entry(entry, fetcher, layout)?);
    }
    // wintun.dll должен лежать рядом с sing-box.exe (TUN inbound ищет его там).
    install_wintun_for_singbox(manifest, layout)?;
    Ok(outcomes)
}

/// Копирует `wintun.dll` из установленного движка `wintun` в каталог
/// `sing-box` (рядом с `sing-box.exe`), если оба движка присутствуют в
/// манифесте и установлены. Возвращает `true`, если файл скопирован.
pub fn install_wintun_for_singbox(
    manifest: &EngineManifest,
    layout: &InstallLayout,
) -> Result<bool, InstallError> {
    let (Some(wintun), Some(sing_box)) = (manifest.find("wintun"), manifest.find("sing-box"))
    else {
        return Ok(false);
    };
    let wintun_dll = layout.entry_path(wintun)?;
    if !wintun_dll.is_file() {
        return Ok(false);
    }
    let sing_box_dir = layout.engine_dir_for_entry(sing_box)?;
    if !sing_box_dir.is_dir() {
        return Ok(false);
    }
    let target = sing_box_dir.join("wintun.dll");
    std::fs::copy(&wintun_dll, &target).map_err(|error| InstallError::Io {
        reason: format!("копирование wintun.dll к sing-box: {error}"),
    })?;
    // Лицензия wintun — из корня архива wintun (wintun/LICENSE.txt).
    if let Some(wintun_root) = wintun_dll
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
    {
        let license = wintun_root.join("LICENSE.txt");
        if license.is_file() {
            let _ = std::fs::copy(&license, sing_box_dir.join("wintun-LICENSE.txt"));
        }
    }
    Ok(true)
}

fn validate_entry(entry: &EngineEntry, layout: &InstallLayout) -> Result<(), InstallError> {
    if !entry.has_valid_sha256() {
        return Err(InstallError::InvalidManifest {
            reason: format!("некорректный sha256 движка {}", entry.id),
        });
    }
    if let Some(overlay) = &entry.winws2_override {
        let valid = entry.id == "zapret"
            && entry.archive == ArchiveKind::Zip
            && !overlay.version.trim().is_empty()
            && !overlay.commit.trim().is_empty()
            && overlay.url.starts_with("https://")
            && overlay.size > 0
            && overlay.has_valid_sha256();
        if !valid {
            return Err(InstallError::InvalidManifest {
                reason: format!("некорректный winws2_override движка {}", entry.id),
            });
        }
    }
    if entry.size == 0 {
        return Err(InstallError::InvalidManifest {
            reason: format!("нулевой size движка {}", entry.id),
        });
    }
    if !entry.url.starts_with("https://") {
        return Err(InstallError::InvalidManifest {
            reason: format!("url движка {} не https", entry.id),
        });
    }
    match entry.archive {
        ArchiveKind::Zip => {
            if let Some(root) = &entry.archive_root {
                parse_archive_root(root).map_err(|_| InstallError::InvalidManifest {
                    reason: format!("некорректный archive_root движка {}", entry.id),
                })?;
            }
        }
        ArchiveKind::Exe => {
            if entry.archive_root.is_some() {
                return Err(InstallError::InvalidManifest {
                    reason: format!("archive_root должен быть null для exe ({})", entry.id),
                });
            }
        }
    }
    layout.validate_entry(entry)?;
    Ok(())
}

fn exe_already_installed(
    entry: &EngineEntry,
    entry_path: &Path,
    install_dir: &Path,
) -> Result<bool, InstallError> {
    if !entry_path.is_file() {
        return Ok(false);
    }
    if verify_file(entry_path, entry.size, &entry.sha256).is_err() {
        return Ok(false);
    }
    ensure_license_note(install_dir, entry)?;
    Ok(true)
}

fn zip_already_installed(entry: &EngineEntry, install_dir: &Path) -> Result<bool, InstallError> {
    let Ok(marker) = fs::read_to_string(install_dir.join(INSTALL_MARKER_FILE)) else {
        return Ok(false);
    };
    if marker.trim() != entry.sha256 {
        return Ok(false);
    }
    if !safe_join(install_dir, &entry.entry)?.is_file() {
        return Ok(false);
    }
    if entry.id == "zapret" {
        for relative in ZAPRET_REQUIRED_LUA {
            if !safe_join(install_dir, relative)?.is_file() {
                return Ok(false);
            }
        }
        let lists = install_dir.join("lists");
        match fs::read_to_string(lists.join("ipset-all.txt")) {
            Ok(content) if content == ZAPRET_IPSET_NONE => {}
            _ => return Ok(false),
        }
        match fs::read_to_string(lists.join("protected-exclude.txt")) {
            Ok(content) if content == protected_exclude_content() => {}
            _ => return Ok(false),
        }
    }
    if let Some(overlay) = &entry.winws2_override {
        let target = safe_join(install_dir, &entry.entry)?;
        if verify_file(&target, overlay.size, &overlay.sha256).is_err() {
            return Ok(false);
        }
        if !install_dir.join(WINWS2_OVERRIDE_FILE).is_file() {
            return Ok(false);
        }
    }
    ensure_license_note(install_dir, entry)?;
    Ok(true)
}

fn make_outcome(
    entry: &EngineEntry,
    install_dir: &Path,
    entry_path: &Path,
    already_installed: bool,
    winws2_override_version: Option<String>,
    override_warning: Option<String>,
) -> InstallOutcome {
    InstallOutcome {
        engine_id: entry.id.clone(),
        version: entry.version.clone(),
        install_dir: install_dir.to_path_buf(),
        entry_path: entry_path.to_path_buf(),
        already_installed,
        sha256: entry.sha256.clone(),
        winws2_override_version,
        override_warning,
    }
}

fn validate_extracted(root: &Path, entry: &EngineEntry) -> Result<(), InstallError> {
    if !safe_join(root, &entry.entry)?.is_file() {
        return Err(InstallError::MissingEntry {
            path: entry.entry.clone(),
        });
    }
    if entry.id == "zapret" {
        for relative in ZAPRET_REQUIRED_LUA {
            if !safe_join(root, relative)?.is_file() {
                return Err(InstallError::MissingEntry {
                    path: relative.to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn apply_zapret_post_install(root: &Path) -> Result<(), InstallError> {
    let lists = root.join("lists");
    fs::create_dir_all(&lists).map_err(|error| io_error("создание каталога lists", &error))?;
    write_bytes(&lists.join("ipset-all.txt"), ZAPRET_IPSET_NONE.as_bytes())?;
    write_bytes(
        &lists.join("protected-exclude.txt"),
        protected_exclude_content().as_bytes(),
    )?;
    // Пользовательский список Flowseal: создаём с `co.uk` (CF-прокси tg-ws-proxy),
    // если его ещё нет. Существующий файл не перезаписываем — пользователь может
    // дополнять его сам.
    let user_list = lists.join("list-general-user.txt");
    if !user_list.exists() {
        write_bytes(&user_list, ZAPRET_USER_LIST_DEFAULT.as_bytes())?;
    }
    Ok(())
}

fn ensure_license_note(install_dir: &Path, entry: &EngineEntry) -> Result<(), InstallError> {
    if LICENSE_FILE_NAMES
        .iter()
        .any(|name| install_dir.join(name).is_file())
    {
        return Ok(());
    }
    let mut text = format!(
        "{} {}\nLicense: {}\nSource: {}\n",
        entry.id, entry.version, entry.license, entry.source
    );
    if let Some(commit) = &entry.commit {
        text.push_str(&format!("Commit: {commit}\n"));
    }
    write_bytes(&install_dir.join("LICENSE.txt"), text.as_bytes())
}

fn write_marker(install_dir: &Path, sha256: &str) -> Result<(), InstallError> {
    write_bytes(
        &install_dir.join(INSTALL_MARKER_FILE),
        format!("{sha256}\n").as_bytes(),
    )
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| io_error("создание каталога", &error))?;
    }
    fs::write(path, bytes).map_err(|error| io_error("запись файла", &error))
}

fn replace_file(source: &Path, destination: &Path) -> Result<(), InstallError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|error| io_error("создание каталога", &error))?;
    }
    if destination.exists() {
        if destination.is_dir() {
            fs::remove_dir_all(destination)
                .map_err(|error| io_error("удаление старого каталога entry", &error))?;
        } else {
            fs::remove_file(destination)
                .map_err(|error| io_error("удаление старого entry", &error))?;
        }
    }
    match fs::rename(source, destination) {
        Ok(()) => Ok(()),
        Err(_) => {
            if let Err(error) = fs::copy(source, destination) {
                let _ = fs::remove_file(destination);
                return Err(io_error("копирование entry", &error));
            }
            fs::remove_file(source).map_err(|error| io_error("удаление временного файла", &error))
        }
    }
}

fn replace_install_dir(
    staging: &Path,
    install_dir: &Path,
    run_dir: &Path,
    token: &str,
) -> Result<(), InstallError> {
    if let Some(parent) = install_dir.parent() {
        fs::create_dir_all(parent).map_err(|error| io_error("создание каталога движка", &error))?;
    }
    let backup = if install_dir.exists() {
        let backup = run_dir.join(format!("backup-{token}"));
        fs::rename(install_dir, &backup)
            .map_err(|error| io_error("перемещение старой версии движка", &error))?;
        Some(backup)
    } else {
        None
    };
    if let Err(error) = fs::rename(staging, install_dir) {
        if let Some(backup) = &backup {
            let _ = fs::rename(backup, install_dir);
        }
        return Err(io_error("установка движка", &error));
    }
    if let Some(backup) = backup {
        remove_path(&backup);
    }
    Ok(())
}

/// Удаляет файл или каталог (best effort, без ошибки для отсутствующего пути).
fn remove_path(path: &Path) {
    if path.is_dir() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

/// Параметры ограничений распаковки (вынесены для тестов с малыми лимитами).
#[derive(Debug, Clone, Copy)]
struct ExtractLimits {
    max_total_bytes: u64,
    max_file_bytes: u64,
    max_entries: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: MAX_ARCHIVE_TOTAL_BYTES,
            max_file_bytes: MAX_ARCHIVE_FILE_BYTES,
            max_entries: MAX_ARCHIVE_ENTRIES,
        }
    }
}

/// Нормализует имя записи zip в безопасные относительные сегменты.
///
/// Отклоняет пустые имена/NUL, абсолютные пути (включая UNC), диски и ADS (`:`),
/// любой сегмент `..`, управляющие символы и недопустимые в Windows символы.
fn sanitize_segments(raw: &str) -> Result<Vec<String>, InstallError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(InstallError::ArchiveUnsafe);
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err(InstallError::ArchiveUnsafe);
    }
    let mut segments = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(InstallError::ArchiveUnsafe);
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(InstallError::ArchiveUnsafe);
        }
        segments.push(part.to_owned());
    }
    Ok(segments)
}

/// Проверяет, что `archive_root` — одна безопасная верхняя папка.
fn parse_archive_root(root: &str) -> Result<String, InstallError> {
    let mut segments = sanitize_segments(root)?;
    if segments.len() != 1 {
        return Err(InstallError::ArchiveUnsafe);
    }
    Ok(segments.remove(0))
}

/// Возвращает сегменты пути записи архива относительно `install_dir` с учётом
/// обязательного `archive_root`.
fn relative_segments(raw: &str, root: Option<&str>) -> Result<Vec<String>, InstallError> {
    let segments = sanitize_segments(raw)?;
    match root {
        Some(root_name) => {
            if segments.first().map(String::as_str) != Some(root_name) {
                return Err(InstallError::ArchiveUnsafe);
            }
            Ok(segments[1..].to_vec())
        }
        None => Ok(segments),
    }
}

/// Проверяет тип записи zip: симлинки, специальные файлы и шифрование отклоняются.
fn inspect_zip_entry<R: Read + ?Sized>(entry: &ZipFile<'_, R>) -> Result<bool, InstallError> {
    if entry.is_symlink() {
        return Err(InstallError::ArchiveUnsafe);
    }
    if entry.encrypted() {
        return Err(InstallError::UnsupportedArchive {
            kind: "zip (зашифрованный)".to_owned(),
        });
    }
    let mut mode_is_dir = false;
    if let Some(mode) = entry.unix_mode() {
        match mode & 0o170000 {
            0 | 0o100000 => {}
            0o040000 => mode_is_dir = true,
            _ => return Err(InstallError::ArchiveUnsafe),
        }
    }
    Ok(entry.is_dir() || mode_is_dir)
}

fn extract_zip(
    archive_path: &Path,
    dest_root: &Path,
    archive_root: Option<&str>,
    limits: ExtractLimits,
) -> Result<(), InstallError> {
    let root_name = match archive_root {
        Some(root) => Some(parse_archive_root(root)?),
        None => None,
    };
    let file = File::open(archive_path).map_err(|error| io_error("открытие архива", &error))?;
    let mut archive = ZipArchive::new(file).map_err(|error| InstallError::Io {
        reason: format!("не удалось прочитать zip-архив: {error}"),
    })?;
    if archive.len() > limits.max_entries {
        return Err(InstallError::ArchiveUnsafe);
    }
    fs::create_dir_all(dest_root).map_err(|error| io_error("создание staging-каталога", &error))?;
    let mut total_written: u64 = 0;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|error| InstallError::Io {
            reason: format!("ошибка чтения записи zip: {error}"),
        })?;
        let raw_name = entry
            .name()
            .map_err(|error| InstallError::Io {
                reason: format!("некорректное имя записи zip: {error}"),
            })?
            .into_owned();
        let segments = relative_segments(&raw_name, root_name.as_deref())?;
        let is_dir = inspect_zip_entry(&entry)?;
        if segments.is_empty() {
            if is_dir {
                continue;
            }
            return Err(InstallError::ArchiveUnsafe);
        }
        let mut target = dest_root.to_path_buf();
        for segment in &segments {
            target.push(segment);
        }
        if is_dir {
            fs::create_dir_all(&target)
                .map_err(|error| io_error("создание каталога из архива", &error))?;
            continue;
        }

        let remaining_total = limits.max_total_bytes.saturating_sub(total_written);
        if entry.size() > limits.max_file_bytes || entry.size() > remaining_total {
            return Err(InstallError::ArchiveUnsafe);
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error("создание каталога из архива", &error))?;
        }
        let limit = limits.max_file_bytes.min(remaining_total);
        let mut output =
            File::create(&target).map_err(|error| io_error("создание файла из архива", &error))?;
        let written = {
            let mut limited = entry.by_ref().take(limit.saturating_add(1));
            io::copy(&mut limited, &mut output)
                .map_err(|error| io_error("распаковка файла архива", &error))?
        };
        if written > limit {
            return Err(InstallError::ArchiveUnsafe);
        }
        total_written = total_written
            .checked_add(written)
            .ok_or(InstallError::ArchiveUnsafe)?;
        output
            .flush()
            .map_err(|error| io_error("запись файла из архива", &error))?;
    }
    Ok(())
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf, InstallError> {
    let segments = sanitize_segments(relative).map_err(|_| InstallError::InvalidEntryPath {
        path: relative.to_owned(),
    })?;
    if segments.is_empty() {
        return Err(InstallError::InvalidEntryPath {
            path: relative.to_owned(),
        });
    }
    let mut path = root.to_path_buf();
    for segment in segments {
        path.push(segment);
    }
    Ok(path)
}

fn io_error(context: &str, error: &io::Error) -> InstallError {
    InstallError::Io {
        reason: format!("{context}: {error}"),
    }
}

fn unique_token() -> String {
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{sequence}-{nanos}", std::process::id())
}

fn file_token(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// RAII-очистка временного файла или каталога (в том числе при ошибке).
struct CleanupGuard {
    path: PathBuf,
    is_dir: bool,
}

impl CleanupGuard {
    fn file(path: PathBuf) -> Self {
        Self {
            path,
            is_dir: false,
        }
    }

    fn dir(path: PathBuf) -> Self {
        Self { path, is_dir: true }
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.is_dir {
            let _ = fs::remove_dir_all(&self.path);
        } else {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::rc::Rc;

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("perehod-engines-{label}-{}", unique_token()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Default)]
    struct MockState {
        responses: HashMap<String, Vec<u8>>,
        error: Option<FetchError>,
        calls: Vec<String>,
    }

    #[derive(Clone, Default)]
    struct MockFetcher {
        inner: Rc<RefCell<MockState>>,
    }

    impl MockFetcher {
        fn new() -> Self {
            Self::default()
        }

        fn with_payload(self, url: &str, bytes: &[u8]) -> Self {
            self.inner
                .borrow_mut()
                .responses
                .insert(url.to_owned(), bytes.to_vec());
            self
        }

        fn with_error(self, error: FetchError) -> Self {
            self.inner.borrow_mut().error = Some(error);
            self
        }

        fn calls(&self) -> Vec<String> {
            self.inner.borrow().calls.clone()
        }
    }

    impl Fetcher for MockFetcher {
        fn fetch(&mut self, url: &str, dest: &Path) -> Result<(), FetchError> {
            let mut state = self.inner.borrow_mut();
            state.calls.push(url.to_owned());
            if let Some(error) = &state.error {
                return Err(error.clone());
            }
            let Some(bytes) = state.responses.get(url).cloned() else {
                return Err(FetchError::Transport {
                    reason: "нет mock-ответа для URL".to_owned(),
                });
            };
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|error| FetchError::Io {
                    reason: error.to_string(),
                })?;
            }
            fs::write(dest, bytes).map_err(|error| FetchError::Io {
                reason: error.to_string(),
            })
        }
    }

    enum ZipItem {
        File(String, Vec<u8>),
        Dir(String),
        Symlink(String, String),
    }

    fn build_zip(items: &[ZipItem]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for item in items {
            match item {
                ZipItem::File(name, data) => {
                    writer.start_file(name.as_str(), options).unwrap();
                    writer.write_all(data).unwrap();
                }
                ZipItem::Dir(name) => {
                    writer.add_directory(name.as_str(), options).unwrap();
                }
                ZipItem::Symlink(name, target) => {
                    writer
                        .add_symlink(name.as_str(), target.as_str(), options)
                        .unwrap();
                }
            }
        }
        writer.finish().unwrap().into_inner()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    }

    fn zapret_items() -> Vec<ZipItem> {
        let root = "zapret-discord-youtube-2.0.0";
        vec![
            ZipItem::Dir(format!("{root}/")),
            ZipItem::File(format!("{root}/bin/winws2.exe"), b"MZ fake winws2".to_vec()),
            ZipItem::File(format!("{root}/lua/blobs.lua"), b"-- blobs".to_vec()),
            ZipItem::File(format!("{root}/lua/zapret-lib.lua"), b"-- lib".to_vec()),
            ZipItem::File(
                format!("{root}/lua/zapret-antidpi.lua"),
                b"-- antidpi".to_vec(),
            ),
            ZipItem::File(
                format!("{root}/lists/list-general.txt"),
                b"youtube.com\n".to_vec(),
            ),
            ZipItem::File(
                format!("{root}/lists/list-exclude.txt"),
                b"example.com\n".to_vec(),
            ),
            ZipItem::File(
                format!("{root}/lists/ipset-all.txt"),
                b"old-ipset-content\n".to_vec(),
            ),
            ZipItem::File(format!("{root}/docs/readme.txt"), b"readme".to_vec()),
        ]
    }

    fn entry_for(
        id: &str,
        version: &str,
        archive: ArchiveKind,
        archive_root: Option<&str>,
        entry: &str,
        bytes: &[u8],
    ) -> EngineEntry {
        EngineEntry {
            id: id.to_owned(),
            version: version.to_owned(),
            url: format!("https://example.invalid/{id}-{version}.asset"),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            license: format!("Test license for {id}"),
            archive,
            archive_root: archive_root.map(str::to_owned),
            install_dir: format!("engines/{id}/{version}"),
            entry: entry.to_owned(),
            source: format!("https://example.invalid/{id}"),
            commit: Some("deadbeef".to_owned()),
            notes: None,
            winws2_override: None,
        }
    }

    fn with_override(mut entry: EngineEntry, bytes: &[u8]) -> EngineEntry {
        entry.winws2_override = Some(perehod_common::Winws2Override {
            version: "1.0.9".to_owned(),
            commit: "2f6ef759a704e86c94b7e3556de09cb519892f61".to_owned(),
            url: "https://example.invalid/winws2-1.0.9.exe".to_owned(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        });
        entry
    }

    fn zapret_fixture() -> (Vec<u8>, EngineEntry) {
        let zip = build_zip(&zapret_items());
        let entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("zapret-discord-youtube-2.0.0"),
            "bin/winws2.exe",
            &zip,
        );
        (zip, entry)
    }

    fn layout_for(dir: &TestDir) -> InstallLayout {
        InstallLayout::new(dir.path().join("Perehod"))
    }

    fn run_dir_entries(layout: &InstallLayout) -> Vec<PathBuf> {
        let run_dir = layout.data_root().join(RUN_DIR_NAME);
        match fs::read_dir(run_dir) {
            Ok(read) => read.map(|item| item.unwrap().path()).collect(),
            Err(_) => Vec::new(),
        }
    }

    #[test]
    fn verify_file_checks_size_and_hash() {
        let dir = TestDir::new("verify");
        let path = dir.path().join("sample.bin");
        let data = b"perehod test payload";
        fs::write(&path, data).unwrap();
        let hash = sha256_hex(data);

        assert!(verify_file(&path, data.len() as u64, &hash).is_ok());
        assert_eq!(
            verify_file(&path, data.len() as u64 + 1, &hash),
            Err(InstallError::SizeMismatch)
        );
        assert_eq!(
            verify_file(&path, data.len() as u64, &sha256_hex(b"other")),
            Err(InstallError::HashMismatch)
        );
        let missing = dir.path().join("missing.bin");
        assert!(matches!(
            verify_file(&missing, 1, &hash),
            Err(InstallError::Io { .. })
        ));
    }

    #[test]
    fn system_curl_fetcher_args_and_exit_classification() {
        let fetcher = SystemCurlFetcher::new();
        let args = fetcher.build_args(
            "https://example.invalid/a.zip",
            Path::new(r"C:\temp\a.part"),
        );
        let args: Vec<String> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "-fsSL"));
        assert!(args.windows(2).any(|w| w == ["--connect-timeout", "10"]));
        assert!(args.windows(2).any(|w| w == ["--max-time", "300"]));
        assert!(args.windows(2).any(|w| w == ["--retry", "2"]));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
        assert!(args.windows(2).any(|w| w == ["-o", r"C:\temp\a.part"]));
        assert_eq!(
            args.last().map(String::as_str),
            Some("https://example.invalid/a.zip")
        );

        assert_eq!(classify_curl_exit(Some(28), None), FetchError::Timeout);
        assert_eq!(
            classify_curl_exit(Some(22), Some(404)),
            FetchError::HttpStatus { status: 404 }
        );
        assert!(matches!(
            classify_curl_exit(Some(22), None),
            FetchError::Transport { .. }
        ));
        assert!(matches!(
            classify_curl_exit(Some(6), None),
            FetchError::Transport { .. }
        ));
        assert!(matches!(
            classify_curl_exit(None, None),
            FetchError::Transport { .. }
        ));
        assert_eq!(parse_http_code("404\n"), Some(404));
        assert_eq!(parse_http_code("000"), None);
        assert_eq!(parse_http_code(""), None);
    }

    #[test]
    fn install_zapret_zip_and_post_install() {
        let dir = TestDir::new("zapret-ok");
        let layout = layout_for(&dir);
        let (zip, entry) = zapret_fixture();
        let fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let outcome = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap();

        assert!(!outcome.already_installed);
        assert_eq!(outcome.engine_id, "zapret");
        assert_eq!(outcome.install_dir, layout.engine_dir("zapret", "2.0.0"));
        assert_eq!(outcome.entry_path, layout.entry_path(&entry).unwrap());
        assert!(outcome.entry_path.is_file());
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), b"MZ fake winws2");

        for relative in ZAPRET_REQUIRED_LUA {
            assert!(outcome.install_dir.join(relative).is_file());
        }
        assert!(outcome.install_dir.join("docs/readme.txt").is_file());
        assert_eq!(
            fs::read_to_string(outcome.install_dir.join("lists/ipset-all.txt")).unwrap(),
            "203.0.113.113/32\n"
        );
        assert_eq!(
            fs::read_to_string(outcome.install_dir.join("lists/list-general-user.txt")).unwrap(),
            ZAPRET_USER_LIST_DEFAULT
        );
        let protected =
            fs::read_to_string(outcome.install_dir.join("lists/protected-exclude.txt")).unwrap();
        assert_eq!(protected, protected_exclude_content());
        let lines: Vec<&str> = protected.lines().collect();
        assert_eq!(lines[0], PROTECTED_EXCLUDE_HEADER);
        assert_eq!(lines.len(), PROTECTED_DOMAINS.len() + 1);
        for domain in PROTECTED_DOMAINS {
            assert!(lines[1..].contains(domain));
        }

        let license = fs::read_to_string(outcome.install_dir.join("LICENSE.txt")).unwrap();
        assert!(license.contains("Test license for zapret"));
        assert!(license.contains("https://example.invalid/zapret"));
        let marker = fs::read_to_string(outcome.install_dir.join(INSTALL_MARKER_FILE)).unwrap();
        assert_eq!(marker.trim(), entry.sha256);

        assert_eq!(fetcher.calls(), vec![entry.url.clone()]);
        assert!(run_dir_entries(&layout).is_empty());
        assert_no_staging(&layout);

        // Идемпотентность: повторная установка не скачивает архив.
        let second = MockFetcher::new();
        let again = install_entry(&entry, &mut second.clone(), &layout).unwrap();
        assert!(again.already_installed);
        assert!(second.calls().is_empty());
        assert_eq!(again.install_dir, outcome.install_dir);

        // Повреждённая установка (нет обязательного файла) переустанавливается.
        fs::remove_file(outcome.install_dir.join("lua/zapret-lib.lua")).unwrap();
        let third = MockFetcher::new().with_payload(&entry.url, &zip);
        let reinstalled = install_entry(&entry, &mut third.clone(), &layout).unwrap();
        assert!(!reinstalled.already_installed);
        assert_eq!(third.calls(), vec![entry.url.clone()]);
        assert!(outcome.install_dir.join("lua/zapret-lib.lua").is_file());
        assert!(run_dir_entries(&layout).is_empty());

        // Подменённый post-install список (ipset-all.txt) тоже приводит к переустановке.
        fs::write(outcome.install_dir.join("lists/ipset-all.txt"), b"tampered").unwrap();
        let fourth = MockFetcher::new().with_payload(&entry.url, &zip);
        let reinstalled = install_entry(&entry, &mut fourth.clone(), &layout).unwrap();
        assert!(!reinstalled.already_installed);
        assert_eq!(
            fs::read_to_string(outcome.install_dir.join("lists/ipset-all.txt")).unwrap(),
            ZAPRET_IPSET_NONE
        );
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn install_zapret_with_winws2_override_and_idempotency() {
        let dir = TestDir::new("override-ok");
        let layout = layout_for(&dir);
        let (zip, base_entry) = zapret_fixture();
        let overlay_bytes = b"MZ winws2 v1.0.9 overlay".to_vec();
        let entry = with_override(base_entry, &overlay_bytes);
        let overlay_url = entry.winws2_override.as_ref().unwrap().url.clone();
        let fetcher = MockFetcher::new()
            .with_payload(&entry.url, &zip)
            .with_payload(&overlay_url, &overlay_bytes);
        let outcome = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap();

        assert!(!outcome.already_installed);
        assert_eq!(outcome.winws2_override_version.as_deref(), Some("1.0.9"));
        assert!(outcome.override_warning.is_none());
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), overlay_bytes);
        let pin = fs::read_to_string(outcome.install_dir.join(WINWS2_OVERRIDE_FILE)).unwrap();
        assert!(pin.contains("overlay 1.0.9"), "{pin}");
        assert!(
            pin.contains("2f6ef759a704e86c94b7e3556de09cb519892f61"),
            "{pin}"
        );
        assert!(
            pin.contains(&entry.winws2_override.as_ref().unwrap().sha256),
            "{pin}"
        );
        assert!(outcome.install_dir.join("LICENSE.txt").is_file());
        assert!(outcome.install_dir.join("lua/zapret-lib.lua").is_file());
        assert_eq!(
            fetcher.calls(),
            vec![entry.url.clone(), overlay_url.clone()]
        );
        assert!(run_dir_entries(&layout).is_empty());

        // Повторная установка не скачивает ни архив, ни оверлей.
        let second = MockFetcher::new();
        let again = install_entry(&entry, &mut second.clone(), &layout).unwrap();
        assert!(again.already_installed);
        assert_eq!(again.winws2_override_version.as_deref(), Some("1.0.9"));
        assert!(second.calls().is_empty());

        // Подмена бинаря оверлея приводит к переустановке и восстановлению оверлея.
        fs::write(&outcome.entry_path, b"tampered").unwrap();
        let third = MockFetcher::new()
            .with_payload(&entry.url, &zip)
            .with_payload(&overlay_url, &overlay_bytes);
        let reinstalled = install_entry(&entry, &mut third.clone(), &layout).unwrap();
        assert!(!reinstalled.already_installed);
        assert_eq!(fs::read(&reinstalled.entry_path).unwrap(), overlay_bytes);
    }

    #[test]
    fn install_zapret_override_failure_falls_back_to_base_winws2() {
        let dir = TestDir::new("override-fallback");
        let layout = layout_for(&dir);
        let (zip, base_entry) = zapret_fixture();
        let overlay_bytes = b"MZ winws2 v1.0.9 overlay".to_vec();
        let entry = with_override(base_entry, &overlay_bytes);
        // Оверлей недоступен: в mock только базовый архив.
        let fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let outcome = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap();
        assert!(!outcome.already_installed);
        assert!(outcome.winws2_override_version.is_none());
        let warning = outcome.override_warning.as_deref().unwrap_or("");
        assert!(warning.contains("1.0.9"), "{warning}");
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), b"MZ fake winws2");
        assert!(!outcome.install_dir.join(WINWS2_OVERRIDE_FILE).exists());
        assert!(outcome.install_dir.join("LICENSE.txt").is_file());
        assert!(run_dir_entries(&layout).is_empty());

        // Неверный SHA оверлея — тоже fallback на базовый бинарь.
        let dir2 = TestDir::new("override-badhash");
        let layout2 = layout_for(&dir2);
        let (zip2, base2) = zapret_fixture();
        let mut bad = with_override(base2, &overlay_bytes);
        bad.winws2_override.as_mut().unwrap().sha256 = "0".repeat(64);
        let overlay_url = bad.winws2_override.as_ref().unwrap().url.clone();
        let fetcher = MockFetcher::new()
            .with_payload(&bad.url, &zip2)
            .with_payload(&overlay_url, &overlay_bytes);
        let outcome = install_entry(&bad, &mut fetcher.clone(), &layout2).unwrap();
        assert!(outcome.winws2_override_version.is_none());
        assert!(outcome
            .override_warning
            .unwrap_or_default()
            .contains("SHA-256"));
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), b"MZ fake winws2");

        // При следующей попытке с доступным оверлеем он применяется.
        let good = with_override(entry.clone(), &overlay_bytes);
        let fetcher = MockFetcher::new()
            .with_payload(&good.url, &zip)
            .with_payload(&overlay_url, &overlay_bytes);
        let retried = install_entry(&good, &mut fetcher.clone(), &layout).unwrap();
        assert_eq!(retried.winws2_override_version.as_deref(), Some("1.0.9"));
        assert_eq!(fs::read(&retried.entry_path).unwrap(), overlay_bytes);
    }

    fn assert_no_staging(layout: &InstallLayout) {
        let run_dir = layout.data_root().join(RUN_DIR_NAME);
        if let Ok(read) = fs::read_dir(&run_dir) {
            for item in read {
                let path = item.unwrap().path();
                assert!(
                    !path.exists(),
                    "временный путь не удалён: {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn install_rejects_bad_hash_and_size_and_cleans_temp() {
        let dir = TestDir::new("bad-hash");
        let layout = layout_for(&dir);
        let (zip, mut entry) = zapret_fixture();
        let fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        entry.sha256 = sha256_hex(b"different archive");
        let error = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap_err();
        assert_eq!(error, InstallError::HashMismatch);
        assert!(!layout.engine_dir("zapret", "2.0.0").exists());
        assert!(run_dir_entries(&layout).is_empty());

        let mut entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("zapret-discord-youtube-2.0.0"),
            "bin/winws2.exe",
            &zip,
        );
        entry.size += 1;
        let fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let error = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap_err();
        assert_eq!(error, InstallError::SizeMismatch);
        assert!(!layout.engine_dir("zapret", "2.0.0").exists());
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn install_propagates_fetch_error_and_cleans_temp() {
        let dir = TestDir::new("fetch-error");
        let layout = layout_for(&dir);
        let (_zip, entry) = zapret_fixture();
        for (fetch_error, expected) in [
            (FetchError::Timeout, InstallError::HttpTimeout),
            (
                FetchError::Transport {
                    reason: "net".to_owned(),
                },
                InstallError::HttpTransport,
            ),
            (
                FetchError::HttpStatus { status: 404 },
                InstallError::HttpStatus { status: 404 },
            ),
        ] {
            let mut fetcher = MockFetcher::new().with_error(fetch_error);
            let error = install_entry(&entry, &mut fetcher, &layout).unwrap_err();
            assert_eq!(error, expected);
            assert!(!layout.engine_dir("zapret", "2.0.0").exists());
            assert!(run_dir_entries(&layout).is_empty());
        }
    }

    fn assert_zip_rejected(items: Vec<ZipItem>, expected: InstallError) {
        let dir = TestDir::new("zip-unsafe");
        let layout = layout_for(&dir);
        let zip = build_zip(&items);
        let entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("zapret-discord-youtube-2.0.0"),
            "bin/winws2.exe",
            &zip,
        );
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let error = install_entry(&entry, &mut fetcher, &layout).unwrap_err();
        assert_eq!(error, expected);
        assert!(!layout.engine_dir("zapret", "2.0.0").exists());
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn zip_slip_and_unsafe_entries_rejected() {
        // `../` внутри архива (включая выход из archive_root).
        let mut items = zapret_items();
        items.push(ZipItem::File(
            "zapret-discord-youtube-2.0.0/../evil.txt".to_owned(),
            b"evil".to_vec(),
        ));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);

        // Абсолютный путь.
        let mut items = zapret_items();
        items.push(ZipItem::File("/evil.txt".to_owned(), b"evil".to_vec()));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);

        // Диск / ADS (`:`).
        let mut items = zapret_items();
        items.push(ZipItem::File(
            "zapret-discord-youtube-2.0.0/lists/file.txt:stream".to_owned(),
            b"evil".to_vec(),
        ));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);

        let mut items = zapret_items();
        items.push(ZipItem::File("C:/evil.txt".to_owned(), b"evil".to_vec()));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);

        // Симлинк.
        let mut items = zapret_items();
        items.push(ZipItem::Symlink(
            "zapret-discord-youtube-2.0.0/bin/link".to_owned(),
            "/etc/passwd".to_owned(),
        ));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);

        // Запись вне обязательного archive_root.
        let mut items = zapret_items();
        items.push(ZipItem::File(
            "other-root/injected.txt".to_owned(),
            b"evil".to_vec(),
        ));
        assert_zip_rejected(items, InstallError::ArchiveUnsafe);
    }

    #[test]
    fn zip_slip_no_files_escape_destination() {
        let dir = TestDir::new("zip-slip-escape");
        let layout = layout_for(&dir);
        let items = vec![
            ZipItem::File("root/../../escaped.txt".to_owned(), b"evil".to_vec()),
            ZipItem::File("root/ok.txt".to_owned(), b"ok".to_vec()),
        ];
        let zip = build_zip(&items);
        let entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("root"),
            "bin/winws2.exe",
            &zip,
        );
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let error = install_entry(&entry, &mut fetcher, &layout).unwrap_err();
        assert_eq!(error, InstallError::ArchiveUnsafe);
        let escaped = dir.path().join("escaped.txt");
        assert!(!escaped.exists());
        assert!(!layout.data_root().join("escaped.txt").exists());
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn extract_limits_reject_oversized_and_too_many_entries() {
        let dir = TestDir::new("limits");
        let zip_path = dir.path().join("archive.zip");
        let zip = build_zip(&[
            ZipItem::File("a.txt".to_owned(), b"123456".to_vec()),
            ZipItem::File("b.txt".to_owned(), b"abcdef".to_vec()),
        ]);
        fs::write(&zip_path, &zip).unwrap();

        let small_file = ExtractLimits {
            max_total_bytes: 100,
            max_file_bytes: 3,
            max_entries: 100,
        };
        let out1 = dir.path().join("out1");
        assert_eq!(
            extract_zip(&zip_path, &out1, None, small_file),
            Err(InstallError::ArchiveUnsafe)
        );

        let small_total = ExtractLimits {
            max_total_bytes: 8,
            max_file_bytes: 100,
            max_entries: 100,
        };
        let out2 = dir.path().join("out2");
        assert_eq!(
            extract_zip(&zip_path, &out2, None, small_total),
            Err(InstallError::ArchiveUnsafe)
        );

        let few_entries = ExtractLimits {
            max_total_bytes: 100,
            max_file_bytes: 100,
            max_entries: 1,
        };
        let out3 = dir.path().join("out3");
        assert_eq!(
            extract_zip(&zip_path, &out3, None, few_entries),
            Err(InstallError::ArchiveUnsafe)
        );

        let ok = ExtractLimits {
            max_total_bytes: 12,
            max_file_bytes: 6,
            max_entries: 2,
        };
        let out4 = dir.path().join("out4");
        assert_eq!(extract_zip(&zip_path, &out4, None, ok), Ok(()));
        assert_eq!(fs::read(out4.join("a.txt")).unwrap(), b"123456");
        assert_eq!(fs::read(out4.join("b.txt")).unwrap(), b"abcdef");
    }

    #[test]
    fn missing_entry_or_lua_returns_missing_entry() {
        // Нет bin/winws2.exe.
        let mut items: Vec<ZipItem> = zapret_items()
            .into_iter()
            .filter(|item| match item {
                ZipItem::File(name, _) => !name.ends_with("bin/winws2.exe"),
                _ => true,
            })
            .collect();
        let dir = TestDir::new("missing-entry");
        let layout = layout_for(&dir);
        let zip = build_zip(&items);
        let entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("zapret-discord-youtube-2.0.0"),
            "bin/winws2.exe",
            &zip,
        );
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        assert_eq!(
            install_entry(&entry, &mut fetcher, &layout).unwrap_err(),
            InstallError::MissingEntry {
                path: "bin/winws2.exe".to_owned()
            }
        );
        assert!(run_dir_entries(&layout).is_empty());

        // Нет lua/zapret-antidpi.lua при наличии entry.
        items = zapret_items()
            .into_iter()
            .filter(|item| match item {
                ZipItem::File(name, _) => !name.ends_with("lua/zapret-antidpi.lua"),
                _ => true,
            })
            .collect();
        let zip = build_zip(&items);
        let entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("zapret-discord-youtube-2.0.0"),
            "bin/winws2.exe",
            &zip,
        );
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        assert_eq!(
            install_entry(&entry, &mut fetcher, &layout).unwrap_err(),
            InstallError::MissingEntry {
                path: "lua/zapret-antidpi.lua".to_owned()
            }
        );
        assert!(!layout.engine_dir("zapret", "2.0.0").exists());
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn install_zip_without_root_preserves_archive_license() {
        let dir = TestDir::new("sing-box");
        let layout = layout_for(&dir);
        let items = vec![
            ZipItem::File("sing-box.exe".to_owned(), b"MZ fake sing-box".to_vec()),
            ZipItem::File("libcronet.dll".to_owned(), b"DLL".to_vec()),
            ZipItem::File("LICENSE".to_owned(), b"REAL LICENSE TEXT".to_vec()),
        ];
        let zip = build_zip(&items);
        let entry = entry_for(
            "sing-box",
            "1.14.11",
            ArchiveKind::Zip,
            None,
            "sing-box.exe",
            &zip,
        );
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &zip);
        let outcome = install_entry(&entry, &mut fetcher, &layout).unwrap();
        assert!(!outcome.already_installed);
        assert!(outcome.entry_path.is_file());
        assert!(outcome.install_dir.join("libcronet.dll").is_file());
        assert_eq!(
            fs::read_to_string(outcome.install_dir.join("LICENSE")).unwrap(),
            "REAL LICENSE TEXT"
        );
        assert!(!outcome.install_dir.join("LICENSE.txt").exists());
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn install_exe_and_idempotency() {
        let dir = TestDir::new("exe");
        let layout = layout_for(&dir);
        let bytes = b"MZ fake tg-ws-proxy".to_vec();
        let entry = entry_for(
            "tg-ws-proxy",
            "1.12.0",
            ArchiveKind::Exe,
            None,
            "TgWsProxy_windows.exe",
            &bytes,
        );
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        let outcome = install_entry(&entry, &mut fetcher.clone(), &layout).unwrap();
        assert!(!outcome.already_installed);
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), bytes);
        let license = fs::read_to_string(outcome.install_dir.join("LICENSE.txt")).unwrap();
        assert!(license.contains("Test license for tg-ws-proxy"));
        assert_eq!(fetcher.calls(), vec![entry.url.clone()]);
        assert!(run_dir_entries(&layout).is_empty());

        // Совпадающий SHA-256: повторная установка пропускает загрузку.
        let second = MockFetcher::new();
        let again = install_entry(&entry, &mut second.clone(), &layout).unwrap();
        assert!(again.already_installed);
        assert!(second.calls().is_empty());

        // Повреждённый exe переустанавливается.
        fs::write(&outcome.entry_path, b"corrupted").unwrap();
        let third = MockFetcher::new().with_payload(&entry.url, &bytes);
        let reinstalled = install_entry(&entry, &mut third.clone(), &layout).unwrap();
        assert!(!reinstalled.already_installed);
        assert_eq!(third.calls(), vec![entry.url.clone()]);
        assert_eq!(fs::read(&outcome.entry_path).unwrap(), bytes);
        assert!(run_dir_entries(&layout).is_empty());
    }

    #[test]
    fn invalid_entry_is_rejected_before_fetch() {
        let dir = TestDir::new("invalid-entry");
        let layout = layout_for(&dir);
        let bytes = b"data".to_vec();

        let mut entry = entry_for("zapret", "2.0.0", ArchiveKind::Exe, None, "a.exe", &bytes);
        entry.install_dir = "engines/other/2.0.0".to_owned();
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        assert!(matches!(
            install_entry(&entry, &mut fetcher.clone(), &layout),
            Err(InstallError::InvalidInstallDir { .. })
        ));
        assert!(fetcher.calls().is_empty());

        let mut entry = entry_for("zapret", "2.0.0", ArchiveKind::Exe, None, "a.exe", &bytes);
        entry.entry = "../evil.exe".to_owned();
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        assert!(matches!(
            install_entry(&entry, &mut fetcher.clone(), &layout),
            Err(InstallError::InvalidEntryPath { .. })
        ));
        assert!(fetcher.calls().is_empty());

        let mut entry = entry_for("zapret", "2.0.0", ArchiveKind::Exe, None, "a.exe", &bytes);
        entry.archive_root = Some("root".to_owned());
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        assert!(matches!(
            install_entry(&entry, &mut fetcher.clone(), &layout),
            Err(InstallError::InvalidManifest { .. })
        ));
        assert!(fetcher.calls().is_empty());

        let mut entry = entry_for(
            "zapret",
            "2.0.0",
            ArchiveKind::Zip,
            Some("root"),
            "a.exe",
            &bytes,
        );
        entry.archive_root = Some("../root".to_owned());
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        assert!(matches!(
            install_entry(&entry, &mut fetcher.clone(), &layout),
            Err(InstallError::InvalidManifest { .. })
        ));
        assert!(fetcher.calls().is_empty());

        let mut entry = entry_for("zapret", "2.0.0", ArchiveKind::Exe, None, "a.exe", &bytes);
        entry.sha256 = "ABC".to_owned();
        let fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        assert!(matches!(
            install_entry(&entry, &mut fetcher.clone(), &layout),
            Err(InstallError::InvalidManifest { .. })
        ));
        assert!(fetcher.calls().is_empty());
    }

    #[test]
    fn install_manifest_installs_all_entries() {
        let dir = TestDir::new("manifest");
        let layout = layout_for(&dir);
        let bytes = b"MZ fake tg-ws-proxy".to_vec();
        let entry = entry_for(
            "tg-ws-proxy",
            "1.12.0",
            ArchiveKind::Exe,
            None,
            "TgWsProxy_windows.exe",
            &bytes,
        );
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![entry.clone()],
        };
        let mut fetcher = MockFetcher::new().with_payload(&entry.url, &bytes);
        let outcomes = install_manifest(&manifest, &mut fetcher, &layout).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].engine_id, "tg-ws-proxy");
        assert!(!outcomes[0].already_installed);
        assert!(outcomes[0].entry_path.is_file());
    }
}
