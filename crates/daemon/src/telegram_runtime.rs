//! Рантайм Telegram-моста (`tg-ws-proxy`) для daemon: постоянный `secret` в
//! DPAPI-хранилище, запуск в пользовательской сессии через
//! `perehod_win::session`, watchdog с backoff, статус/ссылка для IPC и
//! фолбэк CIDR Telegram через proxy-outbound.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use perehod_common::paths::{
    perehod_local_app_data_dir, DEFAULT_TELEGRAM_PORT, TELEGRAM_SECRET_FILE, TG_WS_PROXY_DIR_NAME,
};
use perehod_common::redact::redact_text;
use perehod_common::{
    tg_proxy_link, DaemonPaths, EngineManifest, EngineProcessStatus, SecretHex32,
    TelegramBridgeState, TelegramClientStats, TelegramConfig, TelegramError, TelegramGetLinkResult,
    TelegramOptions, TelegramStateResult, TelegramStatusView, TgWsProxyConfig,
};
use perehod_engines::dpi::{LaunchError, LaunchSpec};
use perehod_engines::telegram::{
    generate_secret, TelegramAdapter, TelegramLaunchError, TelegramProcessLauncher,
    DEFAULT_START_TIMEOUT, DEFAULT_STOP_TIMEOUT, TG_WS_PROXY_EXE, TG_WS_PROXY_LOG_FILE,
    TG_WS_PROXY_MARKER_FIRST_RUN, TG_WS_PROXY_MARKER_IPV6,
};
use perehod_win::process::WaitStatus;
use perehod_win::secrets::SecretStore;
use perehod_win::session::{
    active_user_local_app_data_dir, launch_in_active_user_session, SessionError, SessionProcess,
};

/// Идентификатор записи секрета `tg-ws-proxy` в DPAPI-хранилище.
pub const TELEGRAM_SECRET_RECORD_ID: &str = "current";
/// Идентификатор движка в `engines.json`.
pub const TELEGRAM_ENGINE_ID: &str = "tg-ws-proxy";
/// Версия `tg-ws-proxy` по умолчанию (если манифест недоступен).
pub const DEFAULT_TELEGRAM_VERSION: &str = "1.12.0";
/// Задержки backoff при перезапуске моста, сек.
pub const RESTART_BACKOFF_SECS: [u64; 5] = [1, 2, 5, 10, 20];
/// Максимум попыток перезапуска перед `Failed`.
pub const MAX_RESTART_ATTEMPTS: u32 = 5;
/// Backoff повторных попыток запуска моста при отсутствии сессии пользователя, сек.
pub const SESSION_RETRY_BACKOFF_SECS: [u64; 4] = [5, 15, 30, 60];
/// Интервал обновления статистики клиента из `proxy.log`, сек.
pub const CLIENT_STATS_INTERVAL_SECS: u64 = 5;
/// Максимальный размер читаемого хвоста `proxy.log`, байт (64 КиБ).
pub const PROXY_LOG_TAIL_BYTES: usize = 64 * 1024;

/// Запуск `TgWsProxy_windows.exe` в пользовательской сессии через WinAPI
/// (`WTSQueryUserToken` + `CreateProcessAsUserW`).
pub struct SessionTelegramLauncher;

impl TelegramProcessLauncher for SessionTelegramLauncher {
    type Handle = SessionProcess;

    fn launch(&mut self, spec: &LaunchSpec) -> Result<SessionProcess, TelegramLaunchError> {
        launch_in_active_user_session(&spec.program, &spec.args, &spec.cwd, &[]).map_err(|error| {
            match &error {
                SessionError::NoActiveSession
                | SessionError::SessionUnavailable { .. }
                | SessionError::AccessDenied { .. } => {
                    TelegramLaunchError::SessionUnavailable(error.to_string())
                }
                _ => TelegramLaunchError::Spawn(error.to_string()),
            }
        })
    }

    fn is_alive(&self, handle: &SessionProcess) -> bool {
        handle.is_alive()
    }

    fn terminate(&mut self, handle: &SessionProcess) -> Result<(), TelegramLaunchError> {
        // tg-ws-proxy (PyInstaller onefile) запускает дочерний процесс того же exe,
        // который и держит порт: TerminateProcess только корневого процесса оставляет
        // сироту-слушателя. Сначала запоминаем всех потомков, затем завершаем корень и
        // добиваем потомков (kill_pid ждёт выхода каждого).
        let root_pid = handle.pid();
        let descendants = match perehod_win::process::descendant_pids(root_pid) {
            Ok(list) => list,
            Err(error) => {
                tracing::debug!(
                    "Telegram-мост: не удалось перечислить дочерние процессы {root_pid}: {error}"
                );
                Vec::new()
            }
        };
        let root_result = handle
            .terminate()
            .map_err(|error| TelegramLaunchError::Spawn(error.to_string()));
        for child_pid in descendants {
            if let Err(error) = perehod_win::process::kill_pid(child_pid) {
                tracing::warn!(
                    "Telegram-мост: не удалось завершить дочерний процесс {child_pid}: {error}"
                );
            }
        }
        root_result
    }

    fn wait_exit(&mut self, handle: &SessionProcess, timeout: Duration) -> bool {
        matches!(handle.wait(timeout), Ok(WaitStatus::Exited(_)))
    }

    fn pid(&self, handle: &SessionProcess) -> Option<u32> {
        Some(handle.pid())
    }
}

/// Административные операции Telegram-моста для IPC-слоя.
pub trait TelegramAdmin: Send + Sync {
    /// Запустить мост (создаёт постоянный секрет при необходимости).
    fn connect(&self) -> Result<TelegramStateResult, TelegramError>;
    /// Остановить мост.
    fn disconnect(&self) -> Result<TelegramStateResult, TelegramError>;
    /// Текущий статус (без секретов).
    fn status(&self) -> TelegramStatusView;
    /// Ссылка `tg://proxy?...` (только для UI, пока мост запущен).
    fn link(&self) -> Option<TelegramGetLinkResult>;
    /// Статус процесса для диагностики.
    fn engine_status(&self) -> EngineProcessStatus;
    /// Тик watchdog (проверка живости/перезапуск); `true` — состояние изменилось.
    fn watchdog_tick(&self, now: SystemTime) -> bool;
    /// Включён ли фолбэк CIDR Telegram через proxy-outbound.
    fn cidr_fallback_enabled(&self) -> bool;
    /// Текущие опции `config.json` tg-ws-proxy (без секрета).
    fn telegram_options(&self) -> TelegramOptions;
    /// Применяет пользовательский CF-домен (`None` — сброс) к конфигу моста
    /// (атомарно, с бэкапом, секрет/остальные поля сохраняются) и перезапускает
    /// мост, если он работал. Возвращает актуальный статус моста.
    fn set_cf_domain(&self, domain: Option<String>) -> Result<TelegramStatusView, TelegramError>;
}

struct TelegramInner {
    adapter: TelegramAdapter<SessionTelegramLauncher>,
    store: SecretStore,
    paths: DaemonPaths,
    install_dir: PathBuf,
    options: TelegramOptions,
    handle: Option<SessionProcess>,
    is_service: bool,
    host: String,
    port: u16,
    secret: Option<SecretHex32>,
    state: TelegramBridgeState,
    restart_attempts: u32,
    next_retry: Option<SystemTime>,
    last_failure_reason: Option<String>,
    session_retry_at: Option<SystemTime>,
    session_retry_attempt: u32,
    client_stats: Option<TelegramClientStats>,
    last_stats_at: Option<Instant>,
}

/// Разделяемый рантайм Telegram-моста.
#[derive(Clone)]
pub struct TelegramRuntime {
    inner: Arc<Mutex<TelegramInner>>,
}

fn lock_inner(mutex: &Mutex<TelegramInner>) -> MutexGuard<'_, TelegramInner> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Разрешает каталог установки `tg-ws-proxy` по манифесту движков.
pub fn resolve_telegram_install_dir(
    paths: &DaemonPaths,
    manifest: Option<&EngineManifest>,
) -> (PathBuf, String) {
    let entry = manifest.and_then(|m| m.find(TELEGRAM_ENGINE_ID));
    let version = entry
        .map(|e| e.version.clone())
        .unwrap_or_else(|| DEFAULT_TELEGRAM_VERSION.to_owned());
    let dir = match entry {
        Some(entry) if !entry.install_dir.trim().is_empty() => {
            paths.program_data().join(&entry.install_dir)
        }
        _ => paths.engine_dir(TELEGRAM_ENGINE_ID, &version),
    };
    (dir, version)
}

/// Разрешает пользовательский каталог данных `tg-ws-proxy`.
///
/// В консольном режиме (`is_service = false`) используется
/// `%LocalAppData%\Perehod\tg-ws-proxy` из переданных путей.
///
/// Служба SYSTEM (`is_service = true`) запускает мост в интерактивной сессии
/// пользователя, поэтому каталог данных должен находиться в профиле активного
/// пользователя (`<profile>\AppData\Local\Perehod\tg-ws-proxy`): туда
/// копируется exe и пишутся `config.json`/лог, доступные пользователю. Если
/// профиль активной сессии определить не удалось (например, пользователь ещё
/// не вошёл), пишется предупреждение и используется fallback
/// `paths.local_app_data()\tg-ws-proxy`; при `connect` каталог уточняется
/// повторно.
pub fn resolve_telegram_data_dir(paths: &DaemonPaths, is_service: bool) -> PathBuf {
    let fallback = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
    if !is_service {
        return fallback;
    }
    match active_user_local_app_data_dir() {
        Ok(local_app_data) => {
            let dir = perehod_local_app_data_dir(&local_app_data).join(TG_WS_PROXY_DIR_NAME);
            tracing::debug!(
                "каталог данных tg-ws-proxy в профиле активного пользователя: {}",
                dir.display()
            );
            dir
        }
        Err(error) => {
            tracing::warn!(
                "не удалось определить профиль активного пользователя для tg-ws-proxy ({error}); fallback: {}",
                fallback.display()
            );
            fallback
        }
    }
}

/// Человекопонятное описание ошибки Telegram-моста для состояния
/// `TelegramBridgeState::Failed` и UI (без секретов: `Display` уже redaction-safe).
///
/// Возвращает описание для порта по умолчанию (1443); рантайм использует
/// фактический порт конфигурации через внутренний вариант.
pub fn describe_error(error: &TelegramError) -> String {
    describe_error_for_port(error, DEFAULT_TELEGRAM_PORT)
}

fn describe_error_for_port(error: &TelegramError, port: u16) -> String {
    match error {
        TelegramError::EngineNotInstalled => {
            "Движок tg-ws-proxy не установлен. Запустите install.cmd (нужен интернет) или: perehod-daemon.exe --install-engines --only tg-ws-proxy".to_owned()
        }
        TelegramError::SessionUnavailable => {
            "Нет активной сессии пользователя (или служба не может запустить процесс в вашей сессии) — войдите в Windows и повторите".to_owned()
        }
        TelegramError::StartTimeout => format!(
            "Мост не ответил за отведённое время — порт {port} занят или приложение не запустилось"
        ),
        TelegramError::PortBusy => format!("Порт {port} уже занят другим приложением"),
        TelegramError::ProcessExited {
            log_tail_redacted, ..
        } if log_tail_redacted.trim().is_empty() => {
            "Процесс моста завершился сразу после запуска. Проверьте, что служба запущена от администратора и пользователь вошёл в Windows".to_owned()
        }
        TelegramError::AlreadyRunning => "Мост уже запущен".to_owned(),
        other => other.to_string(),
    }
}

fn parse_u64_stat(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

fn parse_byte_size(value: &str) -> Option<u64> {
    let upper = value.trim().to_ascii_uppercase();
    let (number, multiplier) = if let Some(rest) = upper.strip_suffix("TB") {
        (rest, 1024u64.pow(4))
    } else if let Some(rest) = upper.strip_suffix("GB") {
        (rest, 1024u64.pow(3))
    } else if let Some(rest) = upper.strip_suffix("MB") {
        (rest, 1024u64.pow(2))
    } else if let Some(rest) = upper.strip_suffix("KB") {
        (rest, 1024u64)
    } else if let Some(rest) = upper.strip_suffix('B') {
        (rest, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    let parsed = number.trim().parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        return None;
    }
    let bytes = (parsed * multiplier as f64).round();
    if bytes >= u64::MAX as f64 {
        Some(u64::MAX)
    } else {
        Some(bytes as u64)
    }
}

/// Разбирает последнюю строку `stats:` из лога `tg-ws-proxy` в безопасные
/// счётчики (только числа, без сырых строк лога/секретов).
///
/// Отсутствующие ключи считаются нулевыми; если строки `stats:` нет или в ней
/// нет ни одного распознанного счётчика — `None`.
pub fn parse_proxy_stats(text: &str) -> Option<TelegramClientStats> {
    const MARKER: &str = "stats:";
    let stats_tail = text
        .lines()
        .filter_map(|line| line.find(MARKER).map(|index| &line[index + MARKER.len()..]))
        .next_back()?;
    let mut stats = TelegramClientStats::default();
    let mut parsed_any = false;
    for token in stats_tail.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let applied = match key {
            "total" => parse_u64_stat(value).map(|v| stats.total = v),
            "active" => parse_u64_stat(value).map(|v| stats.active = v),
            "ws" => parse_u64_stat(value).map(|v| stats.ws = v),
            "h2" => parse_u64_stat(value).map(|v| stats.h2 = v),
            "h2_req" => parse_u64_stat(value).map(|v| stats.h2_req = v),
            "cf" => parse_u64_stat(value).map(|v| stats.cf = v),
            "tcp_fb" => parse_u64_stat(value).map(|v| stats.tcp_fb = v),
            "bad" => parse_u64_stat(value).map(|v| stats.bad = v),
            "err" => parse_u64_stat(value).map(|v| stats.err = v),
            "up" => parse_byte_size(value).map(|v| stats.up_bytes = v),
            "down" => parse_byte_size(value).map(|v| stats.down_bytes = v),
            _ => None,
        };
        if applied.is_some() {
            parsed_any = true;
        }
    }
    parsed_any.then_some(stats)
}

/// Признак того, что Telegram-клиент реально подключался к мосту: `total > 1`
/// либо есть соединения через CF/WS/H2/TCP-фолбэк.
pub fn client_seen(stats: Option<&TelegramClientStats>) -> bool {
    stats.is_some_and(|stats| {
        stats.total > 1
            || stats
                .cf
                .saturating_add(stats.ws)
                .saturating_add(stats.h2)
                .saturating_add(stats.tcp_fb)
                > 0
    })
}

/// Читает последнюю статистику клиента из `proxy.log` (только хвост ≤ 64 КиБ).
pub(crate) fn read_client_stats(log_path: &Path) -> Option<TelegramClientStats> {
    let bytes = std::fs::read(log_path).ok()?;
    let tail = if bytes.len() > PROXY_LOG_TAIL_BYTES {
        &bytes[bytes.len() - PROXY_LOG_TAIL_BYTES..]
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(tail);
    parse_proxy_stats(&text)
}

fn session_retry_delay(attempt: u32) -> Duration {
    let index = (attempt as usize).min(SESSION_RETRY_BACKOFF_SECS.len() - 1);
    Duration::from_secs(SESSION_RETRY_BACKOFF_SECS[index])
}

fn next_session_retry(attempt: u32, now: SystemTime) -> (SystemTime, u32) {
    (
        now + session_retry_delay(attempt),
        attempt.saturating_add(1),
    )
}

fn clear_session_retry(inner: &mut TelegramInner) {
    inner.session_retry_at = None;
    inner.session_retry_attempt = 0;
}

fn schedule_session_retry(
    inner: &mut TelegramInner,
    error: &TelegramError,
    now: SystemTime,
) -> bool {
    if !matches!(error, TelegramError::SessionUnavailable) {
        clear_session_retry(inner);
        return false;
    }
    let (retry_at, next_attempt) = next_session_retry(inner.session_retry_attempt, now);
    inner.session_retry_at = Some(retry_at);
    inner.session_retry_attempt = next_attempt;
    true
}

fn read_manifest(paths: &DaemonPaths) -> Option<EngineManifest> {
    std::fs::read_to_string(paths.seed_engines_manifest())
        .ok()
        .and_then(|text| serde_json::from_str::<EngineManifest>(&text).ok())
}

/// Читает опции `tg-ws-proxy` из существующего `config.json` (секрет не
/// используется и не логируется).
fn read_options_file(path: &Path) -> Option<TelegramOptions> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<TelegramOptions>(&text).ok()
}

impl TelegramRuntime {
    /// Создаёт рантайм; загружает сохранённый `secret` из DPAPI (ошибки не
    /// фатальны — секрет будет создан при первом успешном `connect`).
    pub fn new(paths: &DaemonPaths, manifest: Option<&EngineManifest>, port: u16) -> Self {
        let data_dir = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
        Self::new_with_data_dir(paths, manifest, port, data_dir, false)
    }

    /// Создаёт рантайм с явным каталогом данных и признаком службы.
    fn new_with_data_dir(
        paths: &DaemonPaths,
        manifest: Option<&EngineManifest>,
        port: u16,
        data_dir: PathBuf,
        is_service: bool,
    ) -> Self {
        let (install_dir, _version) = resolve_telegram_install_dir(paths, manifest);
        let store = SecretStore::new(paths.telegram_secret_file());
        let secret = match store.get(TELEGRAM_SECRET_RECORD_ID) {
            Ok(Some(bytes)) => match std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| SecretHex32::from_hex(text.trim()).ok())
            {
                Some(secret) => Some(secret),
                None => {
                    tracing::warn!("сохранённый секрет tg-ws-proxy повреждён — будет создан новый");
                    None
                }
            },
            Ok(None) => None,
            Err(error) => {
                tracing::warn!("не удалось прочитать секрет tg-ws-proxy: {error}");
                None
            }
        };
        let adapter = TelegramAdapter::new(
            SessionTelegramLauncher,
            install_dir.clone(),
            data_dir,
            "127.0.0.1",
            port,
        );
        // Пользовательский CF-домен и прочие опции переживают перезапуск службы.
        let options = read_options_file(&adapter.config_path()).unwrap_or_default();
        Self {
            inner: Arc::new(Mutex::new(TelegramInner {
                adapter,
                store,
                paths: paths.clone(),
                install_dir,
                options,
                handle: None,
                is_service,
                host: "127.0.0.1".to_owned(),
                port,
                secret,
                state: TelegramBridgeState::Stopped,
                restart_attempts: 0,
                next_retry: None,
                last_failure_reason: None,
                session_retry_at: None,
                session_retry_attempt: 0,
                client_stats: None,
                last_stats_at: None,
            })),
        }
    }

    /// Создаёт рантайм, разрешая движок из `seed/engines.json`.
    pub fn for_paths(paths: &DaemonPaths, port: u16) -> Self {
        let manifest = read_manifest(paths);
        Self::new(paths, manifest.as_ref(), port)
    }

    /// Создаёт рантайм для запуска в daemon: движок разрешается из
    /// `seed/engines.json`, каталог данных — с учётом режима (служба или
    /// консоль).
    pub fn for_runtime(paths: &DaemonPaths, port: u16, is_service: bool) -> Self {
        let manifest = read_manifest(paths);
        let data_dir = resolve_telegram_data_dir(paths, is_service);
        Self::new_with_data_dir(paths, manifest.as_ref(), port, data_dir, is_service)
    }

    /// Установлен ли `TgWsProxy_windows.exe`.
    pub fn engine_installed(&self) -> bool {
        let inner = lock_inner(&self.inner);
        inner.adapter.check_installed().is_ok()
    }

    /// Перечитывает опции из `config.json` текущего каталога данных (если файл
    /// корректен; при отсутствии/ошибке текущие опции сохраняются).
    fn reload_options(inner: &mut TelegramInner) {
        let path = inner.adapter.config_path();
        if let Some(options) = read_options_file(&path) {
            inner.options = options;
        }
    }

    /// Жив ли процесс моста, запущенный этим рантаймом.
    fn bridge_alive(inner: &TelegramInner) -> bool {
        let launcher = SessionTelegramLauncher;
        inner
            .handle
            .as_ref()
            .is_some_and(|handle| launcher.is_alive(handle))
    }

    /// PID процесса моста (если запущен).
    fn bridge_pid(inner: &TelegramInner) -> Option<u32> {
        let launcher = SessionTelegramLauncher;
        inner
            .handle
            .as_ref()
            .and_then(|handle| launcher.pid(handle))
    }

    /// Удаляет протухшие `<pid>.lock` после остановки моста.
    fn cleanup_lock_files(inner: &TelegramInner) {
        let data = inner.adapter.portable_data_dir();
        if let Ok(entries) = std::fs::read_dir(&data) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("lock") {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    /// Красный хвост `proxy.log` (≤ 4 КиБ, после redaction) для ошибки запуска.
    fn read_log_tail_redacted(path: &Path) -> String {
        match std::fs::read(path) {
            Ok(bytes) => {
                let start = bytes.len().saturating_sub(4096);
                let tail = String::from_utf8_lossy(&bytes[start..]);
                redact_text(&tail)
            }
            Err(_) => String::new(),
        }
    }

    /// Применяет пользовательский CF-домен к опциям и, если `config.json` уже
    /// существует, обновляет в нём только поля домена (секрет и остальные поля
    /// сохраняются; бэкап `config.json.bak`, атомарная запись).
    fn apply_cf_user_domain(
        inner: &mut TelegramInner,
        domain: Option<&str>,
    ) -> Result<(), TelegramError> {
        inner.options.cfproxy_user_domain_enabled = domain.is_some();
        inner.options.cfproxy_user_domain = match domain {
            Some(domain) => vec![domain.to_owned()],
            None => Vec::new(),
        };
        let path = inner.adapter.config_path();
        if !path.is_file() {
            return Ok(());
        }
        let original =
            std::fs::read_to_string(&path).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let mut value: serde_json::Value =
            serde_json::from_str(&original).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let Some(object) = value.as_object_mut() else {
            return Err(TelegramError::ConfigWriteFailed);
        };
        object.insert(
            "cfproxy_user_domain_enabled".to_owned(),
            serde_json::Value::Bool(inner.options.cfproxy_user_domain_enabled),
        );
        object.insert(
            "cfproxy_user_domain".to_owned(),
            serde_json::json!(inner.options.cfproxy_user_domain),
        );
        let json =
            serde_json::to_vec_pretty(&value).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let backup = path.with_extension("json.bak");
        std::fs::write(&backup, &original).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let temp = path.with_extension("json.tmp");
        let write_result = (|| -> std::io::Result<()> {
            let mut file = std::fs::File::create(&temp)?;
            std::io::Write::write_all(&mut file, &json)?;
            file.sync_all()?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err(TelegramError::ConfigWriteFailed);
        }
        if std::fs::rename(&temp, &path).is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err(TelegramError::ConfigWriteFailed);
        }
        Ok(())
    }

    /// Пишет `config.json` portable-режима с опциями (включая CF-домен) и
    /// маркеры первого запуска; старый backup лога удаляется.
    fn write_bridge_config(
        inner: &TelegramInner,
        secret: SecretHex32,
    ) -> Result<(), TelegramError> {
        let data = inner.adapter.portable_data_dir();
        std::fs::create_dir_all(&data).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let config = TelegramConfig {
            install_dir: inner.install_dir.clone(),
            data_dir: inner.adapter.data_dir().to_path_buf(),
            host: inner.host.clone(),
            port: inner.port,
            secret_ref: TELEGRAM_SECRET_FILE.to_owned(),
            options: inner.options.clone(),
        };
        let tg_config = TgWsProxyConfig::from_config(&config, secret);
        let json =
            serde_json::to_vec_pretty(&tg_config).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let config_path = inner.adapter.config_path();
        let temp = config_path.with_extension("json.tmp");
        std::fs::write(&temp, &json).map_err(|_| TelegramError::ConfigWriteFailed)?;
        if std::fs::rename(&temp, &config_path).is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err(TelegramError::ConfigWriteFailed);
        }
        for marker in [TG_WS_PROXY_MARKER_FIRST_RUN, TG_WS_PROXY_MARKER_IPV6] {
            std::fs::write(data.join(marker), b"").map_err(|_| TelegramError::ConfigWriteFailed)?;
        }
        let _ = std::fs::remove_file(data.join(format!("{TG_WS_PROXY_LOG_FILE}.1")));
        Ok(())
    }

    /// Копирует exe в каталог данных, пишет конфиг/маркеры и запускает мост в
    /// сессии пользователя, ожидая готовности порта.
    fn launch_bridge(
        inner: &mut TelegramInner,
        secret: SecretHex32,
    ) -> Result<(Option<u32>, u16), TelegramError> {
        if Self::bridge_alive(inner) {
            return Err(TelegramError::AlreadyRunning);
        }
        inner.handle = None;
        inner.adapter.check_installed()?;
        match TcpListener::bind(("127.0.0.1", inner.port)) {
            Ok(listener) => drop(listener),
            Err(_) => return Err(TelegramError::PortBusy),
        }
        let source = inner.install_dir.join(TG_WS_PROXY_EXE);
        if !source.is_file() {
            return Err(TelegramError::EngineNotInstalled);
        }
        std::fs::create_dir_all(inner.adapter.data_dir())
            .map_err(|_| TelegramError::ConfigWriteFailed)?;
        let target = inner.adapter.runtime_exe_path();
        let needs_copy = match (std::fs::metadata(&source), std::fs::metadata(&target)) {
            (Ok(src), Ok(dst)) => src.len() != dst.len(),
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if needs_copy {
            std::fs::copy(&source, &target).map_err(|_| TelegramError::ConfigWriteFailed)?;
        }
        Self::write_bridge_config(inner, secret)?;
        let spec = LaunchSpec {
            program: target,
            args: vec!["--portable".to_owned()],
            cwd: inner.adapter.data_dir().to_path_buf(),
        };
        let mut launcher = SessionTelegramLauncher;
        let handle = launcher.launch(&spec).map_err(TelegramError::from)?;
        let deadline = Instant::now() + DEFAULT_START_TIMEOUT;
        let address = SocketAddr::from(([127, 0, 0, 1], inner.port));
        let ready = loop {
            if !launcher.is_alive(&handle) {
                let log_tail = Self::read_log_tail_redacted(&inner.adapter.log_path());
                return Err(TelegramError::ProcessExited {
                    code: -1,
                    log_tail_redacted: log_tail,
                });
            }
            if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        if !ready {
            let _ = launcher.terminate(&handle);
            let _ = launcher.wait_exit(&handle, Duration::from_millis(500));
            return Err(TelegramError::StartTimeout);
        }
        let pid = launcher.pid(&handle);
        inner.handle = Some(handle);
        Ok((pid, inner.port))
    }

    /// Останавливает мост (идемпотентно) и чистит протухшие lock-файлы.
    fn stop_bridge(inner: &mut TelegramInner) -> Result<(), TelegramError> {
        let Some(handle) = inner.handle.take() else {
            return Ok(());
        };
        let mut launcher = SessionTelegramLauncher;
        if !launcher.is_alive(&handle) {
            Self::cleanup_lock_files(inner);
            return Ok(());
        }
        if launcher.terminate(&handle).is_err() {
            inner.handle = Some(handle);
            return Err(TelegramError::StopTimeout);
        }
        if launcher.wait_exit(&handle, DEFAULT_STOP_TIMEOUT) {
            Self::cleanup_lock_files(inner);
            return Ok(());
        }
        let _ = launcher.terminate(&handle);
        if launcher.wait_exit(&handle, Duration::from_millis(500)) {
            Self::cleanup_lock_files(inner);
            return Ok(());
        }
        inner.handle = Some(handle);
        Err(TelegramError::StopTimeout)
    }

    /// Гарантирует наличие постоянного секрета (создаёт и сохраняет при
    /// необходимости); возвращает ошибку, если секрет недоступен.
    fn ensure_secret(inner: &mut TelegramInner) -> Result<SecretHex32, TelegramError> {
        if let Some(secret) = inner.secret {
            return Ok(secret);
        }
        let secret = generate_secret().ok_or(TelegramError::ConfigWriteFailed)?;
        inner
            .store
            .put(TELEGRAM_SECRET_RECORD_ID, secret.to_hex().as_bytes())
            .map_err(|_| TelegramError::ConfigWriteFailed)?;
        inner.secret = Some(secret);
        Ok(secret)
    }

    /// Фиксирует ошибку запуска: понятная причина в состоянии, лог без секретов.
    ///
    /// `warn = false` используется для фоновых повторных попыток, чтобы не спамить
    /// журнал (warn остаётся при первой/ручной попытке).
    fn fail_start(inner: &mut TelegramInner, error: TelegramError, warn: bool) -> TelegramError {
        let reason = describe_error_for_port(&error, inner.port);
        let message = perehod_common::redact::redact_text(&error.to_string());
        if warn {
            tracing::warn!(
                "Telegram-мост не запущен ({}): {}; причина: {}",
                error.code(),
                message,
                reason
            );
        } else {
            tracing::debug!(
                "Telegram-мост не запущен ({}): {}; причина: {}",
                error.code(),
                message,
                reason
            );
        }
        inner.state = TelegramBridgeState::Failed {
            reason: reason.clone(),
        };
        inner.last_failure_reason = Some(reason);
        inner.next_retry = None;
        error
    }

    /// Обновляет безопасную статистику клиента из `proxy.log` не чаще раза в
    /// [`CLIENT_STATS_INTERVAL_SECS`] секунд (только при живом Running-мосте).
    fn refresh_client_stats_locked(inner: &mut TelegramInner) {
        let now = Instant::now();
        let due = inner
            .last_stats_at
            .map(|last| {
                now.saturating_duration_since(last)
                    >= Duration::from_secs(CLIENT_STATS_INTERVAL_SECS)
            })
            .unwrap_or(true);
        if !due {
            return;
        }
        inner.last_stats_at = Some(now);
        let path = inner.adapter.log_path();
        inner.client_stats = read_client_stats(&path);
    }

    /// Для службы повторно уточняет каталог данных в профиле активного
    /// пользователя (профиль может стать доступен после старта службы).
    fn refresh_service_data_dir(inner: &mut TelegramInner) {
        if !inner.is_service {
            return;
        }
        let resolved = resolve_telegram_data_dir(&inner.paths, true);
        if inner.adapter.data_dir() != resolved.as_path() {
            tracing::info!(
                "каталог данных tg-ws-proxy уточнён для активной сессии: {}",
                resolved.display()
            );
            inner.adapter.set_data_dir(resolved);
            // Пользовательский CF-домен и опции из конфига профиля пользователя
            // (если файл уже есть; иначе остаются текущие значения в памяти).
            Self::reload_options(inner);
        }
    }

    /// Завершает осиротевшие процессы `tg-ws-proxy` из нашего пользовательского
    /// каталога данных (например, после аварийной остановки службы или падения
    /// bootloader'а PyInstaller, оставившего дочерний процесс-слушатель).
    ///
    /// Безопасно: завершаются только процессы, чей полный путь к exe совпадает с
    /// копией моста в `data_dir`; чужие процессы не затрагиваются.
    fn cleanup_stale_bridge(data_dir: &std::path::Path) {
        if data_dir.as_os_str().is_empty() {
            return;
        }
        let exe = data_dir.join(TG_WS_PROXY_EXE);
        match perehod_win::process::pids_for_executable(&exe) {
            Ok(pids) if !pids.is_empty() => {
                tracing::warn!(
                    "Telegram-мост: найдены оставшиеся процессы прошлого запуска ({:?}), завершаю",
                    pids
                );
                for pid in pids {
                    if let Err(error) = perehod_win::process::kill_pid(pid) {
                        tracing::warn!(
                            "Telegram-мост: не удалось завершить оставшийся процесс {pid}: {error}"
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(error) => {
                tracing::debug!(
                    "Telegram-мост: не удалось проверить оставшиеся процессы моста: {error}"
                );
            }
        }
    }

    fn start_locked(inner: &mut TelegramInner, warn: bool) -> Result<(), TelegramError> {
        Self::refresh_service_data_dir(inner);
        // Предпроверка до создания секрета: без установленного движка
        // постоянный секрет не создаётся.
        if let Err(error) = inner.adapter.check_installed() {
            return Err(Self::fail_start(inner, error, warn));
        }
        let secret = match Self::ensure_secret(inner) {
            Ok(secret) => secret,
            Err(error) => return Err(Self::fail_start(inner, error, warn)),
        };
        // Убираем возможные хвосты прошлого запуска до проверки/занятия порта.
        Self::cleanup_stale_bridge(inner.adapter.data_dir());
        inner.state = TelegramBridgeState::Starting;
        match Self::launch_bridge(inner, secret) {
            Ok((pid, port)) => {
                let expected_link = tg_proxy_link(&inner.host, inner.port, &secret);
                let actual_link = tg_proxy_link(&inner.host, port, &secret);
                if actual_link != expected_link {
                    tracing::warn!(
                        "Telegram-мост: параметры запущенного моста не совпадают с ожидаемыми"
                    );
                }
                tracing::info!("Telegram-мост запущен: pid {:?}, порт {port}", pid);
                inner.state = TelegramBridgeState::Running {
                    pid: pid.unwrap_or(0),
                    port,
                };
                inner.restart_attempts = 0;
                inner.next_retry = None;
                inner.last_failure_reason = None;
                clear_session_retry(inner);
                inner.client_stats = None;
                inner.last_stats_at = None;
                Ok(())
            }
            Err(error) => Err(Self::fail_start(inner, error, warn)),
        }
    }
}

impl TelegramAdmin for TelegramRuntime {
    fn connect(&self) -> Result<TelegramStateResult, TelegramError> {
        let mut inner = lock_inner(&self.inner);
        // Ручной connect начинает расписание повторных попыток заново.
        clear_session_retry(&mut inner);
        if Self::bridge_alive(&inner) {
            let pid = Self::bridge_pid(&inner).unwrap_or(0);
            inner.state = TelegramBridgeState::Running {
                pid,
                port: inner.port,
            };
            return Ok(TelegramStateResult {
                state: inner.state.clone(),
            });
        }
        if let Err(error) = Self::start_locked(&mut inner, true) {
            if schedule_session_retry(&mut inner, &error, SystemTime::now()) {
                tracing::debug!(
                    "Telegram-мост: сессия пользователя пока недоступна — повторные попытки по расписанию"
                );
            }
            return Err(error);
        }
        Ok(TelegramStateResult {
            state: inner.state.clone(),
        })
    }

    fn disconnect(&self) -> Result<TelegramStateResult, TelegramError> {
        let mut inner = lock_inner(&self.inner);
        inner.state = TelegramBridgeState::Stopping;
        inner.next_retry = None;
        clear_session_retry(&mut inner);
        inner.client_stats = None;
        inner.last_stats_at = None;
        match Self::stop_bridge(&mut inner) {
            Ok(()) => {
                // Добиваем возможные оставшиеся процессы (например, если рантайм
                // не отслеживал процесс после PortBusy/прошлого сбоя).
                Self::cleanup_stale_bridge(inner.adapter.data_dir());
                inner.state = TelegramBridgeState::Stopped;
                inner.restart_attempts = 0;
                tracing::info!("Telegram-мост остановлен");
                Ok(TelegramStateResult {
                    state: inner.state.clone(),
                })
            }
            Err(error) => {
                let reason = describe_error_for_port(&error, inner.port);
                inner.state = TelegramBridgeState::Failed { reason };
                Err(error)
            }
        }
    }

    fn status(&self) -> TelegramStatusView {
        let inner = lock_inner(&self.inner);
        Self::status_locked(&inner)
    }

    fn link(&self) -> Option<TelegramGetLinkResult> {
        let inner = lock_inner(&self.inner);
        let secret = inner.secret?;
        match &inner.state {
            TelegramBridgeState::Running { .. } => Some(TelegramGetLinkResult {
                link: tg_proxy_link(&inner.host, inner.port, &secret),
                port: inner.port,
                state: inner.state.clone(),
            }),
            _ => None,
        }
    }

    fn engine_status(&self) -> EngineProcessStatus {
        let inner = lock_inner(&self.inner);
        let installed = inner.adapter.check_installed().is_ok();
        let running = Self::bridge_alive(&inner);
        let detail = if !installed {
            Some(format!(
                "движок tg-ws-proxy не установлен ({})",
                inner.adapter.runtime_exe_path().display()
            ))
        } else {
            match &inner.state {
                TelegramBridgeState::Failed { reason } => Some(reason.clone()),
                TelegramBridgeState::Degraded { reason } => Some(reason.clone()),
                TelegramBridgeState::Running { .. } => Some("мост работает".to_owned()),
                _ => None,
            }
        };
        EngineProcessStatus {
            running,
            pid: Self::bridge_pid(&inner),
            version: Some(DEFAULT_TELEGRAM_VERSION.to_owned()),
            detail,
        }
    }

    fn watchdog_tick(&self, now: SystemTime) -> bool {
        let mut inner = lock_inner(&self.inner);
        match inner.state.clone() {
            TelegramBridgeState::Running { .. } => {
                if Self::bridge_alive(&inner) {
                    Self::refresh_client_stats_locked(&mut inner);
                    return false;
                }
                tracing::warn!("Telegram-мост: процесс завершился — перезапуск по backoff");
                inner.state = TelegramBridgeState::Degraded {
                    reason: "процесс tg-ws-proxy завершился".to_owned(),
                };
                inner.restart_attempts = 0;
                inner.next_retry = Some(now + Duration::from_secs(RESTART_BACKOFF_SECS[0]));
                true
            }
            TelegramBridgeState::Degraded { .. } => {
                let due = inner.next_retry.map(|at| now >= at).unwrap_or(true);
                if !due {
                    return false;
                }
                if inner.restart_attempts >= MAX_RESTART_ATTEMPTS {
                    inner.state = TelegramBridgeState::Failed {
                        reason: inner
                            .last_failure_reason
                            .clone()
                            .unwrap_or_else(|| "Мост не удалось перезапустить".to_owned()),
                    };
                    inner.next_retry = None;
                    return true;
                }
                match Self::start_locked(&mut inner, false) {
                    Ok(()) => {
                        tracing::info!("Telegram-мост перезапущен watchdog'ом");
                        true
                    }
                    Err(error) => {
                        if matches!(error, TelegramError::SessionUnavailable) {
                            schedule_session_retry(&mut inner, &error, now);
                            inner.restart_attempts = 0;
                            tracing::debug!(
                                "Telegram-мост: сессия пользователя недоступна — повторные попытки по расписанию"
                            );
                            return true;
                        }
                        inner.restart_attempts = inner.restart_attempts.saturating_add(1);
                        let detail = describe_error_for_port(&error, inner.port);
                        if inner.restart_attempts >= MAX_RESTART_ATTEMPTS {
                            inner.state = TelegramBridgeState::Failed {
                                reason: format!(
                                    "Мост не удалось перезапустить после {} попыток: {detail}",
                                    inner.restart_attempts
                                ),
                            };
                            inner.next_retry = None;
                        } else {
                            let index = (inner.restart_attempts as usize)
                                .min(RESTART_BACKOFF_SECS.len() - 1);
                            let delay = RESTART_BACKOFF_SECS[index];
                            inner.state = TelegramBridgeState::Degraded {
                                reason: "перезапуск не удался".to_owned(),
                            };
                            inner.next_retry = Some(now + Duration::from_secs(delay));
                        }
                        clear_session_retry(&mut inner);
                        true
                    }
                }
            }
            TelegramBridgeState::Failed { .. } => {
                let Some(retry_at) = inner.session_retry_at else {
                    return false;
                };
                if now < retry_at {
                    return false;
                }
                match Self::start_locked(&mut inner, false) {
                    Ok(()) => {
                        tracing::info!("Telegram-мост запущен после появления сессии пользователя");
                        true
                    }
                    Err(error) => {
                        if matches!(error, TelegramError::SessionUnavailable) {
                            schedule_session_retry(&mut inner, &error, now);
                            tracing::debug!(
                                "Telegram-мост: сессия пользователя пока недоступна, следующая попытка отложена"
                            );
                            false
                        } else {
                            clear_session_retry(&mut inner);
                            tracing::warn!(
                                "Telegram-мост: повторный запуск при появлении сессии не удался ({})",
                                error.code()
                            );
                            true
                        }
                    }
                }
            }
            TelegramBridgeState::Stopped
            | TelegramBridgeState::Starting
            | TelegramBridgeState::Stopping => false,
        }
    }

    fn cidr_fallback_enabled(&self) -> bool {
        let inner = lock_inner(&self.inner);
        matches!(
            inner.state,
            TelegramBridgeState::Running { .. } | TelegramBridgeState::Degraded { .. }
        )
    }

    fn telegram_options(&self) -> TelegramOptions {
        let inner = lock_inner(&self.inner);
        inner.options.clone()
    }

    fn set_cf_domain(&self, domain: Option<String>) -> Result<TelegramStatusView, TelegramError> {
        let mut inner = lock_inner(&self.inner);
        Self::refresh_service_data_dir(&mut inner);
        let normalized = domain.map(|value| value.trim().to_ascii_lowercase());
        Self::apply_cf_user_domain(
            &mut inner,
            normalized.as_deref().filter(|value| !value.is_empty()),
        )?;
        let was_running = matches!(inner.state, TelegramBridgeState::Running { .. })
            || Self::bridge_alive(&inner);
        if was_running {
            inner.state = TelegramBridgeState::Stopping;
            if let Err(error) = Self::stop_bridge(&mut inner) {
                let reason = describe_error_for_port(&error, inner.port);
                inner.state = TelegramBridgeState::Failed { reason };
                return Err(error);
            }
            Self::cleanup_stale_bridge(inner.adapter.data_dir());
            inner.state = TelegramBridgeState::Stopped;
            inner.restart_attempts = 0;
            inner.next_retry = None;
            clear_session_retry(&mut inner);
            inner.client_stats = None;
            inner.last_stats_at = None;
            if let Err(error) = Self::start_locked(&mut inner, true) {
                tracing::warn!(
                    "Telegram-мост: перезапуск после смены CF-домена не удался: {}",
                    redact_text(&error.to_string())
                );
                return Ok(Self::status_locked(&inner));
            }
            tracing::info!("Telegram-мост перезапущен после смены CF-домена");
        }
        Ok(Self::status_locked(&inner))
    }
}

impl TelegramRuntime {
    /// Собирает `TelegramStatusView` по уже захваченному внутреннему состоянию.
    fn status_locked(inner: &TelegramInner) -> TelegramStatusView {
        let stats = inner.client_stats.clone();
        let seen = client_seen(stats.as_ref());
        TelegramStatusView {
            state: inner.state.clone(),
            port: inner.port,
            secret_configured: inner.secret.is_some(),
            client_stats: stats,
            client_seen: seen,
        }
    }
}

/// Хелпер для тестов/логов: имя exe моста.
pub fn telegram_exe_name() -> &'static str {
    TG_WS_PROXY_EXE
}

/// `redaction`-безопасное представление `LaunchError` (для логов).
pub fn describe_launch_error(error: &LaunchError) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-tg-runtime-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn paths(&self) -> DaemonPaths {
            DaemonPaths::from_bases(&self.path, &self.path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn install_fake_engine(paths: &DaemonPaths, version: &str, install_dir: &str) {
        let dir = if install_dir.is_empty() {
            paths.engine_dir(TELEGRAM_ENGINE_ID, version)
        } else {
            paths.program_data().join(install_dir)
        };
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(TG_WS_PROXY_EXE), b"MZ fake tg-ws-proxy").unwrap();
    }

    fn sample_manifest(version: &str, install_dir: &str) -> EngineManifest {
        EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![perehod_common::EngineEntry {
                id: TELEGRAM_ENGINE_ID.to_owned(),
                version: version.to_owned(),
                url: "https://example.invalid/x".to_owned(),
                size: 1,
                sha256: "0".repeat(64),
                license: "MIT".to_owned(),
                archive: perehod_common::ArchiveKind::Exe,
                archive_root: None,
                install_dir: install_dir.to_owned(),
                entry: TG_WS_PROXY_EXE.to_owned(),
                source: "https://example.invalid".to_owned(),
                commit: None,
                notes: None,
                winws2_override: None,
            }],
        }
    }

    #[test]
    fn connect_without_engine_fails_and_creates_no_secret_on_failed_precheck() {
        let dir = TempDir::new("noengine");
        let paths = dir.paths();
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        assert!(!runtime.engine_installed());
        let status = runtime.status();
        assert_eq!(status.state, TelegramBridgeState::Stopped);
        assert_eq!(status.port, 1443);
        assert!(!status.secret_configured);
        assert!(!runtime.cidr_fallback_enabled());
        assert!(runtime.link().is_none());
        let error = runtime.connect().unwrap_err();
        assert_eq!(error, TelegramError::EngineNotInstalled);
        // Предпроверка движка срабатывает до создания секрета.
        let status = runtime.status();
        assert!(!status.secret_configured);
        assert!(!paths.telegram_secret_file().exists());
        match &status.state {
            TelegramBridgeState::Failed { reason } => {
                assert!(reason.contains("не установлен"), "reason: {reason}");
                assert!(reason.contains("install.cmd"), "reason: {reason}");
            }
            other => panic!("ожидалось Failed, получено {other:?}"),
        }
        assert!(describe_error(&error).contains("не установлен"));
        // disconnect из Failed → Stopped
        let state = runtime.disconnect().unwrap();
        assert_eq!(state.state, TelegramBridgeState::Stopped);
        let engine = runtime.engine_status();
        assert!(!engine.running);
        assert_eq!(engine.version.as_deref(), Some("1.12.0"));
        assert!(engine.detail.is_some());
        // watchdog в Stopped ничего не делает
        assert!(!runtime.watchdog_tick(SystemTime::now()));
    }

    #[test]
    fn connect_with_installed_engine_creates_and_persists_secret() {
        let dir = TempDir::new("wengine");
        let paths = dir.paths();
        install_fake_engine(&paths, DEFAULT_TELEGRAM_VERSION, "");
        let port = free_port();
        let runtime = TelegramRuntime::new(&paths, None, port);
        assert!(runtime.engine_installed());
        // Движок есть, но запуск в пользовательской сессии под обычным
        // пользователем недоступен (либо фиктивный exe падает под SYSTEM).
        let error = runtime.connect().unwrap_err();
        assert!(
            matches!(
                error,
                TelegramError::SessionUnavailable | TelegramError::ProcessExited { .. }
            ),
            "неожиданная ошибка: {error:?}"
        );
        let status = runtime.status();
        assert!(status.secret_configured);
        assert!(paths.telegram_secret_file().is_file());
        // Секрет хранится в DPAPI-файле (на диске нет hex-строки).
        let raw = std::fs::read(paths.telegram_secret_file()).unwrap();
        assert_eq!(&raw[0..4], b"PRHD");
        assert!(!raw.windows(4).any(|w| w == b"tgws"));
        match &status.state {
            TelegramBridgeState::Failed { reason } => {
                assert!(!reason.is_empty());
                if error == TelegramError::SessionUnavailable {
                    assert!(reason.contains("сессии пользователя"), "reason: {reason}");
                }
            }
            other => panic!("ожидалось Failed, получено {other:?}"),
        }
        // Секрет переживает пересоздание рантайма.
        let reopened = TelegramRuntime::new(&paths, None, port);
        assert!(reopened.status().secret_configured);
    }

    #[test]
    fn describe_error_produces_readable_messages() {
        let cases = [
            (TelegramError::EngineNotInstalled, "не установлен"),
            (TelegramError::SessionUnavailable, "сессии пользователя"),
            (TelegramError::StartTimeout, "за отведённое время"),
            (TelegramError::PortBusy, "занят"),
            (TelegramError::AlreadyRunning, "уже запущен"),
            (
                TelegramError::ProcessExited {
                    code: -1,
                    log_tail_redacted: String::new(),
                },
                "завершился сразу после запуска",
            ),
        ];
        for (error, needle) in cases {
            let text = describe_error(&error);
            assert!(text.contains(needle), "для {error:?} получено: {text}");
        }
        assert!(describe_error(&TelegramError::StartTimeout).contains("1443"));
        assert!(describe_error(&TelegramError::PortBusy).contains("1443"));

        let with_tail = TelegramError::ProcessExited {
            code: 1,
            log_tail_redacted: "failed to bind".to_owned(),
        };
        assert!(describe_error(&with_tail).contains("failed to bind"));

        let stopped = TelegramError::StopTimeout;
        assert_eq!(describe_error(&stopped), stopped.to_string());
    }

    #[test]
    fn resolve_data_dir_console_and_service_paths() {
        let paths = DaemonPaths::from_bases(
            std::path::Path::new(r"C:\PD"),
            std::path::Path::new(r"C:\LAD"),
        );
        let console = resolve_telegram_data_dir(&paths, false);
        assert_eq!(console, paths.local_app_data().join(TG_WS_PROXY_DIR_NAME));
        assert_eq!(console, std::path::Path::new(r"C:\LAD\Perehod\tg-ws-proxy"));

        // Служба: профиль активного пользователя, а при его недоступности —
        // fallback на paths.local_app_data().
        let service = resolve_telegram_data_dir(&paths, true);
        match active_user_local_app_data_dir() {
            Ok(local) => {
                let expected = perehod_local_app_data_dir(&local).join(TG_WS_PROXY_DIR_NAME);
                assert_eq!(service, expected);
                assert!(service.ends_with(TG_WS_PROXY_DIR_NAME));
            }
            Err(_) => assert_eq!(service, console),
        }
    }

    #[test]
    fn for_runtime_reads_manifest_and_uses_local_app_data_for_console() {
        let dir = TempDir::new("forruntime");
        let paths = dir.paths();
        let manifest = sample_manifest("1.13.0", "engines/tg-ws-proxy/1.13.0");
        std::fs::create_dir_all(paths.seed_dir()).unwrap();
        std::fs::write(
            paths.seed_engines_manifest(),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        install_fake_engine(&paths, "1.13.0", "engines/tg-ws-proxy/1.13.0");
        let runtime = TelegramRuntime::for_runtime(&paths, 2443, false);
        assert!(runtime.engine_installed());
        let expected_data_dir = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
        {
            let inner = lock_inner(&runtime.inner);
            assert_eq!(inner.adapter.data_dir(), expected_data_dir.as_path());
            assert_eq!(inner.port, 2443);
            assert!(!inner.is_service);
        }
        assert_eq!(runtime.status().port, 2443);
        assert_eq!(runtime.status().state, TelegramBridgeState::Stopped);
    }

    #[test]
    fn watchdog_backoff_reaches_failed_when_restart_impossible() {
        let dir = TempDir::new("watchdog");
        let paths = dir.paths();
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        // Имитируем состояние Running (без реального процесса) и тик watchdog.
        {
            let mut inner = lock_inner(&runtime.inner);
            inner.secret = Some(SecretHex32::from_hex("00112233445566778899aabbccddeeff").unwrap());
            inner.state = TelegramBridgeState::Running { pid: 1, port: 1443 };
        }
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(runtime.watchdog_tick(t0));
        assert!(matches!(
            runtime.status().state,
            TelegramBridgeState::Degraded { .. }
        ));
        // До истечения backoff — без изменений.
        assert!(!runtime.watchdog_tick(t0));
        // Перезапуск: движок не установлен → попытки растут до Failed.
        let mut now = t0;
        let mut changed = false;
        for _ in 0..40 {
            now += Duration::from_secs(25);
            changed |= runtime.watchdog_tick(now);
            if matches!(runtime.status().state, TelegramBridgeState::Failed { .. }) {
                break;
            }
        }
        assert!(changed);
        match runtime.status().state {
            TelegramBridgeState::Failed { reason } => {
                assert!(reason.contains("не установлен"), "reason: {reason}");
            }
            other => panic!("ожидалось Failed, получено {other:?}"),
        }
    }

    #[test]
    fn parse_proxy_stats_extracts_last_stats_line_and_flags_client_seen() {
        let warmup = concat!(
            "2026-12-28 13:45:00  INFO   tg-mtproto-proxy  Listening on 127.0.0.1:1443\n",
            "2026-12-28 13:46:43  INFO   tg-mtproto-proxy  stats: total=1 active=0 ws=0 h2=0 h2_tcp=0 h2_req=0 h2_err=0 tcp_fb=0 cf=0 front=0 bad=0 masked=0 err=576 pool=n/a cf_pool=n/a up=0.0B down=0.0B"
        );
        let stats = parse_proxy_stats(warmup).expect("stats из строки прогрева");
        assert_eq!(stats.total, 1);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.ws, 0);
        assert_eq!(stats.h2, 0);
        assert_eq!(stats.h2_req, 0);
        assert_eq!(stats.cf, 0);
        assert_eq!(stats.tcp_fb, 0);
        assert_eq!(stats.bad, 0);
        assert_eq!(stats.err, 576);
        assert_eq!(stats.up_bytes, 0);
        assert_eq!(stats.down_bytes, 0);
        assert!(!client_seen(Some(&stats)));

        let after_client = concat!(
            "2026-12-28 13:46:43  INFO   tg-mtproto-proxy  stats: total=1 active=0 ws=0 h2=0 h2_tcp=0 h2_req=0 h2_err=0 tcp_fb=0 cf=0 front=0 bad=0 masked=0 err=576 pool=0/2 cf_pool=n/a up=0.0B down=0.0B\n",
            "2026-12-28 13:48:10  INFO   tg-mtproto-proxy  stats: total=260 active=2 ws=0 h2=5 h2_tcp=1 h2_req=12 h2_err=0 tcp_fb=0 cf=257 front=0 bad=0 masked=0 err=576 pool=0/2 cf_pool=n/a up=1.5MB down=10.2KB"
        );
        let stats = parse_proxy_stats(after_client).expect("stats после клиента");
        assert_eq!(stats.total, 260);
        assert_eq!(stats.active, 2);
        assert_eq!(stats.ws, 0);
        assert_eq!(stats.h2, 5);
        assert_eq!(stats.h2_req, 12);
        assert_eq!(stats.cf, 257);
        assert_eq!(stats.tcp_fb, 0);
        assert_eq!(stats.bad, 0);
        assert_eq!(stats.err, 576);
        assert_eq!(stats.up_bytes, 1_572_864);
        assert_eq!(stats.down_bytes, 10_445);
        assert!(client_seen(Some(&stats)));
        // h2-соединение без total>1 тоже считается признаком клиента.
        let h2_only = TelegramClientStats {
            total: 1,
            h2: 1,
            ..TelegramClientStats::default()
        };
        assert!(client_seen(Some(&h2_only)));
        assert!(!client_seen(None));
    }

    #[test]
    fn parse_proxy_stats_handles_broken_lines_and_does_not_leak_secret() {
        assert_eq!(parse_proxy_stats(""), None);
        assert_eq!(
            parse_proxy_stats("2026-12-28 INFO Listening on 127.0.0.1:1443"),
            None
        );
        assert_eq!(
            parse_proxy_stats("2026-12-28 INFO stats: garbage without fields"),
            None
        );
        let secret = "dd00112233445566778899aabbccddeeff";
        let text = format!(
            "2026-12-28 INFO Secret: {secret}\n2026-12-28 INFO stats: total=3 cf=2 extra=secret={secret} up=2GB down=3TB"
        );
        let stats = parse_proxy_stats(&text).expect("stats");
        assert_eq!(stats.total, 3);
        assert_eq!(stats.cf, 2);
        assert_eq!(stats.up_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(stats.down_bytes, 3 * 1024u64.pow(4));
        let serialized = serde_json::to_string(&stats).unwrap();
        assert!(!serialized.contains(secret));
        assert_eq!(parse_byte_size("0.0B"), Some(0));
        assert_eq!(parse_byte_size("512B"), Some(512));
        assert_eq!(parse_byte_size("0.5MB"), Some(524_288));
        assert_eq!(parse_byte_size("bad"), None);
        assert_eq!(parse_byte_size("-1MB"), None);
    }

    #[test]
    fn read_client_stats_reads_tail_of_proxy_log() {
        let dir = TempDir::new("proxy-stats");
        let log_path = dir.path.join("proxy.log");
        assert_eq!(read_client_stats(&log_path), None);
        let mut content = String::new();
        for index in 0..4000 {
            content.push_str(&format!(
                "2026-12-28 13:00:{:02} INFO old line {index} padding padding padding padding\n",
                index % 60
            ));
        }
        content.push_str(
            "2026-12-28 13:48:10 INFO stats: total=260 active=2 ws=0 h2=5 h2_req=12 cf=257 tcp_fb=0 bad=0 err=576 up=1.5MB down=10.2KB\n",
        );
        assert!(content.len() > PROXY_LOG_TAIL_BYTES);
        std::fs::write(&log_path, content).unwrap();
        let stats = read_client_stats(&log_path).expect("stats из хвоста");
        assert_eq!(stats.total, 260);
        assert_eq!(stats.cf, 257);
        assert_eq!(stats.up_bytes, 1_572_864);
        assert_eq!(stats.down_bytes, 10_445);
    }

    #[test]
    fn session_retry_backoff_schedule() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        for (attempt, expected) in [5u64, 15, 30, 60, 60, 60].into_iter().enumerate() {
            let attempt = attempt as u32;
            assert_eq!(session_retry_delay(attempt), Duration::from_secs(expected));
            let (next_at, next_attempt) = next_session_retry(attempt, t0);
            assert_eq!(next_at, t0 + Duration::from_secs(expected));
            assert_eq!(next_attempt, attempt + 1);
        }

        let dir = TempDir::new("retry-schedule");
        let runtime = TelegramRuntime::new(&dir.paths(), None, 1443);
        let mut inner = lock_inner(&runtime.inner);
        assert!(schedule_session_retry(
            &mut inner,
            &TelegramError::SessionUnavailable,
            t0
        ));
        assert_eq!(inner.session_retry_at, Some(t0 + Duration::from_secs(5)));
        assert_eq!(inner.session_retry_attempt, 1);
        let t1 = t0 + Duration::from_secs(5);
        assert!(schedule_session_retry(
            &mut inner,
            &TelegramError::SessionUnavailable,
            t1
        ));
        assert_eq!(inner.session_retry_at, Some(t1 + Duration::from_secs(15)));
        assert_eq!(inner.session_retry_attempt, 2);
        // Ошибка не SessionUnavailable очищает расписание.
        assert!(!schedule_session_retry(
            &mut inner,
            &TelegramError::EngineNotInstalled,
            t1
        ));
        assert!(inner.session_retry_at.is_none());
        assert_eq!(inner.session_retry_attempt, 0);
    }

    #[test]
    fn status_exposes_client_stats_and_disconnect_clears_retry_and_stats() {
        let dir = TempDir::new("stats-status");
        let paths = dir.paths();
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        let stats = TelegramClientStats {
            total: 260,
            active: 2,
            h2: 5,
            cf: 257,
            err: 3,
            up_bytes: 1_572_864,
            down_bytes: 10_445,
            ..TelegramClientStats::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        {
            let mut inner = lock_inner(&runtime.inner);
            inner.client_stats = Some(stats.clone());
            inner.state = TelegramBridgeState::Failed {
                reason: "нет сессии".to_owned(),
            };
            inner.session_retry_at = Some(t0 + Duration::from_secs(5));
            inner.session_retry_attempt = 1;
        }
        let status = runtime.status();
        assert_eq!(status.client_stats, Some(stats));
        assert!(status.client_seen);
        // До срока повторной попытки watchdog ничего не меняет.
        assert!(!runtime.watchdog_tick(t0));
        {
            let inner = lock_inner(&runtime.inner);
            assert_eq!(inner.session_retry_at, Some(t0 + Duration::from_secs(5)));
            assert_eq!(inner.session_retry_attempt, 1);
        }

        let stopped = runtime.disconnect().unwrap();
        assert_eq!(stopped.state, TelegramBridgeState::Stopped);
        {
            let inner = lock_inner(&runtime.inner);
            assert!(inner.session_retry_at.is_none());
            assert_eq!(inner.session_retry_attempt, 0);
            assert!(inner.client_stats.is_none());
        }
        let status = runtime.status();
        assert!(status.client_stats.is_none());
        assert!(!status.client_seen);
    }

    #[test]
    fn session_retry_stops_on_non_session_error() {
        let dir = TempDir::new("retry-stop");
        let runtime = TelegramRuntime::new(&dir.paths(), None, 1443);
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        {
            let mut inner = lock_inner(&runtime.inner);
            inner.state = TelegramBridgeState::Failed {
                reason: "нет сессии".to_owned(),
            };
            inner.session_retry_at = Some(t0);
            inner.session_retry_attempt = 1;
        }
        // Движок не установлен → повторная попытка прекращает расписание.
        assert!(runtime.watchdog_tick(t0));
        let inner = lock_inner(&runtime.inner);
        assert!(inner.session_retry_at.is_none());
        assert_eq!(inner.session_retry_attempt, 0);
        assert!(matches!(inner.state, TelegramBridgeState::Failed { .. }));
    }

    #[test]
    fn resolve_install_dir_uses_manifest_entry() {
        let paths = DaemonPaths::from_bases(
            std::path::Path::new(r"C:\PD"),
            std::path::Path::new(r"C:\LAD"),
        );
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![perehod_common::EngineEntry {
                id: "tg-ws-proxy".to_owned(),
                version: "1.12.0".to_owned(),
                url: "https://example.invalid/x".to_owned(),
                size: 1,
                sha256: "0".repeat(64),
                license: "MIT".to_owned(),
                archive: perehod_common::ArchiveKind::Exe,
                archive_root: None,
                install_dir: "engines/tg-ws-proxy/1.12.0".to_owned(),
                entry: "TgWsProxy_windows.exe".to_owned(),
                source: "https://example.invalid".to_owned(),
                commit: None,
                notes: None,
                winws2_override: None,
            }],
        };
        let (dir, version) = resolve_telegram_install_dir(&paths, Some(&manifest));
        assert_eq!(version, "1.12.0");
        assert_eq!(dir, paths.program_data().join("engines/tg-ws-proxy/1.12.0"));
        let (dir_default, version_default) = resolve_telegram_install_dir(&paths, None);
        assert_eq!(version_default, "1.12.0");
        assert_eq!(dir_default, paths.engine_dir("tg-ws-proxy", "1.12.0"));
    }

    fn write_existing_tg_config(paths: &DaemonPaths) {
        let data_dir = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
        let portable = data_dir.join(perehod_common::paths::TG_WS_PROXY_DATA_DIR_NAME);
        std::fs::create_dir_all(&portable).unwrap();
        let config = serde_json::json!({
            "host": "127.0.0.1",
            "port": 1443,
            "secret": "00112233445566778899aabbccddeeff",
            "cfproxy": true,
            "cfproxy_user_domain_enabled": false,
            "cfproxy_user_domain": [],
            "keep_field": 42
        });
        std::fs::write(
            portable.join("config.json"),
            serde_json::to_string_pretty(&config).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn set_cf_domain_updates_config_preserves_secret_and_survives_reopen() {
        let dir = TempDir::new("cf-domain");
        let paths = dir.paths();
        write_existing_tg_config(&paths);
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        let data_dir = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
        let config_path = data_dir
            .join(perehod_common::paths::TG_WS_PROXY_DATA_DIR_NAME)
            .join("config.json");

        let status = runtime
            .set_cf_domain(Some("Example.COM".to_owned()))
            .unwrap();
        assert_eq!(status.state, TelegramBridgeState::Stopped);
        let options = runtime.telegram_options();
        assert!(options.cfproxy_user_domain_enabled);
        assert_eq!(options.cfproxy_user_domain, vec!["example.com"]);

        let text = std::fs::read_to_string(&config_path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["secret"], "00112233445566778899aabbccddeeff");
        assert_eq!(value["cfproxy"], true);
        assert_eq!(value["keep_field"], 42);
        assert_eq!(value["cfproxy_user_domain_enabled"], true);
        assert_eq!(
            value["cfproxy_user_domain"],
            serde_json::json!(["example.com"])
        );
        let backup = std::fs::read_to_string(config_path.with_extension("json.bak")).unwrap();
        assert!(backup.contains("00112233445566778899aabbccddeeff"));
        assert!(backup.contains("\"cfproxy_user_domain_enabled\": false"));
        assert!(!text.contains("tg://"));

        // Опции переживают пересоздание рантайма (загрузка из config.json).
        let reopened = TelegramRuntime::new(&paths, None, 1443);
        let options = reopened.telegram_options();
        assert!(options.cfproxy_user_domain_enabled);
        assert_eq!(options.cfproxy_user_domain, vec!["example.com"]);

        // Сброс на домен по умолчанию.
        reopened.set_cf_domain(None).unwrap();
        let options = reopened.telegram_options();
        assert!(!options.cfproxy_user_domain_enabled);
        assert!(options.cfproxy_user_domain.is_empty());
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(value["secret"], "00112233445566778899aabbccddeeff");
        assert_eq!(value["cfproxy_user_domain_enabled"], false);
    }

    #[test]
    fn write_bridge_config_uses_options_secret_and_markers() {
        let dir = TempDir::new("tg-config");
        let paths = dir.paths();
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        let secret = SecretHex32::from_hex("00112233445566778899aabbccddeeff").unwrap();
        {
            let mut inner = lock_inner(&runtime.inner);
            inner.options.cfproxy_user_domain_enabled = true;
            inner.options.cfproxy_user_domain = vec!["example.com".to_owned()];
            let portable = inner.adapter.portable_data_dir();
            std::fs::create_dir_all(&portable).unwrap();
            std::fs::write(portable.join("proxy.log.1"), b"old secret").unwrap();
            TelegramRuntime::write_bridge_config(&inner, secret).unwrap();
        }
        let data_dir = paths.local_app_data().join(TG_WS_PROXY_DIR_NAME);
        let portable = data_dir.join(perehod_common::paths::TG_WS_PROXY_DATA_DIR_NAME);
        let text = std::fs::read_to_string(portable.join("config.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["secret"], "00112233445566778899aabbccddeeff");
        assert_eq!(value["host"], "127.0.0.1");
        assert_eq!(value["port"], 1443);
        assert_eq!(value["cfproxy_user_domain_enabled"], true);
        assert_eq!(
            value["cfproxy_user_domain"],
            serde_json::json!(["example.com"])
        );
        assert!(portable.join(".first_run_done_mtproto").is_file());
        assert!(portable.join(".ipv6_warned").is_file());
        assert!(!portable.join("proxy.log.1").exists());
        assert!(!portable.join("config.json.tmp").exists());
    }

    #[test]
    fn set_cf_domain_restarts_running_bridge_without_secret_loss() {
        let dir = TempDir::new("cf-restart");
        let paths = dir.paths();
        write_existing_tg_config(&paths);
        let runtime = TelegramRuntime::new(&paths, None, 1443);
        {
            let mut inner = lock_inner(&runtime.inner);
            inner.secret = Some(SecretHex32::from_hex("00112233445566778899aabbccddeeff").unwrap());
            inner.state = TelegramBridgeState::Running { pid: 1, port: 1443 };
            inner.client_stats = Some(TelegramClientStats {
                total: 5,
                active: 1,
                ..TelegramClientStats::default()
            });
        }
        // Движок не установлен: после остановки перезапуск не удастся,
        // состояние станет Failed с понятной причиной, но конфиг/секрет целы.
        let status = runtime
            .set_cf_domain(Some("example.com".to_owned()))
            .unwrap();
        assert!(matches!(status.state, TelegramBridgeState::Failed { .. }));
        assert!(status.secret_configured);
        assert!(runtime.telegram_options().cfproxy_user_domain_enabled);
        assert_eq!(
            runtime.telegram_options().cfproxy_user_domain,
            vec!["example.com"]
        );
        let config_path = paths
            .local_app_data()
            .join(TG_WS_PROXY_DIR_NAME)
            .join(perehod_common::paths::TG_WS_PROXY_DATA_DIR_NAME)
            .join("config.json");
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(config_path).unwrap()).unwrap();
        assert_eq!(value["secret"], "00112233445566778899aabbccddeeff");
        assert_eq!(value["cfproxy_user_domain_enabled"], true);
    }
}
