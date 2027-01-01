//! Адаптер DPI-движка `winws2.exe` (Flowseal zapret 2.0.0).
//!
//! Адаптер компилирует [`StrategyProfile`] штатным компилятором `perehod-core`
//! ([`perehod_core::dpi::compile`]), запускает процесс через абстракцию
//! [`ProcessLauncher`] и идемпотентно останавливает его. Проверка установки
//! движка и чтение списков `engine_root/lists/*.txt` для [`ValidationContext`]
//! выполняются здесь же; реальный job supervisor (`perehod-win`, T1.6) позже
//! подключается реализацией [`ProcessLauncher`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use perehod_common::StrategyProfile;
use perehod_core::dpi::{compile, ProfileError, ValidationContext, PROTECTED_DOMAINS};
use thiserror::Error;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Файлы движка, обязательные для запуска (относительно `engine_root`).
pub const REQUIRED_DPI_FILES: [&str; 4] = [
    "bin/winws2.exe",
    "lua/blobs.lua",
    "lua/zapret-lib.lua",
    "lua/zapret-antidpi.lua",
];

/// Таймаут ожидания остановки процесса по умолчанию (4 с).
pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(4);

/// Дополнительное ожидание после повторной попытки завершения процесса.
const STOP_RETRY_GRACE: Duration = Duration::from_millis(500);
/// Таймаут одной пробы `winws2.exe --help`/`--version` (3 с).
const CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Возможности установленного `winws2.exe` (capability-детект, M6.2 T6.2.7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Winws2Capability {
    /// Поддерживает ли бинарь `--applist`/`--filter-applist` (winws2 ≥ 1.0.9).
    pub applist: bool,
    /// Версия бинаря из `--version` (например, `1.0.9`), если распознана.
    pub version: Option<String>,
}

type CapabilityKey = (PathBuf, u64, u128);

static CAPABILITY_CACHE: OnceLock<Mutex<HashMap<CapabilityKey, Winws2Capability>>> =
    OnceLock::new();

/// Проверяет текст help/usage winws2 на наличие опций applist.
pub fn parse_help_supports_applist(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("applist") || lower.contains("filter-app")
}

/// Извлекает версию вида `1.0.9` (или `v1.0.9`) из вывода `--version`/help.
pub fn parse_winws2_version(text: &str) -> Option<String> {
    for raw in text.split_whitespace() {
        let token = raw
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != 'v' && c != 'V');
        let digits = token
            .strip_prefix('v')
            .or_else(|| token.strip_prefix('V'))
            .unwrap_or(token);
        let parts: Vec<&str> = digits.split('.').collect();
        if !(2..=4).contains(&parts.len()) {
            continue;
        }
        if parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 4 && part.chars().all(|c| c.is_ascii_digit())
        }) {
            return Some(digits.to_owned());
        }
    }
    None
}

/// Проверяет, что версия winws2 поддерживает applist (≥ 1.0.9).
pub fn version_supports_applist(version: &str) -> bool {
    let mut nums = version
        .trim_start_matches('v')
        .split('.')
        .filter_map(|part| part.parse::<u32>().ok());
    let major = nums.next().unwrap_or(0);
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    (major, minor, patch) >= (1, 0, 9)
}

/// Проба `winws2.exe --help`/`--version` с таймаутом (без кэша).
pub fn probe_winws2_capability(engine_root: &Path) -> Winws2Capability {
    let exe = engine_root.join("bin").join("winws2.exe");
    if !exe.is_file() {
        return Winws2Capability::default();
    }
    let help = run_winws2_probe(&exe, &["--help"]);
    let version_text = run_winws2_probe(&exe, &["--version"]);
    let version = parse_winws2_version(&version_text).or_else(|| parse_winws2_version(&help));
    let applist = parse_help_supports_applist(&help)
        || version.as_deref().is_some_and(version_supports_applist);
    Winws2Capability { applist, version }
}

/// Capability-детект с кэшем в памяти (ключ — путь, размер и mtime бинаря).
pub fn detect_winws2_capability(engine_root: &Path) -> Winws2Capability {
    let exe = engine_root.join("bin").join("winws2.exe");
    let metadata = match fs::metadata(&exe) {
        Ok(metadata) => metadata,
        Err(_) => return Winws2Capability::default(),
    };
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let key = (exe, metadata.len(), modified);
    let cache = CAPABILITY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(found) = lock_cache(cache).get(&key).cloned() {
        return found;
    }
    let capability = probe_winws2_capability(engine_root);
    lock_cache(cache).insert(key, capability.clone());
    capability
}

/// Очищает кэш capability-детекта (для тестов/диагностики).
pub fn clear_capability_cache() {
    if let Some(cache) = CAPABILITY_CACHE.get() {
        lock_cache(cache).clear();
    }
}

fn lock_cache(
    mutex: &Mutex<HashMap<CapabilityKey, Winws2Capability>>,
) -> MutexGuard<'_, HashMap<CapabilityKey, Winws2Capability>> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn run_winws2_probe(exe: &Path, args: &[&str]) -> String {
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return String::new(),
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    std::thread::scope(|scope| {
        let read_out = scope.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let read_err = scope.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let deadline = Instant::now() + CAPABILITY_PROBE_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
        let out = read_out.join().unwrap_or_default();
        let err = read_err.join().unwrap_or_default();
        let mut text = String::from_utf8_lossy(&out).into_owned();
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&err));
        text
    })
}

/// Флаг `CREATE_NO_WINDOW` для `std::process::Command` на Windows.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Спецификация запуска процесса движка (без shell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Путь к исполняемому файлу (`<engine_root>\bin\winws2.exe`).
    pub program: PathBuf,
    /// Аргументы командной строки в порядке запуска.
    pub args: Vec<String>,
    /// Рабочий каталог процесса (`<engine_root>\bin`).
    pub cwd: PathBuf,
}

/// Ошибка низкоуровневого запуска/остановки процесса движка.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LaunchError {
    /// Не удалось создать процесс.
    #[error("не удалось запустить процесс: {reason}")]
    Spawn {
        /// Безопасное описание ошибки.
        reason: String,
    },
    /// Не удалось завершить процесс.
    #[error("не удалось завершить процесс: {reason}")]
    Terminate {
        /// Безопасное описание ошибки.
        reason: String,
    },
}

/// Абстракция запуска и остановки процесса движка.
///
/// Реализация по умолчанию — [`StdProcessLauncher`]. В T1.6 её заменит/обернёт
/// job supervisor из `perehod-win` (job object с kill-on-close и перенаправлением
/// stdout/stderr в лог с префиксом движка).
pub trait ProcessLauncher {
    /// Дескриптор запущенного процесса.
    type Handle;

    /// Запускает процесс по спецификации.
    fn launch(&mut self, spec: &LaunchSpec) -> Result<Self::Handle, LaunchError>;

    /// Проверяет, жив ли процесс (ещё не завершился).
    fn is_alive(&self, handle: &Self::Handle) -> bool;

    /// Требует завершить процесс (kill); идемпотентно для уже завершённого.
    fn terminate(&mut self, handle: &Self::Handle) -> Result<(), LaunchError>;

    /// Ждёт завершения процесса не дольше `timeout`; `true` — процесс завершился.
    fn wait_exit(&mut self, handle: &Self::Handle, timeout: Duration) -> bool;

    /// PID процесса, если launcher его сообщает.
    fn pid(&self, _handle: &Self::Handle) -> Option<u32> {
        None
    }
}

/// Дескриптор процесса, запущенного [`StdProcessLauncher`].
#[derive(Debug)]
pub struct StdProcessHandle {
    pid: u32,
    state: Mutex<StdProcessState>,
}

#[derive(Debug)]
struct StdProcessState {
    child: Child,
    exited: bool,
}

fn lock_state(handle: &StdProcessHandle) -> MutexGuard<'_, StdProcessState> {
    handle
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Реальная реализация [`ProcessLauncher`] на `std::process::Command`.
///
/// Запускает процесс без окна (`CREATE_NO_WINDOW`), stdin/stdout/stderr — `null`
/// (перенаправление логов и job object появятся в T1.6). Остановка — `kill()` +
/// ожидание выхода с таймаутом через `try_wait` (без блокирующего `wait()`).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessLauncher;

impl StdProcessLauncher {
    /// Создаёт launcher.
    pub fn new() -> Self {
        Self
    }
}

impl ProcessLauncher for StdProcessLauncher {
    type Handle = StdProcessHandle;

    fn launch(&mut self, spec: &LaunchSpec) -> Result<Self::Handle, LaunchError> {
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .current_dir(&spec.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let child = command.spawn().map_err(|error| LaunchError::Spawn {
            reason: error.to_string(),
        })?;
        let pid = child.id();
        Ok(StdProcessHandle {
            pid,
            state: Mutex::new(StdProcessState {
                child,
                exited: false,
            }),
        })
    }

    fn is_alive(&self, handle: &Self::Handle) -> bool {
        let mut state = lock_state(handle);
        if state.exited {
            return false;
        }
        match state.child.try_wait() {
            Ok(Some(_)) => {
                state.exited = true;
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    fn terminate(&mut self, handle: &Self::Handle) -> Result<(), LaunchError> {
        let mut state = lock_state(handle);
        if state.exited {
            return Ok(());
        }
        if let Ok(Some(_)) = state.child.try_wait() {
            state.exited = true;
            return Ok(());
        }
        match state.child.kill() {
            Ok(()) => Ok(()),
            Err(error) => {
                if matches!(state.child.try_wait(), Ok(Some(_))) {
                    state.exited = true;
                    Ok(())
                } else {
                    Err(LaunchError::Terminate {
                        reason: error.to_string(),
                    })
                }
            }
        }
    }

    fn wait_exit(&mut self, handle: &Self::Handle, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let mut state = lock_state(handle);
                if state.exited {
                    return true;
                }
                match state.child.try_wait() {
                    Ok(Some(_)) => {
                        state.exited = true;
                        return true;
                    }
                    Ok(None) => {}
                    Err(_) => return false,
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }

    fn pid(&self, handle: &Self::Handle) -> Option<u32> {
        Some(handle.pid)
    }
}

/// Ошибка адаптера DPI-движка `winws2`.
#[derive(Debug, Error)]
pub enum EngineError {
    /// Профиль не прошёл валидацию/компиляцию (`perehod_core::dpi::ProfileError`).
    #[error("ошибка профиля стратегии: {0}")]
    Validation(#[from] ProfileError),
    /// Ошибка запуска/остановки процесса launcher'ом.
    #[error("ошибка процесса движка winws2: {0}")]
    Launch(#[from] LaunchError),
    /// Процесс запустился, но сразу завершился (движок не готов).
    #[error("движок winws2 завершился сразу после запуска")]
    StartFailed,
    /// Процесс не завершился за отведённый таймаут.
    #[error("не удалось остановить движок winws2 за отведённое время")]
    StopTimeout,
    /// Отсутствует обязательный файл установленного движка.
    #[error("движок winws2 не установлен: отсутствует {path}")]
    NotInstalled {
        /// Относительный путь отсутствующего файла.
        path: String,
    },
    /// Уже запущена другая стратегия.
    #[error("движок winws2 уже запущен (стратегия «{strategy_id}»)")]
    AlreadyRunning {
        /// Идентификатор запущенной стратегии.
        strategy_id: String,
    },
    /// Ошибка файлового ввода-вывода при чтении списков движка.
    #[error("ошибка чтения файлов движка winws2: {reason}")]
    Io {
        /// Безопасное описание ошибки.
        reason: String,
    },
}

impl EngineError {
    /// Стабильный snake_case-код для логов/IPC.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation",
            Self::Launch(_) => "launch",
            Self::StartFailed => "start_failed",
            Self::StopTimeout => "stop_timeout",
            Self::NotInstalled { .. } => "not_installed",
            Self::AlreadyRunning { .. } => "already_running",
            Self::Io { .. } => "io",
        }
    }
}

/// Сведения о запущенной стратегии DPI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningStrategy {
    /// Идентификатор профиля (`StrategyProfile.id`).
    pub strategy_id: String,
    /// PID процесса `winws2.exe`, если launcher его сообщил.
    pub pid: Option<u32>,
}

struct RunningProcess<H> {
    handle: H,
    strategy_id: String,
    pid: Option<u32>,
}

/// Адаптер DPI-движка: компилирует профиль и управляет процессом `winws2.exe`.
pub struct DpiAdapter<L: ProcessLauncher> {
    launcher: L,
    engine_root: PathBuf,
    stop_timeout: Duration,
    running: Option<RunningProcess<L::Handle>>,
    last_app_filter_warning: Option<String>,
}

impl<L: ProcessLauncher> DpiAdapter<L> {
    /// Создаёт адаптер с launcher'ом и корнем установленного движка
    /// (например, `%ProgramData%\Perehod\engines\zapret\2.0.0`).
    pub fn new(launcher: L, engine_root: impl Into<PathBuf>) -> Self {
        Self {
            launcher,
            engine_root: engine_root.into(),
            stop_timeout: DEFAULT_STOP_TIMEOUT,
            running: None,
            last_app_filter_warning: None,
        }
    }

    /// Capability-детект установленного `winws2.exe` (кэшируется в памяти).
    pub fn capability(&self) -> Winws2Capability {
        detect_winws2_capability(&self.engine_root)
    }

    /// Предупреждение о проигнорированном `app_filter` (если движок не поддерживает
    /// applist): забирает и сбрасывает последнее значение для лога демона.
    pub fn take_app_filter_warning(&mut self) -> Option<String> {
        self.last_app_filter_warning.take()
    }

    /// Задаёт таймаут ожидания остановки (по умолчанию [`DEFAULT_STOP_TIMEOUT`]).
    pub fn with_stop_timeout(mut self, timeout: Duration) -> Self {
        self.stop_timeout = timeout;
        self
    }

    /// Корень установленного движка.
    pub fn engine_root(&self) -> &Path {
        &self.engine_root
    }

    /// Запускает стратегию: проверяет наличие файлов движка, читает списки
    /// `engine_root/lists/*.txt` для [`ValidationContext`], компилирует профиль
    /// и запускает `winws2.exe`.
    ///
    /// Повторный запуск при живом процессе возвращает [`EngineError::AlreadyRunning`];
    /// если прежний процесс уже завершился, адаптер забывает его и запускает новый.
    pub fn start(&mut self, profile: &StrategyProfile) -> Result<RunningStrategy, EngineError> {
        let ctx = validation_context_from_engine(&self.engine_root)?;
        self.start_with_context(profile, Some(&ctx))
    }

    /// То же, что [`Self::start`], но с уже определённым capability движка
    /// (чтобы не выполнять пробу повторно при каждом запуске стратегии).
    pub fn start_with_capability(
        &mut self,
        profile: &StrategyProfile,
        capability: &Winws2Capability,
    ) -> Result<RunningStrategy, EngineError> {
        let ctx = validation_context_from_engine(&self.engine_root)?;
        self.start_with_context_and_capability(profile, Some(&ctx), capability)
    }

    /// То же, что [`Self::start`], но с явно переданным [`ValidationContext`]
    /// (`None` — компиляция без проверки существования списков).
    pub fn start_with_context(
        &mut self,
        profile: &StrategyProfile,
        ctx: Option<&ValidationContext<'_>>,
    ) -> Result<RunningStrategy, EngineError> {
        let capability = detect_winws2_capability(&self.engine_root);
        self.start_with_context_and_capability(profile, ctx, &capability)
    }

    /// То же, что [`Self::start_with_context`], с явным capability-детектом
    /// (используется тестами и [`CoreDpiEngine`]).
    ///
    /// Если движок не поддерживает applist (winws2 < 1.0.9), `app_filter` профиля
    /// игнорируется с предупреждением ([`Self::take_app_filter_warning`]), чтобы
    /// базовый обход продолжал работать.
    pub fn start_with_context_and_capability(
        &mut self,
        profile: &StrategyProfile,
        ctx: Option<&ValidationContext<'_>>,
        capability: &Winws2Capability,
    ) -> Result<RunningStrategy, EngineError> {
        for relative in REQUIRED_DPI_FILES {
            if !engine_file_exists(&self.engine_root, relative) {
                return Err(EngineError::NotInstalled {
                    path: relative.to_owned(),
                });
            }
        }

        if let Some(running) = &self.running {
            if self.launcher.is_alive(&running.handle) {
                return Err(EngineError::AlreadyRunning {
                    strategy_id: running.strategy_id.clone(),
                });
            }
            self.running = None;
        }

        let mut effective = profile.clone();
        if effective.app_filter.is_some() && !capability.applist {
            self.last_app_filter_warning = Some(format!(
                "движок winws2 {} не поддерживает фильтр приложений — app_filter профиля «{}» проигнорирован",
                capability
                    .version
                    .as_deref()
                    .unwrap_or("(версия неизвестна)"),
                profile.id
            ));
            effective.app_filter = None;
        }
        let command = compile(&effective, &self.engine_root, ctx)?;
        let spec = LaunchSpec {
            program: command.program,
            args: command.args,
            cwd: command.cwd,
        };
        let handle = self.launcher.launch(&spec)?;
        if !self.launcher.is_alive(&handle) {
            let _ = self.launcher.wait_exit(&handle, Duration::ZERO);
            return Err(EngineError::StartFailed);
        }
        let pid = self.launcher.pid(&handle);
        let strategy_id = profile.id.clone();
        self.running = Some(RunningProcess {
            handle,
            strategy_id: strategy_id.clone(),
            pid,
        });
        Ok(RunningStrategy { strategy_id, pid })
    }

    /// Жив ли процесс запущенной стратегии.
    pub fn is_running(&self) -> bool {
        match &self.running {
            Some(running) => self.launcher.is_alive(&running.handle),
            None => false,
        }
    }

    /// Идентификатор живой запущенной стратегии (если процесс ещё жив).
    pub fn running_strategy(&self) -> Option<&str> {
        let running = self.running.as_ref()?;
        if self.launcher.is_alive(&running.handle) {
            Some(running.strategy_id.as_str())
        } else {
            None
        }
    }

    /// PID процесса запущенной стратегии, если он известен.
    pub fn running_pid(&self) -> Option<u32> {
        self.running.as_ref().and_then(|running| running.pid)
    }

    /// Останавливает запущенный процесс (идемпотентно).
    ///
    /// Если процесс не запущен или уже завершился — `Ok(())`. Иначе: `terminate` →
    /// ожидание выхода [`Self::stop_timeout`] → при неудаче повторный `terminate` и
    /// короткое ожидание; если процесс всё ещё жив — [`EngineError::StopTimeout`],
    /// состояние запуска сохраняется для повторной попытки.
    pub fn stop(&mut self) -> Result<(), EngineError> {
        let Some(running) = self.running.take() else {
            return Ok(());
        };
        if !self.launcher.is_alive(&running.handle) {
            return Ok(());
        }
        if let Err(error) = self.launcher.terminate(&running.handle) {
            self.running = Some(running);
            return Err(EngineError::Launch(error));
        }
        if self.launcher.wait_exit(&running.handle, self.stop_timeout) {
            return Ok(());
        }
        let _ = self.launcher.terminate(&running.handle);
        let grace = STOP_RETRY_GRACE.min(self.stop_timeout);
        if self.launcher.wait_exit(&running.handle, grace) {
            return Ok(());
        }
        self.running = Some(running);
        Err(EngineError::StopTimeout)
    }
}

/// Собирает [`ValidationContext`] из каталога `engine_root/lists/*.txt`.
///
/// Отсутствующий каталог `lists` даёт пустой контекст: профиль без списков
/// проходит дальше, профиль со списками получает `ProfileError::ListNotFound`.
/// Содержимое файлов читается построчно (для проверки protected-доменов).
pub fn validation_context_from_engine(
    engine_root: &Path,
) -> Result<ValidationContext<'static>, EngineError> {
    let mut available_lists = BTreeSet::new();
    let mut list_contents = BTreeMap::new();
    let lists_dir = engine_root.join("lists");
    let entries = match fs::read_dir(&lists_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ValidationContext::new(PROTECTED_DOMAINS));
        }
        Err(error) => {
            return Err(EngineError::Io {
                reason: format!("не удалось прочитать каталог списков: {error}"),
            });
        }
    };
    for item in entries {
        let item = item.map_err(|error| EngineError::Io {
            reason: format!("ошибка чтения каталога списков: {error}"),
        })?;
        let path = item.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !name.ends_with(".txt") {
            continue;
        }
        let relative = format!("lists/{name}");
        let bytes = fs::read(&path).map_err(|error| EngineError::Io {
            reason: format!("не удалось прочитать список lists/{name}: {error}"),
        })?;
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
        available_lists.insert(relative.clone());
        list_contents.insert(relative, lines);
    }
    let mut ctx = ValidationContext::new(PROTECTED_DOMAINS);
    ctx.available_lists = available_lists;
    ctx.list_contents = list_contents;
    Ok(ctx)
}

fn engine_file_exists(engine_root: &Path, relative: &str) -> bool {
    let mut path = engine_root.to_path_buf();
    for part in relative.split('/') {
        path.push(part);
    }
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use perehod_common::StrategyProfile;
    use perehod_core::dpi::ProfileError;

    static TEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("perehod-dpi-{label}-{}-{seq}", std::process::id()));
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

    fn write(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn fake_engine(label: &str) -> TestDir {
        let dir = TestDir::new(label);
        for relative in REQUIRED_DPI_FILES {
            write(&dir.path().join(relative), b"stub");
        }
        write(&dir.path().join("lists/list-general.txt"), b"youtube.com\n");
        write(&dir.path().join("lists/list-general-user.txt"), b"co.uk\n");
        write(&dir.path().join("lists/list-google.txt"), b"google.com\n");
        write(&dir.path().join("lists/list-exclude.txt"), b"example.com\n");
        let protected = perehod_core::dpi::PROTECTED_DOMAINS.join("\n");
        write(
            &dir.path().join("lists/protected-exclude.txt"),
            format!("{protected}\n").as_bytes(),
        );
        dir
    }

    fn load_general_profile() -> StrategyProfile {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/profiles/general.json");
        let text = fs::read_to_string(path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct MockHandle {
        id: u64,
    }

    struct MockState {
        specs: Vec<LaunchSpec>,
        alive: HashMap<u64, bool>,
        next_id: u64,
        start_alive: bool,
        exit_on_wait: bool,
        launch_error: Option<LaunchError>,
        terminate_error: Option<LaunchError>,
        terminations: Vec<u64>,
        waits: Vec<Duration>,
        pid_override: Option<Option<u32>>,
    }

    impl Default for MockState {
        fn default() -> Self {
            Self {
                specs: Vec::new(),
                alive: HashMap::new(),
                next_id: 1,
                start_alive: true,
                exit_on_wait: true,
                launch_error: None,
                terminate_error: None,
                terminations: Vec::new(),
                waits: Vec::new(),
                pid_override: None,
            }
        }
    }

    #[derive(Clone)]
    struct MockLauncher {
        inner: Rc<RefCell<MockState>>,
    }

    impl MockLauncher {
        fn new() -> Self {
            Self {
                inner: Rc::new(RefCell::new(MockState::default())),
            }
        }

        fn specs(&self) -> Vec<LaunchSpec> {
            self.inner.borrow().specs.clone()
        }

        fn terminations(&self) -> Vec<u64> {
            self.inner.borrow().terminations.clone()
        }

        fn waits(&self) -> Vec<Duration> {
            self.inner.borrow().waits.clone()
        }

        fn set_start_alive(&self, alive: bool) {
            self.inner.borrow_mut().start_alive = alive;
        }

        fn set_exit_on_wait(&self, exit: bool) {
            self.inner.borrow_mut().exit_on_wait = exit;
        }

        fn set_alive(&self, id: u64, alive: bool) {
            self.inner.borrow_mut().alive.insert(id, alive);
        }

        fn set_launch_error(&self, error: LaunchError) {
            self.inner.borrow_mut().launch_error = Some(error);
        }

        fn set_terminate_error(&self, error: LaunchError) {
            self.inner.borrow_mut().terminate_error = Some(error);
        }

        fn set_pid(&self, pid: Option<u32>) {
            self.inner.borrow_mut().pid_override = Some(pid);
        }
    }

    impl ProcessLauncher for MockLauncher {
        type Handle = MockHandle;

        fn launch(&mut self, spec: &LaunchSpec) -> Result<Self::Handle, LaunchError> {
            let mut state = self.inner.borrow_mut();
            if let Some(error) = state.launch_error.clone() {
                return Err(error);
            }
            state.specs.push(spec.clone());
            let id = state.next_id;
            state.next_id += 1;
            let alive = state.start_alive;
            state.alive.insert(id, alive);
            Ok(MockHandle { id })
        }

        fn is_alive(&self, handle: &Self::Handle) -> bool {
            *self.inner.borrow().alive.get(&handle.id).unwrap_or(&false)
        }

        fn terminate(&mut self, handle: &Self::Handle) -> Result<(), LaunchError> {
            let mut state = self.inner.borrow_mut();
            state.terminations.push(handle.id);
            if let Some(error) = state.terminate_error.take() {
                return Err(error);
            }
            Ok(())
        }

        fn wait_exit(&mut self, handle: &Self::Handle, timeout: Duration) -> bool {
            let mut state = self.inner.borrow_mut();
            state.waits.push(timeout);
            if state.exit_on_wait {
                state.alive.insert(handle.id, false);
                true
            } else {
                !*state.alive.get(&handle.id).unwrap_or(&false)
            }
        }

        fn pid(&self, handle: &Self::Handle) -> Option<u32> {
            let state = self.inner.borrow();
            match state.pid_override {
                Some(pid) => pid,
                None => Some(9000 + handle.id as u32),
            }
        }
    }

    #[test]
    fn start_compiles_general_profile_and_launches() {
        let engine = fake_engine("start");
        let profile = load_general_profile();
        let ctx = validation_context_from_engine(engine.path()).unwrap();
        let expected = compile(&profile, engine.path(), Some(&ctx)).unwrap();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());

        let running = adapter.start(&profile).unwrap();
        assert_eq!(running.strategy_id, "general");
        assert_eq!(running.pid, Some(9001));
        assert!(adapter.is_running());
        assert_eq!(adapter.running_strategy(), Some("general"));
        assert_eq!(adapter.running_pid(), Some(9001));

        let specs = mock.specs();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].program, expected.program);
        assert_eq!(specs[0].args, expected.args);
        assert_eq!(specs[0].cwd, expected.cwd);
        assert!(specs[0].program.ends_with("bin/winws2.exe"));
        assert!(specs[0].cwd.ends_with("bin"));
        assert!(specs[0]
            .args
            .iter()
            .any(|arg| arg.contains("protected-exclude.txt")));
        assert!(specs[0].args.iter().all(|arg| !arg.starts_with("--ipset")));

        adapter.stop().unwrap();
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);
        assert_eq!(adapter.running_pid(), None);
        assert_eq!(mock.terminations().len(), 1);
        assert_eq!(mock.waits(), vec![DEFAULT_STOP_TIMEOUT]);

        // Идемпотентный повторный stop.
        adapter.stop().unwrap();
        assert_eq!(mock.terminations().len(), 1);
        assert_eq!(mock.waits().len(), 1);
    }

    #[test]
    fn stop_without_start_is_idempotent() {
        let engine = fake_engine("stop-empty");
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter.stop().unwrap();
        assert!(mock.terminations().is_empty());
        assert!(mock.waits().is_empty());
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);
    }

    #[test]
    fn start_uses_lists_from_engine_and_reports_validation_errors() {
        let engine = fake_engine("lists");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());

        // Protected-домен во включающем списке -> ошибка валидации из core.
        write(
            &engine.path().join("lists/list-general.txt"),
            b"github.com\nyoutube.com\n",
        );
        let error = adapter.start(&profile).unwrap_err();
        assert!(
            matches!(
                error,
                EngineError::Validation(ProfileError::ProtectedDomainInHostlistFile { .. })
            ),
            "неожиданная ошибка: {error}"
        );
        assert_eq!(error.code(), "validation");
        assert!(mock.specs().is_empty());

        // Нет каталога lists -> ListNotFound (валидация, не NotInstalled).
        fs::remove_dir_all(engine.path().join("lists")).unwrap();
        let error = adapter.start(&profile).unwrap_err();
        assert!(matches!(
            error,
            EngineError::Validation(ProfileError::ListNotFound { .. })
        ));
        assert!(mock.specs().is_empty());
    }

    #[test]
    fn start_without_required_files_returns_not_installed() {
        for relative in REQUIRED_DPI_FILES {
            let engine = fake_engine("not-installed");
            fs::remove_file(engine.path().join(relative)).unwrap();
            let profile = load_general_profile();
            let mock = MockLauncher::new();
            let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
            let error = adapter.start(&profile).unwrap_err();
            match error {
                EngineError::NotInstalled { path } => assert_eq!(path, relative),
                other => panic!("ожидался NotInstalled({relative}), получено: {other}"),
            }
            assert!(mock.specs().is_empty());
            assert!(!adapter.is_running());
        }
    }

    #[test]
    fn invalid_profile_returns_validation_error() {
        let engine = fake_engine("validation");
        let mut profile = load_general_profile();
        profile.id = "Bad ID".to_owned();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());

        let error = adapter.start(&profile).unwrap_err();
        assert!(matches!(
            error,
            EngineError::Validation(ProfileError::InvalidProfileId { .. })
        ));
        assert!(mock.specs().is_empty());

        let mut profile = load_general_profile();
        profile.raw_args = Some(serde_json::json!([]));
        let error = adapter.start(&profile).unwrap_err();
        assert!(matches!(
            error,
            EngineError::Validation(ProfileError::RawArgsForbidden)
        ));
        assert!(mock.specs().is_empty());
        assert!(!adapter.is_running());
    }

    #[test]
    fn start_twice_while_running_returns_already_running() {
        let engine = fake_engine("already-running");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter.start(&profile).unwrap();
        let error = adapter.start(&profile).unwrap_err();
        assert_eq!(error.code(), "already_running");
        match error {
            EngineError::AlreadyRunning { strategy_id } => assert_eq!(strategy_id, "general"),
            other => panic!("ожидался AlreadyRunning, получено: {other}"),
        }
        assert_eq!(mock.specs().len(), 1);
        assert!(adapter.is_running());
    }

    #[test]
    fn start_after_process_died_launches_again() {
        let engine = fake_engine("restart-after-death");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter.start(&profile).unwrap();
        mock.set_alive(1, false);
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);

        let running = adapter.start(&profile).unwrap();
        assert_eq!(running.pid, Some(9002));
        assert_eq!(mock.specs().len(), 2);
        assert!(adapter.is_running());
        assert_eq!(adapter.running_strategy(), Some("general"));
    }

    #[test]
    fn start_fails_when_process_exits_immediately() {
        let engine = fake_engine("start-failed");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        mock.set_start_alive(false);
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        let error = adapter.start(&profile).unwrap_err();
        assert!(matches!(error, EngineError::StartFailed));
        assert_eq!(error.code(), "start_failed");
        assert_eq!(mock.specs().len(), 1);
        assert!(mock.terminations().is_empty());
        assert_eq!(mock.waits(), vec![Duration::ZERO]);
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);
    }

    #[test]
    fn start_launch_error_is_reported() {
        let engine = fake_engine("launch-error");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        mock.set_launch_error(LaunchError::Spawn {
            reason: "denied".to_owned(),
        });
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        let error = adapter.start(&profile).unwrap_err();
        assert!(matches!(
            error,
            EngineError::Launch(LaunchError::Spawn { .. })
        ));
        assert_eq!(error.code(), "launch");
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);
    }

    #[test]
    fn stop_timeout_retries_terminate_and_keeps_state() {
        let engine = fake_engine("stop-timeout");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        mock.set_exit_on_wait(false);
        let timeout = Duration::from_millis(50);
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path()).with_stop_timeout(timeout);
        adapter.start(&profile).unwrap();

        let error = adapter.stop().unwrap_err();
        assert!(matches!(error, EngineError::StopTimeout));
        assert_eq!(error.code(), "stop_timeout");
        assert_eq!(mock.terminations().len(), 2);
        assert_eq!(mock.waits(), vec![timeout, timeout]);
        assert!(adapter.is_running());
        assert_eq!(adapter.running_strategy(), Some("general"));

        // Повторная попытка после восстановления завершается успешно.
        mock.set_exit_on_wait(true);
        adapter.stop().unwrap();
        assert_eq!(mock.terminations().len(), 3);
        assert!(!adapter.is_running());
        assert_eq!(adapter.running_strategy(), None);
    }

    #[test]
    fn stop_terminate_error_keeps_running_state() {
        let engine = fake_engine("terminate-error");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter.start(&profile).unwrap();
        mock.set_terminate_error(LaunchError::Terminate {
            reason: "access denied".to_owned(),
        });
        let error = adapter.stop().unwrap_err();
        assert!(matches!(
            error,
            EngineError::Launch(LaunchError::Terminate { .. })
        ));
        assert!(adapter.is_running());
        assert_eq!(adapter.running_strategy(), Some("general"));

        // Состояние сохранено: повторный stop после снятия ошибки завершает процесс.
        mock.set_exit_on_wait(true);
        adapter.stop().unwrap();
        assert!(!adapter.is_running());
        assert_eq!(mock.terminations().len(), 2);
    }

    #[test]
    fn stop_when_process_already_died_is_ok_without_terminate() {
        let engine = fake_engine("dead-stop");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter.start(&profile).unwrap();
        mock.set_alive(1, false);
        adapter.stop().unwrap();
        assert!(mock.terminations().is_empty());
        assert!(mock.waits().is_empty());
        assert!(!adapter.is_running());
        adapter.stop().unwrap();
    }

    #[test]
    fn pid_is_optional() {
        let engine = fake_engine("pid");
        let profile = load_general_profile();
        let mock = MockLauncher::new();
        mock.set_pid(None);
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        let running = adapter.start(&profile).unwrap();
        assert_eq!(running.strategy_id, "general");
        assert_eq!(running.pid, None);
        assert_eq!(adapter.running_pid(), None);
        adapter.stop().unwrap();
    }

    #[test]
    fn validation_context_from_engine_reads_lists() {
        let engine = fake_engine("ctx");
        write(
            &engine.path().join("lists/list-general.txt"),
            b"youtube.com\ngooglevideo.com\n",
        );
        write(&engine.path().join("lists/ignored.bin"), b"binary");
        fs::create_dir_all(engine.path().join("lists/subdir")).unwrap();
        let ctx = validation_context_from_engine(engine.path()).unwrap();
        assert!(ctx.available_lists.contains("lists/list-general.txt"));
        assert!(ctx.available_lists.contains("lists/list-google.txt"));
        assert!(ctx.available_lists.contains("lists/list-exclude.txt"));
        assert!(!ctx.available_lists.contains("lists/ignored.bin"));
        assert_eq!(
            ctx.list_contents.get("lists/list-general.txt"),
            Some(&vec![
                "youtube.com".to_owned(),
                "googlevideo.com".to_owned()
            ])
        );
        assert_eq!(ctx.protected_domains, PROTECTED_DOMAINS);

        let missing = TestDir::new("ctx-missing");
        let ctx = validation_context_from_engine(missing.path()).unwrap();
        assert!(ctx.available_lists.is_empty());
        assert!(ctx.list_contents.is_empty());
    }

    #[test]
    fn capability_parsers_detect_applist_and_version() {
        let help_v107 = "winws2 1.0.7 usage: --wf-tcp-out=... --filter-l3=...";
        assert!(!parse_help_supports_applist(help_v107));
        let help_v109 = "APPLIST:\n  --applist=<name>:(@<filename>|process1[,process2])\n  --filter-applist=name[,name,...]\n  --filter-app-status=known|unknown";
        assert!(parse_help_supports_applist(help_v109));
        assert!(!parse_help_supports_applist(""));
        assert!(parse_help_supports_applist("--filter-app-status=known"));

        assert_eq!(
            parse_winws2_version("winws2.exe v1.0.9 (2f6ef759) lua_compat_ver 6\n"),
            Some("1.0.9".to_owned())
        );
        assert_eq!(
            parse_winws2_version("github version v1.0.7 (038c97e5) lua_compat_ver 6"),
            Some("1.0.7".to_owned())
        );
        assert_eq!(parse_winws2_version("no version here"), None);
        assert_eq!(parse_winws2_version("lua_compat_ver 6"), None);

        assert!(!version_supports_applist("1.0.7"));
        assert!(!version_supports_applist("v1.0.8"));
        assert!(version_supports_applist("1.0.9"));
        assert!(version_supports_applist("v1.1.0"));
        assert!(version_supports_applist("2.0.0"));
        assert!(!version_supports_applist("0.9.9"));
    }

    #[test]
    fn capability_probe_without_executable_is_unsupported_and_cached() {
        let engine = fake_engine("capability-stub");
        // «stub» — не исполняемый файл: проба не падает, applist=false.
        let cap = detect_winws2_capability(engine.path());
        assert!(!cap.applist);
        assert_eq!(cap.version, None);
        let again = detect_winws2_capability(engine.path());
        assert_eq!(cap, again);
        let missing = TestDir::new("capability-missing");
        assert_eq!(
            detect_winws2_capability(missing.path()),
            Winws2Capability::default()
        );
        clear_capability_cache();
    }

    #[test]
    fn app_filter_ignored_unsupported_and_emitted_supported() {
        let engine = fake_engine("appfilter-capability");
        let ctx = validation_context_from_engine(engine.path()).unwrap();
        let mut profile = load_general_profile();
        profile.schema_version = 2;
        profile.app_filter = Some(perehod_common::AppFilter {
            mode: "exclude".to_owned(),
            processes: vec!["curl.exe".to_owned()],
            unknown: Some("skip".to_owned()),
        });

        let unsupported = Winws2Capability {
            applist: false,
            version: Some("1.0.7".to_owned()),
        };
        let mock = MockLauncher::new();
        let mut adapter = DpiAdapter::new(mock.clone(), engine.path());
        adapter
            .start_with_context_and_capability(&profile, Some(&ctx), &unsupported)
            .unwrap();
        let warning = adapter.take_app_filter_warning().expect("предупреждение");
        assert!(warning.contains("1.0.7"), "{warning}");
        assert!(warning.contains("app_filter"), "{warning}");
        assert!(warning.contains(&profile.id), "{warning}");
        let args = &mock.specs()[0].args;
        assert!(!args.iter().any(|arg| arg.contains("applist")));
        assert!(args.contains(&"--name=general-1".to_owned()));
        assert!(adapter.take_app_filter_warning().is_none());
        adapter.stop().unwrap();

        let supported = Winws2Capability {
            applist: true,
            version: Some("1.0.9".to_owned()),
        };
        let mock2 = MockLauncher::new();
        let mut adapter2 = DpiAdapter::new(mock2.clone(), engine.path());
        adapter2
            .start_with_context_and_capability(&profile, Some(&ctx), &supported)
            .unwrap();
        assert!(adapter2.take_app_filter_warning().is_none());
        let args = &mock2.specs()[0].args;
        assert!(args.contains(&"--applist=skip:curl.exe".to_owned()));
        assert!(args.contains(&"--filter-applist=skip".to_owned()));
        assert!(args.contains(&"--filter-app-status=unknown".to_owned()));
        assert!(args.contains(&"--name=general-skip".to_owned()));
        assert!(args.contains(&"--name=general-unknown".to_owned()));
        adapter2.stop().unwrap();
    }
}
