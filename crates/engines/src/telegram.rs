//! Адаптер Telegram-моста (`tg-ws-proxy` v1.12.0): подготовка portable-каталога
//! данных `TgWsProxy_data`, `config.json` с постоянным `secret`, маркерами
//! первого запуска и запуск GUI-exe в пользовательской сессии через
//! [`TelegramProcessLauncher`] (в daemon — `perehod_win::session`).
//!
//! Так как portable-режим `tg-ws-proxy` ищет `TgWsProxy_data` рядом с
//! исполняемым файлом, exe копируется из защищённого каталога движка
//! (`%ProgramData%\Perehod\engines\tg-ws-proxy\<ver>\`) в пользовательский
//! каталог данных (`%LocalAppData%\Perehod\tg-ws-proxy\`). Логи/конфиг с
//! секретом остаются в пользовательском каталоге, а не в ProgramData.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use perehod_common::redact::redact_text;
use perehod_common::{
    tg_proxy_link, SecretHex32, TelegramConfig, TelegramError, TelegramOptions, TgWsProxyConfig,
};
use thiserror::Error;

use crate::dpi::LaunchSpec;

/// Имя исполняемого файла `tg-ws-proxy` (Windows x64).
pub const TG_WS_PROXY_EXE: &str = "TgWsProxy_windows.exe";
/// Подкаталог данных portable-режима рядом с exe.
pub const TG_WS_PROXY_DATA_DIR: &str = "TgWsProxy_data";
/// Имя конфига внутри `TgWsProxy_data`.
pub const TG_WS_PROXY_CONFIG_FILE: &str = "config.json";
/// Имя лога внутри `TgWsProxy_data`.
pub const TG_WS_PROXY_LOG_FILE: &str = "proxy.log";
/// Маркер, отключающий модальное окно первого запуска.
pub const TG_WS_PROXY_MARKER_FIRST_RUN: &str = ".first_run_done_mtproto";
/// Маркер, отключающий предупреждение IPv6.
pub const TG_WS_PROXY_MARKER_IPV6: &str = ".ipv6_warned";
/// Таймаут готовности по умолчанию (учитывает распаковку PyInstaller onefile).
pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(10);
/// Таймаут остановки по умолчанию.
pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(4);

/// Генерирует новый случайный секрет MTProto (16 байт, `SystemRandom`).
pub fn generate_secret() -> Option<SecretHex32> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).ok()?;
    Some(SecretHex32::from_bytes(bytes))
}

/// Ошибка запуска процесса моста (сессия/спавн).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TelegramLaunchError {
    /// Нет активной пользовательской сессии / недостаточно прав для
    /// `CreateProcessAsUser` (служба SYSTEM должна иметь доступ к сессии).
    #[error("запуск в пользовательской сессии недоступен: {0}")]
    SessionUnavailable(String),
    /// Не удалось создать процесс.
    #[error("не удалось запустить процесс: {0}")]
    Spawn(String),
}

impl From<TelegramLaunchError> for TelegramError {
    fn from(error: TelegramLaunchError) -> Self {
        match error {
            TelegramLaunchError::SessionUnavailable(_) => TelegramError::SessionUnavailable,
            TelegramLaunchError::Spawn(reason) => {
                let reason = redact_text(&reason);
                let log_tail_redacted = if reason.trim().is_empty() {
                    "не удалось запустить процесс tg-ws-proxy".to_owned()
                } else {
                    reason
                };
                TelegramError::ProcessExited {
                    code: -1,
                    log_tail_redacted,
                }
            }
        }
    }
}

/// Абстракция запуска `TgWsProxy_windows.exe` (в бою — в пользовательской
/// сессии через `perehod_win::session`, в тестах — mock).
pub trait TelegramProcessLauncher {
    /// Дескриптор запущенного процесса.
    type Handle;

    /// Запускает процесс.
    fn launch(&mut self, spec: &LaunchSpec) -> Result<Self::Handle, TelegramLaunchError>;
    /// Жив ли процесс.
    fn is_alive(&self, handle: &Self::Handle) -> bool;
    /// Завершает процесс.
    fn terminate(&mut self, handle: &Self::Handle) -> Result<(), TelegramLaunchError>;
    /// Ждёт завершения до `timeout`; `true` — процесс завершился.
    fn wait_exit(&mut self, handle: &Self::Handle, timeout: Duration) -> bool;
    /// PID процесса (если известен).
    fn pid(&self, _handle: &Self::Handle) -> Option<u32> {
        None
    }
}

/// Запущенный Telegram-мост.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningTelegram {
    /// PID процесса.
    pub pid: Option<u32>,
    /// Порт локального MTProto-прокси.
    pub port: u16,
    /// Путь запущенного exe (копия в пользовательском каталоге).
    pub exe_path: PathBuf,
    /// Ссылка `tg://proxy?...` (секрет; не логировать).
    pub link: String,
}

/// Адаптер `tg-ws-proxy`.
pub struct TelegramAdapter<L: TelegramProcessLauncher> {
    launcher: L,
    install_dir: PathBuf,
    data_dir: PathBuf,
    host: String,
    port: u16,
    start_timeout: Duration,
    stop_timeout: Duration,
    handle: Option<L::Handle>,
    running: Option<RunningTelegram>,
}

impl<L: TelegramProcessLauncher> TelegramAdapter<L> {
    /// Создаёт адаптер.
    ///
    /// * `install_dir` — каталог установленного движка (откуда берётся exe);
    /// * `data_dir` — пользовательский каталог данных
    ///   (`%LocalAppData%\Perehod\tg-ws-proxy`): сюда копируется exe и
    ///   создаётся `TgWsProxy_data`.
    pub fn new(
        launcher: L,
        install_dir: impl Into<PathBuf>,
        data_dir: impl Into<PathBuf>,
        host: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            launcher,
            install_dir: install_dir.into(),
            data_dir: data_dir.into(),
            host: host.into(),
            port,
            start_timeout: DEFAULT_START_TIMEOUT,
            stop_timeout: DEFAULT_STOP_TIMEOUT,
            handle: None,
            running: None,
        }
    }

    /// Меняет таймаут готовности (для тестов).
    pub fn with_start_timeout(mut self, timeout: Duration) -> Self {
        self.start_timeout = timeout;
        self
    }

    /// Меняет таймаут остановки.
    pub fn with_stop_timeout(mut self, timeout: Duration) -> Self {
        self.stop_timeout = timeout;
        self
    }

    /// Меняет порт локального прокси.
    pub fn set_port(&mut self, port: u16) {
        self.port = port;
    }

    /// Меняет пользовательский каталог данных.
    ///
    /// Используется службой, когда профиль активного пользователя становится
    /// доступен уже после создания рантайма (например, вход после старта
    /// службы). Вызывать до запуска моста.
    pub fn set_data_dir(&mut self, data_dir: impl Into<PathBuf>) {
        self.data_dir = data_dir.into();
    }

    /// Каталог данных (`LocalAppData`).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Каталог `TgWsProxy_data`.
    pub fn portable_data_dir(&self) -> PathBuf {
        self.data_dir.join(TG_WS_PROXY_DATA_DIR)
    }

    /// Путь к копии exe в пользовательском каталоге.
    pub fn runtime_exe_path(&self) -> PathBuf {
        self.data_dir.join(TG_WS_PROXY_EXE)
    }

    /// Путь к `config.json` portable-режима.
    pub fn config_path(&self) -> PathBuf {
        self.portable_data_dir().join(TG_WS_PROXY_CONFIG_FILE)
    }

    /// Путь к `proxy.log`.
    pub fn log_path(&self) -> PathBuf {
        self.portable_data_dir().join(TG_WS_PROXY_LOG_FILE)
    }

    /// Ресурсы запущенного моста.
    pub fn running(&self) -> Option<&RunningTelegram> {
        self.running.as_ref()
    }

    /// Жив ли процесс моста.
    pub fn is_running(&self) -> bool {
        match &self.handle {
            Some(handle) => self.launcher.is_alive(handle),
            None => false,
        }
    }

    /// PID процесса.
    pub fn pid(&self) -> Option<u32> {
        self.handle
            .as_ref()
            .and_then(|handle| self.launcher.pid(handle))
    }

    /// Проверяет установку: exe на месте.
    pub fn check_installed(&self) -> Result<(), TelegramError> {
        let exe = self.install_dir.join(TG_WS_PROXY_EXE);
        if exe.is_file() {
            Ok(())
        } else {
            Err(TelegramError::EngineNotInstalled)
        }
    }

    /// Проверяет, что порт `127.0.0.1:port` свободен для прослушивания.
    pub fn check_port_free(&self) -> Result<(), TelegramError> {
        match TcpListener::bind(("127.0.0.1", self.port)) {
            Ok(listener) => {
                drop(listener);
                Ok(())
            }
            Err(_) => Err(TelegramError::PortBusy),
        }
    }

    /// Копирует exe в пользовательский каталог (если копии нет/отличается размер).
    fn ensure_runtime_exe(&self) -> Result<PathBuf, TelegramError> {
        let source = self.install_dir.join(TG_WS_PROXY_EXE);
        if !source.is_file() {
            return Err(TelegramError::EngineNotInstalled);
        }
        std::fs::create_dir_all(&self.data_dir).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let target = self.runtime_exe_path();
        let needs_copy = match (std::fs::metadata(&source), std::fs::metadata(&target)) {
            (Ok(src), Ok(dst)) => src.len() != dst.len(),
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if needs_copy {
            std::fs::copy(&source, &target).map_err(|_| TelegramError::ConfigWriteFailed)?;
        }
        Ok(target)
    }

    /// Пишет `config.json` portable-режима и маркеры первого запуска.
    fn write_portable_config(&self, secret: SecretHex32) -> Result<(), TelegramError> {
        let data = self.portable_data_dir();
        std::fs::create_dir_all(&data).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let config = TelegramConfig {
            install_dir: self.install_dir.clone(),
            data_dir: self.data_dir.clone(),
            host: self.host.clone(),
            port: self.port,
            secret_ref: perehod_common::paths::TELEGRAM_SECRET_FILE.to_owned(),
            options: TelegramOptions::default(),
        };
        let tg_config = TgWsProxyConfig::from_config(&config, secret);
        let json =
            serde_json::to_vec_pretty(&tg_config).map_err(|_| TelegramError::ConfigWriteFailed)?;
        let config_path = self.config_path();
        let temp = config_path.with_extension("json.tmp");
        std::fs::write(&temp, &json).map_err(|_| TelegramError::ConfigWriteFailed)?;
        if std::fs::rename(&temp, &config_path).is_err() {
            let _ = std::fs::remove_file(&temp);
            return Err(TelegramError::ConfigWriteFailed);
        }
        for marker in [TG_WS_PROXY_MARKER_FIRST_RUN, TG_WS_PROXY_MARKER_IPV6] {
            std::fs::write(data.join(marker), b"").map_err(|_| TelegramError::ConfigWriteFailed)?;
        }
        // Старый backup лога может содержать прежний секрет.
        let _ = std::fs::remove_file(data.join(format!("{TG_WS_PROXY_LOG_FILE}.1")));
        Ok(())
    }

    fn read_log_tail_redacted(&self) -> String {
        let path = self.log_path();
        match std::fs::read(&path) {
            Ok(bytes) => {
                let start = bytes.len().saturating_sub(4096);
                let tail = String::from_utf8_lossy(&bytes[start..]);
                redact_text(&tail)
            }
            Err(_) => String::new(),
        }
    }

    /// Запускает мост: проверки → конфиг/маркеры → копия exe → процесс →
    /// ожидание готовности (процесс жив + TCP-порт слушается).
    pub fn start(&mut self, secret: SecretHex32) -> Result<RunningTelegram, TelegramError> {
        if self.is_running() {
            return Err(TelegramError::AlreadyRunning);
        }
        // Умерший процесс прибираем.
        if self.handle.is_some() {
            self.handle = None;
            self.running = None;
        }
        self.check_installed()?;
        self.check_port_free()?;
        let exe_path = self.ensure_runtime_exe()?;
        self.write_portable_config(secret)?;
        let spec = LaunchSpec {
            program: exe_path.clone(),
            args: vec!["--portable".to_owned()],
            cwd: self.data_dir.clone(),
        };
        let handle = self.launcher.launch(&spec)?;
        let deadline = Instant::now() + self.start_timeout;
        let address = SocketAddr::from(([127, 0, 0, 1], self.port));
        let ready = loop {
            if !self.launcher.is_alive(&handle) {
                self.handle = Some(handle);
                let log_tail = self.read_log_tail_redacted();
                self.handle = None;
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
            let _ = self.launcher.terminate(&handle);
            let _ = self.launcher.wait_exit(&handle, Duration::from_millis(500));
            return Err(TelegramError::StartTimeout);
        }
        let pid = self.launcher.pid(&handle);
        let link = tg_proxy_link(&self.host, self.port, &secret);
        let running = RunningTelegram {
            pid,
            port: self.port,
            exe_path,
            link,
        };
        self.handle = Some(handle);
        self.running = Some(running.clone());
        Ok(running)
    }

    /// Останавливает мост (идемпотентно) и убирает протухший `<pid>.lock`.
    pub fn stop(&mut self) -> Result<(), TelegramError> {
        let Some(handle) = self.handle.take() else {
            self.running = None;
            return Ok(());
        };
        if !self.launcher.is_alive(&handle) {
            self.running = None;
            self.cleanup_lock_files();
            return Ok(());
        }
        if self.launcher.terminate(&handle).is_err() {
            self.handle = Some(handle);
            return Err(TelegramError::StopTimeout);
        }
        if self.launcher.wait_exit(&handle, self.stop_timeout) {
            self.running = None;
            self.cleanup_lock_files();
            return Ok(());
        }
        let _ = self.launcher.terminate(&handle);
        if self.launcher.wait_exit(&handle, Duration::from_millis(500)) {
            self.running = None;
            self.cleanup_lock_files();
            return Ok(());
        }
        self.handle = Some(handle);
        Err(TelegramError::StopTimeout)
    }

    fn cleanup_lock_files(&self) {
        let data = self.portable_data_dir();
        if let Ok(entries) = std::fs::read_dir(&data) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) == Some("lock") {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct MockState {
        launches: Vec<LaunchSpec>,
        alive: bool,
        die_immediately: bool,
        wait_results: Vec<bool>,
        terminate_noop: bool,
        listener: Option<TcpListener>,
        listen_on_launch: bool,
        listen_port: u16,
    }

    #[derive(Clone)]
    struct MockLauncher {
        state: Rc<RefCell<MockState>>,
    }

    impl MockLauncher {
        fn new(state: Rc<RefCell<MockState>>) -> Self {
            Self { state }
        }
    }

    impl TelegramProcessLauncher for MockLauncher {
        type Handle = u32;

        fn launch(&mut self, spec: &LaunchSpec) -> Result<u32, TelegramLaunchError> {
            let mut state = self.state.borrow_mut();
            state.launches.push(spec.clone());
            if state.die_immediately {
                state.alive = false;
                return Ok(99);
            }
            if state.listen_on_launch {
                state.listener = TcpListener::bind(("127.0.0.1", state.listen_port)).ok();
            }
            state.alive = true;
            Ok(77)
        }

        fn is_alive(&self, _handle: &u32) -> bool {
            self.state.borrow().alive
        }

        fn terminate(&mut self, _handle: &u32) -> Result<(), TelegramLaunchError> {
            let mut state = self.state.borrow_mut();
            if !state.terminate_noop {
                state.alive = false;
                state.listener = None;
            }
            Ok(())
        }

        fn wait_exit(&mut self, _handle: &u32, _timeout: Duration) -> bool {
            let mut state = self.state.borrow_mut();
            if !state.wait_results.is_empty() {
                let result = state.wait_results.remove(0);
                if result {
                    state.alive = false;
                }
                return result;
            }
            !state.alive
        }

        fn pid(&self, _handle: &u32) -> Option<u32> {
            self.state.borrow().alive.then_some(77)
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "perehod-tg-test-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn secret() -> SecretHex32 {
        SecretHex32::from_hex("00112233445566778899aabbccddeeff").unwrap()
    }

    fn free_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    fn install_fake_engine(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(TG_WS_PROXY_EXE), b"MZ fake tg-ws-proxy").unwrap();
    }

    #[test]
    fn start_writes_config_markers_copies_exe_and_stops() {
        let dir = TempDir::new("start");
        let install = dir.path.join("programdata");
        let data = dir.path.join("localappdata");
        install_fake_engine(&install);
        let port = free_port();
        let state = Rc::new(RefCell::new(MockState {
            listen_on_launch: true,
            listen_port: port,
            ..MockState::default()
        }));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            install.clone(),
            data.clone(),
            "127.0.0.1",
            port,
        )
        .with_start_timeout(Duration::from_millis(300));
        let running = adapter.start(secret()).unwrap();
        assert_eq!(running.pid, Some(77));
        assert_eq!(running.port, port);
        assert_eq!(
            running.link,
            "tg://proxy?server=127.0.0.1&port=PORT&secret=dd00112233445566778899aabbccddeeff"
                .replace("PORT", &port.to_string())
        );
        assert!(adapter.is_running());
        // exe скопирован в пользовательский каталог, оригинал не изменён.
        assert!(data.join(TG_WS_PROXY_EXE).is_file());
        assert!(install.join(TG_WS_PROXY_EXE).is_file());
        let portable = data.join(TG_WS_PROXY_DATA_DIR);
        assert!(portable.join(TG_WS_PROXY_CONFIG_FILE).is_file());
        assert!(portable.join(TG_WS_PROXY_MARKER_FIRST_RUN).is_file());
        assert!(portable.join(TG_WS_PROXY_MARKER_IPV6).is_file());
        let config_text = std::fs::read_to_string(portable.join(TG_WS_PROXY_CONFIG_FILE)).unwrap();
        let config: serde_json::Value = serde_json::from_str(&config_text).unwrap();
        assert_eq!(config["host"], "127.0.0.1");
        assert_eq!(config["port"], port);
        assert_eq!(config["check_updates"], false);
        assert_eq!(config["secret"], "00112233445566778899aabbccddeeff");
        assert_eq!(config["language"], "ru");
        // Рабочий профиль для CF-прокси через DPI: прямой WS-пул отключён
        // (pool_size=0), CF-прокси и H2 медиа включены, TLS не отключён.
        assert_eq!(config["pool_size"], 0);
        assert_eq!(config["cfproxy"], true);
        assert_eq!(config["h2"], true);
        assert_eq!(config["no_secure"], false);
        assert_eq!(config["verbose"], false);
        let launches = state.borrow().launches.clone();
        assert_eq!(launches.len(), 1);
        assert_eq!(launches[0].program, data.join(TG_WS_PROXY_EXE));
        assert_eq!(launches[0].args, vec!["--portable".to_owned()]);
        assert_eq!(launches[0].cwd, data);
        // Повторный запуск запрещён.
        assert_eq!(adapter.start(secret()), Err(TelegramError::AlreadyRunning));
        adapter.stop().unwrap();
        assert!(!adapter.is_running());
        assert!(adapter.running().is_none());
        adapter.stop().unwrap();
        // Данные (config) при остановке сохраняются.
        assert!(portable.join(TG_WS_PROXY_CONFIG_FILE).is_file());
    }

    #[test]
    fn missing_engine_and_busy_port_are_detected() {
        let dir = TempDir::new("precheck");
        let install = dir.path.join("install");
        let data = dir.path.join("data");
        let port = free_port();
        let state = Rc::new(RefCell::new(MockState::default()));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &data,
            "127.0.0.1",
            port,
        );
        assert_eq!(
            adapter.start(secret()),
            Err(TelegramError::EngineNotInstalled)
        );
        install_fake_engine(&install);
        let blocker = TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert_eq!(adapter.start(secret()), Err(TelegramError::PortBusy));
        drop(blocker);
        assert!(state.borrow().launches.is_empty());
        // Предпроверки не создают пользовательский каталог данных.
        assert!(!data.exists());
    }

    #[test]
    fn launch_error_conversion_produces_readable_messages() {
        let error: TelegramError = TelegramLaunchError::Spawn(String::new()).into();
        match &error {
            TelegramError::ProcessExited {
                code,
                log_tail_redacted,
            } => {
                assert_eq!(*code, -1);
                assert!(!log_tail_redacted.trim().is_empty());
            }
            other => panic!("ожидался ProcessExited, получено {other:?}"),
        }
        assert!(error.to_string().contains("кодом -1"));
        assert!(!error.to_string().contains(": ."));

        let error: TelegramError = TelegramLaunchError::Spawn("доступ запрещён".to_owned()).into();
        assert!(error.to_string().contains("доступ запрещён"));

        let error: TelegramError =
            TelegramLaunchError::SessionUnavailable("нет токена".to_owned()).into();
        assert_eq!(error, TelegramError::SessionUnavailable);
        assert!(error.to_string().contains("сессии пользователя"));
    }

    #[test]
    fn set_data_dir_moves_runtime_files_to_new_user_directory() {
        let dir = TempDir::new("setdir");
        let install = dir.path.join("install");
        let first_data = dir.path.join("profile-a").join("AppData").join("Local");
        let second_data = dir.path.join("profile-b").join("AppData").join("Local");
        install_fake_engine(&install);
        let port = free_port();
        let state = Rc::new(RefCell::new(MockState {
            listen_on_launch: true,
            listen_port: port,
            ..MockState::default()
        }));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &first_data,
            "127.0.0.1",
            port,
        )
        .with_start_timeout(Duration::from_millis(300));
        adapter.start(secret()).unwrap();
        assert!(first_data.join(TG_WS_PROXY_EXE).is_file());
        adapter.stop().unwrap();
        adapter.set_data_dir(&second_data);
        assert_eq!(adapter.data_dir(), second_data.as_path());
        let running = adapter.start(secret()).unwrap();
        assert_eq!(running.exe_path, second_data.join(TG_WS_PROXY_EXE));
        assert!(second_data.join(TG_WS_PROXY_EXE).is_file());
        assert!(second_data
            .join(TG_WS_PROXY_DATA_DIR)
            .join(TG_WS_PROXY_CONFIG_FILE)
            .is_file());
        adapter.stop().unwrap();
    }

    #[test]
    fn immediate_exit_returns_redacted_log_tail() {
        let dir = TempDir::new("exit");
        let install = dir.path.join("install");
        let data = dir.path.join("data");
        install_fake_engine(&install);
        let port = free_port();
        // Заранее кладём лог с секретом: хвост должен быть отредактирован.
        let portable = data.join(TG_WS_PROXY_DATA_DIR);
        std::fs::create_dir_all(&portable).unwrap();
        std::fs::write(
            portable.join(TG_WS_PROXY_LOG_FILE),
            "Config: {\"secret\": \"00112233445566778899aabbccddeeff\"}\nConnect: tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff\nfailed to bind\n",
        )
        .unwrap();
        let state = Rc::new(RefCell::new(MockState {
            die_immediately: true,
            ..MockState::default()
        }));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &data,
            "127.0.0.1",
            port,
        );
        let error = adapter.start(secret()).unwrap_err();
        match &error {
            TelegramError::ProcessExited {
                log_tail_redacted, ..
            } => {
                assert!(log_tail_redacted.contains("failed to bind"));
                assert!(!log_tail_redacted.contains("00112233445566778899aabbccddeeff"));
                assert!(!log_tail_redacted.contains("secret=dd"));
            }
            other => panic!("ожидался ProcessExited, получено {other:?}"),
        }
        assert!(!error
            .to_string()
            .contains("00112233445566778899aabbccddeeff"));
        assert!(!adapter.is_running());
    }

    #[test]
    fn start_timeout_and_stop_timeout_are_reported() {
        let dir = TempDir::new("timeout");
        let install = dir.path.join("install");
        let data = dir.path.join("data");
        install_fake_engine(&install);
        let port = free_port();
        let state = Rc::new(RefCell::new(MockState::default()));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &data,
            "127.0.0.1",
            port,
        )
        .with_start_timeout(Duration::from_millis(80));
        let error = adapter.start(secret()).unwrap_err();
        assert_eq!(error, TelegramError::StartTimeout);
        assert!(!adapter.is_running());
        assert!(!adapter.is_running());

        // Нормальный старт, но процесс не отвечает на terminate.
        state.borrow_mut().listen_on_launch = true;
        state.borrow_mut().listen_port = port;
        state.borrow_mut().wait_results = vec![false, false];
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &data,
            "127.0.0.1",
            port,
        )
        .with_start_timeout(Duration::from_millis(300))
        .with_stop_timeout(Duration::from_millis(20));
        adapter.start(secret()).unwrap();
        // Процесс не реагирует на terminate — StopTimeout, handle сохраняется.
        state.borrow_mut().terminate_noop = true;
        let error = adapter.stop().unwrap_err();
        assert_eq!(error, TelegramError::StopTimeout);
        assert!(adapter.is_running());
        // Повторный stop после того как процесс завершился.
        state.borrow_mut().terminate_noop = false;
        adapter.stop().unwrap();
        assert!(!adapter.is_running());
    }

    #[test]
    fn stale_lock_files_are_cleaned_on_stop() {
        let dir = TempDir::new("lock");
        let install = dir.path.join("install");
        let data = dir.path.join("data");
        install_fake_engine(&install);
        let port = free_port();
        let state = Rc::new(RefCell::new(MockState {
            listen_on_launch: true,
            listen_port: port,
            ..MockState::default()
        }));
        let mut adapter = TelegramAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            &install,
            &data,
            "127.0.0.1",
            port,
        )
        .with_start_timeout(Duration::from_millis(300));
        adapter.start(secret()).unwrap();
        let lock = data.join(TG_WS_PROXY_DATA_DIR).join("1234.lock");
        std::fs::write(&lock, b"stale").unwrap();
        adapter.stop().unwrap();
        assert!(!lock.exists());
        // прокси-лог с секретом остаётся (мы не удаляем его при остановке).
        assert!(adapter.portable_data_dir().exists());
    }
}
