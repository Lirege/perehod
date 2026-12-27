//! Адаптер VPN-фолбэка: запуск/остановка `sing-box.exe` (v1.14.x) с
//! проверкой конфига (`sing-box check`), запись конфига в защищённый каталог
//! `%ProgramData%\Perehod\run\`, супервизор через [`ProcessLauncher`].
//!
//! Секреты (uuid/пароли/private_key) находятся только в файле конфига во
//! временном run-каталоге (ACL SYSTEM+Administrators); после остановки файл
//! удаляется. В сообщения об ошибках `sing-box` пропускаются через
//! `redact_text`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use perehod_common::redact::redact_text;
use serde_json::Value;
use thiserror::Error;

use crate::dpi::{LaunchError, LaunchSpec, ProcessLauncher};

/// Таймаут проверки конфига `sing-box check`, сек.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Таймаут остановки процесса, сек (по умолчанию).
pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Ошибка адаптера sing-box (`Display` без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProxyError {
    /// Не найден `sing-box.exe` (или `wintun.dll` при включённом TUN).
    #[error("не найден файл движка sing-box: {path}")]
    NotInstalled {
        /// Путь, которого не хватает.
        path: String,
    },
    /// Прокси уже запущен.
    #[error("sing-box уже запущен")]
    AlreadyRunning,
    /// Не удалось записать конфиг.
    #[error("не удалось записать конфиг sing-box: {reason}")]
    ConfigWrite {
        /// Причина (после redaction).
        reason: String,
    },
    /// `sing-box check` отклонил конфиг.
    #[error("sing-box check отклонил конфиг: {message}")]
    CheckFailed {
        /// Сообщение об ошибке (после redaction).
        message: String,
    },
    /// Ошибка запуска/остановки процесса.
    #[error("ошибка процесса sing-box: {0}")]
    Launch(LaunchError),
    /// Не удалось запустить процесс.
    #[error("не удалось запустить sing-box: {reason}")]
    StartFailed {
        /// Причина (после redaction).
        reason: String,
    },
    /// Процесс не завершился за отведённый таймаут.
    #[error("sing-box не остановился за отведённое время")]
    StopTimeout,
    /// Ошибка ввода-вывода.
    #[error("ошибка ввода-вывода: {reason}")]
    Io {
        /// Причина.
        reason: String,
    },
}

impl ProxyError {
    /// Короткий машинный код для IPC/логов.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotInstalled { .. } => "engine_not_installed",
            Self::AlreadyRunning => "already_running",
            Self::ConfigWrite { .. } => "config_write_failed",
            Self::CheckFailed { .. } => "config_check_failed",
            Self::Launch(_) => "launch_failed",
            Self::StartFailed { .. } => "start_failed",
            Self::StopTimeout => "stop_timeout",
            Self::Io { .. } => "io_error",
        }
    }
}

impl From<LaunchError> for ProxyError {
    fn from(error: LaunchError) -> Self {
        Self::Launch(error)
    }
}

/// Проверка конфига `sing-box check` (в тестах — mock).
pub trait ConfigChecker {
    /// Проверяет конфиг; `Err(сообщение)` — конфиг отклонён.
    fn check(&mut self, program: &Path, config_path: &Path) -> Result<(), String>;
}

/// Реальная проверка: `sing-box.exe check -c <path>` (без сети, только
/// декодирование/инициализация конфига).
pub struct SystemConfigChecker;

impl ConfigChecker for SystemConfigChecker {
    fn check(&mut self, program: &Path, config_path: &Path) -> Result<(), String> {
        let mut command = Command::new(program);
        command
            .arg("check")
            .arg("-c")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = command.spawn().map_err(|error| {
            format!("запуск sing-box check: {}", redact_text(&error.to_string()))
        })?;
        let deadline = Instant::now() + CHECK_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        return Ok(());
                    }
                    let output = child.wait_with_output().map_err(|error| error.to_string());
                    let text = match output {
                        Ok(output) => {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            format!("{stdout}\n{stderr}")
                        }
                        Err(error) => error,
                    };
                    let trimmed = text.trim();
                    let message = if trimmed.is_empty() {
                        format!("sing-box check завершился с кодом {:?}", status.code())
                    } else {
                        redact_text(trimmed)
                    };
                    return Err(message);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("таймаут sing-box check".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(redact_text(&error.to_string())),
            }
        }
    }
}

/// Запущенный процесс sing-box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningProxy {
    /// PID процесса.
    pub pid: Option<u32>,
    /// Включён ли TUN inbound (по конфигу).
    pub tun_enabled: bool,
}

/// Адаптер `sing-box.exe`: конфиг → `check` → запуск → остановка.
pub struct ProxyAdapter<L: ProcessLauncher, C: ConfigChecker> {
    launcher: L,
    checker: C,
    engine_root: PathBuf,
    config_path: PathBuf,
    handle: Option<L::Handle>,
    stop_timeout: Duration,
}

impl<L: ProcessLauncher, C: ConfigChecker> ProxyAdapter<L, C> {
    /// Создаёт адаптер.
    ///
    /// * `engine_root` — каталог установки (`...\engines\sing-box\1.14.11`),
    ///   где лежат `sing-box.exe` и (для TUN) `wintun.dll`;
    /// * `config_path` — путь временного конфига (например,
    ///   `%ProgramData%\Perehod\run\sing-box.json`; каталог должен иметь ACL
    ///   SYSTEM+Administrators).
    pub fn new(launcher: L, checker: C, engine_root: PathBuf, config_path: PathBuf) -> Self {
        Self {
            launcher,
            checker,
            engine_root,
            config_path,
            handle: None,
            stop_timeout: DEFAULT_STOP_TIMEOUT,
        }
    }

    /// Меняет таймаут остановки процесса.
    pub fn with_stop_timeout(mut self, timeout: Duration) -> Self {
        self.stop_timeout = timeout;
        self
    }

    /// Каталог установки движка.
    pub fn engine_root(&self) -> &Path {
        &self.engine_root
    }

    /// Путь к `sing-box.exe`.
    pub fn executable(&self) -> PathBuf {
        self.engine_root.join("sing-box.exe")
    }

    /// Путь временного конфига.
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Проверяет наличие `sing-box.exe` и (если нужно) `wintun.dll`.
    pub fn check_installed(&self, require_tun: bool) -> Result<(), ProxyError> {
        let exe = self.executable();
        if !exe.is_file() {
            return Err(ProxyError::NotInstalled {
                path: exe.display().to_string(),
            });
        }
        if require_tun {
            let wintun = self.engine_root.join("wintun.dll");
            if !wintun.is_file() {
                return Err(ProxyError::NotInstalled {
                    path: wintun.display().to_string(),
                });
            }
        }
        Ok(())
    }

    /// Проверяет конфиг без запуска (пишет временный файл, `sing-box check`,
    /// удаляет файл).
    pub fn check_config(&mut self, config: &Value) -> Result<(), ProxyError> {
        let require_tun = config_has_tun(config);
        self.check_installed(require_tun)?;
        let bytes = serde_json::to_vec_pretty(config).map_err(|error| ProxyError::ConfigWrite {
            reason: error.to_string(),
        })?;
        self.write_config_bytes(&bytes)?;
        let result = self
            .checker
            .check(&self.executable(), &self.config_path)
            .map_err(|message| ProxyError::CheckFailed { message });
        let _ = std::fs::remove_file(&self.config_path);
        result
    }

    fn write_config_bytes(&self, bytes: &[u8]) -> Result<(), ProxyError> {
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| ProxyError::ConfigWrite {
                reason: error.to_string(),
            })?;
        }
        let mut temp = self.config_path.clone();
        let name = self
            .config_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sing-box.json".to_owned());
        temp.set_file_name(format!("{name}.tmp"));
        std::fs::write(&temp, bytes).map_err(|error| ProxyError::ConfigWrite {
            reason: error.to_string(),
        })?;
        if let Err(error) = std::fs::rename(&temp, &self.config_path) {
            let _ = std::fs::remove_file(&temp);
            return Err(ProxyError::ConfigWrite {
                reason: error.to_string(),
            });
        }
        Ok(())
    }

    /// Запускает sing-box с переданным конфигом (предварительно проверяя его).
    pub fn start(&mut self, config: &Value) -> Result<RunningProxy, ProxyError> {
        if self.is_running() {
            return Err(ProxyError::AlreadyRunning);
        }
        // Если процесс умер — прибираем handle.
        if self.handle.is_some() {
            self.handle = None;
        }
        let tun_enabled = config_has_tun(config);
        self.check_installed(tun_enabled)?;
        let bytes = serde_json::to_vec_pretty(config).map_err(|error| ProxyError::ConfigWrite {
            reason: error.to_string(),
        })?;
        self.write_config_bytes(&bytes)?;
        if let Err(message) = self.checker.check(&self.executable(), &self.config_path) {
            let _ = std::fs::remove_file(&self.config_path);
            return Err(ProxyError::CheckFailed { message });
        }
        let spec = LaunchSpec {
            program: self.executable(),
            args: vec![
                "run".to_owned(),
                "-c".to_owned(),
                self.config_path.display().to_string(),
            ],
            cwd: self.engine_root.clone(),
        };
        match self.launcher.launch(&spec) {
            Ok(handle) => {
                let pid = self.launcher.pid(&handle);
                if !self.launcher.is_alive(&handle) {
                    // Процесс сразу умер (например, ошибка запуска).
                    let _ = self.launcher.terminate(&handle);
                    let _ = self.launcher.wait_exit(&handle, Duration::from_millis(500));
                    let _ = std::fs::remove_file(&self.config_path);
                    return Err(ProxyError::StartFailed {
                        reason: "процесс sing-box завершился сразу после запуска".to_owned(),
                    });
                }
                self.handle = Some(handle);
                Ok(RunningProxy { pid, tun_enabled })
            }
            Err(error) => {
                let _ = std::fs::remove_file(&self.config_path);
                Err(ProxyError::Launch(error))
            }
        }
    }

    /// Запущен ли процесс.
    pub fn is_running(&self) -> bool {
        match &self.handle {
            Some(handle) => self.launcher.is_alive(handle),
            None => false,
        }
    }

    /// PID запущенного процесса (если launcher его сообщает).
    pub fn pid(&self) -> Option<u32> {
        self.handle
            .as_ref()
            .and_then(|handle| self.launcher.pid(handle))
    }

    /// Останавливает процесс (идемпотентно), удаляет временный конфиг.
    pub fn stop(&mut self) -> Result<(), ProxyError> {
        let Some(handle) = self.handle.take() else {
            let _ = std::fs::remove_file(&self.config_path);
            return Ok(());
        };
        if !self.launcher.is_alive(&handle) {
            let _ = std::fs::remove_file(&self.config_path);
            return Ok(());
        }
        if let Err(error) = self.launcher.terminate(&handle) {
            // Пробуем дождаться/повторить: handle возвращаем, чтобы можно было повторить stop.
            self.handle = Some(handle);
            return Err(ProxyError::Launch(error));
        }
        if self.launcher.wait_exit(&handle, self.stop_timeout) {
            let _ = std::fs::remove_file(&self.config_path);
            return Ok(());
        }
        let _ = self.launcher.terminate(&handle);
        if self.launcher.wait_exit(&handle, Duration::from_millis(500)) {
            let _ = std::fs::remove_file(&self.config_path);
            return Ok(());
        }
        self.handle = Some(handle);
        Err(ProxyError::StopTimeout)
    }
}

/// Есть ли в конфиге TUN inbound.
pub fn config_has_tun(config: &Value) -> bool {
    config
        .get("inbounds")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .any(|item| item.get("type").and_then(Value::as_str) == Some("tun"))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct MockState {
        launches: Vec<LaunchSpec>,
        alive: bool,
        fail_launch: bool,
        die_immediately: bool,
        fail_terminate: bool,
        terminate_noop: bool,
        wait_results: Vec<bool>,
    }

    struct MockLauncher {
        state: Rc<RefCell<MockState>>,
    }

    impl MockLauncher {
        fn new(state: Rc<RefCell<MockState>>) -> Self {
            Self { state }
        }
    }

    impl ProcessLauncher for MockLauncher {
        type Handle = u32;

        fn launch(&mut self, spec: &LaunchSpec) -> Result<u32, LaunchError> {
            let mut state = self.state.borrow_mut();
            state.launches.push(spec.clone());
            if state.fail_launch {
                return Err(LaunchError::Spawn {
                    reason: "mock spawn error".to_owned(),
                });
            }
            state.alive = !state.die_immediately;
            Ok(42)
        }

        fn is_alive(&self, _handle: &u32) -> bool {
            self.state.borrow().alive
        }

        fn terminate(&mut self, _handle: &u32) -> Result<(), LaunchError> {
            let mut state = self.state.borrow_mut();
            if state.fail_terminate {
                return Err(LaunchError::Terminate {
                    reason: "mock terminate error".to_owned(),
                });
            }
            if !state.terminate_noop {
                state.alive = false;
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
            Some(42)
        }
    }

    struct MockChecker {
        result: Result<(), String>,
        calls: Rc<RefCell<Vec<(PathBuf, PathBuf)>>>,
    }

    impl ConfigChecker for MockChecker {
        fn check(&mut self, program: &Path, config_path: &Path) -> Result<(), String> {
            self.calls
                .borrow_mut()
                .push((program.to_path_buf(), config_path.to_path_buf()));
            self.result.clone()
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "perehod-proxy-test-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_engine(root: &Path, with_wintun: bool) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join("sing-box.exe"), b"MZ").unwrap();
        if with_wintun {
            std::fs::write(root.join("wintun.dll"), b"dll").unwrap();
        }
    }

    fn config(tun: bool) -> Value {
        json!({
            "log": {"level": "warn"},
            "inbounds": if tun {
                json!([{"type": "tun", "tag": "tun-in"}, {"type": "mixed", "tag": "mixed-in"}])
            } else {
                json!([{"type": "mixed", "tag": "mixed-in"}])
            },
            "outbounds": [{"type": "direct", "tag": "direct"}]
        })
    }

    #[test]
    fn start_check_and_stop_success() {
        let dir = temp_dir("success");
        let engine = dir.join("engine");
        make_engine(&engine, true);
        let config_path = dir.join("run").join("sing-box.json");
        let state = Rc::new(RefCell::new(MockState::default()));
        let check_calls = Rc::new(RefCell::new(Vec::new()));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Ok(()),
                calls: Rc::clone(&check_calls),
            },
            engine.clone(),
            config_path.clone(),
        );
        let running = adapter.start(&config(true)).unwrap();
        assert_eq!(running.pid, Some(42));
        assert!(running.tun_enabled);
        assert!(adapter.is_running());
        assert_eq!(adapter.pid(), Some(42));
        assert!(config_path.exists());
        assert_eq!(check_calls.borrow().len(), 1);
        assert_eq!(check_calls.borrow()[0].0, engine.join("sing-box.exe"));
        let launches = state.borrow().launches.clone();
        assert_eq!(launches.len(), 1);
        assert_eq!(launches[0].program, engine.join("sing-box.exe"));
        assert_eq!(launches[0].cwd, engine);
        assert_eq!(launches[0].args[0], "run");
        assert_eq!(launches[0].args[1], "-c");
        assert_eq!(launches[0].args[2], config_path.display().to_string());

        // Повторный запуск запрещён.
        assert_eq!(
            adapter.start(&config(true)),
            Err(ProxyError::AlreadyRunning)
        );

        adapter.stop().unwrap();
        assert!(!adapter.is_running());
        assert!(!config_path.exists());
        // Идемпотентность.
        adapter.stop().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn check_failure_cleans_up_config_and_does_not_launch() {
        let dir = temp_dir("checkfail");
        let engine = dir.join("engine");
        make_engine(&engine, false);
        let config_path = dir.join("run").join("sing-box.json");
        let state = Rc::new(RefCell::new(MockState::default()));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Err("bad config".to_owned()),
                calls: Rc::new(RefCell::new(Vec::new())),
            },
            engine,
            config_path.clone(),
        );
        let error = adapter.start(&config(false)).unwrap_err();
        assert!(matches!(error, ProxyError::CheckFailed { .. }));
        assert_eq!(error.code(), "config_check_failed");
        assert!(!config_path.exists());
        assert!(state.borrow().launches.is_empty());
        assert!(!adapter.is_running());

        // check_config тоже удаляет временный конфиг.
        let error = adapter.check_config(&config(false)).unwrap_err();
        assert!(matches!(error, ProxyError::CheckFailed { .. }));
        assert!(!config_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_engine_or_wintun_is_not_installed() {
        let dir = temp_dir("missing");
        let engine = dir.join("engine");
        std::fs::create_dir_all(&engine).unwrap();
        let state = Rc::new(RefCell::new(MockState::default()));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Ok(()),
                calls: Rc::new(RefCell::new(Vec::new())),
            },
            engine.clone(),
            dir.join("sing-box.json"),
        );
        let error = adapter.start(&config(false)).unwrap_err();
        assert!(matches!(error, ProxyError::NotInstalled { .. }));
        std::fs::write(engine.join("sing-box.exe"), b"MZ").unwrap();
        let error = adapter.start(&config(true)).unwrap_err();
        assert!(matches!(error, ProxyError::NotInstalled { .. }));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn launch_failure_and_immediate_death() {
        let dir = temp_dir("launchfail");
        let engine = dir.join("engine");
        make_engine(&engine, false);
        let config_path = dir.join("run").join("sing-box.json");
        let state = Rc::new(RefCell::new(MockState {
            fail_launch: true,
            ..MockState::default()
        }));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Ok(()),
                calls: Rc::new(RefCell::new(Vec::new())),
            },
            engine.clone(),
            config_path.clone(),
        );
        let error = adapter.start(&config(false)).unwrap_err();
        assert!(matches!(error, ProxyError::Launch(_)));
        assert!(!config_path.exists());

        let state = Rc::new(RefCell::new(MockState {
            die_immediately: true,
            ..MockState::default()
        }));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Ok(()),
                calls: Rc::new(RefCell::new(Vec::new())),
            },
            engine,
            config_path.clone(),
        );
        let error = adapter.start(&config(false)).unwrap_err();
        assert!(matches!(error, ProxyError::StartFailed { .. }));
        assert!(!config_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stop_timeout_keeps_handle_for_retry() {
        let dir = temp_dir("stoptimeout");
        let engine = dir.join("engine");
        make_engine(&engine, false);
        let config_path = dir.join("run").join("sing-box.json");
        let state = Rc::new(RefCell::new(MockState {
            wait_results: vec![false, false],
            ..MockState::default()
        }));
        let mut adapter = ProxyAdapter::new(
            MockLauncher::new(Rc::clone(&state)),
            MockChecker {
                result: Ok(()),
                calls: Rc::new(RefCell::new(Vec::new())),
            },
            engine,
            config_path.clone(),
        )
        .with_stop_timeout(Duration::from_millis(10));
        adapter.start(&config(false)).unwrap();
        // Процесс не реагирует на terminate — stop возвращает StopTimeout и
        // сохраняет handle для повтора.
        state.borrow_mut().terminate_noop = true;
        let error = adapter.stop().unwrap_err();
        assert_eq!(error, ProxyError::StopTimeout);
        assert!(adapter.is_running());
        assert!(config_path.exists());
        // Повторный stop после того как процесс согласился завершиться.
        state.borrow_mut().terminate_noop = false;
        adapter.stop().unwrap();
        assert!(!adapter.is_running());
        assert!(!config_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
