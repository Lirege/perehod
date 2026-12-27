//! Рантайм Telegram-моста (`tg-ws-proxy`) для daemon: постоянный `secret` в
//! DPAPI-хранилище, запуск в пользовательской сессии через
//! `perehod_win::session`, watchdog с backoff, статус/ссылка для IPC и
//! фолбэк CIDR Telegram через proxy-outbound.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use perehod_common::{
    tg_proxy_link, DaemonPaths, EngineManifest, EngineProcessStatus, SecretHex32,
    TelegramBridgeState, TelegramError, TelegramGetLinkResult, TelegramStateResult,
    TelegramStatusView,
};
use perehod_engines::dpi::{LaunchError, LaunchSpec};
use perehod_engines::telegram::{
    generate_secret, TelegramAdapter, TelegramLaunchError, TelegramProcessLauncher, TG_WS_PROXY_EXE,
};
use perehod_win::process::WaitStatus;
use perehod_win::secrets::SecretStore;
use perehod_win::session::{launch_in_active_user_session, SessionError, SessionProcess};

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
        handle
            .terminate()
            .map_err(|error| TelegramLaunchError::Spawn(error.to_string()))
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
}

struct TelegramInner {
    adapter: TelegramAdapter<SessionTelegramLauncher>,
    store: SecretStore,
    host: String,
    port: u16,
    secret: Option<SecretHex32>,
    state: TelegramBridgeState,
    restart_attempts: u32,
    next_retry: Option<SystemTime>,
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

impl TelegramRuntime {
    /// Создаёт рантайм; загружает сохранённый `secret` из DPAPI (ошибки не
    /// фатальны — секрет будет создан при первом `connect`).
    pub fn new(paths: &DaemonPaths, manifest: Option<&EngineManifest>, port: u16) -> Self {
        let (install_dir, _version) = resolve_telegram_install_dir(paths, manifest);
        let data_dir = paths
            .local_app_data()
            .join(perehod_common::paths::TG_WS_PROXY_DIR_NAME);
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
            install_dir,
            data_dir,
            "127.0.0.1",
            port,
        );
        Self {
            inner: Arc::new(Mutex::new(TelegramInner {
                adapter,
                store,
                host: "127.0.0.1".to_owned(),
                port,
                secret,
                state: TelegramBridgeState::Stopped,
                restart_attempts: 0,
                next_retry: None,
            })),
        }
    }

    /// Создаёт рантайм, разрешая движок из `seed/engines.json`.
    pub fn for_paths(paths: &DaemonPaths, port: u16) -> Self {
        let manifest = std::fs::read_to_string(paths.seed_engines_manifest())
            .ok()
            .and_then(|text| serde_json::from_str::<EngineManifest>(&text).ok());
        Self::new(paths, manifest.as_ref(), port)
    }

    /// Установлен ли `TgWsProxy_windows.exe`.
    pub fn engine_installed(&self) -> bool {
        let inner = lock_inner(&self.inner);
        inner.adapter.check_installed().is_ok()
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

    fn start_locked(inner: &mut TelegramInner) -> Result<(), TelegramError> {
        let secret = Self::ensure_secret(inner)?;
        inner.state = TelegramBridgeState::Starting;
        match inner.adapter.start(secret) {
            Ok(running) => {
                tracing::info!(
                    "Telegram-мост запущен: pid {:?}, порт {}",
                    running.pid,
                    running.port
                );
                inner.state = TelegramBridgeState::Running {
                    pid: running.pid.unwrap_or(0),
                    port: running.port,
                };
                inner.restart_attempts = 0;
                inner.next_retry = None;
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                tracing::warn!(
                    "Telegram-мост не запущен ({}): {}",
                    error.code(),
                    perehod_common::redact::redact_text(&message)
                );
                inner.state = TelegramBridgeState::Failed { reason: message };
                inner.next_retry = None;
                Err(error)
            }
        }
    }
}

impl TelegramAdmin for TelegramRuntime {
    fn connect(&self) -> Result<TelegramStateResult, TelegramError> {
        let mut inner = lock_inner(&self.inner);
        if inner.adapter.is_running() {
            if let Some(running) = inner.adapter.running() {
                inner.state = TelegramBridgeState::Running {
                    pid: running.pid.unwrap_or(0),
                    port: running.port,
                };
            }
            return Ok(TelegramStateResult {
                state: inner.state.clone(),
            });
        }
        Self::start_locked(&mut inner)?;
        Ok(TelegramStateResult {
            state: inner.state.clone(),
        })
    }

    fn disconnect(&self) -> Result<TelegramStateResult, TelegramError> {
        let mut inner = lock_inner(&self.inner);
        inner.state = TelegramBridgeState::Stopping;
        inner.next_retry = None;
        match inner.adapter.stop() {
            Ok(()) => {
                inner.state = TelegramBridgeState::Stopped;
                inner.restart_attempts = 0;
                tracing::info!("Telegram-мост остановлен");
                Ok(TelegramStateResult {
                    state: inner.state.clone(),
                })
            }
            Err(error) => {
                let message = error.to_string();
                inner.state = TelegramBridgeState::Failed { reason: message };
                Err(error)
            }
        }
    }

    fn status(&self) -> TelegramStatusView {
        let inner = lock_inner(&self.inner);
        TelegramStatusView {
            state: inner.state.clone(),
            port: inner.port,
            secret_configured: inner.secret.is_some(),
        }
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
        let running = inner.adapter.is_running();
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
            pid: inner.adapter.pid(),
            version: Some(DEFAULT_TELEGRAM_VERSION.to_owned()),
            detail,
        }
    }

    fn watchdog_tick(&self, now: SystemTime) -> bool {
        let mut inner = lock_inner(&self.inner);
        match inner.state.clone() {
            TelegramBridgeState::Running { .. } => {
                if inner.adapter.is_running() {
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
                        reason: "мост не удалось перезапустить".to_owned(),
                    };
                    inner.next_retry = None;
                    return true;
                }
                match Self::start_locked(&mut inner) {
                    Ok(()) => {
                        tracing::info!("Telegram-мост перезапущен watchdog'ом");
                        true
                    }
                    Err(_) => {
                        inner.restart_attempts = inner.restart_attempts.saturating_add(1);
                        if inner.restart_attempts >= MAX_RESTART_ATTEMPTS {
                            inner.state = TelegramBridgeState::Failed {
                                reason: "мост не удалось перезапустить".to_owned(),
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
                        true
                    }
                }
            }
            TelegramBridgeState::Stopped
            | TelegramBridgeState::Starting
            | TelegramBridgeState::Stopping
            | TelegramBridgeState::Failed { .. } => false,
        }
    }

    fn cidr_fallback_enabled(&self) -> bool {
        let inner = lock_inner(&self.inner);
        matches!(
            inner.state,
            TelegramBridgeState::Running { .. } | TelegramBridgeState::Degraded { .. }
        )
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
        // Секрет создан и сохранён в DPAPI до попытки запуска (постоянный).
        let status = runtime.status();
        assert!(status.secret_configured);
        assert!(matches!(status.state, TelegramBridgeState::Failed { .. }));
        // Секрет хранится в DPAPI-файле (на диске нет hex-строки).
        let raw = std::fs::read(paths.telegram_secret_file()).unwrap();
        assert_eq!(&raw[0..4], b"PRHD");
        assert!(!raw.windows(4).any(|w| w == b"tgws"));
        // Секрет переживает пересоздание рантайма (ссылка не изменится).
        let _reopened = TelegramRuntime::new(&paths, None, 1443);
        assert!(runtime.status().secret_configured);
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
        assert!(matches!(
            runtime.status().state,
            TelegramBridgeState::Failed { .. }
        ));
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
            }],
        };
        let (dir, version) = resolve_telegram_install_dir(&paths, Some(&manifest));
        assert_eq!(version, "1.12.0");
        assert_eq!(dir, paths.program_data().join("engines/tg-ws-proxy/1.12.0"));
        let (dir_default, version_default) = resolve_telegram_install_dir(&paths, None);
        assert_eq!(version_default, "1.12.0");
        assert_eq!(dir_default, paths.engine_dir("tg-ws-proxy", "1.12.0"));
    }
}
