//! Рантайм VPN-фолбэка для daemon: [`RuntimeProxy`] реализует
//! [`ProxyStub`] (оркестратор) и [`ProxyAdmin`] (IPC-операции подписки).
//!
//! * подписка (серверы с секретами + безопасное `view` + URL) хранится в
//!   DPAPI-хранилище `secrets\subscriptions.bin` (запись `current`);
//! * при появлении `Proxy`-маршрутов собирается конфиг sing-box
//!   ([`perehod_core::subscription::build_config`]), проверяется и запускается
//!   через [`ProxyAdapter`] в Job Object (`JobLauncher`);
//! * при отказе/падении процесса orchestrator переводит сервисы в `Failed` +
//!   Direct (fail-open).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use perehod_common::{
    DaemonPaths, EngineProcessStatus, ProxyServer, ServiceDef, SubscriptionError,
    SubscriptionInput, SubscriptionStatusView, SubscriptionView,
};
use perehod_core::orchestrator::ProxyStub;
use perehod_core::subscription::{
    build_config, import_subscription, CurlSubscriptionFetcher, SingboxOptions, FETCH_MAX_BYTES,
    TELEGRAM_CIDRS,
};
use perehod_engines::proxy::{ProxyAdapter, SystemConfigChecker};
use serde::{Deserialize, Serialize};

use crate::runtime::{resolve_singbox_engine_root, JobLauncher};
use crate::util::format_rfc3339;

/// Идентификатор записи подписки в DPAPI-хранилище.
pub const SUBSCRIPTION_RECORD_ID: &str = "current";
/// Версия формата сохранённой подписки.
const STORED_VERSION: u32 = 1;

/// Ошибка операций подписки с учётом хранилища.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAdminError {
    /// Ошибка импорта/загрузки подписки (без секретов).
    Subscription(SubscriptionError),
    /// Сервис не поддерживает запрошенную операцию (например, refresh без URL).
    Unsupported(&'static str),
}

impl std::fmt::Display for ProxyAdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Subscription(error) => write!(f, "{error}"),
            Self::Unsupported(reason) => f.write_str(reason),
        }
    }
}

impl From<SubscriptionError> for ProxyAdminError {
    fn from(error: SubscriptionError) -> Self {
        Self::Subscription(error)
    }
}

impl ProxyAdminError {
    /// Код ошибки для IPC (`ErrorCode::SubscriptionError` / `BadRequest`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Subscription(error) => error.code(),
            Self::Unsupported(_) => "unsupported_input",
        }
    }
}

/// Административные операции подписки для IPC-слоя (`proxy.*`).
pub trait ProxyAdmin: Send + Sync {
    /// Импортирует подписку/ссылки/JSON (секрет передаётся только сюда).
    fn import_subscription(
        &self,
        input: &SubscriptionInput,
        updated_at: String,
    ) -> Result<SubscriptionView, ProxyAdminError>;
    /// Повторно загружает подписку по сохранённому URL.
    fn refresh_subscription(&self, updated_at: String)
        -> Result<SubscriptionView, ProxyAdminError>;
    /// Удаляет подписку и останавливает proxy.
    fn remove_subscription(&self) -> Result<bool, ProxyAdminError>;
    /// Безопасный статус подписки для `get_state` (без секретов).
    fn subscription_status(&self) -> SubscriptionStatusView;
    /// Статус процесса sing-box для диагностики.
    fn proxy_engine_status(&self) -> EngineProcessStatus;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSubscription {
    version: u32,
    view: SubscriptionView,
    servers: Vec<ProxyServer>,
    source_url: Option<String>,
    updated_at: Option<String>,
}

struct RuntimeProxyInner {
    adapter: ProxyAdapter<JobLauncher, SystemConfigChecker>,
    store: perehod_win::secrets::SecretStore,
    services: Vec<ServiceDef>,
    subscription: Option<StoredSubscription>,
    running_services: Vec<String>,
    last_telegram_fallback: bool,
    telegram_fallback: bool,
    failed: bool,
    failure_reason: Option<String>,
    engine_version: String,
}

/// Разделяемый рантайм proxy-фолбэка.
#[derive(Clone)]
pub struct RuntimeProxy {
    inner: Arc<Mutex<RuntimeProxyInner>>,
}

fn lock_inner(mutex: &Mutex<RuntimeProxyInner>) -> MutexGuard<'_, RuntimeProxyInner> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl RuntimeProxy {
    /// Создаёт рантайм: загружает сохранённую подписку из DPAPI-хранилища
    /// (ошибки не фатальны — подписка считается не настроенной).
    pub fn new(
        paths: &DaemonPaths,
        engine_root: PathBuf,
        engine_version: String,
        services: Vec<ServiceDef>,
    ) -> Self {
        let run_config = paths.run_dir().join("sing-box.json");
        let adapter = ProxyAdapter::new(
            JobLauncher::new(),
            SystemConfigChecker,
            engine_root,
            run_config,
        );
        let store = perehod_win::secrets::SecretStore::new(paths.subscriptions_secret_file());
        let subscription = match store.get(SUBSCRIPTION_RECORD_ID) {
            Ok(Some(bytes)) => match serde_json::from_slice::<StoredSubscription>(&bytes) {
                Ok(stored) if stored.version == STORED_VERSION => Some(stored),
                Ok(_) => {
                    tracing::warn!(
                        "сохранённая подписка имеет неподдерживаемую версию — пропущена"
                    );
                    None
                }
                Err(_) => {
                    tracing::warn!("сохранённая подписка повреждена — пропущена");
                    None
                }
            },
            Ok(None) => None,
            Err(error) => {
                tracing::warn!("не удалось прочитать хранилище подписок: {error}");
                None
            }
        };
        Self {
            inner: Arc::new(Mutex::new(RuntimeProxyInner {
                adapter,
                store,
                services,
                subscription,
                running_services: Vec::new(),
                last_telegram_fallback: false,
                telegram_fallback: false,
                failed: false,
                failure_reason: None,
                engine_version,
            })),
        }
    }

    /// Создаёт рантайм с корнем движка, разрешённым из seed/engines.json.
    pub fn for_paths(paths: &DaemonPaths, services: Vec<ServiceDef>) -> Self {
        let manifest_path = paths.seed_engines_manifest();
        let manifest = std::fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|text| serde_json::from_str::<perehod_common::EngineManifest>(&text).ok());
        let entry = manifest
            .as_ref()
            .and_then(|m| m.find(crate::runtime::SING_BOX_ENGINE_ID));
        let version = entry
            .map(|e| e.version.clone())
            .unwrap_or_else(|| crate::runtime::DEFAULT_SINGBOX_VERSION.to_owned());
        let engine_root = resolve_singbox_engine_root(paths, manifest.as_ref());
        Self::new(paths, engine_root, version, services)
    }

    /// Включает/выключает маршрут CIDR Telegram через proxy (M2-фолбэк моста).
    pub fn set_telegram_fallback(&self, enabled: bool) {
        let mut inner = lock_inner(&self.inner);
        inner.telegram_fallback = enabled;
    }

    /// Установлен ли движок sing-box (для диагностики).
    pub fn engine_installed(&self) -> bool {
        let inner = lock_inner(&self.inner);
        inner.adapter.check_installed(false).is_ok()
    }

    /// Корень движка sing-box.
    pub fn engine_root(&self) -> PathBuf {
        let inner = lock_inner(&self.inner);
        inner.adapter.engine_root().to_path_buf()
    }

    fn subscription_status_locked(inner: &RuntimeProxyInner) -> SubscriptionStatusView {
        match &inner.subscription {
            Some(stored) => SubscriptionStatusView {
                configured: true,
                display_name: Some(stored.view.display_name.clone()),
                masked_source: Some(stored.view.masked_source.clone()),
                updated_at: stored.updated_at.clone(),
                servers_count: stored.view.servers_count,
            },
            None => SubscriptionStatusView {
                configured: false,
                display_name: None,
                masked_source: None,
                updated_at: None,
                servers_count: 0,
            },
        }
    }

    fn store_subscription_locked(
        inner: &mut RuntimeProxyInner,
        mut view: SubscriptionView,
        import: &perehod_core::subscription::ImportResult,
        updated_at: Option<String>,
    ) -> Result<SubscriptionView, ProxyAdminError> {
        view.updated_at = updated_at.clone();
        let stored = StoredSubscription {
            version: STORED_VERSION,
            view: view.clone(),
            servers: import.servers.clone(),
            source_url: import.source_url.clone(),
            updated_at,
        };
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| ProxyAdminError::Subscription(SubscriptionError::Storage))?;
        inner
            .store
            .put(SUBSCRIPTION_RECORD_ID, &bytes)
            .map_err(|_| ProxyAdminError::Subscription(SubscriptionError::Dpapi))?;
        // Останавливаем текущий процесс: новый конфиг будет собран при
        // следующем ensure_started (после синхронизации маршрутов).
        if inner.adapter.is_running() {
            let _ = inner.adapter.stop();
        }
        inner.running_services.clear();
        inner.failed = false;
        inner.failure_reason = None;
        inner.subscription = Some(stored);
        Ok(view)
    }
}

impl ProxyStub for RuntimeProxy {
    fn available(&self) -> bool {
        let inner = lock_inner(&self.inner);
        inner.subscription.is_some() && !inner.failed
    }

    fn group(&self) -> Option<String> {
        let inner = lock_inner(&self.inner);
        inner
            .subscription
            .as_ref()
            .map(|stored| stored.view.display_name.clone())
    }

    fn is_running(&self) -> bool {
        let inner = lock_inner(&self.inner);
        inner.adapter.is_running()
    }

    fn ensure_started(&mut self, services: &[String]) -> Result<(), String> {
        let mut inner = lock_inner(&self.inner);
        if inner.subscription.is_none() {
            return Err("подписка не настроена".to_owned());
        }
        let mut wanted: Vec<String> = services.to_vec();
        wanted.sort();
        wanted.dedup();
        if inner.adapter.is_running()
            && inner.running_services == wanted
            && inner.last_telegram_fallback == inner.telegram_fallback
        {
            inner.failed = false;
            inner.failure_reason = None;
            return Ok(());
        }
        if inner.adapter.is_running() {
            if let Err(error) = inner.adapter.stop() {
                tracing::warn!("proxy: не удалось остановить старый sing-box: {error}");
            }
        }
        inner.failed = false;
        inner.failure_reason = None;
        let options = {
            let Some(stored) = &inner.subscription else {
                return Err("подписка не настроена".to_owned());
            };
            let mut direct_domains = BTreeSet::new();
            let mut proxy_domains = BTreeSet::new();
            for service in &inner.services {
                if wanted.iter().any(|id| id == &service.id) {
                    proxy_domains.extend(service.domains.iter().cloned());
                } else {
                    direct_domains.extend(service.domains.iter().cloned());
                }
            }
            let telegram_cidrs: Vec<String> = if inner.telegram_fallback {
                TELEGRAM_CIDRS
                    .iter()
                    .map(|cidr| (*cidr).to_owned())
                    .collect()
            } else {
                Vec::new()
            };
            let options = SingboxOptions {
                direct_domains: direct_domains.into_iter().collect(),
                proxy_domains: proxy_domains.into_iter().collect(),
                telegram_cidrs,
                ..SingboxOptions::default()
            };
            match build_config(&stored.servers, &options) {
                Ok(config) => config,
                Err(error) => {
                    let message = error.to_string();
                    inner.failed = true;
                    inner.failure_reason = Some(message.clone());
                    return Err(message);
                }
            }
        };
        match inner.adapter.start(&options) {
            Ok(running) => {
                tracing::info!(
                    "proxy: sing-box запущен (pid {:?}, сервисы: {}, TUN: {})",
                    running.pid,
                    wanted.join(", "),
                    running.tun_enabled
                );
                inner.running_services = wanted;
                inner.last_telegram_fallback = inner.telegram_fallback;
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                inner.failed = true;
                inner.failure_reason = Some(message.clone());
                inner.running_services.clear();
                tracing::error!("proxy: не удалось запустить sing-box ({})", error.code());
                Err(message)
            }
        }
    }

    fn stop(&mut self) -> Result<(), String> {
        let mut inner = lock_inner(&self.inner);
        inner.running_services.clear();
        inner.last_telegram_fallback = inner.telegram_fallback;
        if !inner.adapter.is_running() {
            return Ok(());
        }
        match inner.adapter.stop() {
            Ok(()) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn report_failure(&mut self, reason: &str) {
        let mut inner = lock_inner(&self.inner);
        inner.failed = true;
        inner.failure_reason = Some(reason.to_owned());
        inner.running_services.clear();
        if inner.adapter.is_running() {
            let _ = inner.adapter.stop();
        }
    }

    fn reload(&mut self) {
        let mut inner = lock_inner(&self.inner);
        match inner.store.get(SUBSCRIPTION_RECORD_ID) {
            Ok(Some(bytes)) => match serde_json::from_slice::<StoredSubscription>(&bytes) {
                Ok(stored) if stored.version == STORED_VERSION => {
                    inner.subscription = Some(stored);
                }
                _ => {
                    inner.subscription = None;
                }
            },
            Ok(None) => inner.subscription = None,
            Err(error) => {
                tracing::warn!("proxy: не удалось перечитать подписку: {error}");
            }
        }
        inner.failed = false;
        inner.failure_reason = None;
    }
}

impl ProxyAdmin for RuntimeProxy {
    fn import_subscription(
        &self,
        input: &SubscriptionInput,
        updated_at: String,
    ) -> Result<SubscriptionView, ProxyAdminError> {
        // Сеть — без удержания блокировки рантайма.
        let mut fetcher = CurlSubscriptionFetcher::new();
        let import = import_subscription(input, &mut fetcher, Some(&updated_at))?;
        let mut inner = lock_inner(&self.inner);
        let view = import.view.clone();
        RuntimeProxy::store_subscription_locked(&mut inner, view, &import, Some(updated_at))
    }

    fn refresh_subscription(
        &self,
        updated_at: String,
    ) -> Result<SubscriptionView, ProxyAdminError> {
        let source_url = {
            let inner = lock_inner(&self.inner);
            match &inner.subscription {
                Some(stored) => stored
                    .source_url
                    .clone()
                    .ok_or(ProxyAdminError::Unsupported(
                        "подписка импортирована не по URL — обновление недоступно",
                    ))?,
                None => return Err(ProxyAdminError::Unsupported("подписка не настроена")),
            }
        };
        let mut fetcher = CurlSubscriptionFetcher::new();
        let input = SubscriptionInput::SubscriptionUrl(source_url);
        let import = import_subscription(&input, &mut fetcher, Some(&updated_at))?;
        let mut inner = lock_inner(&self.inner);
        let view = import.view.clone();
        RuntimeProxy::store_subscription_locked(&mut inner, view, &import, Some(updated_at))
    }

    fn remove_subscription(&self) -> Result<bool, ProxyAdminError> {
        let mut inner = lock_inner(&self.inner);
        if inner.adapter.is_running() {
            let _ = inner.adapter.stop();
        }
        inner.running_services.clear();
        inner.subscription = None;
        inner.failed = false;
        inner.failure_reason = None;
        let removed = inner
            .store
            .remove(SUBSCRIPTION_RECORD_ID)
            .map_err(|_| ProxyAdminError::Subscription(SubscriptionError::Storage))?;
        Ok(removed)
    }

    fn subscription_status(&self) -> SubscriptionStatusView {
        let inner = lock_inner(&self.inner);
        RuntimeProxy::subscription_status_locked(&inner)
    }

    fn proxy_engine_status(&self) -> EngineProcessStatus {
        let inner = lock_inner(&self.inner);
        let installed = inner.adapter.check_installed(false).is_ok();
        let running = inner.adapter.is_running();
        let detail = if !installed {
            Some("движок sing-box не установлен".to_owned())
        } else if let Some(reason) = &inner.failure_reason {
            Some(reason.clone())
        } else if running {
            Some(format!(
                "сервисы: {}",
                if inner.running_services.is_empty() {
                    "—".to_owned()
                } else {
                    inner.running_services.join(", ")
                }
            ))
        } else {
            None
        };
        EngineProcessStatus {
            running,
            pid: inner.adapter.pid(),
            version: Some(inner.engine_version.clone()),
            detail,
        }
    }
}

/// Текущее время в RFC3339 UTC для `updated_at` подписки.
pub fn now_rfc3339() -> String {
    format_rfc3339(SystemTime::now())
}

/// Максимальный размер ответа подписки (реэкспорт для тестов/документации).
pub const MAX_SUBSCRIPTION_BODY: usize = FETCH_MAX_BYTES;

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::seed_services;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-proxy-runtime-{tag}-{}-{n}",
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
    fn no_subscription_means_unavailable_and_no_start() {
        let dir = TempDir::new("empty");
        let paths = dir.paths();
        let mut proxy = RuntimeProxy::new(
            &paths,
            paths.engine_dir("sing-box", "1.14.11"),
            "1.14.11".to_owned(),
            seed_services(),
        );
        assert!(!proxy.available());
        assert!(proxy.group().is_none());
        assert!(!proxy.is_running());
        let error = proxy.ensure_started(&["youtube".to_owned()]).unwrap_err();
        assert!(error.contains("подписка"));
        let status = proxy.subscription_status();
        assert!(!status.configured);
        assert_eq!(status.servers_count, 0);
        let engine = proxy.proxy_engine_status();
        assert!(!engine.running);
        assert_eq!(engine.version.as_deref(), Some("1.14.11"));
        // remove без подписки — false, без ошибки
        assert_eq!(proxy.remove_subscription(), Ok(false));
        // refresh без подписки — операция не поддерживается
        assert!(matches!(
            proxy.refresh_subscription("2026-12-28T00:00:00Z".to_owned()),
            Err(ProxyAdminError::Unsupported(_))
        ));
    }

    #[test]
    fn import_links_persists_view_and_servers_without_leaking_secrets() {
        let dir = TempDir::new("import");
        let paths = dir.paths();
        let proxy = RuntimeProxy::new(
            &paths,
            paths.engine_dir("sing-box", "1.14.11"),
            "1.14.11".to_owned(),
            seed_services(),
        );
        let input = SubscriptionInput::Links(vec![
            "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@node.example:443?security=tls#NodeA"
                .to_owned(),
        ]);
        let view = proxy
            .import_subscription(&input, "2026-12-28T10:00:00Z".to_owned())
            .unwrap();
        assert_eq!(view.servers_count, 1);
        assert_eq!(view.servers[0].name, "NodeA");
        assert!(proxy.available());
        assert_eq!(proxy.group().as_deref(), Some("Подписка"));
        let status = proxy.subscription_status();
        assert!(status.configured);
        assert_eq!(status.servers_count, 1);
        assert_eq!(status.updated_at.as_deref(), Some("2026-12-28T10:00:00Z"));
        assert!(!status.masked_source.unwrap().contains("aaaaaaaa"));

        // Секреты лежат только в DPAPI-файле (на диске нет открытого uuid).
        let raw = std::fs::read(paths.subscriptions_secret_file()).unwrap();
        assert!(!raw.windows(8).any(|window| window == b"aaaaaaaa"));
        // Повторное открытие (новый экземпляр) видит подписку.
        let reopened = RuntimeProxy::new(
            &paths,
            paths.engine_dir("sing-box", "1.14.11"),
            "1.14.11".to_owned(),
            seed_services(),
        );
        assert!(reopened.available());
        assert_eq!(reopened.subscription_status().servers_count, 1);

        // refresh для Links недоступен
        assert!(matches!(
            proxy.refresh_subscription("2026-12-28T11:00:00Z".to_owned()),
            Err(ProxyAdminError::Unsupported(_))
        ));

        // remove
        assert_eq!(proxy.remove_subscription(), Ok(true));
        assert!(!proxy.available());
        let reopened = RuntimeProxy::new(
            &paths,
            paths.engine_dir("sing-box", "1.14.11"),
            "1.14.11".to_owned(),
            seed_services(),
        );
        assert!(!reopened.available());
    }

    #[test]
    fn ensure_started_without_engine_reports_failure_and_marks_failed() {
        let dir = TempDir::new("noengine");
        let paths = dir.paths();
        let proxy = RuntimeProxy::new(
            &paths,
            paths.engine_dir("sing-box", "1.14.11"),
            "1.14.11".to_owned(),
            seed_services(),
        );
        proxy
            .import_subscription(
                &SubscriptionInput::Links(vec![
                    "vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@node.example:443?security=tls#B"
                        .to_owned(),
                ]),
                "2026-12-28T10:00:00Z".to_owned(),
            )
            .unwrap();
        let mut stub = proxy.clone();
        let error = stub.ensure_started(&["youtube".to_owned()]).unwrap_err();
        assert!(error.contains("sing-box"), "{error}");
        assert!(!stub.available());
        assert!(!stub.is_running());
        let engine = stub.proxy_engine_status();
        assert!(!engine.running);
        assert!(engine.detail.is_some());
        // reload сбрасывает флаг отказа (подписка на месте).
        stub.reload();
        assert!(stub.available());
    }
}
