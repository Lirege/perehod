//! Интеграционные тесты M2-проводки daemon: импорт/удаление подписки через
//! `DaemonShared` (RuntimeProxy + DPAPI), метаданные в config/state,
//! деградация сервиса с маршрутом VPN в Failed + Direct при отсутствии
//! движка sing-box (без сети и без запуска процессов).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use perehod_common::{
    seed_services, Config, CoreState, DaemonPaths, Mode, ServiceRoute, ServiceRuntime, State,
    SubscriptionInput,
};
use perehod_core::probes::{ProbeEngine, SystemTransport};
use perehod_daemon::app::{DaemonInit, DaemonShared};
use perehod_daemon::proxy_runtime::{ProxyAdmin, RuntimeProxy};
use perehod_daemon::runtime::CoreDpiEngine;
use perehod_daemon::telegram_runtime::{TelegramAdmin, TelegramRuntime};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-proxy-pipe-{tag}-{}-{n}",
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
fn import_subscription_updates_meta_and_vpn_route_fails_open_without_engine() {
    let dir = TempDir::new("meta");
    let paths = dir.paths();
    let services = seed_services();
    let proxy = RuntimeProxy::for_paths(&paths, services.clone());
    let admin: Arc<dyn ProxyAdmin> = Arc::new(proxy.clone());
    let engine_root = paths.engine_dir("zapret", "2.0.0");
    let engine = CoreDpiEngine::new(&engine_root, "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());
    let mut init = DaemonInit::new(paths.clone(), "perehod-proxy-test", false);
    init.proxy_admin = Some(admin);
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Auto,
            ..Config::default()
        },
        State::default(),
        services,
        Vec::new(),
        engine,
        probes,
        proxy.clone(),
        Box::new(perehod_daemon::app::SystemNetGuard::new()),
    );
    shared.initialize_startup(None);
    let before = shared.op_get_state();
    assert!(!before.subscription.configured);
    assert_ne!(before.core_state, CoreState::SafeMode);

    // Импорт ссылок (без сети) — подписка сохраняется в DPAPI.
    let input = SubscriptionInput::Links(vec![
        "vless://cccccccc-cccc-cccc-cccc-cccccccccccc@node.example:443?security=tls#NodeC"
            .to_owned(),
    ]);
    let result = shared.op_import_subscription(&input).unwrap();
    assert_eq!(result.view.servers_count, 1);
    assert_eq!(result.view.servers[0].name, "NodeC");
    let state = shared.op_get_state();
    assert!(state.subscription.configured);
    assert_eq!(state.subscription.servers_count, 1);
    assert!(state.subscription.masked_source.is_some());
    // В state.json/config.json на диске нет секретов подписки.
    let state_text = std::fs::read_to_string(paths.state_file()).unwrap_or_default();
    let config_text = std::fs::read_to_string(paths.config_file()).unwrap_or_default();
    let secret = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    assert!(!state_text.contains(secret), "секрет в state.json");
    assert!(!config_text.contains(secret), "секрет в config.json");

    // Маршрут VPN у youtube: при отсутствии sing-box сервис → Failed + Direct.
    let _updated = shared
        .op_set_service("youtube", None, Some(ServiceRoute::Vpn))
        .unwrap();
    let state = shared.op_get_state();
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube в состоянии");
    assert!(
        matches!(youtube.runtime, ServiceRuntime::Failed { .. }),
        "ожидался Failed + Direct, получено {:?}",
        youtube.runtime
    );
    assert!(!state.health.healthy || state.health.last_failure.is_some());

    // Снятие маршрута VPN и удаление подписки.
    let _updated = shared
        .op_set_service("youtube", None, Some(ServiceRoute::Auto))
        .unwrap();
    let state = shared.op_get_state();
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .unwrap();
    assert!(!matches!(youtube.runtime, ServiceRuntime::Proxy { .. }));
    let ok = shared.op_remove_subscription().unwrap();
    assert!(ok.ok);
    let state = shared.op_get_state();
    assert!(!state.subscription.configured);
    assert_eq!(state.subscription.servers_count, 0);

    // Диагностика: proxy-статус присутствует (движок не установлен).
    let diag = shared.op_get_diagnostics();
    let proxy_status = diag.engine_status.proxy.expect("proxy status");
    assert!(!proxy_status.running);
    assert_eq!(proxy_status.version.as_deref(), Some("1.14.11"));

    shared.shutdown();
}

#[test]
fn import_errors_map_to_subscription_codes() {
    let dir = TempDir::new("errors");
    let paths = dir.paths();
    let services = seed_services();
    let proxy = RuntimeProxy::for_paths(&paths, services.clone());
    let admin: Arc<dyn ProxyAdmin> = Arc::new(proxy.clone());
    let engine = CoreDpiEngine::new(paths.engine_dir("zapret", "2.0.0"), "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());
    let mut init = DaemonInit::new(paths, "perehod-proxy-test-errors", false);
    init.proxy_admin = Some(admin);
    let shared = DaemonShared::new(
        init,
        Config::default(),
        State::default(),
        services,
        Vec::new(),
        engine,
        probes,
        proxy,
        Box::new(perehod_daemon::app::SystemNetGuard::new()),
    );
    shared.initialize_startup(None);
    // incy://connect — неподдерживаемый deep link.
    let error = shared
        .op_import_subscription(&SubscriptionInput::IncyKey("incy://connect".into()))
        .unwrap_err();
    assert_eq!(
        serde_json::to_value(error.code).unwrap().as_str(),
        Some("subscription_error")
    );
    assert_eq!(error.detail_code.as_deref(), Some("unsupported_deep_link"));
    // Битый crypt1.
    let error = shared
        .op_import_subscription(&SubscriptionInput::IncyKey("incy://crypt1/AAAA".into()))
        .unwrap_err();
    assert_eq!(error.detail_code.as_deref(), Some("crypt1_malformed"));
    // Пустой список ссылок.
    let error = shared
        .op_import_subscription(&SubscriptionInput::Links(Vec::new()))
        .unwrap_err();
    assert_eq!(error.detail_code.as_deref(), Some("empty_input"));
    // Подписка не изменилась.
    assert!(!shared.op_get_state().subscription.configured);
    shared.shutdown();
}

#[test]
fn telegram_connect_without_engine_fails_open_and_persists_intent() {
    let dir = TempDir::new("telegram");
    let paths = dir.paths();
    let services = seed_services();
    let proxy = RuntimeProxy::for_paths(&paths, services.clone());
    let proxy_admin: Arc<dyn ProxyAdmin> = Arc::new(proxy.clone());
    let telegram_runtime = TelegramRuntime::new(&paths, None, 1443);
    let telegram_admin: Arc<dyn TelegramAdmin> = Arc::new(telegram_runtime);
    let engine = CoreDpiEngine::new(paths.engine_dir("zapret", "2.0.0"), "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());
    let mut init = DaemonInit::new(paths.clone(), "perehod-telegram-test", false);
    init.proxy_admin = Some(proxy_admin);
    init.telegram_admin = Some(telegram_admin);
    init.proxy_runtime = Some(proxy.clone());
    let shared = DaemonShared::new(
        init,
        Config::default(),
        State::default(),
        services,
        Vec::new(),
        engine,
        probes,
        proxy,
        Box::new(perehod_daemon::app::SystemNetGuard::new()),
    );
    shared.initialize_startup(None);
    let state = shared.op_get_state();
    assert_eq!(state.telegram.port, 1443);
    assert!(!state.telegram.secret_configured);

    // Движок tg-ws-proxy не установлен → connect возвращает ошибку EngineError.
    let error = shared.op_telegram_connect().unwrap_err();
    assert_eq!(
        serde_json::to_value(error.code).unwrap().as_str(),
        Some("engine_error")
    );
    assert_eq!(error.detail_code.as_deref(), Some("engine_not_installed"));
    // Намерение включить мост сохранено, состояние Failed; секрет не создан,
    // потому что движок не установлен (предпроверка до создания секрета).
    let state = shared.op_get_state();
    assert!(!state.telegram.secret_configured);
    match &state.telegram.state {
        perehod_common::TelegramBridgeState::Failed { reason } => {
            assert!(reason.contains("не установлен"), "reason: {reason}");
        }
        other => panic!("ожидалось Failed, получено {other:?}"),
    }
    assert!(!paths.telegram_secret_file().exists());
    let config_text = std::fs::read_to_string(paths.config_file()).unwrap_or_default();
    let config: serde_json::Value = serde_json::from_str(&config_text).unwrap();
    assert_eq!(config["telegram"]["enabled"], true);
    // Ссылка недоступна, пока мост не запущен.
    let error = shared.op_telegram_get_link().unwrap_err();
    assert_eq!(
        serde_json::to_value(error.code).unwrap().as_str(),
        Some("not_available")
    );
    // Статус/диагностика.
    assert!(shared.op_telegram_status().is_ok());
    let diag = shared.op_get_diagnostics();
    let tg = diag.engine_status.telegram.expect("telegram engine status");
    assert!(!tg.running);
    assert_eq!(tg.version.as_deref(), Some("1.12.0"));

    // disconnect → Stopped, enabled=false.
    let after = shared.op_telegram_disconnect().unwrap();
    assert_eq!(after.state, perehod_common::TelegramBridgeState::Stopped);
    let config_text = std::fs::read_to_string(paths.config_file()).unwrap_or_default();
    let config: serde_json::Value = serde_json::from_str(&config_text).unwrap();
    assert_eq!(config["telegram"]["enabled"], false);
    // Секрет не создавался (движок не установлен) и не попал в state.json.
    assert!(!paths.telegram_secret_file().exists());
    let state_text = std::fs::read_to_string(paths.state_file()).unwrap_or_default();
    assert!(!state_text.contains("tg://proxy"));
    shared.shutdown();
}
