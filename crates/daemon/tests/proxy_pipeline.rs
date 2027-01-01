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
use perehod_common::{TelegramCfHostCheck, TelegramCfVerdict, TelegramClientState};
use perehod_core::probes::{ProbeEngine, SystemTransport};
use perehod_daemon::app::{DaemonInit, DaemonShared};
use perehod_daemon::proxy_runtime::{ProxyAdmin, RuntimeProxy};
use perehod_daemon::runtime::CoreDpiEngine;
use perehod_daemon::telegram_health::TelegramCfProber;
use perehod_daemon::telegram_runtime::{TelegramAdmin, TelegramRuntime};
use std::sync::Mutex;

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

struct RecordingProber {
    seen_hosts: Mutex<Vec<Vec<String>>>,
}

impl TelegramCfProber for RecordingProber {
    fn probe(&self, hosts: &[String]) -> Vec<TelegramCfHostCheck> {
        self.seen_hosts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(hosts.to_vec());
        hosts
            .iter()
            .enumerate()
            .map(|(index, host)| TelegramCfHostCheck {
                host: host.clone(),
                ok: index == 0,
                latency_ms: Some(if index == 0 { 77 } else { 3000 }),
                error: (index != 0).then(|| "таймаут".to_owned()),
            })
            .collect()
    }
}

#[test]
fn telegram_smart_health_and_cf_domain_ipc() {
    let dir = TempDir::new("telegram-smart");
    let paths = dir.paths();
    let services = seed_services();
    let proxy = RuntimeProxy::for_paths(&paths, services.clone());
    let proxy_admin: Arc<dyn ProxyAdmin> = Arc::new(proxy.clone());
    let telegram_runtime = TelegramRuntime::new(&paths, None, 1443);
    let telegram_admin: Arc<dyn TelegramAdmin> = Arc::new(telegram_runtime);
    let engine = CoreDpiEngine::new(paths.engine_dir("zapret", "2.0.0"), "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());

    // Существующий config.json tg-ws-proxy с секретом и лишним полем.
    let portable = paths
        .local_app_data()
        .join(perehod_common::paths::TG_WS_PROXY_DIR_NAME)
        .join(perehod_common::paths::TG_WS_PROXY_DATA_DIR_NAME);
    std::fs::create_dir_all(&portable).unwrap();
    let config_path = portable.join("config.json");
    let secret_hex = "00112233445566778899aabbccddeeff";
    std::fs::write(
        &config_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "host": "127.0.0.1",
            "port": 1443,
            "secret": secret_hex,
            "cfproxy": true,
            "cfproxy_user_domain_enabled": false,
            "cfproxy_user_domain": [],
            "keep_me": "yes"
        }))
        .unwrap(),
    )
    .unwrap();

    let prober = Arc::new(RecordingProber {
        seen_hosts: Mutex::new(Vec::new()),
    });
    let mut init = DaemonInit::new(paths.clone(), "perehod-telegram-smart", false);
    init.proxy_admin = Some(proxy_admin);
    init.telegram_admin = Some(telegram_admin);
    init.proxy_runtime = Some(proxy.clone());
    init.telegram_cf_prober = Some(prober.clone());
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

    // Статус без проверки health: мост остановлен, can_open_link=false.
    let smart = shared.op_telegram_smart_status().unwrap().status;
    assert!(matches!(
        smart.bridge_state,
        perehod_common::TelegramBridgeState::Stopped
    ));
    assert_eq!(smart.client_state, TelegramClientState::Unknown);
    assert!(!smart.can_open_link);
    assert!(
        smart.summary.contains("Мост остановлен"),
        "{}",
        smart.summary
    );
    assert!(smart.cf_health.is_unchecked());

    // Проверка доменов (mock, без сети): 1 из 3 доступен → degraded.
    let health_status = shared.op_telegram_health_check().unwrap().status;
    assert_eq!(health_status.cf_health.verdict, TelegramCfVerdict::Degraded);
    assert_eq!(
        (
            health_status.cf_health.ok_count,
            health_status.cf_health.total
        ),
        (1, 3)
    );
    assert_eq!(health_status.cf_health.hosts.len(), 3);
    assert_eq!(health_status.cf_health.hosts[0].host, "kws2.pclead.co.uk");
    let seen = prober.seen_hosts.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 3);
    drop(seen);
    let health_path = paths.telegram_health_file();
    let health_text = std::fs::read_to_string(&health_path).unwrap();
    assert!(health_text.contains("kws2.pclead.co.uk"));
    assert!(health_text.contains("\"verdict\": \"degraded\""));
    assert!(!health_text.contains(secret_hex));
    assert!(!health_text.contains("tg://"));
    assert!(health_text.len() <= perehod_daemon::telegram_health::MAX_TELEGRAM_HEALTH_BYTES);

    // Валидация домена: ошибки BadRequest с русским текстом.
    for bad in [
        "https://example.com",
        "example.com/path",
        "local host",
        "localhost",
    ] {
        let error = shared.op_telegram_set_cf_domain(Some(bad)).unwrap_err();
        assert_eq!(
            serde_json::to_value(error.code).unwrap().as_str(),
            Some("bad_request"),
            "ожидался BadRequest для «{bad}»"
        );
    }
    let after = shared
        .op_telegram_set_cf_domain(Some("Example.COM"))
        .unwrap()
        .status;
    assert!(after.cf_domain_enabled);
    assert_eq!(after.cf_user_domain.as_deref(), Some("example.com"));
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(value["secret"], secret_hex);
    assert_eq!(value["keep_me"], "yes");
    assert_eq!(value["cfproxy_user_domain_enabled"], true);
    assert_eq!(
        value["cfproxy_user_domain"],
        serde_json::json!(["example.com"])
    );
    assert!(portable.join("config.json.bak").is_file());
    let backup = std::fs::read_to_string(portable.join("config.json.bak")).unwrap();
    assert!(backup.contains(secret_hex));

    // Повторная проверка доменов использует уже пользовательский домен.
    let user_health = shared.op_telegram_health_check().unwrap().status;
    assert_eq!(user_health.cf_health.hosts[0].host, "kws2.example.com");
    {
        let seen = prober.seen_hosts.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1][0], "kws2.example.com");
    }

    // Пустая строка/None сбрасывают домен на значение по умолчанию.
    let reset_empty = shared
        .op_telegram_set_cf_domain(Some("   "))
        .unwrap()
        .status;
    assert!(!reset_empty.cf_domain_enabled);
    assert!(reset_empty.cf_user_domain.is_none());
    shared
        .op_telegram_set_cf_domain(Some("example.com"))
        .unwrap();
    let reset = shared.op_telegram_set_cf_domain(None).unwrap().status;
    assert!(!reset.cf_domain_enabled);
    assert!(reset.cf_user_domain.is_none());
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(value["secret"], secret_hex);
    assert_eq!(value["cfproxy_user_domain_enabled"], false);
    assert_eq!(value["cfproxy_user_domain"], serde_json::json!([]));

    // Инциденты в get_diagnostics: пустой список допустим, поле аддитивно.
    let diag = shared.op_get_diagnostics();
    assert!(diag.incidents_recent.is_empty());
    let record = perehod_common::IncidentRecord {
        at: "2026-12-31T10:00:00Z".to_owned(),
        action: perehod_common::IncidentAction::CanaryFailure,
        outcome: perehod_common::IncidentOutcome::SwitchedStandby,
        active_strategy: Some("general".to_owned()),
        ..perehod_common::IncidentRecord::default()
    };
    perehod_daemon::incidents::write_incident(
        &paths.incidents_dir(),
        &record,
        std::time::SystemTime::now(),
    )
    .unwrap();
    let diag = shared.op_get_diagnostics();
    assert_eq!(diag.incidents_recent.len(), 1);
    assert_eq!(
        diag.incidents_recent[0].action,
        perehod_common::IncidentAction::CanaryFailure
    );
    assert!(diag.incidents_recent[0].id.starts_with("incident-"));
    // В сводке нет хвоста лога/секретов.
    let diag_json = serde_json::to_string(&diag).unwrap();
    assert!(!diag_json.contains(secret_hex));
    assert!(!diag_json.contains("log_tail"));
    shared.shutdown();
}
