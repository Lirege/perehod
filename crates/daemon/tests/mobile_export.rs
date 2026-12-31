//! Интеграционные тесты Phase 0 (T8.0.2): IPC `mobile.export_profile` через
//! реальный named pipe, доверенный/недоверенный клиент, отсутствие подписки,
//! сборка конфига из DPAPI-подписки + seed-сервисов + «Моих сайтов».

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use perehod_common::ipc::methods;
use perehod_common::{
    seed_services, Config, CustomSiteKind, DaemonPaths, Envelope, EnvelopeKind, MobileExportResult,
    Mode, ServiceRoute, State, SubscriptionInput,
};
use perehod_core::probes::{ProbeEngine, SystemTransport};
use perehod_core::subscription::parse_share_link;
use perehod_daemon::app::{DaemonInit, DaemonShared};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::proxy_runtime::{ProxyAdmin, RuntimeProxy};
use perehod_daemon::runtime::CoreDpiEngine;
use perehod_mobile_core::{build_mobile_config, MobileOptions};
use perehod_win::pipe::{ClientIdentity as PipeClientIdentity, PipeClient, PipeServer};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(5);
const VLESS_LINK: &str = "vless://eeeeeeee-1111-2222-3333-444444444444@node.example:443?security=tls&sni=node.example#Node";
const VLESS_UUID: &str = "eeeeeeee-1111-2222-3333-444444444444";

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-mobile-export-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-mobile-export-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp dir");
        fs::create_dir_all(path.join("lad")).expect("temp dir");
        Self { path }
    }

    fn paths(&self) -> DaemonPaths {
        DaemonPaths::from_bases(&self.path.join("pd"), &self.path.join("lad"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TestClient {
    client: PipeClient,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        Self {
            client: PipeClient::connect_with_timeout(pipe, WAIT).expect("подключение к pipe"),
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).expect("json"))
            .expect("отправка");
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero(), "нет ответа на {method}");
            let line = self
                .client
                .recv_line(remaining)
                .expect("recv")
                .expect("ответ");
            let incoming: Envelope = serde_json::from_str(&line).expect("конверт");
            if incoming.kind == EnvelopeKind::Resp && incoming.id == id {
                return incoming;
            }
        }
    }
}

fn ok_result(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(true)),
        "ожидался ok: {envelope:?}"
    );
    envelope
        .params
        .get("result")
        .cloned()
        .unwrap_or(Value::Null)
}

fn error_body(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(false)),
        "ожидалась ошибка: {envelope:?}"
    );
    envelope.params.get("error").cloned().unwrap_or(Value::Null)
}

struct ExportEnv {
    shared: Arc<DaemonShared<CoreDpiEngine, ProbeEngine<SystemTransport>, RuntimeProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    identity: Arc<Mutex<Option<PipeClientIdentity>>>,
    _dir: TempDir,
}

fn start_env(tag: &str) -> ExportEnv {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let services = seed_services();
    let proxy = RuntimeProxy::for_paths(&paths, services.clone());
    let admin: Arc<dyn ProxyAdmin> = Arc::new(proxy.clone());
    let engine = CoreDpiEngine::new(paths.engine_dir("zapret", "2.0.0"), "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());
    let pipe = unique_pipe(tag);
    let identity = Arc::new(Mutex::new(Some(PipeClientIdentity {
        pid: std::process::id(),
        session_id: perehod_win::session::current_session_id().unwrap_or(1),
        image_path: std::env::current_exe()
            .ok()
            .map(|path| path.to_string_lossy().into_owned()),
    })));
    let identity_for_provider = Arc::clone(&identity);
    let mut init = DaemonInit::new(paths, pipe.clone(), false);
    init.proxy_admin = Some(admin);
    init.client_identity_provider = Some(Arc::new(move |_client, _handle| {
        identity_for_provider
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }));
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Off,
            ..Config::default()
        },
        State::default(),
        services,
        Vec::new(),
        engine,
        probes,
        proxy,
        Box::new(perehod_daemon::app::SystemNetGuard::new()),
    );
    shared.initialize_startup(None);
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    ExportEnv {
        shared,
        server: Some(server),
        pipe,
        identity,
        _dir: dir,
    }
}

impl Drop for ExportEnv {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        self.shared.shutdown();
    }
}

fn expected_default_options(services: &[perehod_common::ServiceDef]) -> MobileOptions {
    MobileOptions {
        direct_domains: services
            .iter()
            .filter(|service| service.policy.protected)
            .flat_map(|service| service.domains.iter().cloned())
            .collect(),
        proxy_domains: services
            .iter()
            .filter(|service| !service.policy.protected && service.enabled_default)
            .flat_map(|service| service.domains.iter().cloned())
            .collect(),
        custom_proxy_domains: Vec::new(),
        ..MobileOptions::default()
    }
}

#[test]
fn mobile_export_profile_ipc_trusted_untrusted_and_no_subscription() {
    let env = start_env("ipc");
    let mut client = TestClient::connect(&env.pipe);

    // 1. Подписки нет → BadRequest с понятным русским текстом.
    let missing = client.request("m0", methods::MOBILE_EXPORT_PROFILE, json!({}));
    let error = error_body(&missing);
    assert_eq!(error["code"], "bad_request", "{error}");
    let message = error["message"].as_str().unwrap_or_default();
    assert!(message.contains("подписка не настроена"), "{message}");
    assert!(message.contains("Настройках"), "{message}");

    // 2. Недоверенный клиент (нет идентичности) → Forbidden, даже с подпиской.
    *env.identity.lock().unwrap() = None;
    let forbidden = client.request("m1", methods::MOBILE_EXPORT_PROFILE, json!({}));
    let error = error_body(&forbidden);
    assert_eq!(error["code"], "forbidden", "{error}");
    assert!(error["message"]
        .as_str()
        .unwrap_or_default()
        .contains("сессии"));
    // Чужой exe → тоже Forbidden.
    *env.identity.lock().unwrap() = Some(PipeClientIdentity {
        pid: 4242,
        session_id: perehod_win::session::current_session_id().unwrap_or(1),
        image_path: Some(r"C:\Temp\evil.exe".to_owned()),
    });
    let forbidden = client.request("m1b", methods::MOBILE_EXPORT_PROFILE, json!({}));
    assert_eq!(error_body(&forbidden)["code"], "forbidden");
    *env.identity.lock().unwrap() = Some(PipeClientIdentity {
        pid: std::process::id(),
        session_id: perehod_win::session::current_session_id().unwrap_or(1),
        image_path: std::env::current_exe()
            .ok()
            .map(|path| path.to_string_lossy().into_owned()),
    });

    // Импорт подписки (фикстура, без сети) через IPC/операцию демона.
    let imported = env
        .shared
        .op_import_subscription(&SubscriptionInput::Links(vec![VLESS_LINK.to_owned()]))
        .expect("импорт ссылок");
    assert_eq!(imported.view.servers_count, 1);

    // 3. Доверенный dev-клиент получает мобильный профиль.
    let exported = client.request("m2", methods::MOBILE_EXPORT_PROFILE, json!({}));
    let result_value = ok_result(&exported);
    let result: MobileExportResult = serde_json::from_value(result_value.clone()).unwrap();
    assert_eq!(result.filename, "perehod-mobile.json");
    assert_eq!(result.servers_count, 1);
    let services = seed_services();
    let defaults = expected_default_options(&services);
    let expected_config =
        build_mobile_config(&[parse_share_link(VLESS_LINK).unwrap()], &defaults).unwrap();
    let normalized_defaults = perehod_mobile_core::normalized_options(&defaults).unwrap();
    assert_eq!(
        result.proxy_domains_count as usize,
        normalized_defaults.proxy_domains.len()
    );
    assert_eq!(result.proxy_domains_count, 9);
    let config: Value = serde_json::from_str(&result.config_json).expect("config JSON");
    assert_eq!(
        config, expected_config,
        "конфиг daemon должен совпасть с mobile-core"
    );

    // Инварианты мобильного шаблона.
    assert_eq!(config["route"]["final"], "direct");
    assert!(config["route"].get("auto_detect_interface").is_none());
    assert_eq!(config["inbounds"][0]["type"], "tun");
    let tun = config["inbounds"][0].as_object().unwrap();
    for forbidden in ["interface_name", "strict_route", "stack"] {
        assert!(!tun.contains_key(forbidden), "tun.{forbidden}");
    }
    assert_eq!(config["dns"]["final"], "local");
    assert_eq!(config["dns"]["servers"][1]["detour"], "proxy");
    assert_eq!(config["outbounds"][0]["tag"], "srv-001");
    assert_eq!(config["outbounds"][0]["uuid"], VLESS_UUID);
    assert_eq!(config["outbounds"][1]["type"], "selector");
    assert_eq!(config["outbounds"][1]["default"], "srv-001");
    let rules = config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["action"], "sniff");
    assert_eq!(rules[1]["action"], "hijack-dns");
    assert_eq!(rules[2]["is_private"], Value::Null);
    assert_eq!(rules[2]["ip_is_private"], true);
    assert_eq!(rules[3]["outbound"], "direct");
    let direct_domains = rules[3]["domain_suffix"].as_array().unwrap();
    for expected in [
        "github.com",
        "opencode.ai",
        "yandex.ru",
        "ya.ru",
        "gosuslugi.ru",
        "steamcommunity.com",
    ] {
        assert!(
            direct_domains.iter().any(|value| value == expected),
            "нет direct-домена {expected}: {direct_domains:?}"
        );
    }
    assert_eq!(rules[4]["outbound"], "proxy");
    let proxy_domains = rules[4]["domain_suffix"].as_array().unwrap();
    for expected in ["youtube.com", "discord.com"] {
        assert!(
            proxy_domains.iter().any(|value| value == expected),
            "нет proxy-домена {expected}: {proxy_domains:?}"
        );
    }
    assert_eq!(rules[5]["outbound"], "proxy");
    assert!(rules[5]["ip_cidr"].as_array().unwrap().len() > 5);
    assert_eq!(
        config["dns"]["rules"][0]["domain_suffix"],
        rules[4]["domain_suffix"]
    );

    // Debug результата скрывает config_json (секрет не попадёт в логи/отладку).
    let debug = format!("{result:?}");
    assert!(!debug.contains(VLESS_UUID), "{debug}");
    assert!(debug.contains("скрыто"), "{debug}");

    // 4. «Мои сайты»: включённая запись добавляется в proxy и DNS, выключенная — нет.
    env.shared
        .op_custom_sites_add("Patreon", CustomSiteKind::Site, "patreon.com", Some(true))
        .expect("добавление Patreon");
    env.shared
        .op_custom_sites_add(
            "Disabled",
            CustomSiteKind::Site,
            "disabled.example",
            Some(false),
        )
        .expect("добавление Disabled");
    let with_custom = client.request("m3", methods::MOBILE_EXPORT_PROFILE, json!({}));
    let result_custom: MobileExportResult =
        serde_json::from_value(ok_result(&with_custom)).unwrap();
    assert_eq!(result_custom.proxy_domains_count, 10);
    let config_custom: Value = serde_json::from_str(&result_custom.config_json).unwrap();
    let proxy_custom = config_custom["route"]["rules"][4]["domain_suffix"]
        .as_array()
        .unwrap();
    assert!(proxy_custom.iter().any(|value| value == "patreon.com"));
    assert!(!proxy_custom.iter().any(|value| value == "disabled.example"));
    assert!(config_custom["dns"]["rules"][0]["domain_suffix"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "patreon.com"));
    assert!(!config_custom["dns"]["rules"][0]["domain_suffix"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "disabled.example"));

    // 5. Сервис с маршрутом Direct не попадает в proxy-домены.
    env.shared
        .op_set_service("youtube", None, Some(ServiceRoute::Direct))
        .unwrap();
    let direct_route = client.request("m4", methods::MOBILE_EXPORT_PROFILE, json!({}));
    let result_direct: MobileExportResult =
        serde_json::from_value(ok_result(&direct_route)).unwrap();
    let config_direct: Value = serde_json::from_str(&result_direct.config_json).unwrap();
    let proxy_direct = config_direct["route"]["rules"][4]["domain_suffix"]
        .as_array()
        .unwrap();
    assert!(!proxy_direct.iter().any(|value| value == "youtube.com"));
    assert!(proxy_direct.iter().any(|value| value == "discord.com"));
    assert!(proxy_direct.iter().any(|value| value == "patreon.com"));

    // 6. Битые параметры запроса → BadRequest (не объект).
    let bad_params = client.request("m5", methods::MOBILE_EXPORT_PROFILE, json!({"x": 1}));
    // EmptyParams игнорирует лишние поля (serde), ответ остаётся успешным.
    assert_eq!(bad_params.params.get("ok"), Some(&json!(true)));
    let bad_type = client.request("m6", methods::MOBILE_EXPORT_PROFILE, json!("bad"));
    assert_eq!(error_body(&bad_type)["code"], "bad_request");
}

#[test]
fn mobile_export_profile_unavailable_without_proxy_admin() {
    // В M1-режиме (proxy_admin = None) метод возвращает NotAvailable.
    use perehod_daemon::runtime::NoProxy;
    let dir = TempDir::new("noproxy");
    let paths = dir.paths();
    let services = seed_services();
    let engine = CoreDpiEngine::new(paths.engine_dir("zapret", "2.0.0"), "2.0.0", Vec::new());
    let probes = ProbeEngine::new(SystemTransport::new());
    let init = DaemonInit::new(paths, "perehod-mobile-export-noproxy", false);
    let shared = DaemonShared::new(
        init,
        Config::default(),
        State::default(),
        services,
        Vec::new(),
        engine,
        probes,
        NoProxy,
        Box::new(perehod_daemon::app::SystemNetGuard::new()),
    );
    let error = shared.op_mobile_export_profile().unwrap_err();
    assert_eq!(
        serde_json::to_value(error.code).unwrap().as_str(),
        Some("not_available")
    );
    assert!(error.message.contains("недоступны"));
    shared.shutdown();
}

#[test]
fn mobile_export_profile_corrupted_subscription_store_is_bad_request() {
    let env = start_env("corrupt");
    // Создаём повреждённую запись в DPAPI-хранилище с id `current`.
    let store =
        perehod_win::secrets::SecretStore::new(env.shared.paths().subscriptions_secret_file());
    store
        .put(
            perehod_daemon::proxy_runtime::SUBSCRIPTION_RECORD_ID,
            b"{not a subscription}",
        )
        .expect("запись повреждённых данных");
    let error = env.shared.op_mobile_export_profile().unwrap_err();
    assert_eq!(
        serde_json::to_value(error.code).unwrap().as_str(),
        Some("bad_request")
    );
    assert!(error.message.contains("повреждена"), "{}", error.message);
}
