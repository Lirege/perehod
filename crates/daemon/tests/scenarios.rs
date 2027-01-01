//! Интеграционные тесты сценариев-пресетов (T6.1.10a): preview/apply, direct,
//! previous, Telegram/QUIC, protected-инвариант, сохранность своих сайтов/подписки,
//! пере-применение активной DPI-стратегии и остановка движка. Без сети и админа.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::{
    seed_services, Config, CustomSiteKind, DaemonPaths, EngineProcessStatus, GetStateResult, Mode,
    ProbeDef, ProbeResult, QuicPolicy, ServiceConfig, ServiceHistory, ServiceRoute, ServiceRuntime,
    State, StrategyProfile, TelegramBridgeState, TelegramError, TelegramGetLinkResult,
    TelegramStateResult, TelegramStatusView,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::config::ConfigStore;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_daemon::telegram_runtime::TelegramAdmin;
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};

const WAIT: Duration = Duration::from_secs(5);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-scenario-it-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp pd");
        fs::create_dir_all(path.join("lad")).expect("temp lad");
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

#[derive(Default)]
struct EngineObserved {
    running: Option<String>,
    starts: Vec<String>,
    stops: usize,
}

struct MockEngine {
    running: Option<String>,
    observed: Arc<Mutex<EngineObserved>>,
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        let mut observed = self.observed.lock().unwrap_or_else(|p| p.into_inner());
        observed.starts.push(strategy_id.to_owned());
        observed.running = Some(strategy_id.to_owned());
        self.running = Some(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        let mut observed = self.observed.lock().unwrap_or_else(|p| p.into_inner());
        observed.stops += 1;
        observed.running = None;
        self.running = None;
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        self.running.as_deref()
    }
}

impl DpiEngineDiagnostics for MockEngine {
    fn process_status(&self) -> EngineProcessStatus {
        EngineProcessStatus {
            running: self.running.is_some(),
            pid: self.running.as_ref().map(|_| 4242),
            version: Some("2.0.0-test".to_owned()),
            detail: self
                .running
                .as_ref()
                .map(|strategy| format!("стратегия «{strategy}»")),
        }
    }
}

struct MockProbes;

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Ok {
            latency_ms: 20,
            mbps: Some(12.0),
            timings: None,
        }
    }
}

#[derive(Default)]
struct NetGuardCounts {
    captures: usize,
    restores: usize,
}

struct MockNetGuard {
    counts: Arc<Mutex<NetGuardCounts>>,
}

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        self.counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .captures += 1;
        Ok(NetSnapshot {
            tcp_timestamps_enabled: Some(true),
            win_divert_services: vec![ServiceSnapshot {
                name: "WinDivert".to_owned(),
                state: ScState::Absent,
            }],
            hosts_hash: Some("abcdef0123456789".to_owned()),
            default_route: Some("0.0.0.0/0 via 192.168.1.1".to_owned()),
            dns_servers: vec!["1.1.1.1".to_owned()],
            ..NetSnapshot::default()
        })
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        self.counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .restores += 1;
        Ok(())
    }
}

struct MockTelegram {
    port: u16,
    calls: Mutex<Vec<String>>,
    state: Mutex<TelegramBridgeState>,
}

impl MockTelegram {
    fn new(port: u16) -> Arc<Self> {
        Arc::new(Self {
            port,
            calls: Mutex::new(Vec::new()),
            state: Mutex::new(TelegramBridgeState::Stopped),
        })
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl TelegramAdmin for MockTelegram {
    fn connect(&self) -> Result<TelegramStateResult, TelegramError> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("connect".to_owned());
        let state = TelegramBridgeState::Running {
            pid: 100,
            port: self.port,
        };
        *self.state.lock().unwrap_or_else(|p| p.into_inner()) = state.clone();
        Ok(TelegramStateResult { state })
    }

    fn disconnect(&self) -> Result<TelegramStateResult, TelegramError> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("disconnect".to_owned());
        let state = TelegramBridgeState::Stopped;
        *self.state.lock().unwrap_or_else(|p| p.into_inner()) = state.clone();
        Ok(TelegramStateResult { state })
    }

    fn status(&self) -> TelegramStatusView {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner()).clone();
        TelegramStatusView {
            state,
            port: self.port,
            secret_configured: false,
            client_stats: None,
            client_seen: false,
        }
    }

    fn link(&self) -> Option<TelegramGetLinkResult> {
        None
    }

    fn engine_status(&self) -> EngineProcessStatus {
        let running = matches!(
            *self.state.lock().unwrap_or_else(|p| p.into_inner()),
            TelegramBridgeState::Running { .. }
        );
        EngineProcessStatus {
            running,
            pid: running.then_some(100),
            version: Some("1.12.0-test".to_owned()),
            detail: None,
        }
    }

    fn watchdog_tick(&self, _now: std::time::SystemTime) -> bool {
        false
    }

    fn cidr_fallback_enabled(&self) -> bool {
        false
    }

    fn telegram_options(&self) -> perehod_common::TelegramOptions {
        perehod_common::TelegramOptions::default()
    }

    fn set_cf_domain(&self, _domain: Option<String>) -> Result<TelegramStatusView, TelegramError> {
        Err(TelegramError::ConfigWriteFailed)
    }
}

struct Harness {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    engine: Arc<Mutex<EngineObserved>>,
    netguard: Arc<Mutex<NetGuardCounts>>,
    telegram: Option<Arc<MockTelegram>>,
    paths: DaemonPaths,
    _dir: TempDir,
}

impl Harness {
    fn start(
        tag: &str,
        config: Config,
        state: State,
        profiles: Vec<StrategyProfile>,
        with_telegram: bool,
    ) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let engine = Arc::new(Mutex::new(EngineObserved::default()));
        let netguard = Arc::new(Mutex::new(NetGuardCounts::default()));
        let telegram = with_telegram.then(|| MockTelegram::new(config.telegram.port));
        let mut init = DaemonInit::new(paths.clone(), format!("perehod-scenario-{tag}"), false);
        if let Some(mock) = &telegram {
            init.telegram_admin = Some(Arc::clone(mock) as Arc<dyn TelegramAdmin>);
        }
        let shared = DaemonShared::new(
            init,
            config,
            state,
            seed_services(),
            profiles,
            MockEngine {
                running: None,
                observed: Arc::clone(&engine),
            },
            MockProbes,
            NoProxy,
            Box::new(MockNetGuard {
                counts: Arc::clone(&netguard),
            }),
        );
        shared.initialize_startup(None);
        Self {
            shared,
            engine,
            netguard,
            telegram,
            paths,
            _dir: dir,
        }
    }

    fn config_on_disk(&self) -> Config {
        ConfigStore::new(self.paths.clone()).load_config().config
    }

    fn starts(&self) -> Vec<String> {
        self.engine
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .clone()
    }

    fn stops(&self) -> usize {
        self.engine.lock().unwrap_or_else(|p| p.into_inner()).stops
    }

    fn wait_pick_done(&self) {
        let deadline = Instant::now() + WAIT;
        while self.shared.is_pick_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !self.shared.is_pick_running(),
            "задача подбора не завершилась за {WAIT:?}"
        );
    }
}

fn load_profile(id: &str) -> StrategyProfile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../assets/seed/profiles")
        .join(format!("{id}.json"));
    let text = fs::read_to_string(path).expect("профиль seed");
    serde_json::from_str(&text).expect("валидный JSON профиля")
}

fn runtime_of(state: &GetStateResult, id: &str) -> ServiceRuntime {
    state
        .services
        .iter()
        .find(|service| service.id == id)
        .unwrap_or_else(|| panic!("сервис «{id}» в состоянии"))
        .runtime
        .clone()
}

fn service_view<'a>(state: &'a GetStateResult, id: &str) -> &'a perehod_common::ServiceStateView {
    state
        .services
        .iter()
        .find(|service| service.id == id)
        .unwrap_or_else(|| panic!("сервис «{id}» в состоянии"))
}

#[test]
fn list_preview_apply_streaming_direct_and_return() {
    let mut config = Config::default();
    config.subscription.configured = true;
    config.subscription.display_name = Some("Моя подписка".to_owned());
    config.subscription.masked_source = Some("https://sub.example.com/••••".to_owned());
    config.telegram.port = 2443;
    let mut state = State::default();
    state.network.fingerprint = "np-scenario-test".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("general".to_owned()),
            bad_strategies: vec!["general-alt".to_owned()],
            best_score_v2: Some(0.8),
            ..ServiceHistory::default()
        },
    );
    state.subscription.updated_at = Some("2026-12-31T10:00:00Z".to_owned());
    state.subscription.servers_count = 3;
    let expected_fingerprint = state.network.fingerprint.clone();

    let harness = Harness::start("flow", config.clone(), state.clone(), Vec::new(), true);
    let shared = &harness.shared;

    // Свои сайты добавляем до сценариев — они не должны меняться.
    let _ = shared
        .op_custom_sites_add("Patreon", CustomSiteKind::Site, "patreon.com", Some(true))
        .expect("custom site");

    // list: 6 сценариев, текущий auto.
    let list = shared.op_scenarios_list();
    assert_eq!(list.scenarios.len(), 6);
    assert_eq!(list.current, "auto");
    assert_eq!(list.previous, None);
    let ids: Vec<&str> = list.scenarios.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["auto", "games", "streaming", "telegram", "work", "direct"]
    );
    assert_eq!(list.scenarios[0].name, "Авто");

    // preview не мутирует состояние и не создаёт config.json.
    let before_state = shared.op_get_state();
    let preview_streaming = shared
        .op_scenarios_preview("streaming")
        .expect("preview streaming");
    assert_eq!(preview_streaming.scenario.id, "streaming");
    assert_eq!(
        preview_streaming
            .scenario_change
            .as_ref()
            .map(|c| c.to.as_str()),
        Some("streaming")
    );
    assert_eq!(preview_streaming.services_enable, vec!["spotify", "twitch"]);
    assert_eq!(preview_streaming.services_disable, vec!["discord"]);
    assert_eq!(preview_streaming.telegram_enabled_change, Some(false));
    assert_eq!(preview_streaming.mode_change, None);
    assert_eq!(preview_streaming.quic_policy_change, None);
    assert_eq!(
        preview_streaming.preserved_note,
        perehod_common::SCENARIO_PRESERVED_NOTE
    );
    assert!(!preview_streaming.notes.is_empty());
    assert!(!preview_streaming.recommendations.is_empty());
    assert_eq!(shared.op_get_state(), before_state);
    assert!(!harness.paths.config_file().exists());
    assert_eq!(
        shared.op_scenarios_preview("nope").unwrap_err().code,
        perehod_common::ErrorCode::NotFound
    );
    assert_eq!(
        shared.op_scenarios_preview("").unwrap_err().code,
        perehod_common::ErrorCode::BadRequest
    );

    // auto → streaming.
    let applied = shared
        .op_scenarios_apply("streaming")
        .expect("apply streaming");
    assert!(applied.changed);
    assert_eq!(applied.current, "streaming");
    assert_eq!(applied.previous, None);
    assert_eq!(applied.preview.services_enable, vec!["spotify", "twitch"]);
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "streaming");
    assert_eq!(state.previous_scenario, None);
    assert_eq!(state.mode, Mode::Auto);
    assert_eq!(state.core_state, perehod_common::CoreState::Active);
    assert_eq!(state.quic_policy, QuicPolicy::Fake);
    for service in seed_services() {
        let view = service_view(&state, &service.id);
        assert_eq!(view.route, ServiceRoute::Auto, "{}", service.id);
        let expected = service.policy.protected
            || ["youtube", "twitch", "spotify"].contains(&service.id.as_str());
        assert_eq!(view.enabled, expected, "{}", service.id);
    }
    assert_eq!(runtime_of(&state, "discord"), ServiceRuntime::Disabled);
    assert_eq!(runtime_of(&state, "youtube"), ServiceRuntime::Direct);
    // Конфиг на диске.
    let disk = harness.config_on_disk();
    assert_eq!(disk.scenario, "streaming");
    assert_eq!(disk.previous_scenario, None);
    assert_eq!(disk.mode, Mode::Auto);
    assert!(!disk.telegram.enabled);
    assert_eq!(disk.telegram.port, 2443);
    assert_eq!(disk.quic_policy, QuicPolicy::Fake);
    assert_eq!(disk.services["youtube"].route, ServiceRoute::Auto);
    assert!(disk.services["twitch"].enabled);
    assert!(disk.services["spotify"].enabled);
    assert!(!disk.services["discord"].enabled);
    assert!(!disk.services["instagram"].enabled);
    // Protected-сервисы в конфиг сценарием не добавлялись (осталось как было).
    assert!(!disk.services.contains_key("opencode"));
    // Свои сайты, подписка, история сети и секреты не изменились.
    assert_eq!(
        shared.op_custom_sites_list().sites.len(),
        1,
        "свои сайты сохранены"
    );
    assert_eq!(disk.subscription, config.subscription);
    let after_meta_state = shared.op_get_state();
    assert_eq!(
        after_meta_state.subscription.display_name.as_deref(),
        Some("Моя подписка")
    );
    assert_eq!(after_meta_state.subscription.servers_count, 3);
    let state_on_disk = ConfigStore::new(harness.paths.clone()).load_state().state;
    assert_eq!(state_on_disk.network.fingerprint, expected_fingerprint);
    assert_eq!(
        state_on_disk.network.history["youtube"]
            .best_strategy
            .as_deref(),
        Some("general")
    );
    // Telegram: true → false, мост остановлен.
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec!["disconnect".to_owned()]
    );

    // streaming → direct: движок остановлен, previous=streaming.
    let applied = shared.op_scenarios_apply("direct").expect("apply direct");
    assert!(applied.changed);
    assert_eq!(applied.current, "direct");
    assert_eq!(applied.previous.as_deref(), Some("streaming"));
    assert_eq!(
        applied.preview.mode_change,
        Some(perehod_common::ModeChange {
            from: Mode::Auto,
            to: Mode::Off
        })
    );
    assert!(applied
        .preview
        .services_disable
        .contains(&"youtube".to_owned()));
    assert!(applied
        .preview
        .services_disable
        .contains(&"spotify".to_owned()));
    assert!(applied
        .preview
        .services_disable
        .contains(&"twitch".to_owned()));
    for protected in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        assert!(!applied
            .preview
            .services_disable
            .contains(&protected.to_owned()));
    }
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "direct");
    assert_eq!(state.previous_scenario.as_deref(), Some("streaming"));
    assert_eq!(state.mode, Mode::Off);
    assert_eq!(state.core_state, perehod_common::CoreState::Off);
    for id in ["youtube", "twitch", "spotify", "discord"] {
        assert_eq!(runtime_of(&state, id), ServiceRuntime::Disabled, "{id}");
        assert!(!service_view(&state, id).enabled, "{id}");
    }
    // Protected всегда Direct (если включены).
    for id in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        let view = service_view(&state, id);
        assert!(view.enabled, "{id}");
        assert_eq!(view.runtime, ServiceRuntime::Direct, "{id}");
        assert_eq!(view.route, ServiceRoute::Auto, "{id}");
    }
    let disk = harness.config_on_disk();
    assert_eq!(disk.scenario, "direct");
    assert_eq!(disk.previous_scenario.as_deref(), Some("streaming"));
    assert_eq!(disk.mode, Mode::Off);
    assert!(!disk.telegram.enabled);
    for service in seed_services().iter().filter(|s| !s.policy.protected) {
        assert!(!disk.services[&service.id].enabled, "{}", service.id);
    }
    assert!(!disk.services.contains_key("opencode"));
    // Telegram уже был выключен — повторный disconnect не вызывается.
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec!["disconnect".to_owned()]
    );

    // Повторный direct идемпотентен, previous сохраняется.
    let again = shared
        .op_scenarios_apply("direct")
        .expect("apply direct again");
    assert!(!again.changed);
    assert_eq!(again.current, "direct");
    assert_eq!(again.previous.as_deref(), Some("streaming"));
    assert_eq!(
        shared.op_get_state().previous_scenario.as_deref(),
        Some("streaming")
    );
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec!["disconnect".to_owned()]
    );

    // «Вернуть» = apply previous (streaming): mode auto, previous очищен.
    let back = shared
        .op_scenarios_apply("streaming")
        .expect("return streaming");
    assert!(back.changed);
    assert_eq!(back.current, "streaming");
    assert_eq!(back.previous, None);
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "streaming");
    assert_eq!(state.previous_scenario, None);
    assert_eq!(state.mode, Mode::Auto);
    assert_eq!(state.core_state, perehod_common::CoreState::Active);
    let disk = harness.config_on_disk();
    assert_eq!(disk.scenario, "streaming");
    assert_eq!(disk.previous_scenario, None);
    assert_eq!(disk.mode, Mode::Auto);
    assert_eq!(harness.telegram.as_ref().unwrap().calls().len(), 1);

    // Перед переходом на telegram: streaming (telegram=false) → telegram (true)
    // запускает мост; остальные сервисы выключаются.
    let applied = shared
        .op_scenarios_apply("telegram")
        .expect("apply telegram");
    assert!(applied.changed);
    assert_eq!(applied.preview.telegram_enabled_change, Some(true));
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "telegram");
    assert!(service_view(&state, "telegram").enabled);
    assert!(!service_view(&state, "youtube").enabled);
    assert!(!service_view(&state, "twitch").enabled);
    assert!(!service_view(&state, "spotify").enabled);
    assert!(matches!(
        state.telegram.state,
        TelegramBridgeState::Running { .. }
    ));
    let disk = harness.config_on_disk();
    assert!(disk.telegram.enabled);
    assert_eq!(disk.services["telegram"].route, ServiceRoute::Auto);
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec!["disconnect".to_owned(), "connect".to_owned()]
    );

    // telegram → work: Telegram выключается, включаются openai/anthropic/linkedin.
    let applied = shared.op_scenarios_apply("work").expect("apply work");
    assert!(applied.changed);
    assert_eq!(applied.preview.telegram_enabled_change, Some(false));
    assert!(applied
        .preview
        .recommendations
        .iter()
        .any(|text| text.contains("DNS") && text.contains("IPv6")));
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "work");
    for id in ["openai", "anthropic", "linkedin"] {
        assert!(service_view(&state, id).enabled, "{id}");
    }
    for id in ["youtube", "discord", "telegram", "twitch", "spotify"] {
        assert!(!service_view(&state, id).enabled, "{id}");
    }
    assert_eq!(runtime_of(&state, "youtube"), ServiceRuntime::Disabled);
    let disk = harness.config_on_disk();
    assert!(!disk.telegram.enabled);
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec![
            "disconnect".to_owned(),
            "connect".to_owned(),
            "disconnect".to_owned()
        ]
    );

    // work → games: только discord, telegram выкл, заметка про античит.
    let applied = shared.op_scenarios_apply("games").expect("apply games");
    assert!(applied.changed);
    assert!(applied
        .preview
        .notes
        .iter()
        .any(|note| note.contains("античит")));
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "games");
    assert!(service_view(&state, "discord").enabled);
    for id in ["youtube", "openai", "anthropic", "linkedin", "telegram"] {
        assert!(!service_view(&state, id).enabled, "{id}");
    }

    // games → auto: youtube+discord, telegram включается (connect).
    let applied = shared.op_scenarios_apply("auto").expect("apply auto");
    assert!(applied.changed);
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "auto");
    assert!(service_view(&state, "youtube").enabled);
    assert!(service_view(&state, "discord").enabled);
    assert!(!service_view(&state, "instagram").enabled);
    assert_eq!(
        harness.telegram.as_ref().unwrap().calls(),
        vec![
            "disconnect".to_owned(),
            "connect".to_owned(),
            "disconnect".to_owned(),
            "connect".to_owned()
        ]
    );
    // Свои сайты и подписка всё ещё не тронуты.
    assert_eq!(shared.op_custom_sites_list().sites.len(), 1);
    assert_eq!(harness.config_on_disk().subscription, config.subscription);
}

#[test]
fn apply_idempotent_manual_changes_and_protected_untouched() {
    let mut config = Config::default();
    config.services.insert(
        "opencode".to_owned(),
        ServiceConfig {
            enabled: true,
            route: ServiceRoute::Direct,
        },
    );
    config.services.insert(
        "github".to_owned(),
        ServiceConfig {
            enabled: false,
            route: ServiceRoute::Auto,
        },
    );
    let harness = Harness::start("idempotent", config, State::default(), Vec::new(), false);
    let shared = &harness.shared;

    // Применение auto на дефолтном конфиге семантически ничего не меняет.
    let auto = shared.op_scenarios_apply("auto").expect("apply auto");
    assert!(!auto.changed);
    assert_eq!(auto.current, "auto");

    // games применяем дважды: второй раз changed=false и файл не переписывается.
    let first = shared.op_scenarios_apply("games").expect("apply games");
    assert!(first.changed);
    let bytes_after_first = fs::read(harness.paths.config_file()).unwrap();
    let second = shared
        .op_scenarios_apply("games")
        .expect("apply games again");
    assert!(!second.changed);
    assert_eq!(second.current, "games");
    assert_eq!(
        fs::read(harness.paths.config_file()).unwrap(),
        bytes_after_first
    );
    // Protected-записи конфига не изменились.
    let disk = harness.config_on_disk();
    assert_eq!(
        disk.services["opencode"],
        ServiceConfig {
            enabled: true,
            route: ServiceRoute::Direct
        }
    );
    assert_eq!(
        disk.services["github"],
        ServiceConfig {
            enabled: false,
            route: ServiceRoute::Auto
        }
    );
    assert!(!disk.services["instagram"].enabled);

    // Ручное изменение после сценария живёт до следующей смены сценария.
    let changed = shared
        .op_set_service("instagram", Some(true), Some(ServiceRoute::Vpn))
        .expect("set_service instagram");
    assert!(changed.service.enabled);
    let state = shared.op_get_state();
    assert_eq!(
        state.scenario, "games",
        "ручное изменение не сбрасывает сценарий"
    );
    assert!(service_view(&state, "instagram").enabled);
    assert_eq!(service_view(&state, "instagram").route, ServiceRoute::Vpn);
    let _ = shared
        .op_set_quic_policy(QuicPolicy::BlockUdp443)
        .expect("quic");

    // Следующее применение сценария сбрасывает ручные изменения.
    let preview_games = shared.op_scenarios_preview("games").expect("preview games");
    assert!(preview_games
        .services_disable
        .contains(&"instagram".to_owned()));
    assert_eq!(
        preview_games.quic_policy_change,
        Some(perehod_common::QuicPolicyChange {
            from: QuicPolicy::BlockUdp443,
            to: QuicPolicy::Fake
        })
    );
    let applied = shared
        .op_scenarios_apply("games")
        .expect("apply games reset");
    assert!(applied.changed);
    let state = shared.op_get_state();
    assert!(!service_view(&state, "instagram").enabled);
    assert_eq!(state.quic_policy, QuicPolicy::Fake);
    let disk = harness.config_on_disk();
    assert_eq!(disk.quic_policy, QuicPolicy::Fake);

    // Напрямую: выключенные protected (github) остаются выключенными, включённые — включёнными.
    let direct = shared.op_scenarios_apply("direct").expect("apply direct");
    assert!(direct.changed);
    assert_eq!(direct.previous.as_deref(), Some("games"));
    let preview = shared
        .op_scenarios_preview("streaming")
        .expect("preview after direct");
    assert_eq!(
        preview.scenario_change.as_ref().map(|c| c.from.as_str()),
        Some("direct")
    );
    for protected in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        assert!(!direct
            .preview
            .services_disable
            .contains(&protected.to_owned()));
    }
    let disk = harness.config_on_disk();
    assert!(disk.services["opencode"].enabled);
    assert_eq!(disk.services["opencode"].route, ServiceRoute::Direct);
    assert!(!disk.services["github"].enabled);
    let state = shared.op_get_state();
    assert_eq!(runtime_of(&state, "opencode"), ServiceRuntime::Direct);
    assert_eq!(runtime_of(&state, "github"), ServiceRuntime::Disabled);

    // Сценарий с Telegram при telegram_admin = None не падает и сохраняет флаг.
    let telegram = shared
        .op_scenarios_apply("telegram")
        .expect("apply telegram no admin");
    assert!(telegram.changed);
    let state = shared.op_get_state();
    assert_eq!(state.scenario, "telegram");
    assert!(service_view(&state, "telegram").enabled);
    assert!(harness.config_on_disk().telegram.enabled);

    // Неизвестные id.
    let err = shared.op_scenarios_apply("unknown").unwrap_err();
    assert_eq!(err.code, perehod_common::ErrorCode::NotFound);
    assert!(err.message.contains("не найден"));
    let err = shared.op_scenarios_apply("").unwrap_err();
    assert_eq!(err.code, perehod_common::ErrorCode::BadRequest);
}

#[test]
fn active_dpi_reapplies_on_scenario_change_and_direct_stops_engine() {
    let harness = Harness::start(
        "engine",
        Config::default(),
        State::default(),
        vec![load_profile("general")],
        true,
    );
    let shared = &harness.shared;

    // Подбираем и включаем стратегию (mock-пробы всегда OK).
    let pick = shared.op_pick_strategy(None).expect("pick");
    assert!(pick.job_id.starts_with("job-"));
    harness.wait_pick_done();
    let state = shared.op_get_state();
    let active = runtime_of(&state, "youtube");
    let active_id = match &active {
        ServiceRuntime::Dpi { strategy_id } => strategy_id.clone(),
        other => panic!("ожидался DPI: {other:?}"),
    };
    assert!(
        active_id.starts_with("composed-"),
        "подбор должен выбрать композицию: {active_id}"
    );
    let starts_before = harness.starts().len();
    assert!(starts_before >= 1);
    assert!(harness.engine_observed_running());

    // Смена auto → streaming при активной стратегии: пере-применение (reapply),
    // новые целевые сервисы получают активную стратегию, движок перезапускается.
    let applied = shared
        .op_scenarios_apply("streaming")
        .expect("apply streaming");
    assert!(applied.changed);
    harness.wait_pick_done();
    assert!(
        harness.starts().len() > starts_before,
        "стратегия должна быть пере-применена после смены сценария"
    );
    let state = shared.op_get_state();
    let streaming_active = match runtime_of(&state, "youtube") {
        ServiceRuntime::Dpi { strategy_id } => strategy_id,
        other => panic!("ожидался DPI после смены сценария: {other:?}"),
    };
    for id in ["youtube", "twitch", "spotify"] {
        assert_eq!(
            runtime_of(&state, id),
            ServiceRuntime::Dpi {
                strategy_id: streaming_active.clone()
            },
            "{id}"
        );
    }
    assert_eq!(runtime_of(&state, "discord"), ServiceRuntime::Disabled);
    assert_eq!(state.scenario, "streaming");

    // Напрямую при активном DPI: движок остановлен, NetGuard восстановлен.
    let stops_before = harness.stops();
    let restores_before = harness
        .netguard
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .restores;
    let applied = shared.op_scenarios_apply("direct").expect("apply direct");
    assert!(applied.changed);
    assert_eq!(applied.previous.as_deref(), Some("streaming"));
    assert!(
        harness.stops() > stops_before,
        "движок должен быть остановлен при переходе в «Напрямую»"
    );
    assert!(!harness.engine_observed_running());
    let restores_after = harness
        .netguard
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .restores;
    assert!(restores_after > restores_before, "NetGuard restore");
    let state = shared.op_get_state();
    assert_eq!(state.core_state, perehod_common::CoreState::Off);
    assert_eq!(state.mode, Mode::Off);
    assert_eq!(runtime_of(&state, "youtube"), ServiceRuntime::Disabled);

    // Выход из «Напрямую» (direct → telegram): ядро снова Active, автоподбор
    // запускается без ручного pick, Telegram-мост включается.
    let applied = shared
        .op_scenarios_apply("telegram")
        .expect("apply telegram");
    assert!(applied.changed);
    harness.wait_pick_done();
    let state = shared.op_get_state();
    assert_eq!(state.core_state, perehod_common::CoreState::Active);
    assert_eq!(state.mode, Mode::Auto);
    assert_eq!(state.scenario, "telegram");
    let telegram_active = match runtime_of(&state, "telegram") {
        ServiceRuntime::Dpi { strategy_id } => strategy_id,
        other => panic!("ожидался DPI для Telegram: {other:?}"),
    };
    assert!(!telegram_active.is_empty());
    assert_ne!(telegram_active, active_id);
    assert!(matches!(
        state.telegram.state,
        TelegramBridgeState::Running { .. }
    ));
    assert!(harness
        .telegram
        .as_ref()
        .unwrap()
        .calls()
        .contains(&"connect".to_owned()));
}

impl Harness {
    fn engine_observed_running(&self) -> bool {
        self.engine
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .running
            .is_some()
    }
}
