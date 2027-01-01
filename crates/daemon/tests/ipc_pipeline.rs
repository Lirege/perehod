//! Интеграционные тесты IPC-проводки демона на mock-движке/пробах/NetGuard
//! через реальный named pipe (без службы, без сети и без изменения системы).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::methods;
use perehod_common::{
    seed_services, BlockerClass, ClientKind, CompareResult, CompareVerdict, Config, CoreState,
    CustomSiteExportResult, CustomSiteImportResult, CustomSiteKind, CustomSitePresetsResult,
    CustomSiteResult, CustomSitesListResult, DaemonPaths, DiagnosisReport, DiagnosisStep,
    DiagnosticsResult, EngineProcessStatus, Envelope, EnvelopeKind, ExportReportResult,
    GetStateResult, HelloParams, HelloResult, HttpTimings, MeasurementKind, MeasurementRunSummary,
    MetricsGetStateResult, MetricsHistoryResult, Mode, NetworkCapabilities, NetworkKind,
    NetworkObservation, NetworkProfilesResult, NetworkRenameProfileResult, PauseParams,
    PickCancelResult, PickProgressState, PickStrategyParams, PickStrategyResult, PingRtt,
    PingSeries, ProbeDef, ProbeFamily, ProbeKind, ProbeResult, ProbeResultEvent,
    ProbeServiceParams, ProbeServiceResult, QuicPolicy, RouteSnapshot, ServiceRoute,
    ServiceRuntime, SetModeParams, SetQuicPolicyResult, SetServiceParams, SetServiceResult,
    SpeedResult, State, StateResult, StepStatus, StopDaemonParams, StrategyFragmentsResult,
    StrategyPreviewParams, StrategyPreviewResult, StrategyProfile, StrategyRecomposeResult,
    SubscribeParams, SubscribeTopic,
};
use perehod_core::diagnose::DiagnoseTarget;
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::diagnose_runtime::DiagnoseRunner;
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::network_profiles::{NetworkProfilesStore, NetworkSource};
use perehod_daemon::reapply_queue::ReapplyKind;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};
use perehod_win::pipe::{ClientIdentity, PipeClient, PipeError, PipeServer};
use serde_json::{json, Value};

fn active_strategy_id(state: &GetStateResult, service_id: &str) -> Option<String> {
    state
        .services
        .iter()
        .find(|service| service.id == service_id)
        .and_then(|service| match &service.runtime {
            ServiceRuntime::Dpi { strategy_id } => Some(strategy_id.clone()),
            _ => None,
        })
}

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-it-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-it-{tag}-{}-{n}",
            std::process::id()
        ));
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

#[derive(Default)]
struct EngineObserved {
    starts: Vec<String>,
    stops: usize,
}

struct MockEngine {
    running: Option<String>,
    observed: Arc<Mutex<EngineObserved>>,
    timeline: Arc<Mutex<Vec<String>>>,
}

impl MockEngine {
    fn new(observed: Arc<Mutex<EngineObserved>>, timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            running: None,
            observed,
            timeline,
        }
    }
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        self.timeline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(format!("engine.start:{strategy_id}"));
        self.running = Some(strategy_id.to_owned());
        self.observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .push(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stops += 1;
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
            pid: if self.running.is_some() {
                Some(4242)
            } else {
                None
            },
            version: Some("2.0.0-test".to_owned()),
            detail: self
                .running
                .as_ref()
                .map(|strategy| format!("стратегия «{strategy}»")),
        }
    }
}

struct GateState {
    blocking: bool,
    entered: bool,
    released: bool,
}

struct ProbeGate {
    state: Mutex<GateState>,
    condvar: Condvar,
}

impl ProbeGate {
    fn new(blocking: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState {
                blocking,
                entered: false,
                released: false,
            }),
            condvar: Condvar::new(),
        })
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if state.entered {
                return true;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, _) = self
                .condvar
                .wait_timeout(state, remaining)
                .unwrap_or_else(|p| p.into_inner());
            state = guard;
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.released = true;
        self.condvar.notify_all();
    }

    /// Снова включает блокировку (для повторного подбора в том же тесте).
    fn rearm(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.entered = false;
        state.released = false;
        self.condvar.notify_all();
    }
}

struct MockProbes {
    default: ProbeResult,
    overrides: HashMap<(String, String), ProbeResult>,
    calls: Arc<Mutex<Vec<(String, String)>>>,
    seen_defs: Arc<Mutex<Vec<ProbeDef>>>,
    gate: Option<Arc<ProbeGate>>,
}

impl MockProbes {
    fn new(default: ProbeResult) -> Self {
        Self {
            default,
            overrides: HashMap::new(),
            calls: Arc::new(Mutex::new(Vec::new())),
            seen_defs: Arc::new(Mutex::new(Vec::new())),
            gate: None,
        }
    }

    fn with_override(mut self, service: &str, probe: &str, result: ProbeResult) -> Self {
        self.overrides
            .insert((service.to_owned(), probe.to_owned()), result);
        self
    }

    fn with_gate(mut self, gate: Arc<ProbeGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    fn calls_handle(&self) -> Arc<Mutex<Vec<(String, String)>>> {
        Arc::clone(&self.calls)
    }

    fn probe_defs_handle(&self) -> Arc<Mutex<Vec<ProbeDef>>> {
        Arc::clone(&self.seen_defs)
    }
}

impl ProbeExecutor for MockProbes {
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((service_id.to_owned(), probe.name.clone()));
        self.seen_defs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(probe.clone());
        if let Some(gate) = &self.gate {
            let mut state = gate.state.lock().unwrap_or_else(|p| p.into_inner());
            state.entered = true;
            gate.condvar.notify_all();
            while state.blocking && !state.released {
                state = gate.condvar.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        }
        self.overrides
            .get(&(service_id.to_owned(), probe.name.clone()))
            .cloned()
            .unwrap_or_else(|| self.default.clone())
    }
}

#[derive(Default)]
struct NetGuardLog {
    captures: usize,
    restores: usize,
}

struct MockNetGuard {
    log: Arc<Mutex<NetGuardLog>>,
    timeline: Arc<Mutex<Vec<String>>>,
}

impl MockNetGuard {
    fn new(log: Arc<Mutex<NetGuardLog>>, timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self { log, timeline }
    }
}

fn test_snapshot() -> NetSnapshot {
    NetSnapshot {
        tcp_timestamps_enabled: Some(true),
        win_divert_services: vec![ServiceSnapshot {
            name: "WinDivert".to_owned(),
            state: ScState::Absent,
        }],
        hosts_hash: Some("abcdef0123456789".to_owned()),
        default_route: Some("0.0.0.0/0 via 192.168.1.1".to_owned()),
        dns_servers: vec!["1.1.1.1".to_owned()],
        ..NetSnapshot::default()
    }
}

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).captures += 1;
        self.timeline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("netguard.capture".to_owned());
        Ok(test_snapshot())
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).restores += 1;
        self.timeline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("netguard.restore".to_owned());
        Ok(())
    }
}

/// Mock-источник наблюдений сети для IPC/watcher-тестов.
struct MockNetworkSource {
    observation: Mutex<NetworkObservation>,
}

impl MockNetworkSource {
    fn new(observation: NetworkObservation) -> Arc<Self> {
        Arc::new(Self {
            observation: Mutex::new(observation),
        })
    }

    fn set(&self, observation: NetworkObservation) {
        *self.observation.lock().unwrap_or_else(|p| p.into_inner()) = observation;
    }
}

impl NetworkSource for MockNetworkSource {
    fn fingerprint(&self) -> String {
        self.observation
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fingerprint_key()
    }

    fn observation(&self) -> NetworkObservation {
        self.observation
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

fn ipc_wifi_observation(ssid: &str, dns: &str) -> NetworkObservation {
    NetworkObservation {
        kind: NetworkKind::Wifi,
        ssid: Some(ssid.to_owned()),
        bssid_hash: Some("sha256:0011223344556677".to_owned()),
        gateway_oui: Some("aa-bb-cc".to_owned()),
        gateway_ip: Some("192.168.1.1".to_owned()),
        subnet: Some("192.168.1.0/24".to_owned()),
        dns_v4: vec![dns.to_owned()],
        dns_v6: Vec::new(),
        mtu: Some(1500),
        iface_alias: Some("Wi-Fi".to_owned()),
        iface_luid_hash: Some("sha256:luid".to_owned()),
        capabilities: NetworkCapabilities {
            ipv4: true,
            ipv6_global: false,
            ipv6_working: None,
        },
    }
}

struct TestEnv {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    _dir: TempDir,
    engine_observed: Arc<Mutex<EngineObserved>>,
    probe_calls: Arc<Mutex<Vec<(String, String)>>>,
    netguard_log: Arc<Mutex<NetGuardLog>>,
    timeline: Arc<Mutex<Vec<String>>>,
}

impl TestEnv {
    fn start(
        tag: &str,
        mode: Mode,
        profiles: Vec<StrategyProfile>,
        probes: MockProbes,
        is_service: bool,
    ) -> Self {
        Self::start_with_network(tag, mode, profiles, probes, is_service, None, None)
    }

    /// Доверенный dev-клиент (как в тестах опасных IPC-методов): идентичность
    /// указывает на текущий тестовый exe и сессию процесса; канал не production.
    fn start_trusted(
        tag: &str,
        mode: Mode,
        profiles: Vec<StrategyProfile>,
        probes: MockProbes,
    ) -> Self {
        Self::start_with_network_impl(tag, mode, profiles, probes, false, None, None, true)
    }

    fn start_with_network(
        tag: &str,
        mode: Mode,
        profiles: Vec<StrategyProfile>,
        probes: MockProbes,
        is_service: bool,
        network_source: Option<Arc<dyn NetworkSource>>,
        legacy_fingerprint: Option<&str>,
    ) -> Self {
        Self::start_with_network_impl(
            tag,
            mode,
            profiles,
            probes,
            is_service,
            network_source,
            legacy_fingerprint,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_network_impl(
        tag: &str,
        mode: Mode,
        profiles: Vec<StrategyProfile>,
        probes: MockProbes,
        is_service: bool,
        network_source: Option<Arc<dyn NetworkSource>>,
        legacy_fingerprint: Option<&str>,
        trusted: bool,
    ) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let pipe = unique_pipe(tag);
        let engine_observed = Arc::new(Mutex::new(EngineObserved::default()));
        let netguard_log = Arc::new(Mutex::new(NetGuardLog::default()));
        let timeline = Arc::new(Mutex::new(Vec::new()));
        let probe_calls = probes.calls_handle();
        let config = Config {
            mode,
            ..Config::default()
        };
        let mut init = DaemonInit::new(paths, pipe.clone(), is_service);
        init.network_source = network_source;
        if trusted {
            let identity = ClientIdentity {
                pid: std::process::id(),
                session_id: perehod_win::session::current_session_id().unwrap_or(1),
                image_path: std::env::current_exe()
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned()),
            };
            init.client_identity_provider =
                Some(Arc::new(move |_client, _handle| Some(identity.clone())));
        }
        let shared = DaemonShared::new(
            init,
            config,
            State::default(),
            seed_services(),
            profiles,
            MockEngine::new(Arc::clone(&engine_observed), Arc::clone(&timeline)),
            probes,
            NoProxy,
            Box::new(MockNetGuard::new(
                Arc::clone(&netguard_log),
                Arc::clone(&timeline),
            )),
        );
        shared.initialize_startup(legacy_fingerprint);
        let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
        Self {
            shared,
            server: Some(server),
            pipe,
            _dir: dir,
            engine_observed,
            probe_calls,
            netguard_log,
            timeline,
        }
    }

    fn client(&self) -> TestClient {
        TestClient::connect(&self.pipe)
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
    }
}

struct TestClient {
    client: PipeClient,
    pending: VecDeque<Envelope>,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("подключение к pipe");
        Self {
            client,
            pending: VecDeque::new(),
        }
    }

    fn send_raw(&mut self, line: &str) {
        self.client.send_line(line).expect("отправка строки");
    }

    fn send_cmd(&mut self, id: &str, method: &str, params: Value) {
        let envelope = Envelope::command(id, method, params);
        self.send_raw(&serde_json::to_string(&envelope).expect("json"));
    }

    fn read_pipe(&mut self, timeout: Duration) -> Option<Envelope> {
        match self.client.recv_line(timeout) {
            Ok(Some(line)) => Some(serde_json::from_str(&line).expect("конверт события/ответа")),
            Ok(None) | Err(PipeError::Disconnected) => None,
            Err(error) => panic!("ошибка pipe: {error}"),
        }
    }

    fn wait_for<F>(&mut self, timeout: Duration, predicate: F) -> Option<Envelope>
    where
        F: Fn(&Envelope) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(index) = self.pending.iter().position(&predicate) {
                return self.pending.remove(index);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let envelope = self.read_pipe(remaining)?;
            if predicate(&envelope) {
                return Some(envelope);
            }
            self.pending.push_back(envelope);
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        self.send_cmd(id, method, params);
        let id_owned = id.to_owned();
        self.wait_for(WAIT, |env| {
            env.kind == EnvelopeKind::Resp && env.id == id_owned
        })
        .unwrap_or_else(|| panic!("нет ответа на {method} (id={id})"))
    }

    fn wait_event(&mut self, topic: &str, timeout: Duration) -> Option<Envelope> {
        self.wait_for(timeout, |env| {
            env.kind == EnvelopeKind::Evt && env.method == topic
        })
    }

    fn wait_event_matching<F>(
        &mut self,
        topic: &str,
        timeout: Duration,
        predicate: F,
    ) -> Option<Envelope>
    where
        F: Fn(&Envelope) -> bool,
    {
        self.wait_for(timeout, |env| {
            env.kind == EnvelopeKind::Evt && env.method == topic && predicate(env)
        })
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

fn err_code(envelope: &Envelope) -> String {
    error_body(envelope)["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn load_general_profile() -> StrategyProfile {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/profiles/general.json");
    let text = fs::read_to_string(path).expect("general.json");
    serde_json::from_str(&text).expect("профиль general")
}

fn hello_params() -> Value {
    serde_json::to_value(HelloParams {
        client: ClientKind::Ctl,
        version: "0.1.0".to_owned(),
    })
    .unwrap()
}

#[test]
fn hello_state_subscriptions_and_errors() {
    let env = TestEnv::start(
        "basic",
        Mode::Off,
        Vec::new(),
        MockProbes::new(ProbeResult::Ok {
            latency_ms: 25,
            mbps: None,
            timings: None,
        }),
        false,
    );
    let mut a = env.client();

    // hello
    let hello: HelloResult =
        serde_json::from_value(ok_result(&a.request("h1", methods::HELLO, hello_params())))
            .unwrap();
    assert_eq!(hello.daemon_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(hello.protocol, 1);
    assert!(!hello.service);

    // get_state в Off
    let state: GetStateResult =
        serde_json::from_value(ok_result(&a.request("g1", methods::GET_STATE, json!({})))).unwrap();
    assert_eq!(state.mode, Mode::Off);
    assert_eq!(state.core_state, CoreState::Off);
    assert_eq!(state.services.len(), 19);
    assert_eq!(
        state
            .services
            .iter()
            .filter(|service| service.enabled)
            .count(),
        7
    );
    assert!(state.services.iter().all(|service| {
        let expected = if service.enabled {
            ServiceRuntime::Direct
        } else {
            ServiceRuntime::Disabled
        };
        service.runtime == expected
    }));
    assert_eq!(state.telegram.port, 1443);
    assert!(!state.subscription.configured);

    // Неизвестный метод / неверные параметры / невалидный конверт.
    assert_eq!(
        err_code(&a.request("u1", "no.such.method", json!({}))),
        "unknown_method"
    );
    assert_eq!(
        err_code(&a.request("u2", methods::SET_MODE, json!({"mode": "warp"}))),
        "bad_request"
    );
    assert_eq!(
        err_code(&a.request("u3", methods::STOP_DAEMON, json!({}))),
        "bad_request"
    );
    assert_eq!(
        err_code(&a.request("u4", methods::STOP_DAEMON, json!({"confirm": false}))),
        "bad_request"
    );
    // Методы M2/M3 → NotAvailable.
    assert_eq!(
        err_code(&a.request("m2a", methods::TELEGRAM_STATUS, json!({}))),
        "not_available"
    );
    assert_eq!(
        err_code(&a.request("m2b", methods::TELEGRAM_GET_LINK, json!({}))),
        "not_available"
    );
    assert_eq!(
        err_code(&a.request(
            "m2c",
            methods::PROXY_IMPORT_SUBSCRIPTION,
            json!({"secret": {"kind": "subscription_url", "value": "https://example.invalid/secret"}})
        )),
        "not_available"
    );
    assert_eq!(
        err_code(&a.request("m3a", methods::UPDATES_CHECK, json!({}))),
        "not_available"
    );

    // Мусорная строка → BadRequest, соединение остаётся живым.
    a.send_raw("{это не json");
    let bad = a
        .wait_for(WAIT, |env| {
            env.kind == EnvelopeKind::Resp && err_code(env) == "bad_request"
        })
        .expect("ответ на мусор");
    assert!(bad.params["error"]["message"]
        .as_str()
        .unwrap()
        .contains("JSON"));
    // Конверт с неподдерживаемой версией → BadRequest с тем же id.
    a.send_raw(r#"{"v":2,"id":"v2","kind":"cmd","method":"hello","params":{}}"#);
    let v2 = a
        .wait_for(WAIT, |env| env.kind == EnvelopeKind::Resp && env.id == "v2")
        .expect("ответ на v=2");
    assert_eq!(err_code(&v2), "bad_request");

    // Подписки: A — все темы, B — только toast.
    let sub_all: Vec<SubscribeTopic> = vec![
        SubscribeTopic::State,
        SubscribeTopic::ServiceStatus,
        SubscribeTopic::ProbeResult,
        SubscribeTopic::Log,
        SubscribeTopic::Toast,
    ];
    let resp = a.request(
        "s1",
        methods::SUBSCRIBE,
        serde_json::to_value(SubscribeParams { topics: sub_all }).unwrap(),
    );
    assert_eq!(ok_result(&resp), json!({"ok": true}));
    // Сразу после подписки приходит событие state.
    let initial_state = a.wait_event("state", WAIT).expect("state после subscribe");
    assert_eq!(initial_state.params["core_state"], json!({"state": "off"}));
    assert_eq!(initial_state.params["mode"], json!("off"));

    let mut b = env.client();
    let resp = b.request(
        "s2",
        methods::SUBSCRIBE,
        serde_json::to_value(SubscribeParams {
            topics: vec![SubscribeTopic::Toast],
        })
        .unwrap(),
    );
    assert_eq!(ok_result(&resp), json!({"ok": true}));
    // B не подписан на state → событие state ему не приходит.
    assert!(b.wait_event("state", Duration::from_millis(150)).is_none());

    // set_mode(dpi): A получает state + log; B (только toast) — ничего.
    let result: StateResult = serde_json::from_value(ok_result(&a.request(
        "m1",
        methods::SET_MODE,
        serde_json::to_value(SetModeParams { mode: Mode::Dpi }).unwrap(),
    )))
    .unwrap();
    assert_eq!(result.state, CoreState::Active);
    let state_event = a
        .wait_event_matching("state", WAIT, |env| env.params["mode"] == json!("dpi"))
        .expect("state event mode=dpi");
    assert_eq!(state_event.params["core_state"], json!({"state": "active"}));
    let log_event = a
        .wait_event_matching("log", WAIT, |env| {
            env.params["message"]
                .as_str()
                .unwrap_or_default()
                .contains("режим")
        })
        .expect("log event смены режима");
    assert!(log_event.params["message"]
        .as_str()
        .unwrap()
        .contains("dpi"));
    assert!(b.wait_event("state", Duration::from_millis(150)).is_none());
    assert!(b.wait_event("log", Duration::from_millis(50)).is_none());

    // set_service(youtube, enabled=false) → service_status и config.json на диске.
    let set_service: SetServiceResult = serde_json::from_value(ok_result(
        &a.request(
            "svc1",
            methods::SET_SERVICE,
            serde_json::to_value(SetServiceParams {
                id: "youtube".to_owned(),
                enabled: Some(false),
                route: None,
            })
            .unwrap(),
        ),
    ))
    .unwrap();
    assert!(!set_service.service.enabled);
    assert_eq!(set_service.service.runtime, ServiceRuntime::Disabled);
    let event = a
        .wait_event_matching("service_status", WAIT, |env| {
            env.params["id"] == json!("youtube")
        })
        .expect("service_status youtube");
    assert_eq!(event.params["runtime"], json!("disabled"));
    let config_text = fs::read_to_string(env.shared.paths().config_file()).expect("config.json");
    let config: Config = serde_json::from_str(&config_text).unwrap();
    assert_eq!(config.mode, Mode::Dpi);
    assert!(!config.services["youtube"].enabled);
    assert_eq!(config.services["youtube"].route, ServiceRoute::Auto);
    assert_eq!(
        err_code(
            &a.request(
                "svc2",
                methods::SET_SERVICE,
                serde_json::to_value(SetServiceParams {
                    id: "nope".to_owned(),
                    enabled: None,
                    route: Some(ServiceRoute::Direct),
                })
                .unwrap()
            )
        ),
        "not_found"
    );

    // pause в Active: состояние Paused; pause(0) снимает паузу → Active
    // (активной стратегии нет, поэтому перевалидация не запускает пробы).
    let paused: StateResult = serde_json::from_value(ok_result(&a.request(
        "p1",
        methods::PAUSE,
        serde_json::to_value(PauseParams { minutes: 30 }).unwrap(),
    )))
    .unwrap();
    assert!(matches!(paused.state, CoreState::Paused { .. }));
    let resumed: StateResult = serde_json::from_value(ok_result(&a.request(
        "p2",
        methods::PAUSE,
        serde_json::to_value(PauseParams { minutes: 0 }).unwrap(),
    )))
    .unwrap();
    assert_eq!(resumed.state, CoreState::Active);
    assert!(env.probe_calls.lock().unwrap().is_empty());

    // probe_service: события probe_result + диагностика + агрегат.
    let probe: ProbeServiceResult = serde_json::from_value(ok_result(
        &a.request(
            "pr1",
            methods::PROBE_SERVICE,
            serde_json::to_value(ProbeServiceParams {
                id: "youtube".to_owned(),
            })
            .unwrap(),
        ),
    ))
    .unwrap();
    assert_eq!(
        probe.result,
        ProbeResult::Ok {
            latency_ms: 25,
            mbps: None,
            timings: None
        }
    );
    for probe_name in ["web", "video"] {
        let event = a
            .wait_event_matching("probe_result", WAIT, |env| {
                env.params["service_id"] == json!("youtube")
                    && env.params["probe"] == json!(probe_name)
            })
            .unwrap_or_else(|| panic!("нет события probe_result для {probe_name}"));
        let parsed: ProbeResultEvent = serde_json::from_value(event.params.clone()).unwrap();
        assert_eq!(parsed.probe, probe_name);
        assert!(parsed.result.is_ok());
    }
    assert_eq!(
        err_code(
            &a.request(
                "pr2",
                methods::PROBE_SERVICE,
                serde_json::to_value(ProbeServiceParams {
                    id: "nope".to_owned(),
                })
                .unwrap()
            )
        ),
        "not_found"
    );
    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&a.request(
        "d1",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .unwrap();
    assert_eq!(diagnostics.last_probes.len(), 2);
    assert_eq!(diagnostics.last_probes[0].service_id, "youtube");
    let dpi = diagnostics.engine_status.dpi.expect("статус dpi");
    assert!(!dpi.running);
    assert_eq!(dpi.version.as_deref(), Some("2.0.0-test"));
    assert!(diagnostics.netguard_snapshot_summary.is_none());

    // export_report создаёт zip в reports/.
    let report: ExportReportResult = serde_json::from_value(ok_result(&a.request(
        "rep1",
        methods::EXPORT_REPORT,
        json!({}),
    )))
    .unwrap();
    let report_path = PathBuf::from(&report.path);
    assert!(report_path.is_file(), "отчёт не создан: {}", report.path);
    assert!(report_path.starts_with(env.shared.paths().reports_dir()));

    // set_mode(off) возвращает Off; в Off пауза игнорируется.
    let off: StateResult = serde_json::from_value(ok_result(&a.request(
        "m2",
        methods::SET_MODE,
        serde_json::to_value(SetModeParams { mode: Mode::Off }).unwrap(),
    )))
    .unwrap();
    assert_eq!(off.state, CoreState::Off);
    let paused_off: StateResult = serde_json::from_value(ok_result(&a.request(
        "p3",
        methods::PAUSE,
        serde_json::to_value(PauseParams { minutes: 30 }).unwrap(),
    )))
    .unwrap();
    assert_eq!(paused_off.state, CoreState::Off);

    // stop_daemon в консольном режиме: ok + через задержку сигнал shutdown.
    let stop = ok_result(&a.request(
        "stop1",
        methods::STOP_DAEMON,
        serde_json::to_value(StopDaemonParams { confirm: true }).unwrap(),
    ));
    assert_eq!(stop, json!({"ok": true}));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !env.shared.shutdown_signal().is_requested() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(env.shared.shutdown_signal().is_requested());
}

#[test]
fn stop_daemon_in_service_mode_is_not_available() {
    let env = TestEnv::start(
        "service",
        Mode::Off,
        Vec::new(),
        MockProbes::new(ProbeResult::Unknown),
        true,
    );
    let mut client = env.client();
    let hello: HelloResult = serde_json::from_value(ok_result(&client.request(
        "h",
        methods::HELLO,
        hello_params(),
    )))
    .unwrap();
    assert!(hello.service);
    let response = client.request(
        "stop",
        methods::STOP_DAEMON,
        serde_json::to_value(StopDaemonParams { confirm: true }).unwrap(),
    );
    assert_eq!(err_code(&response), "not_available");
    std::thread::sleep(Duration::from_millis(200));
    assert!(!env.shared.shutdown_signal().is_requested());
}

#[test]
fn pick_strategy_runs_in_background_with_events_and_netguard() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "pick",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();
    let mut observer = env.client();

    let subscribe_topics = vec![
        SubscribeTopic::State,
        SubscribeTopic::ServiceStatus,
        SubscribeTopic::ProbeResult,
        SubscribeTopic::Log,
        SubscribeTopic::Toast,
    ];
    assert_eq!(
        ok_result(
            &client.request(
                "sub",
                methods::SUBSCRIBE,
                serde_json::to_value(SubscribeParams {
                    topics: subscribe_topics.clone(),
                })
                .unwrap()
            )
        ),
        json!({"ok": true})
    );
    // Начальное state-событие (Active/Dpi, сервисы Direct).
    let initial = client.wait_event("state", WAIT).expect("начальный state");
    assert_eq!(initial.params["core_state"], json!({"state": "active"}));
    assert_eq!(initial.params["mode"], json!("dpi"));
    // Заполняем кэш представления до старта подбора.
    let before: GetStateResult = serde_json::from_value(ok_result(&observer.request(
        "g0",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(
        before
            .services
            .iter()
            .find(|s| s.id == "youtube")
            .unwrap()
            .runtime,
        ServiceRuntime::Direct
    );

    // До старта подбора cancel_pick возвращает cancelled=false (не ошибка).
    let no_pick: PickCancelResult = serde_json::from_value(ok_result(&observer.request(
        "cancel0",
        methods::CANCEL_PICK,
        json!({}),
    )))
    .unwrap();
    assert!(!no_pick.cancelled);

    // pick_strategy возвращается сразу, пробы заблокированы gate.
    let pick: PickStrategyResult = serde_json::from_value(ok_result(&client.request(
        "pick1",
        methods::PICK_STRATEGY,
        serde_json::to_value(PickStrategyParams::default()).unwrap(),
    )))
    .unwrap();
    assert!(pick.job_id.starts_with("job-"));
    assert!(gate.wait_entered(WAIT), "проба не началась");

    // Пока подбор держит мьютекс, get_state/get_diagnostics отвечают из кэша.
    let started = Instant::now();
    let during: GetStateResult = serde_json::from_value(ok_result(&observer.request(
        "g1",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "get_state заблокировался на {:?}",
        started.elapsed()
    );
    assert_eq!(during.mode, Mode::Dpi);
    let progress = during.pick.clone().expect("прогресс подбора в get_state");
    assert_eq!(progress.job_id, pick.job_id);
    assert_eq!(progress.state, PickProgressState::Running);
    assert!(
        progress
            .candidate_id
            .as_deref()
            .is_some_and(|id| id.starts_with("composed-")),
        "ожидался кандидат-композиция: {progress:?}"
    );
    assert_eq!(progress.candidate_index, 1);
    assert!(progress.candidate_total >= 1);
    assert_eq!(progress.run, 1);
    assert_eq!(progress.runs_total, 2);
    assert_eq!(progress.service_id.as_deref(), Some("youtube"));
    assert_eq!(progress.probe_name.as_deref(), Some("web"));
    assert!(progress.finished_at.is_none());
    assert!(!progress.started_at.is_empty());
    let started = Instant::now();
    let diag: DiagnosticsResult = serde_json::from_value(ok_result(&observer.request(
        "d1",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(diag.engine_status.dpi.is_some());

    // Второй pick во время выполнения → Conflict.
    let conflict = observer.request(
        "pick2",
        methods::PICK_STRATEGY,
        serde_json::to_value(PickStrategyParams::default()).unwrap(),
    );
    assert_eq!(err_code(&conflict), "conflict");

    // Отпускаем пробы: подбор завершается, движок запускается, события идут.
    gate.release();
    let dpi_event = client
        .wait_event_matching("service_status", Duration::from_secs(10), |env| {
            env.params["id"] == json!("youtube")
                && env.params["runtime"] == json!("dpi")
                && env.params["strategy_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
        })
        .expect("событие service_status youtube=dpi");
    let active_id = dpi_event.params["strategy_id"]
        .as_str()
        .expect("strategy_id в событии")
        .to_owned();
    assert!(
        active_id.starts_with("composed-"),
        "ожидалась композиция: {active_id}"
    );
    let probe_event = client
        .wait_event_matching("probe_result", Duration::from_secs(5), |env| {
            env.params["service_id"] == json!("youtube")
        })
        .expect("событие probe_result");
    assert!(probe_event.params["result"]["status"] == json!("ok"));

    // Ждём, пока фоновый поток завершит мутацию (кэш обновится).
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut final_state: Option<GetStateResult> = None;
    while Instant::now() < deadline {
        let state: GetStateResult = serde_json::from_value(ok_result(&observer.request(
            "g2",
            methods::GET_STATE,
            json!({}),
        )))
        .unwrap();
        let youtube_dpi = state
            .services
            .iter()
            .find(|s| s.id == "youtube")
            .map(|s| {
                s.runtime
                    == ServiceRuntime::Dpi {
                        strategy_id: active_id.clone(),
                    }
            })
            .unwrap_or(false);
        if youtube_dpi && state.core_state == CoreState::Active && !env.shared.is_pick_running() {
            final_state = Some(state);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let final_state = final_state.expect("подбор не завершился");
    let discord = final_state
        .services
        .iter()
        .find(|s| s.id == "discord")
        .unwrap();
    assert_eq!(
        discord.runtime,
        ServiceRuntime::Dpi {
            strategy_id: active_id.clone()
        }
    );
    let protected = final_state
        .services
        .iter()
        .find(|s| s.id == "opencode")
        .unwrap();
    assert_eq!(protected.runtime, ServiceRuntime::Direct);
    assert!(final_state.health.healthy);
    let final_progress = final_state.pick.clone().expect("итоговый прогресс подбора");
    assert_eq!(final_progress.job_id, pick.job_id);
    assert_eq!(final_progress.state, PickProgressState::Done);
    assert_eq!(
        final_progress.candidate_id.as_deref(),
        Some(active_id.as_str())
    );
    assert!(final_progress.finished_at.is_some());
    assert!(final_progress
        .message
        .as_deref()
        .unwrap_or_default()
        .contains(&active_id));

    // Движок запускался (проверка кандидата + финальный запуск выбранной
    // стратегии), NetGuard снял ровно один снапшот и пока не восстанавливал.
    {
        let observed = env.engine_observed.lock().unwrap();
        assert!(observed.starts.len() >= 2, "{:?}", observed.starts);
        assert!(
            observed
                .starts
                .iter()
                .filter(|id| id.as_str() == active_id.as_str())
                .count()
                >= 2,
            "финальная стратегия должна запускаться повторно: {:?}",
            observed.starts
        );
    }
    {
        let log = env.netguard_log.lock().unwrap();
        assert_eq!(log.captures, 1);
        assert_eq!(log.restores, 0);
    }

    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&observer.request(
        "d2",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .unwrap();
    let dpi = diagnostics.engine_status.dpi.expect("dpi status");
    assert!(dpi.running);
    assert_eq!(dpi.pid, Some(4242));
    let summary = diagnostics
        .netguard_snapshot_summary
        .expect("сводка NetGuard");
    assert!(summary.contains("timestamps=enabled"));
    assert!(!diagnostics.last_probes.is_empty());

    // state.json сохранён: история стратегий для сети/сервиса youtube.
    let state_text = fs::read_to_string(env.shared.paths().state_file()).expect("state.json");
    let persisted: State = serde_json::from_str(&state_text).unwrap();
    assert_eq!(
        persisted
            .network
            .history
            .get("youtube")
            .and_then(|h| h.best_strategy.as_deref()),
        Some(active_id.as_str())
    );

    // set_mode(off) останавливает движок и восстанавливает NetGuard.
    let off: StateResult = serde_json::from_value(ok_result(&client.request(
        "off",
        methods::SET_MODE,
        serde_json::to_value(SetModeParams { mode: Mode::Off }).unwrap(),
    )))
    .unwrap();
    assert_eq!(off.state, CoreState::Off);
    assert!(env.engine_observed.lock().unwrap().stops >= 1);
    assert_eq!(env.netguard_log.lock().unwrap().restores, 1);
    let off_state: GetStateResult = serde_json::from_value(ok_result(&observer.request(
        "g3",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(off_state.core_state, CoreState::Off);
    assert!(off_state
        .services
        .iter()
        .all(|s| s.runtime == ServiceRuntime::Direct || s.runtime == ServiceRuntime::Disabled));
    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&observer.request(
        "d3",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .unwrap();
    assert!(diagnostics.netguard_snapshot_summary.is_none());

    // pick в Off → задача создаётся и завершается Skipped (job очищается).
    let pick_off: PickStrategyResult = serde_json::from_value(ok_result(&observer.request(
        "pick3",
        methods::PICK_STRATEGY,
        json!({}),
    )))
    .unwrap();
    assert!(!pick_off.job_id.is_empty());
    let deadline = Instant::now() + Duration::from_secs(3);
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running(), "задача pick не завершилась");
    let off_pick_state = env.shared.op_get_state();
    let off_progress = off_pick_state.pick.expect("прогресс pick в Off");
    assert_eq!(off_progress.job_id, pick_off.job_id);
    assert_eq!(off_progress.state, PickProgressState::Failed);
    assert!(off_progress
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("пропущено"));
    // Неизвестный сервис в pick_strategy → NotFound.
    assert_eq!(
        err_code(&observer.request(
            "pick4",
            methods::PICK_STRATEGY,
            json!({"services": ["nope"]})
        )),
        "not_found"
    );
}

#[test]
fn pick_strategy_captures_netguard_before_engine_start() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    });
    let env = TestEnv::start(
        "pick-order",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();
    let pick: PickStrategyResult = serde_json::from_value(ok_result(&client.request(
        "pick-order",
        methods::PICK_STRATEGY,
        serde_json::to_value(PickStrategyParams::default()).unwrap(),
    )))
    .unwrap();
    assert!(pick.job_id.starts_with("job-"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running(), "подбор не завершился");
    let timeline = env.timeline.lock().unwrap_or_else(|p| p.into_inner());
    let capture = timeline
        .iter()
        .position(|event| event == "netguard.capture")
        .unwrap_or_else(|| panic!("нет netguard.capture в {timeline:?}"));
    let first_start = timeline
        .iter()
        .position(|event| event.starts_with("engine.start:"))
        .unwrap_or_else(|| panic!("нет engine.start в {timeline:?}"));
    assert!(
        capture < first_start,
        "снапшот NetGuard должен сниматься до старта первого кандидата: {timeline:?}"
    );
    // Синхронный снапшот и Snapshot из очереди оркестратора дают ровно один capture.
    assert_eq!(
        env.netguard_log
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .captures,
        1
    );
}

#[test]
fn set_mode_off_cancels_running_pick_and_allows_new_pick() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "pick-cancel",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();
    let pick: PickStrategyResult = serde_json::from_value(ok_result(&client.request(
        "pick1",
        methods::PICK_STRATEGY,
        serde_json::to_value(PickStrategyParams::default()).unwrap(),
    )))
    .unwrap();
    assert!(pick.job_id.starts_with("job-"));
    assert!(gate.wait_entered(WAIT), "проба не началась");

    let shared = Arc::clone(&env.shared);
    let (tx, rx) = std::sync::mpsc::channel();
    let mode_thread = std::thread::spawn(move || {
        let result = shared.op_set_mode(Mode::Off);
        let _ = tx.send(result);
    });
    // op_set_mode выставляет cancel ДО захвата мьютекса ядра.
    let deadline = Instant::now() + WAIT;
    while !env.shared.is_pick_cancel_requested() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        env.shared.is_pick_cancel_requested(),
        "set_mode не запросил отмену подбора"
    );
    gate.release();
    let result = rx
        .recv_timeout(WAIT)
        .expect("set_mode не завершился после отмены");
    mode_thread.join().expect("поток set_mode");
    assert_eq!(result.state, CoreState::Off);

    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !env.shared.is_pick_running(),
        "задача подбора не завершилась"
    );
    // Отмена сработала после первой пробы: остальные пробы не выполнялись.
    assert_eq!(
        env.probe_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len(),
        1
    );
    {
        let log = env.netguard_log.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.captures, 1);
        assert_eq!(log.restores, 1);
    }
    let state = env.shared.op_get_state();
    assert_eq!(state.core_state, CoreState::Off);
    assert_eq!(
        state.pick.as_ref().map(|progress| progress.state),
        Some(PickProgressState::Cancelled)
    );
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    assert_eq!(youtube.runtime, ServiceRuntime::Direct);

    // Отмена сбрасывается: после возврата в Dpi подбор запускается автоматически и проходит.
    let mode = env.shared.op_set_mode(Mode::Dpi);
    assert_eq!(mode.state, CoreState::Active);
    let state_after_mode = env.shared.op_get_state();
    let pick2 = state_after_mode
        .pick
        .expect("после возврата в Dpi должен автоматически запуститься подбор");
    assert_ne!(pick2.job_id, pick.job_id);
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !env.shared.is_pick_running(),
        "повторный подбор не завершился"
    );
    let state = env.shared.op_get_state();
    let active = active_strategy_id(&state, "youtube").expect("активная стратегия");
    assert!(active.starts_with("composed-"), "{active}");
    assert!(
        env.probe_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
            > 1
    );
}

#[test]
fn cancel_pick_cancels_running_pick_without_changing_mode_and_allows_new_pick() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "pick-cancel-ipc",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();

    // Без активного подбора cancel_pick → cancelled=false.
    let idle: PickCancelResult = serde_json::from_value(ok_result(&client.request(
        "cancel0",
        methods::CANCEL_PICK,
        json!({}),
    )))
    .unwrap();
    assert!(!idle.cancelled);

    let pick: PickStrategyResult = serde_json::from_value(ok_result(&client.request(
        "pick1",
        methods::PICK_STRATEGY,
        serde_json::to_value(PickStrategyParams::default()).unwrap(),
    )))
    .unwrap();
    assert!(gate.wait_entered(WAIT), "проба не началась");

    let during: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "g1",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    let running = during.pick.expect("pick progress during");
    assert_eq!(running.state, PickProgressState::Running);
    assert_eq!(running.job_id, pick.job_id);
    assert_eq!(running.probe_name.as_deref(), Some("web"));

    // cancel_pick отменяет подбор, не меняя режим и не дожидаясь конца пробы.
    let started = Instant::now();
    let cancel: PickCancelResult = serde_json::from_value(ok_result(&client.request(
        "cancel1",
        methods::CANCEL_PICK,
        json!({}),
    )))
    .unwrap();
    assert!(cancel.cancelled);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancel_pick заблокировался на {:?}",
        started.elapsed()
    );
    let after_cancel: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "g2",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(after_cancel.mode, Mode::Dpi);
    assert_eq!(after_cancel.core_state, CoreState::Active);

    gate.release();
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !env.shared.is_pick_running(),
        "задача подбора не завершилась после отмены"
    );

    let state = env.shared.op_get_state();
    assert_eq!(state.mode, Mode::Dpi);
    assert_eq!(state.core_state, CoreState::Active);
    let progress = state.pick.clone().expect("прогресс после отмены");
    assert_eq!(progress.job_id, pick.job_id);
    assert_eq!(progress.state, PickProgressState::Cancelled);
    assert!(progress.finished_at.is_some());
    assert!(progress
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("отменён"));
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    assert_eq!(youtube.runtime, ServiceRuntime::Direct);
    // Отмена не помечает стратегию плохой и не пишет best_strategy.
    let state_text = fs::read_to_string(env.shared.paths().state_file()).expect("state.json");
    let persisted: State = serde_json::from_str(&state_text).unwrap();
    assert!(persisted
        .network
        .history
        .get("youtube")
        .map(|history| history.best_strategy.is_none() && history.bad_strategies.is_empty())
        .unwrap_or(true));
    {
        let log = env.netguard_log.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.captures, 1);
        assert_eq!(log.restores, 1);
    }
    assert_eq!(
        env.probe_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len(),
        1,
        "после отмены оставшиеся пробы не выполнялись"
    );

    // Повторный cancel без активного подбора → false.
    let idle_again: PickCancelResult = serde_json::from_value(ok_result(&client.request(
        "cancel2",
        methods::CANCEL_PICK,
        json!({}),
    )))
    .unwrap();
    assert!(!idle_again.cancelled);

    // Новый подбор после отмены проходит штатно.
    let pick2: PickStrategyResult = serde_json::from_value(ok_result(&client.request(
        "pick2",
        methods::PICK_STRATEGY,
        json!({}),
    )))
    .unwrap();
    assert!(!pick2.job_id.is_empty());
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !env.shared.is_pick_running(),
        "повторный подбор не завершился"
    );
    let state = env.shared.op_get_state();
    let progress = state.pick.expect("прогресс повторного подбора");
    assert_eq!(progress.state, PickProgressState::Done);
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    assert_eq!(
        youtube.runtime,
        ServiceRuntime::Dpi {
            strategy_id: progress
                .candidate_id
                .clone()
                .expect("победитель в прогрессе")
        }
    );
}

#[test]
fn probe_service_aggregates_failure_and_records() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 15,
        mbps: None,
        timings: None,
    })
    .with_override(
        "youtube",
        "video",
        ProbeResult::Fail {
            class: perehod_common::ProbeClass::Throttled,
            latency_ms: 5000,
        },
    );
    let env = TestEnv::start("probe-agg", Mode::Off, Vec::new(), probes, false);
    let mut client = env.client();
    let subscribe_topics = vec![SubscribeTopic::ProbeResult];
    assert_eq!(
        ok_result(
            &client.request(
                "sub",
                methods::SUBSCRIBE,
                serde_json::to_value(SubscribeParams {
                    topics: subscribe_topics,
                })
                .unwrap()
            )
        ),
        json!({"ok": true})
    );
    let probe: ProbeServiceResult = serde_json::from_value(ok_result(
        &client.request(
            "pr",
            methods::PROBE_SERVICE,
            serde_json::to_value(ProbeServiceParams {
                id: "youtube".to_owned(),
            })
            .unwrap(),
        ),
    ))
    .unwrap();
    assert_eq!(
        probe.result,
        ProbeResult::Fail {
            class: perehod_common::ProbeClass::Throttled,
            latency_ms: 5000
        }
    );
    let events = [
        client.wait_event("probe_result", WAIT).expect("web"),
        client.wait_event("probe_result", WAIT).expect("video"),
    ];
    let names: Vec<String> = events
        .iter()
        .map(|event| event.params["probe"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, vec!["web".to_owned(), "video".to_owned()]);
    let diagnostics = env.shared.op_get_diagnostics();
    assert_eq!(diagnostics.last_probes.len(), 2);
    assert_eq!(
        diagnostics.last_probes[1].result,
        ProbeResult::Fail {
            class: perehod_common::ProbeClass::Throttled,
            latency_ms: 5000
        }
    );
}

#[test]
fn tick_detects_network_change_and_does_not_probe_in_off() {
    let obs_a = ipc_wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ipc_wifi_observation("OtherNet", "8.8.8.8");
    let id_a = obs_a.profile_id();
    let id_b = obs_b.profile_id();
    let source = MockNetworkSource::new(obs_a);
    let env = TestEnv::start_with_network(
        "tick",
        Mode::Off,
        Vec::new(),
        MockProbes::new(ProbeResult::Ok {
            latency_ms: 10,
            mbps: None,
            timings: None,
        }),
        false,
        Some(source.clone()),
        Some("route:0.0.0.0/0 via 10.0.0.1|dns:1.1.1.1"),
    );
    let now = std::time::SystemTime::now();
    // Старт создал профиль текущей сети A; legacy-поле хранит id профиля.
    let state_text = fs::read_to_string(env.shared.paths().state_file()).expect("state.json");
    let state: State = serde_json::from_str(&state_text).unwrap();
    assert_eq!(state.network.fingerprint, id_a);
    assert_eq!(state.last_mode, Mode::Off);
    assert_eq!(env.shared.op_network_profiles().profiles.len(), 1);
    assert_eq!(
        env.shared.op_network_profiles().current_id.as_deref(),
        Some(id_a.as_str())
    );

    // В Off health-тик не запускает пробы.
    env.shared.tick_once(now);
    assert!(env.probe_calls.lock().unwrap().is_empty());
    assert_eq!(env.netguard_log.lock().unwrap().captures, 0);
    assert_eq!(env.netguard_log.lock().unwrap().restores, 0);

    // Тот же отпечаток — без изменений.
    let base = std::time::Instant::now();
    assert!(env.shared.network_tick(base, now).is_none());
    let state_text = fs::read_to_string(env.shared.paths().state_file()).expect("state.json");
    let state: State = serde_json::from_str(&state_text).unwrap();
    assert_eq!(state.network.fingerprint, id_a);

    // Новая сеть: до истечения debounce ничего не меняется, затем профиль B
    // создаётся, fingerprint обновлён, история новой сети пуста, есть toast.
    let mut client = env.client();
    assert_eq!(
        ok_result(
            &client.request(
                "sub",
                methods::SUBSCRIBE,
                serde_json::to_value(SubscribeParams {
                    topics: vec![SubscribeTopic::Toast],
                })
                .unwrap()
            )
        ),
        json!({"ok": true})
    );
    source.set(obs_b);
    assert!(env
        .shared
        .network_tick(base + Duration::from_secs(3), now + Duration::from_secs(3))
        .is_none());
    assert_eq!(
        env.shared.op_network_profiles().profiles.len(),
        1,
        "до стабилизации (debounce) новый профиль ещё не создан"
    );
    let outcome = env
        .shared
        .network_tick(base + Duration::from_secs(4), now + Duration::from_secs(4))
        .expect("после debounce смена сети применяется");
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.switched);
    let toast = client
        .wait_event("toast", WAIT)
        .expect("toast о смене сети");
    assert!(toast.params["text"]
        .as_str()
        .unwrap()
        .contains("Сеть изменилась"));
    let state_text = fs::read_to_string(env.shared.paths().state_file()).expect("state.json");
    let state: State = serde_json::from_str(&state_text).unwrap();
    assert_eq!(state.network.fingerprint, id_b);
    assert!(state.network.history.is_empty());
    assert_eq!(state.last_mode, Mode::Off);
    let profiles = env.shared.op_network_profiles();
    assert_eq!(profiles.profiles.len(), 2);
    assert_eq!(profiles.current_id.as_deref(), Some(id_b.as_str()));
    assert_eq!(profiles.current_label.as_deref(), Some("Wi-Fi OtherNet"));
    assert!(env.probe_calls.lock().unwrap().is_empty());
    assert_eq!(env.netguard_log.lock().unwrap().captures, 0);
    assert_eq!(env.netguard_log.lock().unwrap().restores, 0);

    // Повторное событие без изменений не плодит тосты и профили.
    assert!(env
        .shared
        .network_tick(base + Duration::from_secs(8), now + Duration::from_secs(8))
        .is_none());
    assert!(client
        .wait_event("toast", Duration::from_millis(150))
        .is_none());
    assert_eq!(env.shared.op_network_profiles().profiles.len(), 2);
}

#[test]
fn network_profiles_ipc_lists_renames_validates_and_surfaces_corrupt_file_notice() {
    let obs = ipc_wifi_observation("HomeNet", "192.168.1.1");
    let id = obs.profile_id();
    let dir = TempDir::new("network-ipc");
    let paths = dir.paths();
    fs::create_dir_all(paths.program_data()).expect("program data");
    fs::write(paths.network_profiles_file(), b"{broken").expect("битый файл");
    let pipe = unique_pipe("network-ipc");
    let engine_observed = Arc::new(Mutex::new(EngineObserved::default()));
    let netguard_log = Arc::new(Mutex::new(NetGuardLog::default()));
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    });
    let probe_calls = probes.calls_handle();
    let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
    init.network_source = Some(MockNetworkSource::new(obs.clone()));
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Off,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        Vec::new(),
        MockEngine::new(Arc::clone(&engine_observed), Arc::clone(&timeline)),
        probes,
        NoProxy,
        Box::new(MockNetGuard::new(
            Arc::clone(&netguard_log),
            Arc::clone(&timeline),
        )),
    );
    shared.initialize_startup(Some("legacy-ipc"));
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    let env = TestEnv {
        shared,
        server: Some(server),
        pipe,
        _dir: dir,
        engine_observed,
        probe_calls,
        netguard_log,
        timeline,
    };

    // При подписке на тосты один раз приходит notice о пересоздании файла.
    let mut client = env.client();
    assert_eq!(
        ok_result(
            &client.request(
                "sub",
                methods::SUBSCRIBE,
                serde_json::to_value(SubscribeParams {
                    topics: vec![SubscribeTopic::Toast],
                })
                .unwrap()
            )
        ),
        json!({"ok": true})
    );
    let notice = client
        .wait_event("toast", WAIT)
        .expect("toast о пересоздании network-profiles.json");
    assert!(notice.params["text"]
        .as_str()
        .unwrap()
        .contains("network-profiles.json"));
    // Повторная подписка другого клиента notice уже не получает.
    let mut second = env.client();
    assert_eq!(
        ok_result(
            &second.request(
                "sub2",
                methods::SUBSCRIBE,
                serde_json::to_value(SubscribeParams {
                    topics: vec![SubscribeTopic::Toast],
                })
                .unwrap()
            )
        ),
        json!({"ok": true})
    );
    assert!(second
        .wait_event("toast", Duration::from_millis(150))
        .is_none());

    // Битый файл пересоздан и содержит созданный при старте профиль.
    let listed: NetworkProfilesResult = serde_json::from_value(ok_result(&client.request(
        "np1",
        methods::NETWORK_PROFILES,
        json!({}),
    )))
    .unwrap();
    assert_eq!(listed.profiles.len(), 1);
    assert_eq!(listed.current_id.as_deref(), Some(id.as_str()));
    assert_eq!(listed.current_label.as_deref(), Some("Wi-Fi HomeNet"));
    assert_eq!(listed.profiles[0].label, "Wi-Fi HomeNet");
    let raw = fs::read_to_string(paths.network_profiles_file()).expect("валидный файл");
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["profiles"][0]["id"], id);

    // Переименование: persist + результат + отражение в списке/файле.
    let renamed: NetworkRenameProfileResult = serde_json::from_value(ok_result(&client.request(
        "rn1",
        methods::NETWORK_RENAME_PROFILE,
        json!({"id": id, "label": "  Домашний Wi-Fi  "}),
    )))
    .unwrap();
    assert_eq!(renamed.profile.label, "Домашний Wi-Fi");
    assert_eq!(renamed.profile.id, id);
    let listed: NetworkProfilesResult = serde_json::from_value(ok_result(&client.request(
        "np2",
        methods::NETWORK_PROFILES,
        json!({}),
    )))
    .unwrap();
    assert_eq!(listed.current_label.as_deref(), Some("Домашний Wi-Fi"));
    assert_eq!(listed.profiles[0].label, "Домашний Wi-Fi");
    let reopened = NetworkProfilesStore::open_at(paths.network_profiles_file());
    assert_eq!(reopened.get(&id).unwrap().label, "Домашний Wi-Fi");

    // Валидация: пустое/длинное/управляющие символы → BadRequest, неизвестный id → NotFound.
    for (request_id, params) in [
        ("bad-empty", json!({"id": id, "label": "   "})),
        ("bad-long", json!({"id": id, "label": "x".repeat(65)})),
        ("bad-ctrl", json!({"id": id, "label": "a\nb"})),
        ("bad-missing", json!({"id": id})),
    ] {
        let response = client.request(request_id, methods::NETWORK_RENAME_PROFILE, params);
        assert_eq!(
            err_code(&response),
            "bad_request",
            "ожидался bad_request: {response:?}"
        );
    }
    let missing = client.request(
        "not-found",
        methods::NETWORK_RENAME_PROFILE,
        json!({"id": "np-missing", "label": "Сеть"}),
    );
    assert_eq!(err_code(&missing), "not_found");
    assert_eq!(
        reopened.get(&id).unwrap().label,
        "Домашний Wi-Fi",
        "ошибки не меняют сохранённое название"
    );
}

#[test]
fn custom_sites_ipc_crud_validation_file_sync_and_probe() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 30,
        mbps: None,
        timings: None,
    });
    let probe_defs = probes.probe_defs_handle();
    let env = TestEnv::start("custom-sites-ipc", Mode::Off, Vec::new(), probes, false);
    let lists_dir = env
        .shared
        .paths()
        .program_data()
        .join("engines")
        .join("zapret")
        .join("2.0.0")
        .join("lists");
    fs::create_dir_all(&lists_dir).expect("lists dir");
    let list_path = lists_dir.join("list-general-user.txt");
    let store_path = env.shared.paths().program_data().join("custom-sites.json");
    let mut client = env.client();

    let empty: CustomSitesListResult = serde_json::from_value(ok_result(&client.request(
        "l0",
        methods::CUSTOM_SITES_LIST,
        json!({}),
    )))
    .unwrap();
    assert!(empty.sites.is_empty());

    let added: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({
            "name": "  Example  ",
            "domains": "https://www.Example.com/path, example.org"
        }),
    )))
    .unwrap();
    assert_eq!(added.site.id, "custom-1");
    assert_eq!(added.site.name, "Example");
    assert_eq!(added.site.kind, CustomSiteKind::Site);
    assert_eq!(
        added.site.domains,
        vec!["example.com".to_owned(), "example.org".to_owned()]
    );
    assert!(added.site.enabled);
    assert_eq!(added.sites.len(), 1);
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(content.starts_with("co.uk\n"));
    assert!(content.contains(
        "# >>> Perehod custom domains\nexample.com\nexample.org\n# <<< Perehod custom domains\n"
    ));

    let listed: CustomSitesListResult = serde_json::from_value(ok_result(&client.request(
        "l1",
        methods::CUSTOM_SITES_LIST,
        json!({}),
    )))
    .unwrap();
    assert_eq!(listed.sites, added.sites);

    // Ошибки валидации → BadRequest с русским сообщением.
    let ip_error = client.request(
        "a2",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Bad", "domains": "1.2.3.4"}),
    );
    assert_eq!(err_code(&ip_error), "bad_request");
    assert!(error_body(&ip_error)["message"]
        .as_str()
        .unwrap()
        .contains("IP-адреса"));
    let protected_error = client.request(
        "a3",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "GH", "domains": "api.github.com"}),
    );
    assert_eq!(err_code(&protected_error), "bad_request");
    assert!(error_body(&protected_error)["message"]
        .as_str()
        .unwrap()
        .contains("контрольным сервисам"));
    assert_eq!(env.shared.op_custom_sites_list().sites.len(), 1);

    // set_enabled(false): домены исчезают из hostlist, запись остаётся.
    let disabled: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "e1",
        methods::CUSTOM_SITES_SET_ENABLED,
        json!({"id": "custom-1", "enabled": false}),
    )))
    .unwrap();
    assert!(!disabled.site.enabled);
    assert_eq!(disabled.sites.len(), 1);
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(!content.contains("example.com"));
    assert!(!content.contains("example.org"));
    assert!(content.contains("co.uk"));
    let enabled: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "e2",
        methods::CUSTOM_SITES_SET_ENABLED,
        json!({"id": "custom-1", "enabled": true}),
    )))
    .unwrap();
    assert!(enabled.site.enabled);
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(content.contains("example.com\nexample.org"));

    // probe: mock-проба получает HTTP GET https://<первый домен>/ с таймаутом 5000.
    let probe: ProbeServiceResult = serde_json::from_value(ok_result(&client.request(
        "p1",
        methods::CUSTOM_SITES_PROBE,
        json!({"id": "custom-1"}),
    )))
    .unwrap();
    assert_eq!(
        probe.result,
        ProbeResult::Ok {
            latency_ms: 30,
            mbps: None,
            timings: None
        }
    );
    {
        let defs = probe_defs.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].kind, ProbeKind::Http);
        assert_eq!(defs[0].name, "web");
        assert_eq!(defs[0].url.as_deref(), Some("https://example.com/"));
        assert_eq!(defs[0].timeout_ms, Some(5000));
    }
    {
        let calls = env.probe_calls.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            calls.as_slice(),
            &[("custom:custom-1".to_owned(), "web".to_owned())]
        );
    }

    // Неизвестный id → NotFound.
    for (id, method, params) in [
        ("n1", methods::CUSTOM_SITES_PROBE, json!({"id": "nope"})),
        ("n2", methods::CUSTOM_SITES_REMOVE, json!({"id": "nope"})),
        (
            "n3",
            methods::CUSTOM_SITES_SET_ENABLED,
            json!({"id": "nope", "enabled": false}),
        ),
    ] {
        assert_eq!(err_code(&client.request(id, method, params)), "not_found");
    }

    // remove: запись исчезает, hostlist остаётся с базовой строкой co.uk.
    let removed: CustomSitesListResult = serde_json::from_value(ok_result(&client.request(
        "r1",
        methods::CUSTOM_SITES_REMOVE,
        json!({"id": "custom-1"}),
    )))
    .unwrap();
    assert!(removed.sites.is_empty());
    assert_eq!(fs::read_to_string(&list_path).unwrap(), "co.uk\n");
    let stored: Value = serde_json::from_str(&fs::read_to_string(&store_path).unwrap()).unwrap();
    assert_eq!(stored["schema_version"], json!(1));
    assert_eq!(stored["sites"], json!([]));
    assert!(env.shared.op_custom_sites_list().sites.is_empty());
}

#[test]
fn set_quic_policy_persists_reports_in_state_and_reapplies_active_strategy() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    });
    let env = TestEnv::start(
        "quic-policy",
        Mode::Off,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();

    let state: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "g0",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(state.quic_policy, QuicPolicy::Fake);

    let changed: SetQuicPolicyResult = serde_json::from_value(ok_result(&client.request(
        "q1",
        methods::SET_QUIC_POLICY,
        json!({"policy": "block_udp443"}),
    )))
    .unwrap();
    assert_eq!(changed.policy, QuicPolicy::BlockUdp443);
    let persisted: Config = serde_json::from_str(
        &fs::read_to_string(env.shared.paths().config_file()).expect("config.json"),
    )
    .unwrap();
    assert_eq!(persisted.quic_policy, QuicPolicy::BlockUdp443);
    let state: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "g1",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(state.quic_policy, QuicPolicy::BlockUdp443);
    // В Off активной стратегии нет — фоновый reapply не запускается.
    assert!(!env.shared.is_pick_running());
    assert!(env.shared.op_get_state().pick.is_none());
    assert!(env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .is_empty());

    let invalid = client.request("q2", methods::SET_QUIC_POLICY, json!({"policy": "warp"}));
    assert_eq!(err_code(&invalid), "bad_request");
    assert_eq!(
        env.shared.op_get_state().quic_policy,
        QuicPolicy::BlockUdp443
    );

    // Включаем DPI: set_mode сам запускает фоновый подбор (истории для Dpi нет → полный перебор).
    let _ = ok_result(&client.request(
        "m1",
        methods::SET_MODE,
        serde_json::to_value(SetModeParams { mode: Mode::Dpi }).unwrap(),
    ));
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running());
    let state = env.shared.op_get_state();
    let first_job = state
        .pick
        .as_ref()
        .map(|progress| progress.job_id.clone())
        .expect("автоподбор после set_mode(Dpi)");
    assert_eq!(
        state.pick.as_ref().map(|progress| progress.job_id.as_str()),
        Some(first_job.as_str())
    );
    let starts_before = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .len();
    assert!(starts_before >= 2);

    let changed: SetQuicPolicyResult = serde_json::from_value(ok_result(&client.request(
        "q3",
        methods::SET_QUIC_POLICY,
        json!({"policy": "fake"}),
    )))
    .unwrap();
    assert_eq!(changed.policy, QuicPolicy::Fake);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut reapplied = false;
    while Instant::now() < deadline {
        let state = env.shared.op_get_state();
        if let Some(progress) = state.pick.as_ref() {
            if progress.job_id != first_job
                && progress.state == PickProgressState::Done
                && !env.shared.is_pick_running()
            {
                reapplied = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        reapplied,
        "переприменение активной стратегии после set_quic_policy не завершилось"
    );
    let starts_after = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    let state_after = env.shared.op_get_state();
    let active = active_strategy_id(&state_after, "youtube").expect("активная стратегия");
    assert!(
        starts_after[starts_before..].iter().all(|id| id == &active),
        "reapply должен перезапускать активную стратегию: {:?} vs {active}",
        &starts_after[starts_before..]
    );
    assert!(starts_after.len() > starts_before);
    assert_eq!(state_after.quic_policy, QuicPolicy::Fake);
    env.shared.shutdown();
}

#[test]
fn custom_sites_syncs_hostlist_on_daemon_startup() {
    let dir = TempDir::new("custom-startup");
    let paths = dir.paths();
    let lists_dir = paths
        .program_data()
        .join("engines")
        .join("zapret")
        .join("2.0.0")
        .join("lists");
    fs::create_dir_all(&lists_dir).expect("lists dir");
    let list_path = lists_dir.join("list-general-user.txt");
    fs::write(&list_path, "manual.example.net\n").expect("existing hostlist");
    fs::write(
        paths.program_data().join("custom-sites.json"),
        br#"{"schema_version":1,"sites":[{"id":"custom-1","name":"Saved","kind":"app","domains":["saved.example.com"],"enabled":true}]}"#,
    )
    .expect("saved custom sites");

    let shared = DaemonShared::new(
        DaemonInit::new(paths, unique_pipe("custom-startup"), false),
        Config::default(),
        State::default(),
        seed_services(),
        Vec::new(),
        MockEngine::new(
            Arc::new(Mutex::new(EngineObserved::default())),
            Arc::new(Mutex::new(Vec::new())),
        ),
        MockProbes::new(ProbeResult::Unknown),
        NoProxy,
        Box::new(MockNetGuard::new(
            Arc::new(Mutex::new(NetGuardLog::default())),
            Arc::new(Mutex::new(Vec::new())),
        )),
    );
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(content.contains("manual.example.net\n"));
    assert!(content.contains("co.uk\n"));
    assert!(content.contains(
        "# >>> Perehod custom domains\nsaved.example.com\n# <<< Perehod custom domains\n"
    ));
    let list = shared.op_custom_sites_list();
    assert_eq!(list.sites.len(), 1);
    assert_eq!(list.sites[0].id, "custom-1");
    assert_eq!(list.sites[0].kind, CustomSiteKind::App);
    drop(shared);
}

#[test]
fn custom_sites_change_reapplies_active_strategy_only_when_active() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    });
    let env = TestEnv::start(
        "custom-reapply",
        Mode::Off,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();

    // В Off активной стратегии нет: добавление записи не запускает подбор.
    let added: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Example", "domains": "example.com"}),
    )))
    .unwrap();
    assert_eq!(added.site.id, "custom-1");
    assert!(!env.shared.is_pick_running());
    assert!(env.shared.op_get_state().pick.is_none());
    assert!(env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .is_empty());

    // Включаем DPI: set_mode сам запускает фоновый подбор (истории для Dpi нет → полный перебор).
    let _ = ok_result(&client.request(
        "m1",
        methods::SET_MODE,
        serde_json::to_value(SetModeParams { mode: Mode::Dpi }).unwrap(),
    ));
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running());
    let state = env.shared.op_get_state();
    let first_job = state
        .pick
        .as_ref()
        .map(|progress| progress.job_id.clone())
        .expect("автоподбор после set_mode(Dpi)");
    assert_eq!(
        state.pick.as_ref().map(|progress| progress.job_id.as_str()),
        Some(first_job.as_str())
    );
    assert_eq!(
        state.pick.as_ref().map(|progress| progress.state),
        Some(PickProgressState::Done)
    );
    let starts_before = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .len();
    assert!(starts_before >= 2);

    // Изменение списка при активной стратегии перезапускает движок тем же кандидатом.
    let added2: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a2",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Second", "domains": "second.example.org"}),
    )))
    .unwrap();
    assert_eq!(added2.site.id, "custom-2");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut reapplied = false;
    while Instant::now() < deadline {
        let state = env.shared.op_get_state();
        if let Some(progress) = state.pick.as_ref() {
            if progress.job_id != first_job
                && progress.state == PickProgressState::Done
                && !env.shared.is_pick_running()
            {
                reapplied = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        reapplied,
        "переприменение активной стратегии не завершилось"
    );
    let starts_after = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    assert!(
        starts_after.len() > starts_before,
        "движок не перезапускался: {starts_after:?}"
    );
    let state = env.shared.op_get_state();
    let active = active_strategy_id(&state, "youtube").expect("активная стратегия");
    assert!(
        starts_after[starts_before..].iter().all(|id| id == &active),
        "reapply должен перезапускать активную стратегию: {:?} vs {active}",
        &starts_after[starts_before..]
    );
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    assert_eq!(
        youtube.runtime,
        ServiceRuntime::Dpi {
            strategy_id: active
        }
    );
    env.shared.shutdown();
}

fn custom_sites_list_path(env: &TestEnv) -> PathBuf {
    let lists_dir = env
        .shared
        .paths()
        .program_data()
        .join("engines")
        .join("zapret")
        .join("2.0.0")
        .join("lists");
    fs::create_dir_all(&lists_dir).expect("lists dir");
    lists_dir.join("list-general-user.txt")
}

fn wait_for_reapply_job(env: &TestEnv, previous_job_id: &str) -> (String, GetStateResult) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let state = env.shared.op_get_state();
        if !env.shared.is_pick_running() {
            if let Some(progress) = state.pick.as_ref() {
                if progress.job_id != previous_job_id && progress.state == PickProgressState::Done {
                    return (progress.job_id.clone(), state);
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "отложенный reapply не завершился (previous job {previous_job_id}): {state:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn custom_sites_change_during_pick_reapplies_after_pick() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "reapply-during-pick",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let list_path = custom_sites_list_path(&env);
    let mut client = env.client();
    let pick = env.shared.op_pick_strategy(None).expect("запуск подбора");
    assert!(gate.wait_entered(WAIT), "подбор должен войти в пробу");

    // Изменение списка во время активного подбора не теряется и не блокирует IPC
    // (несмотря на занятый core-мьютекс потока подбора).
    let added: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "During", "domains": "during.example.com"}),
    )))
    .unwrap();
    assert_eq!(added.site.id, "custom-1");
    assert!(env.shared.is_pick_running(), "исходный подбор ещё идёт");
    let pending = env.shared.reapply_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kind, ReapplyKind::CustomSites);
    assert_eq!(pending[0].reason, "custom_sites.add");
    assert_eq!(pending[0].coalesced, 1);
    assert!(fs::read_to_string(&list_path)
        .unwrap()
        .contains("during.example.com"));

    gate.release();
    let (_, state) = wait_for_reapply_job(&env, &pick.job_id);
    assert!(env.shared.reapply_pending().is_empty());
    let starts = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    // Полный подбор (trial кандидатов + commit) и один отложенный SingleCandidate
    // (trial + commit активной стратегии).
    let active = active_strategy_id(&state, "youtube").expect("активная стратегия");
    assert!(starts.len() >= 4, "ожидались запуски подбора: {starts:?}");
    assert_eq!(starts.last(), Some(&active), "{starts:?}");
    assert_eq!(
        starts[starts.len() - 2],
        active,
        "последние два запуска — reapply активной стратегии: {starts:?}"
    );
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    assert_eq!(
        youtube.runtime,
        ServiceRuntime::Dpi {
            strategy_id: active
        }
    );
    env.shared.shutdown();
}

#[test]
fn multiple_changes_during_pick_coalesce_into_single_reapply() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "reapply-coalesce",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let list_path = custom_sites_list_path(&env);
    let mut client = env.client();
    let pick = env.shared.op_pick_strategy(None).expect("запуск подбора");
    assert!(gate.wait_entered(WAIT), "подбор должен войти в пробу");

    let added: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "First", "domains": "first.example.com"}),
    )))
    .unwrap();
    let updated: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u1",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "name": "Second", "domains": "second.example.com"}),
    )))
    .unwrap();
    assert_eq!(updated.site.name, "Second");
    let third: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a2",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Third", "domains": "third.example.com"}),
    )))
    .unwrap();
    assert_eq!(third.site.id, "custom-2");
    let _: CustomSitesListResult = serde_json::from_value(ok_result(&client.request(
        "r1",
        methods::CUSTOM_SITES_REMOVE,
        json!({"id": "custom-2"}),
    )))
    .unwrap();
    // Вызовы пере-применения из set_quic_policy (тот же вызов, что в op_set_quic_policy)
    // во время занятого pick тоже схлопываются по ключу QuicPolicy.
    env.shared
        .reapply_active_dpi_if_needed("set_quic_policy", ReapplyKind::QuicPolicy);
    env.shared
        .reapply_active_dpi_if_needed("set_quic_policy", ReapplyKind::QuicPolicy);

    let pending = env.shared.reapply_pending();
    assert_eq!(pending.len(), 2, "last wins по ключу: {pending:?}");
    assert_eq!(pending[0].kind, ReapplyKind::CustomSites);
    assert_eq!(pending[0].reason, "custom_sites.remove");
    assert_eq!(pending[0].coalesced, 4);
    assert_eq!(pending[1].kind, ReapplyKind::QuicPolicy);
    assert_eq!(pending[1].reason, "set_quic_policy");
    assert_eq!(pending[1].coalesced, 2);
    let _ = added;

    gate.release();
    let (reapply_job, state) = wait_for_reapply_job(&env, &pick.job_id);
    // Убеждаемся, что после reapply не запустился ещё один (busy-loop отсутствует).
    std::thread::sleep(Duration::from_millis(150));
    let state_after = env.shared.op_get_state();
    assert!(!env.shared.is_pick_running());
    assert_eq!(
        state_after.pick.as_ref().map(|p| p.job_id.as_str()),
        Some(reapply_job.as_str()),
        "должен быть ровно один reapply-job"
    );
    assert!(env.shared.reapply_pending().is_empty());
    let starts = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    let active = active_strategy_id(&state, "youtube").expect("активная стратегия");
    assert!(starts.len() >= 4, "один reapply (trial+commit): {starts:?}");
    assert_eq!(starts.last(), Some(&active), "{starts:?}");
    assert_eq!(starts[starts.len() - 2], active, "{starts:?}");
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(content.contains("second.example.com"));
    assert!(!content.contains("first.example.com"));
    assert!(!content.contains("third.example.com"));
    assert_eq!(
        state
            .services
            .iter()
            .find(|service| service.id == "youtube")
            .map(|service| service.runtime.clone()),
        Some(ServiceRuntime::Dpi {
            strategy_id: active.clone()
        })
    );
    env.shared.shutdown();
}

#[test]
fn cancelled_pick_without_active_strategy_clears_reapply_queue() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "reapply-cancel-empty",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let _ = custom_sites_list_path(&env);
    let mut client = env.client();
    let pick = env.shared.op_pick_strategy(None).expect("запуск подбора");
    assert!(gate.wait_entered(WAIT));
    let _: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "During", "domains": "during.example.com"}),
    )))
    .unwrap();
    assert_eq!(env.shared.reapply_pending().len(), 1);
    assert!(env.shared.op_cancel_pick().cancelled);
    gate.release();
    let deadline = Instant::now() + WAIT;
    loop {
        let state = env.shared.op_get_state();
        let finished = !env.shared.is_pick_running()
            && state.pick.as_ref().is_some_and(|p| {
                p.job_id == pick.job_id && p.state == PickProgressState::Cancelled
            });
        if finished {
            break;
        }
        assert!(Instant::now() < deadline, "отмена подбора не завершилась");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Стратегии не было → очередь очищена, reapply не запускался.
    std::thread::sleep(Duration::from_millis(150));
    let state = env.shared.op_get_state();
    assert!(env.shared.reapply_pending().is_empty());
    assert!(!env.shared.is_pick_running());
    assert_eq!(
        state.pick.as_ref().map(|p| p.job_id.as_str()),
        Some(pick.job_id.as_str()),
        "нового reapply-job быть не должно"
    );
    let starts = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    assert_eq!(
        starts.len(),
        1,
        "только trial-старт отменённого pick: {starts:?}"
    );
    env.shared.shutdown();
}

#[test]
fn cancelled_pick_with_active_strategy_applies_reapply_queue() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "reapply-cancel-active",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let list_path = custom_sites_list_path(&env);
    let mut client = env.client();

    // Первый подбор успешно применяет general — появляется активная стратегия.
    let first = env.shared.op_pick_strategy(None).expect("первый подбор");
    assert!(gate.wait_entered(WAIT));
    gate.release();
    let deadline = Instant::now() + WAIT;
    loop {
        let state = env.shared.op_get_state();
        if !env.shared.is_pick_running()
            && state
                .pick
                .as_ref()
                .is_some_and(|p| p.job_id == first.job_id && p.state == PickProgressState::Done)
        {
            break;
        }
        assert!(Instant::now() < deadline, "первый подбор не завершился");
        std::thread::sleep(Duration::from_millis(10));
    }
    let starts_after_first = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .len();
    assert!(
        starts_after_first >= 2,
        "первый подбор: {starts_after_first}"
    );

    // Второй подбор блокируем на пробе: копим изменение, затем отменяем.
    gate.rearm();
    let second = env.shared.op_pick_strategy(None).expect("второй подбор");
    assert!(gate.wait_entered(WAIT));
    let _: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a2",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "During", "domains": "during.example.com"}),
    )))
    .unwrap();
    assert_eq!(env.shared.reapply_pending().len(), 1);
    assert!(env.shared.op_cancel_pick().cancelled);
    gate.release();
    // Отмена вернула прежнюю активную стратегию general → очередь применяется.
    let (reapply_job, state) = wait_for_reapply_job(&env, &second.job_id);
    assert_ne!(reapply_job, first.job_id);
    assert_ne!(reapply_job, second.job_id);
    assert!(env.shared.reapply_pending().is_empty());
    let starts = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    assert!(
        starts.len() >= starts_after_first + 3,
        "ожидались trial отменённого pick, восстановление активной стратегии и reapply: {starts:?}"
    );
    let active = active_strategy_id(&state, "youtube").expect("активная стратегия");
    assert!(
        starts[starts_after_first..].iter().all(|id| id == &active),
        "ожидалась прежняя активная стратегия {active}: {:?}",
        &starts[starts_after_first..]
    );
    assert!(fs::read_to_string(&list_path)
        .unwrap()
        .contains("during.example.com"));
    assert_eq!(
        state
            .services
            .iter()
            .find(|service| service.id == "youtube")
            .map(|service| service.runtime.clone()),
        Some(ServiceRuntime::Dpi {
            strategy_id: active
        })
    );
    env.shared.shutdown();
}

#[test]
fn custom_site_update_noop_does_not_trigger_reapply() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 10,
        mbps: None,
        timings: None,
    });
    let env = TestEnv::start(
        "update-noop",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let _ = custom_sites_list_path(&env);
    let mut client = env.client();
    let pick = env.shared.op_pick_strategy(None).expect("подбор");
    let deadline = Instant::now() + WAIT;
    loop {
        let state = env.shared.op_get_state();
        if !env.shared.is_pick_running()
            && state
                .pick
                .as_ref()
                .is_some_and(|p| p.job_id == pick.job_id && p.state == PickProgressState::Done)
        {
            break;
        }
        assert!(Instant::now() < deadline, "подбор не завершился");
        std::thread::sleep(Duration::from_millis(10));
    }
    let started: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Same", "domains": "same.example.com"}),
    )))
    .unwrap();
    let (reapply_job, _) = wait_for_reapply_job(&env, &pick.job_id);
    let starts_before = env
        .engine_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .len();

    // Идемпотентный update: те же значения → без пере-применения.
    let noop: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u1",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": started.site.id, "name": "Same", "domains": "same.example.com"}),
    )))
    .unwrap();
    assert_eq!(noop.site, started.site);
    std::thread::sleep(Duration::from_millis(120));
    let state = env.shared.op_get_state();
    assert!(!env.shared.is_pick_running());
    assert_eq!(
        state.pick.as_ref().map(|p| p.job_id.as_str()),
        Some(reapply_job.as_str()),
        "no-op update не должен запускать reapply"
    );
    assert_eq!(
        env.engine_observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .len(),
        starts_before
    );

    // Реальное изменение — запускает reapply.
    let changed: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u2",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": started.site.id, "name": "Changed"}),
    )))
    .unwrap();
    assert_eq!(changed.site.name, "Changed");
    let (new_job, _) = wait_for_reapply_job(&env, &reapply_job);
    assert_ne!(new_job, reapply_job);
    assert!(
        env.engine_observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .len()
            > starts_before
    );
    env.shared.shutdown();
}

#[test]
fn custom_sites_update_import_export_presets_ipc() {
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: None,
        timings: None,
    });
    let env = TestEnv::start_trusted("custom-sites-2", Mode::Off, Vec::new(), probes);
    let list_path = custom_sites_list_path(&env);
    let store_path = env.shared.paths().program_data().join("custom-sites.json");
    let mut client = env.client();

    // Пресеты: статические, с валидными доменами и предупреждением Instagram/Facebook.
    let presets: CustomSitePresetsResult = serde_json::from_value(ok_result(&client.request(
        "p1",
        methods::CUSTOM_SITES_PRESETS,
        json!({}),
    )))
    .unwrap();
    let ids: Vec<&str> = presets.presets.iter().map(|p| p.id.as_str()).collect();
    for required in ["rutracker", "instagram-facebook", "spotify", "patreon"] {
        assert!(ids.contains(&required), "нет пресета {required}: {ids:?}");
    }
    let instagram = presets
        .presets
        .iter()
        .find(|p| p.id == "instagram-facebook")
        .unwrap();
    assert!(instagram
        .warning
        .as_deref()
        .unwrap_or_default()
        .contains("резервный туннель"));
    assert!(instagram.domains.iter().any(|d| d == "instagram.com"));
    assert!(instagram.domains.iter().any(|d| d == "whatsapp.net"));

    // add + partial update + идемпотентность.
    let added: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a1",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Patreon", "domains": "patreon.com"}),
    )))
    .unwrap();
    assert_eq!(added.site.id, "custom-1");
    let renamed: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u1",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "name": "Patreon RU"}),
    )))
    .unwrap();
    assert_eq!(renamed.site.name, "Patreon RU");
    assert_eq!(renamed.site.domains, vec!["patreon.com"]);
    assert_eq!(renamed.site.kind, CustomSiteKind::Site);
    let same: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u2",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "name": "Patreon RU"}),
    )))
    .unwrap();
    assert_eq!(same.site, renamed.site);
    let domains_updated: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u3",
        methods::CUSTOM_SITES_UPDATE,
        json!({
            "id": "custom-1",
            "kind": "app",
            "domains": "https://www.patreon.com/, patreonusercontent.com"
        }),
    )))
    .unwrap();
    assert_eq!(domains_updated.site.kind, CustomSiteKind::App);
    assert_eq!(
        domains_updated.site.domains,
        vec!["patreon.com", "patreonusercontent.com"]
    );
    let content = fs::read_to_string(&list_path).unwrap();
    assert!(content.contains("patreon.com\npatreonusercontent.com"));

    // Выключение через update убирает домены из hostlist; включение возвращает.
    let disabled: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u4",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "enabled": false}),
    )))
    .unwrap();
    assert!(!disabled.site.enabled);
    assert!(!fs::read_to_string(&list_path)
        .unwrap()
        .contains("patreon.com"));
    let _: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "u5",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "enabled": true}),
    )))
    .unwrap();
    assert!(fs::read_to_string(&list_path)
        .unwrap()
        .contains("patreon.com"));

    // Ошибки update: NotFound, валидация, дубликат с другой записью.
    let missing = client.request(
        "u6",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-999", "name": "X"}),
    );
    assert_eq!(err_code(&missing), "not_found");
    let bad_name = client.request(
        "u7",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "name": "   "}),
    );
    assert_eq!(err_code(&bad_name), "bad_request");
    let protected = client.request(
        "u8",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-1", "domains": "api.github.com"}),
    );
    assert_eq!(err_code(&protected), "bad_request");
    let _second: CustomSiteResult = serde_json::from_value(ok_result(&client.request(
        "a2",
        methods::CUSTOM_SITES_ADD,
        json!({"name": "Second", "domains": "second.example.com"}),
    )))
    .unwrap();
    let duplicate = client.request(
        "u9",
        methods::CUSTOM_SITES_UPDATE,
        json!({"id": "custom-2", "domains": "patreon.com"}),
    );
    assert_eq!(err_code(&duplicate), "bad_request");
    assert!(error_body(&duplicate)["message"]
        .as_str()
        .unwrap_or_default()
        .contains("уже используется в записи «Patreon RU»"));

    // Экспорт JSON/текст (без секретов, count = число записей).
    let exported: CustomSiteExportResult = serde_json::from_value(ok_result(&client.request(
        "e1",
        methods::CUSTOM_SITES_EXPORT,
        json!({}),
    )))
    .unwrap();
    assert_eq!(exported.count, 2);
    let exported_json: Value = serde_json::from_str(&exported.json).unwrap();
    assert_eq!(exported_json["schema_version"], 1);
    assert_eq!(exported_json["sites"].as_array().unwrap().len(), 2);
    assert_eq!(exported_json["sites"][0]["name"], "Patreon RU");
    assert!(exported
        .text
        .contains("Patreon RU: patreon.com, patreonusercontent.com"));
    assert!(exported.text.contains("Second: second.example.com"));

    // Импорт JSON доверенным dev-клиентом: 1 добавлена, 2 пропущены с причинами.
    let import_data = json!({
        "schema_version": 1,
        "sites": [
            {"name": "Imported", "kind": "app", "domains": ["imported.example.com", "www.imported.example.com"], "enabled": true},
            {"name": "Dup", "kind": "site", "domains": ["patreon.com"]},
            {"name": "Bad", "kind": "site", "domains": ["api.github.com"]}
        ]
    })
    .to_string();
    let imported: CustomSiteImportResult = serde_json::from_value(ok_result(&client.request(
        "i1",
        methods::CUSTOM_SITES_IMPORT,
        json!({"data": import_data}),
    )))
    .unwrap();
    assert_eq!(imported.added, 1);
    assert_eq!(imported.skipped, 2);
    assert_eq!(imported.reasons.len(), 2);
    assert!(imported.reasons[0].reason.contains("уже используется"));
    assert!(imported.reasons[1].reason.contains("контрольным сервисам"));
    assert_eq!(imported.sites.len(), 3);
    let new_site = imported
        .sites
        .iter()
        .find(|site| site.name == "Imported")
        .unwrap();
    assert_eq!(new_site.id, "custom-3");
    assert_eq!(new_site.kind, CustomSiteKind::App);
    assert_eq!(new_site.domains, vec!["imported.example.com"]);
    assert!(fs::read_to_string(&list_path)
        .unwrap()
        .contains("imported.example.com"));

    // Повторный импорт того же экспорта: все записи — дубликаты, файлы не меняются.
    let store_before = fs::read_to_string(&store_path).unwrap();
    let duplicate_import: CustomSiteImportResult =
        serde_json::from_value(ok_result(&client.request(
            "i2",
            methods::CUSTOM_SITES_IMPORT,
            json!({"data": exported.json}),
        )))
        .unwrap();
    assert_eq!(duplicate_import.added, 0);
    assert_eq!(duplicate_import.skipped, 2);
    assert!(duplicate_import
        .reasons
        .iter()
        .all(|r| r.reason.contains("уже используется")));
    assert_eq!(fs::read_to_string(&store_path).unwrap(), store_before);

    // Импорт простого текста (доверенный клиент).
    let text_imported: CustomSiteImportResult =
        serde_json::from_value(ok_result(&client.request(
            "i3",
            methods::CUSTOM_SITES_IMPORT,
            json!({"data": "TextSite: text.example.com, www.text.example.org\n# comment\nbare.example.net\n"}),
        )))
        .unwrap();
    assert_eq!(text_imported.added, 2);
    assert_eq!(text_imported.skipped, 0);
    assert_eq!(text_imported.sites.len(), 5);
    assert!(
        text_imported
            .sites
            .iter()
            .any(|s| s.name == "TextSite"
                && s.domains == vec!["text.example.com", "text.example.org"])
    );
    assert!(text_imported
        .sites
        .iter()
        .any(|s| s.name == "bare.example.net"));

    // Битый JSON/чужая schema_version → BadRequest с русским текстом, без изменений.
    let store_before_bad = fs::read_to_string(&store_path).unwrap();
    for bad in ["{oops", "[]", r#"{"schema_version":2,"sites":[]}"#] {
        let response = client.request("i4", methods::CUSTOM_SITES_IMPORT, json!({"data": bad}));
        assert_eq!(err_code(&response), "bad_request", "{bad}: {response:?}");
    }
    assert_eq!(fs::read_to_string(&store_path).unwrap(), store_before_bad);
    env.shared.shutdown();
}

struct MockDiagnoseRunner {
    seen: Mutex<Vec<String>>,
}

impl DiagnoseRunner for MockDiagnoseRunner {
    fn run(&self, target: &DiagnoseTarget, route: &RouteSnapshot) -> DiagnosisReport {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(target.label.clone());
        DiagnosisReport::from_verdict(
            "diag-mock",
            target.label.clone(),
            target.target_kind.clone(),
            None,
            "2026-12-31T10:00:00Z",
            route.clone(),
            vec![DiagnosisStep {
                id: "l5_http".to_owned(),
                title: "HTTP-ответ и TTFB".to_owned(),
                status: StepStatus::Pass,
                class: None,
                detail: "HTTP 200".to_owned(),
                latency_ms: Some(10),
            }],
            BlockerClass::OkDirect,
            Vec::new(),
            None,
        )
    }
}

#[test]
fn diagnose_ipc_uses_runner_validates_params_and_hides_secrets() {
    let dir = TempDir::new("diagnose");
    let paths = dir.paths();
    let pipe = unique_pipe("diagnose");
    let runner = Arc::new(MockDiagnoseRunner {
        seen: Mutex::new(Vec::new()),
    });
    let mut init = DaemonInit::new(paths, pipe.clone(), false);
    init.diagnose_runner = Some(runner.clone());
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Auto,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        Vec::new(),
        MockEngine::new(
            Arc::new(Mutex::new(EngineObserved::default())),
            Arc::new(Mutex::new(Vec::new())),
        ),
        MockProbes::new(ProbeResult::Unknown),
        NoProxy,
        Box::new(MockNetGuard::new(
            Arc::new(Mutex::new(NetGuardLog::default())),
            Arc::new(Mutex::new(Vec::new())),
        )),
    );
    shared.initialize_startup(None);
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    let mut client = TestClient::connect(&pipe);

    // Сервис: берётся URL HTTP-пробы сервиса из seed, отчёт с шагами и вердиктом.
    let report: DiagnosisReport = serde_json::from_value(ok_result(&client.request(
        "d1",
        methods::DIAGNOSE,
        json!({"service": "youtube"}),
    )))
    .unwrap();
    assert_eq!(report.target, "service:youtube");
    assert_eq!(report.target_kind, "service");
    assert_eq!(report.verdict, BlockerClass::OkDirect);
    assert_eq!(report.verdict_text_ru, BlockerClass::OkDirect.verdict_ru());
    assert_eq!(report.steps.len(), 1);
    assert_eq!(report.steps[0].id, "l5_http");
    assert_eq!(report.route.mode.as_deref(), Some("auto"));
    assert_eq!(report.route.quic_policy.as_deref(), Some("fake"));

    // URL с query-секретом: в отчёт/ответ и цель раннера попадает только маска.
    let response = client.request(
        "d2",
        methods::DIAGNOSE,
        json!({"url": "https://example.com/private?token=TOPSECRET"}),
    );
    let response_text = serde_json::to_string(&response).unwrap();
    assert!(
        !response_text.contains("TOPSECRET"),
        "секрет в ответе IPC: {response_text}"
    );
    let report: DiagnosisReport = serde_json::from_value(ok_result(&response)).unwrap();
    assert_eq!(report.target, "https://example.com/••••");
    assert_eq!(report.target_kind, "url");

    {
        let seen = runner.seen.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(seen[0], "service:youtube");
        assert_eq!(seen[1], "https://example.com/••••");
        assert!(!seen.iter().any(|label| label.contains("TOPSECRET")));
    }

    // Ошибки параметров: пусто/оба поля → BadRequest, неизвестный сервис → NotFound,
    // некорректный URL → BadRequest.
    assert_eq!(
        err_code(&client.request("d3", methods::DIAGNOSE, json!({}))),
        "bad_request"
    );
    assert_eq!(
        err_code(&client.request(
            "d4",
            methods::DIAGNOSE,
            json!({"service": "youtube", "url": "https://example.com/"})
        )),
        "bad_request"
    );
    assert_eq!(
        err_code(&client.request("d5", methods::DIAGNOSE, json!({"service": "nope"}))),
        "not_found"
    );
    assert_eq!(
        err_code(&client.request(
            "d6",
            methods::DIAGNOSE,
            json!({"url": "ftp://example.com/"})
        )),
        "bad_request"
    );
    assert_eq!(
        err_code(&client.request("d7", methods::DIAGNOSE, json!({"service": "   "}))),
        "bad_request"
    );
    // Раннер не вызывался на ошибочных запросах.
    assert_eq!(
        runner.seen.lock().unwrap_or_else(|p| p.into_inner()).len(),
        2
    );
    drop(client);
    drop(server);
    shared.shutdown();
}

#[test]
fn probe_result_timings_reach_probe_service_events_and_diagnostics() {
    let timings = HttpTimings {
        dns_ms: Some(5),
        connect_ms: Some(20),
        tls_ms: Some(60),
        ttfb_ms: Some(90),
        total_ms: Some(95),
        remote_ip: Some("192.0.2.10".to_owned()),
        http_version: Some("2".to_owned()),
        http_code: Some(200),
        size_download: Some(16),
    };
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 95,
        mbps: None,
        timings: Some(timings.clone()),
    });
    let env = TestEnv::start("probe-timings", Mode::Off, Vec::new(), probes, false);
    let mut client = env.client();
    let _ = ok_result(
        &client.request(
            "s1",
            methods::SUBSCRIBE,
            serde_json::to_value(SubscribeParams {
                topics: vec![SubscribeTopic::ProbeResult],
            })
            .unwrap(),
        ),
    );
    let probed: ProbeServiceResult = serde_json::from_value(ok_result(
        &client.request(
            "p1",
            methods::PROBE_SERVICE,
            serde_json::to_value(ProbeServiceParams {
                id: "youtube".to_owned(),
            })
            .unwrap(),
        ),
    ))
    .unwrap();
    assert_eq!(probed.result.timings(), Some(&timings));

    // Событие probe_result несёт тайминги аддитивно.
    let event = client
        .wait_event_matching("probe_result", WAIT, |env| {
            env.params["service_id"] == json!("youtube")
                && env.params["result"]["timings"]["total_ms"] == json!(95)
        })
        .expect("событие probe_result с таймингами");
    let parsed: ProbeResultEvent = serde_json::from_value(event.params.clone()).unwrap();
    assert_eq!(parsed.result.timings(), Some(&timings));

    // last_probes в get_diagnostics также содержит тайминги.
    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&client.request(
        "d1",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .unwrap();
    let record = diagnostics
        .last_probes
        .iter()
        .find(|record| record.service_id == "youtube" && record.probe == "web")
        .expect("запись пробы web");
    assert_eq!(record.result.timings(), Some(&timings));
    // Старый JSON без timings в записи читается.
    let old: serde_json::Value =
        serde_json::from_str(r#"{"status":"ok","latency_ms":50}"#).unwrap();
    let old: ProbeResult = serde_json::from_value(old).unwrap();
    assert_eq!(
        old,
        ProbeResult::Ok {
            latency_ms: 50,
            mbps: None,
            timings: None
        }
    );
    env.shared.shutdown();
}

fn sample_metrics_run(
    kind: MeasurementKind,
    p50: f64,
    p95: f64,
    jitter: f64,
    sent: u32,
    recv: u32,
    down: Option<f64>,
) -> MeasurementRunSummary {
    // `at` пустой — хранилище подставит текущее время (не зависит от даты прогона тестов).
    let mut run = MeasurementRunSummary::new(kind, "", "np-test");
    run.ping.push(PingSeries {
        target: "1.1.1.1".into(),
        kind: Some("icmp".into()),
        family: ProbeFamily::V4,
        sent,
        recv,
        loss_pct: perehod_core::metrics::loss_pct(sent, recv),
        rtt_ms: PingRtt {
            min: p50,
            avg: p50,
            p50,
            p95,
            max: p95,
        },
        jitter_ms: jitter,
        buckets_ms: Vec::new(),
    });
    run.speed = down.map(|down| SpeedResult {
        down_mbps: down,
        ..SpeedResult::default()
    });
    run
}

#[test]
fn metrics_ipc_state_history_compare_and_corrupt_latest() {
    let env = TestEnv::start(
        "metrics-ipc",
        Mode::Off,
        Vec::new(),
        MockProbes::new(ProbeResult::Unknown),
        false,
    );
    let mut client = env.client();

    // Пустое состояние: latest/quality отсутствуют, история пуста.
    let empty: MetricsGetStateResult = serde_json::from_value(ok_result(&client.request(
        "m0",
        methods::METRICS_GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert!(empty.latest.is_none());
    assert!(empty.quality.is_none());
    let history: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m1",
        methods::METRICS_HISTORY,
        json!({}),
    )))
    .unwrap();
    assert!(history.runs.is_empty());

    // Валидация параметров и NotFound.
    for (id, params) in [
        ("m2", json!({"kind": "bad_kind"})),
        ("m3", json!({"limit": 0})),
    ] {
        let response = client.request(id, methods::METRICS_HISTORY, params);
        assert_eq!(err_code(&response), "bad_request", "id={id}");
    }
    let not_found = client.request(
        "m4",
        methods::METRICS_COMPARE,
        json!({"a": "run-none", "b": "latest"}),
    );
    assert_eq!(err_code(&not_found), "not_found");
    let bad_compare = client.request(
        "m5",
        methods::METRICS_COMPARE,
        json!({"a": " ", "b": "latest"}),
    );
    assert_eq!(err_code(&bad_compare), "bad_request");

    // Записываем замеры через shared (как это будет делать metrics_runtime).
    let slow = env
        .shared
        .record_metrics_run(sample_metrics_run(
            MeasurementKind::PingOnly,
            40.0,
            60.0,
            5.0,
            10,
            10,
            None,
        ))
        .expect("запись первого замера");
    assert!(slow.id.starts_with("run-"), "id={}", slow.id);
    assert!(!slow.at.is_empty());

    let mut fast = sample_metrics_run(MeasurementKind::Full, 30.0, 55.0, 4.0, 10, 10, Some(60.0));
    fast.quality = Some(perehod_common::QualityScore {
        total: 7.5,
        ..perehod_common::QualityScore::default()
    });
    let fast = env
        .shared
        .record_metrics_run(fast)
        .expect("запись второго замера");

    // Последний замер без сохранённой quality → get_state вычисляет её fallback-ом.
    let latest = env
        .shared
        .record_metrics_run(sample_metrics_run(
            MeasurementKind::PingOnly,
            41.0,
            60.0,
            5.0,
            10,
            10,
            None,
        ))
        .expect("запись третьего замера");
    let state: MetricsGetStateResult = serde_json::from_value(ok_result(&client.request(
        "m6",
        methods::METRICS_GET_STATE,
        json!({}),
    )))
    .unwrap();
    let state_latest = state.latest.expect("latest в get_state");
    assert_eq!(state_latest.id, latest.id);
    assert!(state_latest.quality.is_none());
    let expected_quality = perehod_core::metrics::quality_score_v2(&latest).unwrap();
    assert_eq!(state.quality.as_ref(), Some(&expected_quality));

    // История: свежие первыми, фильтр kind, limit и ограничение сверху.
    let all: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m7",
        methods::METRICS_HISTORY,
        json!({}),
    )))
    .unwrap();
    let ids: Vec<&str> = all.runs.iter().map(|run| run.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![latest.id.as_str(), fast.id.as_str(), slow.id.as_str()]
    );

    let ping_only: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m8",
        methods::METRICS_HISTORY,
        json!({"kind": "ping_only"}),
    )))
    .unwrap();
    let ids: Vec<&str> = ping_only.runs.iter().map(|run| run.id.as_str()).collect();
    assert_eq!(ids, vec![latest.id.as_str(), slow.id.as_str()]);

    let limited: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m9",
        methods::METRICS_HISTORY,
        json!({"limit": 1}),
    )))
    .unwrap();
    assert_eq!(limited.runs.len(), 1);
    assert_eq!(limited.runs[0].id, latest.id);

    let clamped: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m10",
        methods::METRICS_HISTORY,
        json!({"limit": 9999}),
    )))
    .unwrap();
    assert_eq!(clamped.runs.len(), 3);

    // Сравнение: better / worse / same / latest.
    let better: CompareResult = serde_json::from_value(ok_result(&client.request(
        "m11",
        methods::METRICS_COMPARE,
        json!({"a": slow.id, "b": fast.id}),
    )))
    .unwrap();
    assert_eq!(better.verdict, CompareVerdict::Better);
    assert_eq!(better.delta.ping_p50_ms, Some(-10.0));
    // У первого замера скорость не измерялась → дельта скорости отсутствует.
    assert_eq!(better.delta.down_mbps, None);
    assert!(better.delta.quality.is_some());
    assert!(better.summary.contains("Стало лучше"), "{}", better.summary);

    let worse: CompareResult = serde_json::from_value(ok_result(&client.request(
        "m12",
        methods::METRICS_COMPARE,
        json!({"a": fast.id, "b": slow.id}),
    )))
    .unwrap();
    assert_eq!(worse.verdict, CompareVerdict::Worse);
    assert!(worse.summary.contains("Стало хуже"), "{}", worse.summary);

    let same: CompareResult = serde_json::from_value(ok_result(&client.request(
        "m13",
        methods::METRICS_COMPARE,
        json!({"a": slow.id, "b": latest.id}),
    )))
    .unwrap();
    assert_eq!(same.verdict, CompareVerdict::Same);
    assert_eq!(same.delta.ping_p50_ms, Some(1.0));

    // "latest" как бонусный идентификатор: latest (p50=41) vs slow (p50=40) → same.
    let latest_alias: CompareResult = serde_json::from_value(ok_result(&client.request(
        "m14",
        methods::METRICS_COMPARE,
        json!({"a": "latest", "b": slow.id}),
    )))
    .unwrap();
    assert_eq!(latest_alias.verdict, CompareVerdict::Same);

    // Битый latest.json → get_state отдаёт None без падения, история цела.
    let latest_file = env._dir.paths().metrics_latest_file();
    fs::write(&latest_file, "{broken").unwrap();
    let broken: MetricsGetStateResult = serde_json::from_value(ok_result(&client.request(
        "m15",
        methods::METRICS_GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert!(broken.latest.is_none());
    assert!(broken.quality.is_none());
    let missing_latest = client.request(
        "m16",
        methods::METRICS_COMPARE,
        json!({"a": "latest", "b": slow.id}),
    );
    assert_eq!(err_code(&missing_latest), "not_found");
    let history_after: MetricsHistoryResult = serde_json::from_value(ok_result(&client.request(
        "m17",
        methods::METRICS_HISTORY,
        json!({}),
    )))
    .unwrap();
    assert_eq!(history_after.runs.len(), 3);

    // Новая запись восстанавливает latest.json.
    let recovered = env
        .shared
        .record_metrics_run(sample_metrics_run(
            MeasurementKind::Quick,
            35.0,
            50.0,
            2.0,
            10,
            10,
            None,
        ))
        .expect("запись после битого latest");
    let restored: MetricsGetStateResult = serde_json::from_value(ok_result(&client.request(
        "m18",
        methods::METRICS_GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(restored.latest.unwrap().id, recovered.id);
    env.shared.shutdown();
}

#[test]
fn strategy_fragments_preview_and_recompose_ipc() {
    use perehod_common::{FragmentRef, StrategyRecipe};
    use std::collections::BTreeMap;

    let env = TestEnv::start(
        "strategy-ipc",
        Mode::Dpi,
        vec![load_general_profile()],
        MockProbes::new(ProbeResult::Ok {
            latency_ms: 20,
            mbps: Some(12.0),
            timings: None,
        }),
        false,
    );
    let mut client = env.client();

    // strategy.fragments: библиотека с человеческими названиями и без внутренних фильтров.
    let fragments: StrategyFragmentsResult = serde_json::from_value(ok_result(&client.request(
        "f1",
        methods::STRATEGY_FRAGMENTS,
        json!({}),
    )))
    .unwrap();
    assert_eq!(fragments.fragments.len(), 30);
    assert!(fragments.fragments.iter().any(|fragment| {
        fragment.id == "youtube-tls-zero-multidisorder"
            && !fragment.title.is_empty()
            && !fragment.description.is_empty()
            && !fragment.tags.is_empty()
            && !fragment.for_services.is_empty()
            && !fragment.provenance.is_empty()
    }));

    // strategy.preview: валидный рецепт → профиль/provenance/argv.
    let recipe = StrategyRecipe::from_per_service(BTreeMap::from([(
        "youtube".to_owned(),
        vec![FragmentRef::new("youtube-tls-zero-multidisorder")],
    )]));
    let preview: StrategyPreviewResult = serde_json::from_value(ok_result(
        &client.request(
            "f2",
            methods::STRATEGY_PREVIEW,
            serde_json::to_value(StrategyPreviewParams {
                recipe: recipe.clone(),
            })
            .unwrap(),
        ),
    ))
    .unwrap();
    assert!(preview.profile_id.starts_with("composed-"));
    assert_eq!(preview.profile.id, preview.profile_id);
    assert_eq!(
        preview.fragment_ids,
        vec!["youtube-tls-zero-multidisorder".to_owned()]
    );
    assert!(!preview.argv.is_empty());
    assert!(!preview.profile.filters.is_empty());

    // Невалидные рецепты → BadRequest с русским текстом.
    let empty = client.request(
        "f3",
        methods::STRATEGY_PREVIEW,
        serde_json::to_value(StrategyPreviewParams {
            recipe: StrategyRecipe::new(),
        })
        .unwrap(),
    );
    assert_eq!(err_code(&empty), "bad_request");
    let message = error_body(&empty)["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(message.contains("рецепт композиции пуст"), "{message}");

    let protected = StrategyRecipe::from_per_service(BTreeMap::from([(
        "github".to_owned(),
        vec![FragmentRef::new("youtube-tls-zero-multidisorder")],
    )]));
    let bad_protected = client.request(
        "f4",
        methods::STRATEGY_PREVIEW,
        serde_json::to_value(StrategyPreviewParams { recipe: protected }).unwrap(),
    );
    assert_eq!(err_code(&bad_protected), "bad_request");
    assert!(error_body(&bad_protected)["message"]
        .as_str()
        .unwrap_or_default()
        .contains("защищён"));

    let unknown = StrategyRecipe::from_per_service(BTreeMap::from([(
        "youtube".to_owned(),
        vec![FragmentRef::new("no-such-fragment")],
    )]));
    let bad_unknown = client.request(
        "f5",
        methods::STRATEGY_PREVIEW,
        serde_json::to_value(StrategyPreviewParams { recipe: unknown }).unwrap(),
    );
    assert_eq!(err_code(&bad_unknown), "bad_request");
    assert!(error_body(&bad_unknown)["message"]
        .as_str()
        .unwrap_or_default()
        .contains("не найден"));

    // strategy.recompose: неизвестный сервис → NotFound; валидный запуск → job_id.
    let not_found = client.request(
        "r0",
        methods::STRATEGY_RECOMPOSE,
        json!({"targets": ["no-such-service"]}),
    );
    assert_eq!(err_code(&not_found), "not_found");
    let started: StrategyRecomposeResult = serde_json::from_value(ok_result(&client.request(
        "r1",
        methods::STRATEGY_RECOMPOSE,
        json!({"targets": ["youtube"]}),
    )))
    .unwrap();
    assert!(started.job_id.starts_with("job-"));
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running(), "пересборка не завершилась");
    let state: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "r2",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    let pick = state.pick.as_ref().expect("pick progress");
    assert_eq!(pick.job_id, started.job_id);
    assert_eq!(pick.state, PickProgressState::Done);
    let youtube = state
        .services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    match &youtube.runtime {
        ServiceRuntime::Dpi { strategy_id } => {
            assert!(
                strategy_id.starts_with("composed-"),
                "ожидалась композиция, получено {strategy_id}"
            );
            let composition = state
                .strategy_composition
                .as_ref()
                .expect("strategy_composition активной композиции");
            assert_eq!(
                composition.strategy_id.as_deref(),
                Some(strategy_id.as_str())
            );
            assert!(!composition.fragments.is_empty());
            assert!(composition.recipe_id.is_some());
        }
        other => panic!("ожидался DPI-маршрут: {other:?}"),
    }
    env.shared.shutdown();
}

#[test]
fn strategy_recompose_conflicts_with_running_pick() {
    let gate = ProbeGate::new(true);
    let probes = MockProbes::new(ProbeResult::Ok {
        latency_ms: 20,
        mbps: Some(12.0),
        timings: None,
    })
    .with_gate(Arc::clone(&gate));
    let env = TestEnv::start(
        "strategy-conflict",
        Mode::Dpi,
        vec![load_general_profile()],
        probes,
        false,
    );
    let mut client = env.client();
    let first: StrategyRecomposeResult = serde_json::from_value(ok_result(&client.request(
        "c1",
        methods::STRATEGY_RECOMPOSE,
        json!({}),
    )))
    .unwrap();
    assert!(first.job_id.starts_with("job-"));
    assert!(gate.wait_entered(WAIT), "проба не началась");
    let second = client.request("c2", methods::STRATEGY_RECOMPOSE, json!({}));
    assert_eq!(err_code(&second), "conflict");
    assert!(error_body(&second)["message"]
        .as_str()
        .unwrap_or_default()
        .contains("подбор стратегии уже выполняется"));
    // Прогресс виден через get_state и для recompose-задачи.
    let state: GetStateResult = serde_json::from_value(ok_result(&client.request(
        "c3",
        methods::GET_STATE,
        json!({}),
    )))
    .unwrap();
    assert_eq!(
        state.pick.as_ref().map(|pick| pick.job_id.as_str()),
        Some(first.job_id.as_str())
    );
    gate.release();
    let deadline = Instant::now() + WAIT;
    while env.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!env.shared.is_pick_running(), "пересборка не завершилась");
    env.shared.shutdown();
}
