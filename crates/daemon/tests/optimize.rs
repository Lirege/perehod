//! Интеграционные тесты оптимизатора M6.1 (T6.1.7b/T6.1.8b): `optimize.plan`,
//! `optimize.apply/keep/rollback/status`, mock-системный бэкенд без реальных
//! netsh/MTU/QUIC изменений, mock-метрики проверочного замера, событие
//! `optimize.state`, таймер 60/120 с, crash-recovery `pending.json`, история,
//! `get_state.optimization`, отчёт `optimization.json` и защита опасного метода.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use perehod_common::ipc::{events, methods};
use perehod_common::metrics::{
    DnsBenchEntry, MeasurementKind, MtuResult, PingRtt, PingSeries, RouteResult, SpeedResult,
    TraceHop,
};
use perehod_common::{
    format_rfc3339_utc, Config, DaemonPaths, Envelope, EnvelopeKind, GetStateResult,
    MeasurementRunSummary as RunSummary, Mode, NetworkCapabilities, NetworkKind,
    NetworkObservation, OptimizeAction, OptimizeApplyParams, OptimizeApplyResult, OptimizeOutcome,
    OptimizePlanResult, OptimizeProposal, OptimizeProposalKind, OptimizeRecord,
    OptimizeRecordParams, OptimizeRecordResult, OptimizeState, OptimizeStateEvent,
    OptimizeStatusResult, PingOptions, PingTarget, ProbeDef, ProbeResult, QuicPolicy, RiskLevel,
    State, SubscribeParams, SubscribeTopic, WifiInfo,
};
use perehod_core::dns_bench::DnsBenchOptions;
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_core::ping::PingTargetOutcome;
use perehod_core::speed::{SpeedOptions, SpeedtestOutcome};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::metrics_runtime::MetricsBackend;
use perehod_daemon::network_profiles::NetworkSource;
use perehod_daemon::optimize_runtime::OptimizeSystemBackend;
use perehod_daemon::optimize_store::{OptimizeLimits, OptimizeStore};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::NetSnapshot;
use perehod_win::pipe::{ClientIdentity, PipeClient, PipeError, PipeServer};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use zip::ZipArchive;

const WAIT: Duration = Duration::from_secs(10);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-opt-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-opt-{tag}-{}-{n}",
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

struct MockEngine {
    running: Option<String>,
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        self.running = Some(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.running = None;
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        self.running.as_deref()
    }
}

impl DpiEngineDiagnostics for MockEngine {
    fn process_status(&self) -> perehod_common::EngineProcessStatus {
        perehod_common::EngineProcessStatus {
            running: self.running.is_some(),
            pid: self.running.as_ref().map(|_| 4242),
            version: Some("0.0.0-test".to_owned()),
            detail: self.running.clone(),
        }
    }
}

struct NoProbes;

impl ProbeExecutor for NoProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Unknown
    }
}

struct NoNetGuard;

impl NetGuardBackend for NoNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        Ok(NetSnapshot::default())
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        Ok(())
    }
}

struct MockNetworkSource {
    observation: NetworkObservation,
}

impl MockNetworkSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            observation: NetworkObservation {
                kind: NetworkKind::Wifi,
                ssid: Some("TestNet".to_owned()),
                bssid_hash: Some("sha256:0011223344556677".to_owned()),
                gateway_oui: Some("aa-bb-cc".to_owned()),
                gateway_ip: Some("192.168.1.1".to_owned()),
                subnet: Some("192.168.1.0/24".to_owned()),
                dns_v4: vec!["192.168.1.1".to_owned()],
                dns_v6: Vec::new(),
                mtu: Some(1500),
                iface_alias: Some("Wi-Fi".to_owned()),
                iface_luid_hash: Some("sha256:luid".to_owned()),
                capabilities: NetworkCapabilities {
                    ipv4: true,
                    ipv6_global: false,
                    ipv6_working: None,
                },
            },
        })
    }
}

impl NetworkSource for MockNetworkSource {
    fn fingerprint(&self) -> String {
        self.observation.fingerprint_key()
    }

    fn observation(&self) -> NetworkObservation {
        self.observation.clone()
    }
}

struct GateState {
    entered: bool,
    released: bool,
}

struct Gate {
    state: Mutex<GateState>,
    condvar: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState {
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

    fn block(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.entered = true;
        self.condvar.notify_all();
        while !state.released {
            state = self.condvar.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }
}

struct MockMetricsState {
    ping_p50: BTreeMap<String, f64>,
    ping_calls: usize,
    mtu_calls: usize,
    fail_ping: bool,
    panic_ping: bool,
    gate: Option<Arc<Gate>>,
}

struct MockMetricsBackend {
    state: Mutex<MockMetricsState>,
    mtu_state: Arc<Mutex<Option<u16>>>,
}

impl MockMetricsBackend {
    fn new(mtu_state: Arc<Mutex<Option<u16>>>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockMetricsState {
                ping_p50: BTreeMap::from([
                    ("gateway".to_owned(), 10.0),
                    ("dns".to_owned(), 20.0),
                    ("youtube".to_owned(), 30.0),
                    ("discord".to_owned(), 30.0),
                ]),
                ping_calls: 0,
                mtu_calls: 0,
                fail_ping: false,
                panic_ping: false,
                gate: None,
            }),
            mtu_state,
        })
    }

    fn set_ping(&self, pairs: &[(&str, f64)]) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.ping_p50.clear();
        for (target, p50) in pairs {
            state.ping_p50.insert((*target).to_owned(), *p50);
        }
    }

    fn set_fail_ping(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_ping = fail;
    }

    fn set_panic_ping(&self, panic: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .panic_ping = panic;
    }

    fn set_gate(&self, gate: Option<Arc<Gate>>) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).gate = gate;
    }
}

impl MetricsBackend for MockMetricsBackend {
    fn run_ping(
        &self,
        targets: &[PingTarget],
        options: &PingOptions,
    ) -> Result<Vec<PingTargetOutcome>, String> {
        let (gate, panic, fail, values) = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.ping_calls += 1;
            (
                state.gate.clone(),
                state.panic_ping,
                state.fail_ping,
                state.ping_p50.clone(),
            )
        };
        if let Some(gate) = gate {
            gate.block();
        }
        if panic {
            panic!("mock panic in validation ping");
        }
        if fail {
            return Err("mock: сбой проверочного замера".to_owned());
        }
        let samples = options.samples.max(1);
        let outcomes = targets
            .iter()
            .map(|target| {
                let base = values.get(&target.id).copied().unwrap_or(30.0);
                let rtts: Vec<f64> = vec![base; samples as usize];
                let series = perehod_core::metrics::build_ping_series(
                    target.id.clone(),
                    Some("icmp".to_owned()),
                    perehod_common::ProbeFamily::V4,
                    samples,
                    &rtts,
                );
                PingTargetOutcome {
                    target_id: target.id.clone(),
                    series,
                    samples: Vec::new(),
                    notes: Vec::new(),
                }
            })
            .collect();
        Ok(outcomes)
    }

    fn run_speed(
        &self,
        _endpoints: &perehod_common::SpeedtestEndpointsFile,
        _options: &SpeedOptions,
    ) -> Result<SpeedtestOutcome, String> {
        Ok(SpeedtestOutcome {
            result: Some(SpeedResult {
                down_mbps: 60.0,
                ..SpeedResult::default()
            }),
            notes: Vec::new(),
        })
    }

    fn run_dns(
        &self,
        _providers: &perehod_common::DnsProvidersFile,
        _domains: &[String],
        _options: &DnsBenchOptions,
    ) -> Result<Vec<DnsBenchEntry>, String> {
        Ok(vec![DnsBenchEntry {
            resolver: "system".to_owned(),
            kind: perehod_common::DnsResolverKind::System,
            p50_ms: Some(10.0),
            p95_ms: Some(12.0),
            ok: true,
            mismatch: false,
            spoof_suspect: false,
            error: None,
        }])
    }

    fn run_mtu(
        &self,
        iface_mtu: Option<u32>,
        targets: &[String],
        _timeout: Duration,
    ) -> Result<MtuResult, String> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.mtu_calls += 1;
        }
        let effective = self
            .mtu_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(u32::from)
            .or(iface_mtu);
        let mut pmtu = BTreeMap::new();
        for target in targets {
            pmtu.insert(target.clone(), 1400u32);
        }
        let recommended = if effective == Some(1500) {
            Some(1400)
        } else {
            None
        };
        Ok(MtuResult {
            iface_mtu: effective,
            pmtu_by_target: pmtu,
            recommended,
        })
    }

    fn run_trace(
        &self,
        target: &str,
        _max_hops: u8,
        _timeout: Duration,
    ) -> Result<RouteResult, String> {
        Ok(RouteResult {
            target: target.to_owned(),
            hops: vec![TraceHop {
                ttl: 1,
                addr: Some("192.168.1.1".to_owned()),
                rtt_ms: Some(1.0),
                loss_pct: None,
            }],
            note: None,
        })
    }

    fn wifi(&self) -> Option<WifiInfo> {
        None
    }

    fn iface_mtu(&self) -> Option<u32> {
        self.mtu_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(u32::from)
            .or(Some(1500))
    }
}

#[derive(Default)]
struct MockOptimizeState {
    refresh_calls: usize,
    apply_mtu_calls: Vec<(String, u16)>,
    restore_mtu_calls: Vec<(String, u32)>,
    tcp_calls: Vec<(String, String)>,
    autotune: Option<String>,
    fail_refresh: bool,
    fail_apply_mtu: bool,
    fail_restore_mtu: bool,
    fail_tcp: bool,
}

struct MockOptimizeBackend {
    state: Mutex<MockOptimizeState>,
    mtu_state: Arc<Mutex<Option<u16>>>,
}

impl MockOptimizeBackend {
    fn new(mtu_state: Arc<Mutex<Option<u16>>>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockOptimizeState::default()),
            mtu_state,
        })
    }

    fn set_autotune(&self, value: Option<&str>) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .autotune = value.map(str::to_owned);
    }

    fn set_fail_apply_mtu(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_apply_mtu = fail;
    }

    fn set_fail_restore_mtu(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_restore_mtu = fail;
    }

    fn set_fail_tcp(&self, fail: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_tcp = fail;
    }

    fn refresh_calls(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .refresh_calls
    }

    fn apply_mtu_calls(&self) -> Vec<(String, u16)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .apply_mtu_calls
            .clone()
    }

    fn restore_mtu_calls(&self) -> Vec<(String, u32)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .restore_mtu_calls
            .clone()
    }

    fn tcp_calls(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .tcp_calls
            .clone()
    }

    fn autotune(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .autotune
            .clone()
    }
}

impl OptimizeSystemBackend for MockOptimizeBackend {
    fn set_tcp_global(&self, name: &str, value: &str) -> Result<(), String> {
        if !name.eq_ignore_ascii_case("autotuninglevel") {
            return Err(format!("mock: неожиданный TCP-параметр {name}"));
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.tcp_calls.push((name.to_owned(), value.to_owned()));
        if state.fail_tcp {
            return Err("mock: сбой установки TCP-параметра".to_owned());
        }
        state.autotune = Some(value.to_owned());
        Ok(())
    }

    fn current_autotuninglevel(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .autotune
            .clone()
    }

    fn apply_mtu(&self, iface_alias: &str, mtu: u16) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.apply_mtu_calls.push((iface_alias.to_owned(), mtu));
        if state.fail_apply_mtu {
            return Err("mock: сбой применения MTU".to_owned());
        }
        *self.mtu_state.lock().unwrap_or_else(|p| p.into_inner()) = Some(mtu);
        Ok(())
    }

    fn restore_mtu(&self, iface_alias: &str, mtu: u32) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.restore_mtu_calls.push((iface_alias.to_owned(), mtu));
        if state.fail_restore_mtu {
            return Err("mock: сбой отката MTU".to_owned());
        }
        *self.mtu_state.lock().unwrap_or_else(|p| p.into_inner()) = Some(mtu as u16);
        Ok(())
    }

    fn refresh_netguard_snapshot(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.refresh_calls += 1;
        if state.fail_refresh {
            return Err("mock: сбой снимка NetGuard".to_owned());
        }
        Ok(())
    }
}

type Shared = Arc<DaemonShared<MockEngine, NoProbes, NoProxy>>;

struct TestEnv {
    shared: Shared,
    server: Option<PipeServer>,
    pipe: String,
    _dir: TempDir,
    paths: DaemonPaths,
    profile_id: String,
    metrics: Arc<MockMetricsBackend>,
    actions: Arc<MockOptimizeBackend>,
    mtu_state: Arc<Mutex<Option<u16>>>,
}

impl TestEnv {
    fn start(tag: &str) -> Self {
        Self::build(tag, true, |_| {})
    }

    fn start_untrusted(tag: &str) -> Self {
        Self::build(tag, false, |_| {})
    }

    fn start_with_pending(tag: &str, record: &OptimizeRecord) -> Self {
        let record = record.clone();
        Self::build(tag, true, move |paths| {
            let store = OptimizeStore::open_at(paths.optimization_dir(), OptimizeLimits::default());
            store.save_pending(&record).expect("save pending fixture");
        })
    }

    fn build(tag: &str, trusted: bool, pre: impl FnOnce(&DaemonPaths)) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let pipe = unique_pipe(tag);
        let source = MockNetworkSource::new();
        let profile_id = source.observation().profile_id();
        let mtu_state = Arc::new(Mutex::new(Some(1500u16)));
        let metrics = MockMetricsBackend::new(Arc::clone(&mtu_state));
        let actions = MockOptimizeBackend::new(Arc::clone(&mtu_state));
        pre(&paths);
        let config = Config {
            mode: Mode::Dpi,
            ..Config::default()
        };
        let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
        init.network_source = Some(source);
        init.metrics_backend = Some(metrics.clone());
        let actions_dyn: Arc<dyn OptimizeSystemBackend> = actions.clone();
        init.optimize_actions = Some(actions_dyn);
        let identity = if trusted {
            ClientIdentity {
                pid: std::process::id(),
                session_id: perehod_win::session::current_session_id().unwrap_or(1),
                image_path: std::env::current_exe()
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned()),
            }
        } else {
            ClientIdentity {
                pid: 999_999,
                session_id: 0,
                image_path: Some(r"C:\Temp\evil.exe".to_owned()),
            }
        };
        init.client_identity_provider = Some(Arc::new(move |_, _| Some(identity.clone())));
        let shared = DaemonShared::new(
            init,
            config,
            State::default(),
            perehod_common::seed_services(),
            Vec::new(),
            MockEngine { running: None },
            NoProbes,
            NoProxy,
            Box::new(NoNetGuard),
        );
        shared.initialize_startup(Some("legacy-fingerprint"));
        let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
        Self {
            shared,
            server: Some(server),
            pipe,
            _dir: dir,
            paths,
            profile_id,
            metrics,
            actions,
            mtu_state,
        }
    }

    fn client(&self) -> TestClient {
        TestClient::connect(&self.pipe)
    }

    fn record_run(&self, ping: &[(&str, f64)], mtu: Option<MtuResult>) -> String {
        let mut run = RunSummary::new(
            MeasurementKind::Full,
            format_rfc3339_utc(SystemTime::now()),
            self.profile_id.clone(),
        );
        run.ping = ping
            .iter()
            .map(|(target, p50)| series(target, *p50))
            .collect();
        run.mtu = mtu;
        let saved = self
            .shared
            .record_metrics_run(run)
            .expect("записать замер-фикстуру");
        saved.id
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
    }
}

fn series(target: &str, p50: f64) -> PingSeries {
    PingSeries {
        target: target.to_owned(),
        kind: Some("icmp".to_owned()),
        sent: 10,
        recv: 10,
        loss_pct: 0.0,
        rtt_ms: PingRtt {
            min: p50,
            avg: p50,
            p50,
            p95: p50,
            max: p50,
        },
        jitter_ms: 0.0,
        buckets_ms: Vec::new(),
        ..PingSeries::default()
    }
}

fn mtu_result(iface_mtu: u32, recommended: Option<u32>) -> MtuResult {
    let mut pmtu = BTreeMap::new();
    pmtu.insert("1.1.1.1".to_owned(), 1400u32);
    MtuResult {
        iface_mtu: Some(iface_mtu),
        pmtu_by_target: pmtu,
        recommended,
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

    fn send_cmd(&mut self, id: &str, method: &str, params: Value) {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).expect("json"))
            .expect("отправка строки");
    }

    fn recv_envelope(&mut self, timeout: Duration) -> Option<Envelope> {
        match self.client.recv_line(timeout) {
            Ok(Some(line)) => Some(serde_json::from_str(&line).expect("конверт")),
            Ok(None) | Err(PipeError::Disconnected) => None,
            Err(error) => panic!("ошибка pipe: {error}"),
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        self.send_cmd(id, method, params);
        let deadline = Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет ответа на {method} (id={id})");
            let envelope = self
                .recv_envelope(remaining)
                .unwrap_or_else(|| panic!("pipe закрыт до ответа на {method}"));
            if envelope.kind == EnvelopeKind::Resp && envelope.id == id {
                return envelope;
            }
            self.pending.push_back(envelope);
        }
    }

    fn call<T: DeserializeOwned>(
        &mut self,
        id: &str,
        method: &str,
        params: Value,
    ) -> Result<T, Value> {
        let envelope = self.request(id, method, params);
        if envelope.params.get("ok") == Some(&json!(true)) {
            let result = envelope
                .params
                .get("result")
                .cloned()
                .unwrap_or(Value::Null);
            Ok(serde_json::from_value(result).expect("результат IPC"))
        } else {
            Err(envelope.params.get("error").cloned().unwrap_or(Value::Null))
        }
    }

    fn subscribe_optimize(&mut self) {
        let ok: Value = self
            .call(
                "sub-opt",
                methods::SUBSCRIBE,
                json!(SubscribeParams {
                    topics: vec![SubscribeTopic::Optimize],
                }),
            )
            .expect("subscribe optimize");
        assert_eq!(ok, json!({"ok": true}));
    }

    fn get_state(&mut self) -> GetStateResult {
        self.call("state", methods::GET_STATE, json!({}))
            .expect("get_state")
    }

    fn plan(&mut self, run_id: Option<&str>) -> Result<OptimizePlanResult, Value> {
        let params = match run_id {
            Some(run_id) => json!({"run_id": run_id}),
            None => json!({}),
        };
        self.call("plan", methods::OPTIMIZE_PLAN, params)
    }

    fn apply(&mut self, proposal_id: &str, confirm: bool) -> Result<OptimizeApplyResult, Value> {
        self.call(
            "apply",
            methods::OPTIMIZE_APPLY,
            json!(OptimizeApplyParams {
                proposal_id: proposal_id.to_owned(),
                confirm,
            }),
        )
    }

    fn keep(&mut self, record_id: &str) -> Result<OptimizeRecordResult, Value> {
        self.call(
            "keep",
            methods::OPTIMIZE_KEEP,
            json!(OptimizeRecordParams {
                record_id: record_id.to_owned(),
            }),
        )
    }

    fn rollback(&mut self, record_id: &str) -> Result<OptimizeRecordResult, Value> {
        self.call(
            "rollback",
            methods::OPTIMIZE_ROLLBACK,
            json!(OptimizeRecordParams {
                record_id: record_id.to_owned(),
            }),
        )
    }

    fn optimize_status(&mut self) -> OptimizeStatusResult {
        self.call("opt-status", methods::OPTIMIZE_STATUS, json!({}))
            .expect("optimize.status")
    }

    fn wait_optimize_state<F>(&mut self, timeout: Duration, mut predicate: F) -> OptimizeRecord
    where
        F: FnMut(&OptimizeRecord) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(position) = self.pending.iter().position(|envelope| {
                envelope.kind == EnvelopeKind::Evt
                    && envelope.method == events::OPTIMIZE_STATE
                    && serde_json::from_value::<OptimizeStateEvent>(envelope.params.clone())
                        .is_ok_and(|event| predicate(&event.record))
            }) {
                let envelope = self.pending.remove(position).expect("event");
                return serde_json::from_value::<OptimizeStateEvent>(envelope.params)
                    .expect("optimize.state")
                    .record;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "нет подходящего события optimize.state"
            );
            let envelope = self
                .recv_envelope(remaining)
                .expect("pipe закрыт до события optimize.state");
            if envelope.kind == EnvelopeKind::Evt && envelope.method == events::OPTIMIZE_STATE {
                if let Ok(event) =
                    serde_json::from_value::<OptimizeStateEvent>(envelope.params.clone())
                {
                    if predicate(&event.record) {
                        return event.record;
                    }
                }
                self.pending.push_back(envelope);
            }
        }
    }
}

fn error_code(error: &Value) -> &str {
    error.get("code").and_then(Value::as_str).unwrap_or("")
}

fn error_message(error: &Value) -> &str {
    error.get("message").and_then(Value::as_str).unwrap_or("")
}

fn history_records(paths: &DaemonPaths) -> Vec<OptimizeRecord> {
    let store = OptimizeStore::open_at(paths.optimization_dir(), OptimizeLimits::default());
    store.history(200)
}

fn pending_record(paths: &DaemonPaths) -> Option<OptimizeRecord> {
    OptimizeStore::open_at(paths.optimization_dir(), OptimizeLimits::default()).load_pending()
}

fn tcp_proposal_record(id: &str, state: OptimizeState) -> OptimizeRecord {
    let now = SystemTime::now();
    OptimizeRecord {
        id: id.to_owned(),
        proposal: OptimizeProposal {
            id: "prop-old-1".to_owned(),
            kind: OptimizeProposalKind::TcpDefaults,
            title: "Вернуть автоподбор TCP в норму (normal)".to_owned(),
            reason: "autotuninglevel restricted".to_owned(),
            expected_effect: "Сброс к дефолту Windows".to_owned(),
            risk: RiskLevel::Medium,
            reversible: true,
            requires_confirm: true,
            before: json!({"autotuninglevel": "restricted"}),
            action: OptimizeAction::ResetTcpParameter {
                name: "autotuninglevel".to_owned(),
                value: "normal".to_owned(),
            },
        },
        before_run_id: "run-old".to_owned(),
        after_run_id: None,
        state,
        outcome: None,
        applied_at: format_rfc3339_utc(now),
        rollback_at: Some(format_rfc3339_utc(now + Duration::from_secs(120))),
        finished_at: None,
        error: None,
        effect_confirmed: None,
        effect_summary: None,
    }
}

#[test]
fn plan_uses_recorded_run_mtu_tcp_and_errors_without_run() {
    let env = TestEnv::start("plan");
    let mut client = env.client();
    env.actions.set_autotune(None);

    // Нет замеров — ошибка с русской подсказкой.
    let error = client.plan(None).expect_err("без замеров");
    assert!(
        matches!(error_code(&error), "not_found" | "bad_request"),
        "{error:?}"
    );
    assert!(error_message(&error).contains("нет замеров"));
    assert!(error_message(&error).contains("metrics.run"));

    // YouTube p50 620 → QuicPolicy proposal (Low, before fake).
    let run_quic = env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan quic");
    assert_eq!(plan.proposals.len(), 1, "{:?}", plan.proposals);
    let quic = &plan.proposals[0];
    assert_eq!(quic.kind, OptimizeProposalKind::QuicPolicy);
    assert_eq!(quic.risk, RiskLevel::Low);
    assert!(!quic.requires_confirm);
    assert_eq!(quic.before, json!({"quic_policy": "fake"}));
    assert!(quic.id.starts_with("prop-"));
    assert!(quic.title.contains("QUIC"));
    assert!(quic.reason.contains("620.0"));
    // Явный run_id и неизвестный run_id.
    let same = client.plan(Some(&run_quic)).expect("plan run_id");
    assert_eq!(same.proposals, plan.proposals);
    let missing = client.plan(Some("run-missing")).expect_err("нет run");
    assert_eq!(error_code(&missing), "not_found");

    // MTU recommended 1400 при iface 1500 → Medium, requires_confirm, before.
    let run_mtu = env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)],
        Some(mtu_result(1500, Some(1400))),
    );
    let plan = client.plan(None).expect("plan mtu");
    assert_eq!(plan.proposals.len(), 1, "{:?}", plan.proposals);
    let mtu = &plan.proposals[0];
    assert_eq!(mtu.kind, OptimizeProposalKind::Mtu);
    assert_eq!(mtu.risk, RiskLevel::Medium);
    assert!(mtu.requires_confirm);
    assert_eq!(mtu.title, "Уменьшить MTU до 1400");
    assert_eq!(
        mtu.action,
        OptimizeAction::SetInterfaceMtu {
            interface_luid_hash: "sha256:luid".to_owned(),
            mtu: 1400,
        }
    );
    assert_eq!(
        mtu.before,
        json!({"interface_mtu": 1500, "iface_luid_hash": "sha256:luid"})
    );
    assert!(mtu.id.ends_with("-1"));
    assert!(mtu.id.contains(&run_mtu));

    // autotuninglevel restricted → TcpDefaults (Medium, только normal).
    env.actions.set_autotune(Some("restricted"));
    env.record_run(&[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)], None);
    let plan = client.plan(None).expect("plan tcp");
    assert_eq!(plan.proposals.len(), 1, "{:?}", plan.proposals);
    let tcp = &plan.proposals[0];
    assert_eq!(tcp.kind, OptimizeProposalKind::TcpDefaults);
    assert_eq!(tcp.risk, RiskLevel::Medium);
    assert!(tcp.requires_confirm);
    assert_eq!(
        tcp.action,
        OptimizeAction::ResetTcpParameter {
            name: "autotuninglevel".to_owned(),
            value: "normal".to_owned(),
        }
    );
    assert_eq!(tcp.before, json!({"autotuninglevel": "restricted"}));
}

#[test]
fn apply_quic_confirm_validation_keep_conflict_and_events() {
    let env = TestEnv::start("quic-keep");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    assert!(client.get_state().optimization.is_none());

    env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();

    // confirm=false → BadRequest, система не меняется.
    let error = client.apply(&proposal_id, false).expect_err("без confirm");
    assert_eq!(error_code(&error), "bad_request");
    assert!(error_message(&error).contains("подтверждение"));
    assert_eq!(client.get_state().quic_policy, QuicPolicy::Fake);
    assert!(pending_record(&env.paths).is_none());

    // Проверочный замер даст улучшенный YouTube (620 → 300 мс).
    env.metrics.set_ping(&[
        ("gateway", 5.0),
        ("dns", 20.0),
        ("youtube", 300.0),
        ("discord", 30.0),
    ]);
    let applied = client.apply(&proposal_id, true).expect("apply");
    let record_id = applied.record.id.clone();
    assert_eq!(applied.record.state, OptimizeState::PendingKeep);
    assert!(applied.record.id.starts_with("opt-"));
    assert!(applied.rollback_at.is_some());
    assert_eq!(applied.record.rollback_at, applied.rollback_at);
    assert_eq!(client.get_state().quic_policy, QuicPolicy::BlockUdp443);
    assert_eq!(
        pending_record(&env.paths).map(|record| record.id),
        Some(record_id.clone())
    );
    let pending_event = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::PendingKeep
    });
    assert_eq!(pending_event.state, OptimizeState::PendingKeep);

    // Автоматическая фоновая проверка эффекта: эффект подтверждён → остаётся PendingKeep.
    let validated = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    assert_eq!(validated.state, OptimizeState::PendingKeep);
    assert!(validated.after_run_id.is_some());
    assert!(validated
        .effect_summary
        .as_deref()
        .unwrap_or("")
        .contains("YouTube p50"));
    let after_run_id = validated.after_run_id.clone().expect("after_run_id");
    let after_store = {
        let metrics_store = perehod_daemon::metrics_store::MetricsStore::open(&env.paths);
        metrics_store.get_run(&after_run_id)
    };
    let after_run = after_store.expect("проверочный замер сохранён");
    assert_eq!(after_run.kind, MeasurementKind::Quick);
    assert!(after_run
        .notes
        .iter()
        .any(|note| note.contains("проверочный замер оптимизации")));

    // get_state.optimization: активная/ожидающая запись + последняя оценка качества.
    let state = client.get_state();
    let optimization = state.optimization.expect("optimization в get_state");
    assert_eq!(
        optimization.active_record.as_ref().map(|r| r.id.as_str()),
        Some(record_id.as_str())
    );
    assert_eq!(
        optimization.pending.as_ref().map(|r| r.id.as_str()),
        Some(record_id.as_str())
    );
    assert!(optimization.last_quality.is_some());

    // Повторный apply при pending → Conflict.
    let conflict = client
        .apply(&proposal_id, true)
        .expect_err("повторный apply");
    assert_eq!(error_code(&conflict), "conflict");
    // Чужой proposal_id (после снятия pending) → NotFound проверяется ниже.

    // keep → Kept, история, pending удалён, событие.
    let kept = client.keep(&record_id).expect("keep");
    assert_eq!(kept.record.state, OptimizeState::Kept);
    assert_eq!(kept.record.outcome, Some(OptimizeOutcome::Kept));
    assert!(kept.record.finished_at.is_some());
    assert!(pending_record(&env.paths).is_none());
    let history = history_records(&env.paths);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, record_id);
    assert_eq!(history[0].state, OptimizeState::Kept);
    let status = client.optimize_status();
    assert_eq!(
        status.record.as_ref().map(|r| r.id.as_str()),
        Some(record_id.as_str())
    );
    assert_eq!(
        status.record.as_ref().map(|r| r.state),
        Some(OptimizeState::Kept)
    );
    assert!(status.pending.is_none());
    let keep_event = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::Kept
    });
    assert_eq!(keep_event.outcome, Some(OptimizeOutcome::Kept));
    let state = client.get_state();
    let optimization = state.optimization.expect("optimization");
    assert!(optimization.pending.is_none());
    assert_eq!(
        optimization.active_record.as_ref().map(|r| r.state),
        Some(OptimizeState::Kept)
    );

    // keep неизвестной записи → NotFound; apply proposal из старого плана после keep.
    let error = client.keep("opt-missing").expect_err("keep missing");
    assert_eq!(error_code(&error), "not_found");
    // Повторный apply после keep того же proposal из last_plan возможен (новый pending),
    // но неизвестный proposal → NotFound.
    let error = client
        .apply("prop-missing-1", true)
        .expect_err("apply missing");
    assert_eq!(error_code(&error), "not_found");
}

#[test]
fn validation_in_progress_conflicts_apply_keep_and_rollback() {
    let env = TestEnv::start("conflict");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();
    env.metrics.set_ping(&[
        ("gateway", 5.0),
        ("dns", 20.0),
        ("youtube", 300.0),
        ("discord", 30.0),
    ]);
    let gate = Gate::new();
    env.metrics.set_gate(Some(Arc::clone(&gate)));
    let applied = client.apply(&proposal_id, true).expect("apply");
    let record_id = applied.record.id.clone();
    assert_eq!(applied.record.state, OptimizeState::PendingKeep);
    assert!(
        gate.wait_entered(Duration::from_secs(5)),
        "проверочный замер не стартовал"
    );
    // Пока идёт проверка эффекта: apply/keep/rollback → Conflict.
    let conflict = client
        .apply(&proposal_id, true)
        .expect_err("apply во время проверки");
    assert_eq!(error_code(&conflict), "conflict");
    let conflict = client.keep(&record_id).expect_err("keep во время проверки");
    assert_eq!(error_code(&conflict), "conflict");
    assert!(error_message(&conflict).contains("проверка"));
    let conflict = client
        .rollback(&record_id)
        .expect_err("rollback во время проверки");
    assert_eq!(error_code(&conflict), "conflict");
    gate.release();
    let validated = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    assert_eq!(validated.state, OptimizeState::PendingKeep);
    // После завершения проверки keep работает.
    let kept = client.keep(&record_id).expect("keep после проверки");
    assert_eq!(kept.record.state, OptimizeState::Kept);
}

#[test]
fn apply_quic_no_effect_rolls_back_no_effect() {
    let env = TestEnv::start("quic-noeffect");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();
    env.metrics.set_ping(&[
        ("gateway", 5.0),
        ("dns", 20.0),
        ("youtube", 648.0),
        ("discord", 30.0),
    ]);
    let applied = client.apply(&proposal_id, true).expect("apply");
    let record_id = applied.record.id.clone();
    assert_eq!(applied.record.state, OptimizeState::PendingKeep);
    let rolled = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RolledBack
    });
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackNoEffect));
    assert_eq!(rolled.effect_confirmed, Some(false));
    assert!(rolled.finished_at.is_some());
    assert!(rolled.error.is_none());
    assert_eq!(client.get_state().quic_policy, QuicPolicy::Fake);
    assert!(pending_record(&env.paths).is_none());
    let history = history_records(&env.paths);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, record_id);
    assert_eq!(
        history[0].outcome,
        Some(OptimizeOutcome::RolledBackNoEffect)
    );
    let status = client.optimize_status();
    assert!(status.pending.is_none());
    assert_eq!(
        status.record.as_ref().map(|r| r.outcome),
        Some(Some(OptimizeOutcome::RolledBackNoEffect))
    );
}

#[test]
fn validation_error_and_panic_roll_back_with_error() {
    // Ошибка проверочного замера → RolledBack/RolledBackError, настройки возвращены.
    let env = TestEnv::start("quic-valerr");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();
    env.metrics.set_fail_ping(true);
    let applied = client.apply(&proposal_id, true).expect("apply");
    let record_id = applied.record.id.clone();
    let rolled = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RolledBack
    });
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackError));
    assert_eq!(rolled.effect_confirmed, None);
    assert!(rolled
        .error
        .as_deref()
        .unwrap_or("")
        .contains("проверка эффекта не выполнена"));
    assert_eq!(client.get_state().quic_policy, QuicPolicy::Fake);
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 1);

    // Паника в проверочном замере также приводит к откату (catch_unwind).
    env.metrics.set_fail_ping(false);
    env.metrics.set_panic_ping(true);
    let plan = client.plan(None).expect("plan again");
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client.apply(&proposal_id, true).expect("apply panic case");
    let record_id = applied.record.id.clone();
    let rolled = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RolledBack
    });
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackError));
    assert!(rolled.error.as_deref().unwrap_or("").contains("panic"));
    assert_eq!(client.get_state().quic_policy, QuicPolicy::Fake);
    assert_eq!(history_records(&env.paths).len(), 2);
}

#[test]
fn mtu_apply_validation_keep_and_manual_rollback() {
    let env = TestEnv::start("mtu");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    env.metrics.set_ping(&[
        ("gateway", 10.0),
        ("dns", 20.0),
        ("youtube", 30.0),
        ("discord", 30.0),
    ]);

    // apply + авто-проверка + keep: refresh снимка до и после, новый MTU эталон.
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)],
        Some(mtu_result(1500, Some(1400))),
    );
    let plan = client.plan(None).expect("plan mtu");
    assert_eq!(plan.proposals.len(), 1);
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client.apply(&proposal_id, true).expect("apply mtu");
    let record_id = applied.record.id.clone();
    assert_eq!(applied.record.state, OptimizeState::PendingKeep);
    assert_eq!(applied.record.proposal.kind, OptimizeProposalKind::Mtu);
    assert_eq!(env.actions.refresh_calls(), 1);
    assert_eq!(
        env.actions.apply_mtu_calls(),
        vec![("Wi-Fi".to_owned(), 1400u16)]
    );
    assert_eq!(
        *env.mtu_state.lock().unwrap_or_else(|p| p.into_inner()),
        Some(1400)
    );
    let validated = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    assert_eq!(validated.state, OptimizeState::PendingKeep);
    let kept = client.keep(&record_id).expect("keep mtu");
    assert_eq!(kept.record.state, OptimizeState::Kept);
    assert_eq!(env.actions.refresh_calls(), 2, "keep MTU обновляет снимок");
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 1);
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::Kept
    });

    // Новый план/apply и ручной rollback: restore_mtu возвращает 1500.
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)],
        Some(mtu_result(1500, Some(1400))),
    );
    let plan = client.plan(None).expect("plan mtu 2");
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client.apply(&proposal_id, true).expect("apply mtu 2");
    let record_id = applied.record.id.clone();
    assert_eq!(env.actions.refresh_calls(), 3);
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    let rolled = client.rollback(&record_id).expect("rollback mtu");
    assert_eq!(rolled.record.state, OptimizeState::RolledBack);
    assert_eq!(
        rolled.record.outcome,
        Some(OptimizeOutcome::RolledBackByUser)
    );
    assert_eq!(
        env.actions.restore_mtu_calls(),
        vec![("Wi-Fi".to_owned(), 1500u32)]
    );
    assert_eq!(
        *env.mtu_state.lock().unwrap_or_else(|p| p.into_inner()),
        Some(1500)
    );
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 2);
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RolledBack
    });
}

#[test]
fn mtu_apply_error_and_rollback_failure_from_apply() {
    // Ошибка apply_mtu + успешный компенсирующий откат → RolledBack/RolledBackError.
    let env = TestEnv::start("mtu-err");
    env.actions.set_autotune(None);
    let mut client = env.client();
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)],
        Some(mtu_result(1500, Some(1400))),
    );
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();
    env.actions.set_fail_apply_mtu(true);
    let applied = client
        .apply(&proposal_id, true)
        .expect("apply returns record");
    assert!(applied.rollback_at.is_none());
    assert_eq!(applied.record.state, OptimizeState::RolledBack);
    assert_eq!(
        applied.record.outcome,
        Some(OptimizeOutcome::RolledBackError)
    );
    assert!(applied
        .record
        .error
        .as_deref()
        .unwrap_or("")
        .contains("сбой применения MTU"));
    assert_eq!(
        env.actions.restore_mtu_calls(),
        vec![("Wi-Fi".to_owned(), 1500u32)]
    );
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 1);
    assert_eq!(
        client.optimize_status().record.map(|record| record.state),
        Some(OptimizeState::RolledBack)
    );

    // Ошибка apply_mtu и ошибка отката → RollbackFailed/RollbackFailed.
    env.actions.set_fail_apply_mtu(true);
    env.actions.set_fail_restore_mtu(true);
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 30.0)],
        Some(mtu_result(1500, Some(1400))),
    );
    let plan = client.plan(None).expect("plan 2");
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client
        .apply(&proposal_id, true)
        .expect("apply failed record");
    assert!(applied.rollback_at.is_none());
    assert_eq!(applied.record.state, OptimizeState::RollbackFailed);
    assert_eq!(
        applied.record.outcome,
        Some(OptimizeOutcome::RollbackFailed)
    );
    let error = applied.record.error.as_deref().unwrap_or("");
    assert!(error.contains("сбой применения MTU"), "{error}");
    assert!(error.contains("сбой отката MTU"), "{error}");
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 2);
}

#[test]
fn tcp_apply_validation_and_manual_rollback() {
    let env = TestEnv::start("tcp");
    env.actions.set_autotune(Some("restricted"));
    let mut client = env.client();
    client.subscribe_optimize();
    env.metrics.set_ping(&[
        ("gateway", 10.0),
        ("dns", 20.0),
        ("youtube", 100.0),
        ("discord", 30.0),
    ]);
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 100.0)],
        None,
    );
    let plan = client.plan(None).expect("plan tcp");
    assert_eq!(plan.proposals.len(), 1);
    let proposal_id = plan.proposals[0].id.clone();
    // Проверочный замер: YouTube 100 → 50 мс, контроли не ухудшились.
    env.metrics.set_ping(&[
        ("gateway", 10.0),
        ("dns", 20.0),
        ("youtube", 50.0),
        ("discord", 30.0),
    ]);
    let applied = client.apply(&proposal_id, true).expect("apply tcp");
    let record_id = applied.record.id.clone();
    assert_eq!(applied.record.state, OptimizeState::PendingKeep);
    assert_eq!(
        env.actions.tcp_calls(),
        vec![("autotuninglevel".to_owned(), "normal".to_owned())]
    );
    assert_eq!(env.actions.autotune().as_deref(), Some("normal"));
    let validated = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    assert_eq!(validated.state, OptimizeState::PendingKeep);
    let rolled = client.rollback(&record_id).expect("rollback tcp");
    assert_eq!(rolled.record.state, OptimizeState::RolledBack);
    assert_eq!(
        rolled.record.outcome,
        Some(OptimizeOutcome::RolledBackByUser)
    );
    assert_eq!(
        env.actions.tcp_calls(),
        vec![
            ("autotuninglevel".to_owned(), "normal".to_owned()),
            ("autotuninglevel".to_owned(), "restricted".to_owned()),
        ]
    );
    assert_eq!(env.actions.autotune().as_deref(), Some("restricted"));
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 1);
}

#[test]
fn timer_auto_rollback_timeout_and_rollback_failure() {
    let env = TestEnv::start("timer");
    env.actions.set_autotune(Some("restricted"));
    let mut client = env.client();
    client.subscribe_optimize();
    env.metrics.set_ping(&[
        ("gateway", 10.0),
        ("dns", 20.0),
        ("youtube", 50.0),
        ("discord", 30.0),
    ]);
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 100.0)],
        None,
    );
    let plan = client.plan(None).expect("plan tcp");
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client.apply(&proposal_id, true).expect("apply tcp");
    let record_id = applied.record.id.clone();
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    // Дедлайн 120 с (TcpDefaults): тик раньше срока ничего не откатывает.
    let early = env
        .shared
        .optimize_tick(SystemTime::now() + Duration::from_secs(60));
    assert!(early.is_none(), "рано откатывать нельзя");
    let rolled = env
        .shared
        .optimize_tick(SystemTime::now() + Duration::from_secs(121))
        .expect("авто-откат по таймауту");
    assert_eq!(rolled.id, record_id);
    assert_eq!(rolled.state, OptimizeState::RolledBack);
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert_eq!(env.actions.autotune().as_deref(), Some("restricted"));
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 1);
    let event = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RolledBack
    });
    assert_eq!(event.outcome, Some(OptimizeOutcome::RolledBackTimeout));

    // Ошибка отката по таймеру → RollbackFailed/RollbackFailed.
    env.actions.set_fail_tcp(false);
    env.actions.set_autotune(Some("restricted"));
    env.record_run(
        &[("gateway", 10.0), ("dns", 20.0), ("youtube", 100.0)],
        None,
    );
    let plan = client.plan(None).expect("plan tcp 2");
    let proposal_id = plan.proposals[0].id.clone();
    let applied = client.apply(&proposal_id, true).expect("apply tcp 2");
    let record_id = applied.record.id.clone();
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    env.actions.set_fail_tcp(true);
    let failed = env
        .shared
        .optimize_tick(SystemTime::now() + Duration::from_secs(121))
        .expect("откат с ошибкой");
    assert_eq!(failed.id, record_id);
    assert_eq!(failed.state, OptimizeState::RollbackFailed);
    assert_eq!(failed.outcome, Some(OptimizeOutcome::RollbackFailed));
    assert!(failed
        .error
        .as_deref()
        .unwrap_or("")
        .contains("авто-откат по таймауту"));
    assert!(pending_record(&env.paths).is_none());
    assert_eq!(history_records(&env.paths).len(), 2);
    let event = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.state == OptimizeState::RollbackFailed
    });
    assert_eq!(event.outcome, Some(OptimizeOutcome::RollbackFailed));
    let state = client.get_state();
    assert_eq!(
        state
            .optimization
            .and_then(|opt| opt.active_record)
            .map(|record| record.state),
        Some(OptimizeState::RollbackFailed)
    );
}

#[test]
fn crash_recovery_rolls_back_pending_on_startup() {
    let fixture = tcp_proposal_record("opt-1798365600000-7", OptimizeState::PendingKeep);
    let env = TestEnv::start_with_pending("recover", &fixture);
    // При инициализации pending.json откачен: backend.rollback вызван.
    assert_eq!(
        env.actions.tcp_calls(),
        vec![("autotuninglevel".to_owned(), "restricted".to_owned())]
    );
    assert_eq!(env.actions.autotune().as_deref(), Some("restricted"));
    assert!(pending_record(&env.paths).is_none());
    let history = history_records(&env.paths);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, fixture.id);
    assert_eq!(history[0].state, OptimizeState::RolledBack);
    assert_eq!(history[0].outcome, Some(OptimizeOutcome::RolledBackTimeout));
    let mut client = env.client();
    let status = client.optimize_status();
    assert!(status.pending.is_none());
    let record = status.record.expect("восстановленная запись");
    assert_eq!(record.id, fixture.id);
    assert_eq!(record.state, OptimizeState::RolledBack);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    let state = client.get_state();
    assert_eq!(
        state
            .optimization
            .and_then(|opt| opt.active_record)
            .map(|record| record.id),
        Some(fixture.id)
    );
}

#[test]
fn untrusted_client_forbidden_and_trusted_dev_client_allowed() {
    let env = TestEnv::start_untrusted("untrusted");
    let mut client = env.client();
    let error = client
        .apply("prop-any-1", true)
        .expect_err("недоверенный клиент");
    assert_eq!(error_code(&error), "forbidden");
    assert_eq!(
        error_message(&error),
        "Команда доступна только из Perehod, запущенного в вашей сессии"
    );
    // Неопасный optimize.plan доступен и недоверенному клиенту (нет замеров → not_found).
    let error = client.plan(None).expect_err("нет замеров");
    assert!(matches!(error_code(&error), "not_found" | "bad_request"));

    // Доверенный dev-клиент проходит проверку доверия: confirm=false → BadRequest, не Forbidden.
    let env = TestEnv::start("trusted");
    let mut client = env.client();
    let error = client.apply("prop-any-1", false).expect_err("без confirm");
    assert_eq!(error_code(&error), "bad_request");
    assert!(error_message(&error).contains("подтверждение"));
}

#[test]
fn export_report_contains_optimization_json_without_secrets() {
    let env = TestEnv::start("report");
    env.actions.set_autotune(None);
    let mut client = env.client();
    client.subscribe_optimize();
    env.record_run(&[("youtube", 620.0), ("gateway", 5.0), ("dns", 20.0)], None);
    let plan = client.plan(None).expect("plan");
    let proposal_id = plan.proposals[0].id.clone();
    env.metrics.set_ping(&[
        ("gateway", 5.0),
        ("dns", 20.0),
        ("youtube", 300.0),
        ("discord", 30.0),
    ]);
    let applied = client.apply(&proposal_id, true).expect("apply");
    let record_id = applied.record.id.clone();
    let _ = client.wait_optimize_state(WAIT, |record| {
        record.id == record_id && record.effect_confirmed == Some(true)
    });
    let _ = client.keep(&record_id).expect("keep");

    // Прямой вызов export_report (без IPC-клиента) — читаем zip.
    let report = env.shared.op_export_report().expect("export_report");
    let file = fs::File::open(&report.path).expect("zip отчёта");
    let mut archive = ZipArchive::new(file).expect("zip archive");
    let mut names = Vec::new();
    let mut optimization_text = None;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).expect("zip entry");
        let name = entry.name().expect("zip name").into_owned();
        let mut text = String::new();
        entry.read_to_string(&mut text).expect("read entry");
        if name == "optimization.json" {
            optimization_text = Some(text.clone());
        }
        assert!(
            !text.contains("tg://") && !text.to_ascii_lowercase().contains("password"),
            "секреты в {name}"
        );
        names.push(name);
    }
    assert!(
        names.iter().any(|name| name == "optimization.json"),
        "{names:?}"
    );
    let text = optimization_text.expect("optimization.json");
    let value: Value = serde_json::from_str(&text).expect("optimization.json");
    assert_eq!(value["schema_version"], 1);
    let records = value["records"].as_array().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], record_id);
    assert_eq!(records[0]["state"], "kept");
    assert_eq!(records[0]["outcome"], "kept");
    // Нет приватных ключей/секретных полей.
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("password"));
    assert!(!lower.contains("secret"));
    assert!(!text.contains("tg://"));
}
