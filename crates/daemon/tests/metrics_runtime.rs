//! Интеграционные тесты рантайма замеров M6.1 (`metrics.run`): mock-бэкенд
//! без сети, реальный named pipe, события `metrics.progress/result/error`,
//! запись в `MetricsStore`, `get_state.metrics_job`, A/B-эталон, отчёт и
//! валидация параметров.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    BufferbloatGrade, Config, DaemonPaths, DnsBenchEntry, DnsResolverKind, Envelope, EnvelopeKind,
    ExportReportResult, GetStateResult, MeasurementKind, MeasurementRunSummary, MetricsErrorEvent,
    MetricsGetStateResult, MetricsHistoryResult, MetricsJobState, MetricsProgressEvent,
    MetricsResultEvent, MetricsRunResult, MetricsSuite, Mode, MtuResult, NetworkCapabilities,
    NetworkKind, NetworkObservation, PingOptions, PingTarget, ProbeDef, ProbeResult, RouteResult,
    SpeedResult, State, SubscribeParams, SubscribeTopic, TraceHop, WifiInfo, MAX_METRICS_TARGETS,
};
use perehod_core::dns_bench::DnsBenchOptions;
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_core::ping::PingTargetOutcome;
use perehod_core::speed::{SpeedOptions, SpeedtestOutcome};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::metrics_runtime::{MetricsBackend, SystemMetricsBackend};
use perehod_daemon::network_profiles::NetworkSource;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::NetSnapshot;
use perehod_win::pipe::{PipeClient, PipeError, PipeServer};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(8);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-metrics-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-metrics-{tag}-{}-{n}",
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

    fn block_if_needed(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.entered = true;
        self.condvar.notify_all();
        while !state.released {
            state = self.condvar.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }
}

#[derive(Default)]
struct MockState {
    ping_calls: usize,
    speed_calls: usize,
    dns_calls: usize,
    mtu_calls: usize,
    trace_calls: usize,
    wifi_calls: usize,
    iface_mtu_calls: usize,
    fail_stage: Option<String>,
    panic_stage: Option<String>,
    ping_targets: Vec<String>,
    ping_samples: Option<u32>,
    ping_budget_ms: Option<u32>,
    ping_delay: Option<Duration>,
    dns_domains: Vec<String>,
    mtu_targets: Vec<String>,
    mtu_timeout_ms: Option<u64>,
    trace_target: Option<String>,
    trace_max_hops: Option<u8>,
    trace_timeout_ms: Option<u64>,
    speed_options: Option<SpeedOptions>,
    wifi: Option<WifiInfo>,
}

struct MockMetricsBackend {
    state: Mutex<MockState>,
    ping_p50: Mutex<f64>,
    gate: Option<Arc<Gate>>,
}

impl MockMetricsBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockState {
                wifi: Some(WifiInfo {
                    ssid: Some("TestWiFi".to_owned()),
                    bssid_hash: Some("sha256:ignored".to_owned()),
                    signal_percent: Some(80),
                    band_ghz: Some(5.0),
                    channel: Some(36),
                    link_speed_mbps: Some(867),
                }),
                ..MockState::default()
            }),
            ping_p50: Mutex::new(30.0),
            gate: None,
        })
    }

    fn with_gate(gate: Arc<Gate>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockState {
                wifi: Some(WifiInfo {
                    ssid: Some("TestWiFi".to_owned()),
                    signal_percent: Some(80),
                    ..WifiInfo::default()
                }),
                ..MockState::default()
            }),
            ping_p50: Mutex::new(30.0),
            gate: Some(gate),
        })
    }

    fn set_ping_p50(&self, value: f64) {
        *self.ping_p50.lock().unwrap_or_else(|p| p.into_inner()) = value;
    }

    fn set_fail(&self, stage: Option<&str>) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_stage = stage.map(str::to_owned);
    }

    fn set_panic(&self, stage: Option<&str>) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .panic_stage = stage.map(str::to_owned);
    }

    fn counters(&self) -> (usize, usize, usize, usize, usize) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (
            state.ping_calls,
            state.speed_calls,
            state.dns_calls,
            state.mtu_calls,
            state.trace_calls,
        )
    }

    fn check_stage(&self, stage: &str) -> Result<(), String> {
        let (fail, panic) = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            (
                state.fail_stage.as_deref() == Some(stage),
                state.panic_stage.as_deref() == Some(stage),
            )
        };
        if panic {
            panic!("mock panic in {stage}");
        }
        if fail {
            return Err(format!("mock: сбой этапа {stage}"));
        }
        Ok(())
    }
}

impl MetricsBackend for MockMetricsBackend {
    fn run_ping(
        &self,
        targets: &[PingTarget],
        options: &PingOptions,
    ) -> Result<Vec<PingTargetOutcome>, String> {
        let delay = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.ping_calls += 1;
            state.ping_targets = targets.iter().map(|target| target.id.clone()).collect();
            state.ping_samples = Some(options.samples);
            state.ping_budget_ms = options.budget_ms;
            state.ping_delay
        };
        if let Some(gate) = &self.gate {
            gate.block_if_needed();
        }
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        self.check_stage("ping")?;
        let base = *self.ping_p50.lock().unwrap_or_else(|p| p.into_inner());
        let outcomes = targets
            .iter()
            .map(|target| {
                let samples = options.samples.max(1);
                let rtts: Vec<f64> = (0..samples)
                    .map(|index| base + if index % 2 == 0 { 0.0 } else { 2.0 })
                    .collect();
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
        options: &SpeedOptions,
    ) -> Result<SpeedtestOutcome, String> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.speed_calls += 1;
            state.speed_options = Some(*options);
        }
        self.check_stage("speed")?;
        Ok(SpeedtestOutcome {
            result: Some(SpeedResult {
                down_mbps: 62.5,
                up_mbps: Some(12.5),
                idle_rtt_ms: Some(20.0),
                loaded_rtt_ms: Some(24.0),
                bufferbloat_delta_ms: Some(4.0),
                grade: Some(BufferbloatGrade::B),
                endpoint: "cloudflare".to_owned(),
                bytes: 12_500_000,
                duration_ms: 1500,
            }),
            notes: vec!["скорость: mock-заметка".to_owned()],
        })
    }

    fn run_dns(
        &self,
        _providers: &perehod_common::DnsProvidersFile,
        domains: &[String],
        _options: &DnsBenchOptions,
    ) -> Result<Vec<DnsBenchEntry>, String> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.dns_calls += 1;
            state.dns_domains = domains.to_vec();
        }
        self.check_stage("dns")?;
        Ok(vec![
            DnsBenchEntry {
                resolver: "system".to_owned(),
                kind: DnsResolverKind::System,
                p50_ms: Some(15.0),
                p95_ms: Some(20.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: None,
            },
            DnsBenchEntry {
                resolver: "dns.google".to_owned(),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(22.0),
                p95_ms: Some(28.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: None,
            },
            DnsBenchEntry {
                resolver: "cloudflare-dns.com".to_owned(),
                kind: DnsResolverKind::Doh,
                p50_ms: None,
                p95_ms: None,
                ok: false,
                mismatch: false,
                spoof_suspect: false,
                error: Some("таймаут".to_owned()),
            },
            DnsBenchEntry {
                resolver: "dns.quad9.net".to_owned(),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(30.0),
                p95_ms: Some(35.0),
                ok: true,
                mismatch: true,
                spoof_suspect: false,
                error: None,
            },
        ])
    }

    fn run_mtu(
        &self,
        iface_mtu: Option<u32>,
        targets: &[String],
        timeout: Duration,
    ) -> Result<MtuResult, String> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.mtu_calls += 1;
            state.mtu_targets = targets.to_vec();
            state.mtu_timeout_ms = Some(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));
        }
        self.check_stage("mtu")?;
        let mut pmtu = std::collections::BTreeMap::new();
        for target in targets {
            pmtu.insert(target.clone(), 1400u32);
        }
        Ok(MtuResult {
            iface_mtu,
            pmtu_by_target: pmtu,
            recommended: if iface_mtu == Some(1500) {
                Some(1400)
            } else {
                None
            },
        })
    }

    fn run_trace(
        &self,
        target: &str,
        max_hops: u8,
        timeout: Duration,
    ) -> Result<RouteResult, String> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.trace_calls += 1;
            state.trace_target = Some(target.to_owned());
            state.trace_max_hops = Some(max_hops);
            state.trace_timeout_ms = Some(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));
        }
        self.check_stage("trace")?;
        Ok(RouteResult {
            target: target.to_owned(),
            hops: vec![TraceHop {
                ttl: 1,
                addr: Some("192.168.1.1".to_owned()),
                rtt_ms: Some(1.5),
                loss_pct: None,
            }],
            note: None,
        })
    }

    fn wifi(&self) -> Option<WifiInfo> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.wifi_calls += 1;
        state.wifi.clone()
    }

    fn iface_mtu(&self) -> Option<u32> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.iface_mtu_calls += 1;
        Some(1500)
    }
}

struct TestEnv {
    shared: Arc<DaemonShared<MockEngine, NoProbes, NoProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    dir: TempDir,
    paths: DaemonPaths,
    profile_id: String,
}

impl TestEnv {
    fn start(tag: &str, backend: Arc<MockMetricsBackend>) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let pipe = unique_pipe(tag);
        let source = MockNetworkSource::new();
        let profile_id = source.observation().profile_id();
        let config = Config {
            mode: Mode::Dpi,
            ..Config::default()
        };
        let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
        init.network_source = Some(source);
        init.metrics_backend = Some(backend.clone());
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
            dir,
            paths,
            profile_id,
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
        let _ = &self.dir;
    }
}

struct TestClient {
    client: PipeClient,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("подключение к pipe");
        Self { client }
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
        }
    }

    fn subscribe_metrics(&mut self) {
        let envelope = self.request(
            "sub",
            methods::SUBSCRIBE,
            json!(SubscribeParams {
                topics: vec![SubscribeTopic::Metrics],
            }),
        );
        assert_eq!(ok_result(&envelope), json!({"ok": true}));
    }

    fn start_run(&mut self, params: Value) -> Result<MetricsRunResult, Value> {
        let envelope = self.request("run", methods::METRICS_RUN, params);
        if envelope.params.get("ok") == Some(&json!(true)) {
            let result = ok_result(&envelope);
            Ok(serde_json::from_value(result).expect("MetricsRunResult"))
        } else {
            Err(error_body(&envelope))
        }
    }

    fn collect_run(&mut self, job_id: &str, timeout: Duration) -> RunEvents {
        let deadline = Instant::now() + timeout;
        let mut events_out = RunEvents::default();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет события завершения замера");
            let envelope = self
                .recv_envelope(remaining)
                .expect("pipe закрыт до завершения замера");
            if envelope.kind != EnvelopeKind::Evt {
                continue;
            }
            match envelope.method.as_str() {
                events::METRICS_PROGRESS => {
                    if let Ok(progress) =
                        serde_json::from_value::<MetricsProgressEvent>(envelope.params)
                    {
                        events_out.progress.push(progress);
                    }
                }
                events::METRICS_RESULT => {
                    let event: MetricsResultEvent =
                        serde_json::from_value(envelope.params).expect("metrics.result");
                    events_out.result = Some(event.run);
                    return events_out;
                }
                events::METRICS_ERROR => {
                    let event: MetricsErrorEvent =
                        serde_json::from_value(envelope.params).expect("metrics.error");
                    events_out.error = Some(event);
                    return events_out;
                }
                _ => {}
            }
            let _ = job_id;
        }
    }

    fn get_state(&mut self) -> GetStateResult {
        let envelope = self.request("state", methods::GET_STATE, json!({}));
        serde_json::from_value(ok_result(&envelope)).expect("GetStateResult")
    }

    fn metrics_state(&mut self) -> MetricsGetStateResult {
        let envelope = self.request("mstate", methods::METRICS_GET_STATE, json!({}));
        serde_json::from_value(ok_result(&envelope)).expect("MetricsGetStateResult")
    }

    fn metrics_history(&mut self) -> MetricsHistoryResult {
        let envelope = self.request("mhistory", methods::METRICS_HISTORY, json!({}));
        serde_json::from_value(ok_result(&envelope)).expect("MetricsHistoryResult")
    }
}

#[derive(Default)]
struct RunEvents {
    progress: Vec<MetricsProgressEvent>,
    result: Option<MeasurementRunSummary>,
    error: Option<MetricsErrorEvent>,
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

fn run_once(client: &mut TestClient, params: Value) -> (MetricsRunResult, RunEvents) {
    let started = client
        .start_run(params)
        .expect("metrics.run должен стартовать");
    let events = client.collect_run(&started.job_id, WAIT);
    (started, events)
}

#[test]
fn quick_run_events_store_and_metrics_job() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("quick", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();

    // До запуска metrics_job отсутствует в get_state (аддитивность).
    let initial = client.get_state();
    assert!(initial.metrics_job.is_none());

    let (started, events) = run_once(&mut client, json!({"suite": "quick"}));
    assert!(started.job_id.starts_with("metrics-"), "{}", started.job_id);
    assert!(
        events.error.is_none(),
        "неожиданная ошибка: {:?}",
        events.error
    );
    let run = events.result.expect("metrics.result");
    assert_eq!(run.kind, MeasurementKind::Quick);
    assert_eq!(run.network_profile_id, env.profile_id);
    assert!(!run.route_snapshot.dpi);
    assert_eq!(
        run.route_snapshot.quic_policy,
        perehod_common::QuicPolicy::Fake
    );
    assert_eq!(run.route_snapshot.ipv6_mode, "system");
    assert!(!run.route_snapshot.dns_guard);
    assert!(run.quality.is_some());
    assert!(!run.ping.is_empty());
    assert!(run.ping.len() <= 4 + 1);
    assert!(run.ping.iter().any(|series| series.target == "gateway"));
    assert!(!run.dns.is_empty());
    assert!(run.mtu.is_some());
    assert!(run.trace.is_some());
    assert!(run.speed.is_none(), "quick не измеряет скорость");
    assert!(run
        .notes
        .iter()
        .any(|note| note.contains("Wi‑Fi: TestWiFi")));
    assert!(run
        .notes
        .iter()
        .any(|note| note.contains("DNS cloudflare-dns.com: таймаут")));
    assert!(run
        .notes
        .iter()
        .any(|note| note.contains("PMTU: рекомендуется MTU 1400")));

    // События прогресса: не чаще ~4 Гц, финальный этап done 100%.
    assert!(!events.progress.is_empty());
    assert!(events
        .progress
        .iter()
        .all(|progress| progress.job_id == started.job_id && progress.percent <= 100));
    assert!(events
        .progress
        .iter()
        .any(|progress| progress.stage == "done" && progress.percent == 100));
    for pair in events.progress.windows(2) {
        assert!(pair[0].percent <= pair[1].percent, "{:?}", events.progress);
    }

    // Скорость в quick не вызывалась, а пинг/DNS/MTU/трассировка — вызывались.
    let (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls) = backend.counters();
    assert_eq!((ping_calls, speed_calls, dns_calls), (1, 0, 1));
    assert_eq!((mtu_calls, trace_calls), (1, 1));
    let state = backend.state.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(
        state.ping_targets,
        vec!["gateway", "dns", "youtube", "discord"]
    );
    assert_eq!(state.ping_samples, Some(6));
    assert_eq!(
        state.ping_budget_ms,
        Some(perehod_common::QUICK_PING_BUDGET_MS)
    );
    assert_eq!(state.dns_domains.len(), 3);
    assert_eq!(state.mtu_targets, vec!["1.1.1.1"]);
    assert_eq!(state.trace_target.as_deref(), Some("www.youtube.com"));
    assert_eq!(state.trace_max_hops, Some(8));
    assert_eq!(state.wifi_calls, 1);
    drop(state);

    // Сохранено в MetricsStore: metrics.get_state / metrics.history.
    let metrics_state = client.metrics_state();
    let latest = metrics_state.latest.expect("latest");
    assert_eq!(latest.id, run.id);
    assert_eq!(latest.kind, MeasurementKind::Quick);
    assert!(metrics_state.quality.is_some());
    let history = client.metrics_history();
    assert_eq!(history.runs.len(), 1);
    assert_eq!(history.runs[0].id, run.id);

    // get_state.metrics_job = done.
    let state = client.get_state();
    let job = state.metrics_job.expect("metrics_job");
    assert_eq!(job.job_id, started.job_id);
    assert_eq!(job.state, MetricsJobState::Done);
    assert_eq!(job.suite, MetricsSuite::Quick);
    assert_eq!(job.stage.as_deref(), Some("done"));
    assert_eq!(job.percent, 100);
    assert!(job.finished_at.is_some());
    assert!(job.message.as_deref().unwrap_or("").contains(&run.id));
    assert!(!job.started_at.is_empty());
}

#[test]
fn full_run_measures_speed_dns_route_and_quality() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("full", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();

    let (started, events) = run_once(&mut client, json!({"suite": "full"}));
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("metrics.result");
    assert_eq!(run.kind, MeasurementKind::Full);
    let speed = run.speed.expect("speed в full");
    assert_eq!(speed.down_mbps, 62.5);
    assert_eq!(speed.up_mbps, Some(12.5));
    assert_eq!(speed.grade, Some(BufferbloatGrade::B));
    assert_eq!(speed.endpoint, "cloudflare");
    assert!(run.quality.is_some());
    assert!(run.notes.iter().any(|note| note.contains("mock-заметка")));
    assert!(run.notes.iter().any(|note| note.contains("DNS ")));

    let (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls) = backend.counters();
    assert_eq!((ping_calls, speed_calls, dns_calls), (1, 1, 1));
    assert_eq!((mtu_calls, trace_calls), (1, 1));
    let state = backend.state.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(state.ping_targets.len(), 6);
    assert_eq!(state.ping_samples, Some(10));
    assert_eq!(state.ping_budget_ms, Some(15_000));
    assert_eq!(state.dns_domains.len(), 5);
    assert_eq!(state.mtu_targets, vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(state.speed_options, Some(SpeedOptions::default()));
    assert_eq!(state.trace_target.as_deref(), Some("www.youtube.com"));
    assert_eq!(state.trace_max_hops, Some(12));
    assert_eq!(
        state.trace_timeout_ms,
        Some(u64::from(
            perehod_daemon::metrics_runtime::DEFAULT_RUNTIME_TRACE_HOP_TIMEOUT_MS
        ))
    );
    drop(state);

    let metrics_state = client.metrics_state();
    assert_eq!(metrics_state.latest.expect("latest").id, run.id);
    let job = client.get_state().metrics_job.expect("metrics_job");
    assert_eq!(job.job_id, started.job_id);
    assert_eq!(job.state, MetricsJobState::Done);
    assert_eq!(job.suite, MetricsSuite::Full);
    assert_eq!(job.percent, 100);
}

#[test]
fn ping_suite_accepts_custom_targets_and_samples() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("ping", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();

    let params = json!({
        "suite": "ping",
        "targets": ["example.com", "example.com:8443", "https://example.com/path"],
        "samples": 5
    });
    let (started, events) = run_once(&mut client, params);
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("metrics.result");
    assert_eq!(run.kind, MeasurementKind::PingOnly);
    assert!(run.speed.is_none());
    assert!(run.dns.is_empty());
    assert!(run.mtu.is_none());
    assert!(run.quality.is_some());
    let ids: Vec<&str> = run
        .ping
        .iter()
        .map(|series| series.target.as_str())
        .collect();
    assert_eq!(&ids[..3], &["custom-1", "custom-2", "custom-3"]);
    assert!(ids.contains(&"gateway"));
    assert_eq!(run.ping[0].sent, 5);
    assert_eq!(run.ping[0].recv, 5);
    let state = backend.state.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(state.ping_samples, Some(5));
    assert_eq!(state.ping_budget_ms, Some(20_000));
    assert_eq!(
        state.ping_targets[..3],
        [
            "custom-1".to_owned(),
            "custom-2".to_owned(),
            "custom-3".to_owned()
        ]
    );
    assert_eq!(state.speed_calls + state.dns_calls + state.mtu_calls, 0);
    drop(state);
    assert_eq!(
        client.get_state().metrics_job.expect("job").job_id,
        started.job_id
    );
}

#[test]
fn speed_dns_route_only_suites() {
    // speed
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("speed", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();
    let (_started, events) = run_once(&mut client, json!({"suite": "speed"}));
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("speed result");
    assert_eq!(run.kind, MeasurementKind::SpeedOnly);
    assert!(run.speed.is_some());
    assert!(run.ping.is_empty());
    assert!(run.dns.is_empty());
    assert!(run.mtu.is_none());
    assert!(run.quality.is_some());
    let (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls) = backend.counters();
    assert_eq!((ping_calls, speed_calls, dns_calls), (0, 1, 0));
    assert_eq!((mtu_calls, trace_calls), (0, 0));
    assert_eq!(
        client.get_state().metrics_job.expect("job").suite,
        MetricsSuite::Speed
    );
    drop(client);
    drop(env);

    // dns
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("dns", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();
    let (_started, events) = run_once(&mut client, json!({"suite": "dns"}));
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("dns result");
    assert_eq!(run.kind, MeasurementKind::DnsOnly);
    assert_eq!(run.dns.len(), 4);
    assert!(run.quality.is_none());
    let (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls) = backend.counters();
    assert_eq!((ping_calls, speed_calls, dns_calls), (0, 0, 1));
    assert_eq!((mtu_calls, trace_calls), (0, 0));
    assert!(run
        .notes
        .iter()
        .any(|note| note.contains("DNS dns.quad9.net: ответы отличаются")));
    drop(client);
    drop(env);

    // route без цели и с целью
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("route", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();
    let (_started, events) = run_once(&mut client, json!({"suite": "route"}));
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("route result");
    assert_eq!(run.kind, MeasurementKind::RouteOnly);
    assert!(run.mtu.is_some());
    let trace = run.trace.expect("trace");
    assert_eq!(trace.target, "www.youtube.com");
    assert_eq!(trace.hops.len(), 1);
    assert!(run.quality.is_none());
    {
        let state = backend.state.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(state.mtu_targets, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(state.trace_target.as_deref(), Some("www.youtube.com"));
        assert_eq!(state.wifi_calls, 1);
    }
    let (_started, events) = run_once(
        &mut client,
        json!({"suite": "route", "targets": ["example.com"]}),
    );
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("route target result");
    assert_eq!(run.trace.expect("trace").target, "example.com");
    let state = backend.state.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(state.mtu_targets, vec!["example.com", "1.1.1.1"]);
    assert_eq!(state.trace_target.as_deref(), Some("example.com"));
    assert!(state.mtu_timeout_ms.is_some());
    drop(state);
}

#[test]
fn ab_run_saves_baseline_then_compares() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("ab", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();

    backend.set_ping_p50(30.0);
    let (started1, events1) = run_once(&mut client, json!({"suite": "ab"}));
    assert!(events1.error.is_none(), "{:?}", events1.error);
    let run1 = events1.result.expect("ab result 1");
    assert_eq!(run1.kind, MeasurementKind::AbCompare);
    assert!(
        run1.notes
            .iter()
            .any(|note| note.contains("Эталон сохранён")),
        "{:?}",
        run1.notes
    );
    let baseline_path = env
        .paths
        .metrics_baselines_dir()
        .join(format!("{}.json", env.profile_id));
    assert!(baseline_path.is_file(), "{}", baseline_path.display());
    let baseline_text = fs::read_to_string(&baseline_path).expect("baseline");
    let baseline: perehod_common::MeasurementSnapshot =
        serde_json::from_str(&baseline_text).expect("baseline json");
    assert_eq!(baseline.latest.id, run1.id);
    let (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls) = backend.counters();
    assert_eq!(
        (ping_calls, speed_calls, dns_calls, mtu_calls, trace_calls),
        (1, 0, 1, 1, 1)
    );
    assert_eq!(
        client.get_state().metrics_job.expect("job").job_id,
        started1.job_id
    );

    backend.set_ping_p50(10.0);
    let (_started2, events2) = run_once(&mut client, json!({"suite": "ab"}));
    assert!(events2.error.is_none(), "{:?}", events2.error);
    let run2 = events2.result.expect("ab result 2");
    assert_eq!(run2.kind, MeasurementKind::AbCompare);
    assert!(run2.id != run1.id);
    assert!(
        run2.notes.iter().any(|note| note.contains("A/B:")),
        "{:?}",
        run2.notes
    );
    assert!(
        run2.notes.iter().any(|note| note.contains("Стало лучше")),
        "{:?}",
        run2.notes
    );
    // Эталон не перезаписан вторым прогоном.
    let baseline_text = fs::read_to_string(&baseline_path).expect("baseline");
    let baseline: perehod_common::MeasurementSnapshot =
        serde_json::from_str(&baseline_text).expect("baseline json");
    assert_eq!(baseline.latest.id, run1.id);
    let (_, speed_calls_after, _, _, _) = backend.counters();
    assert_eq!(speed_calls_after, 0, "ab не измеряет скорость");
    let history = client.metrics_history();
    assert_eq!(history.runs.len(), 2);
    assert!(history
        .runs
        .iter()
        .all(|run| run.kind == MeasurementKind::AbCompare));
}

#[test]
fn second_run_conflicts_and_get_state_shows_running_job() {
    let gate = Gate::new();
    let backend = MockMetricsBackend::with_gate(Arc::clone(&gate));
    let env = TestEnv::start("conflict", backend);
    let mut client = env.client();
    client.subscribe_metrics();

    let started = client
        .start_run(json!({"suite": "quick"}))
        .expect("первый запуск");
    assert!(gate.wait_entered(WAIT), "пинг не стартовал");

    // get_state не блокируется и показывает running с этапом ping.
    let state = client.get_state();
    let job = state.metrics_job.expect("metrics_job");
    assert_eq!(job.job_id, started.job_id);
    assert_eq!(job.state, MetricsJobState::Running);
    assert_eq!(job.suite, MetricsSuite::Quick);
    assert_eq!(job.stage.as_deref(), Some("ping"));
    assert_eq!(job.percent, 5);
    assert!(job.finished_at.is_none());

    // Второй запуск во время активного → Conflict с русским сообщением.
    let error = client
        .start_run(json!({"suite": "ping"}))
        .expect_err("должен быть Conflict");
    assert_eq!(error["code"], "conflict");
    let message = error["message"].as_str().unwrap_or("");
    assert!(message.contains("выполняется"), "{message}");
    assert!(message.contains(&started.job_id), "{message}");

    gate.release();
    let events = client.collect_run(&started.job_id, WAIT);
    assert!(events.error.is_none(), "{:?}", events.error);
    assert!(events.result.is_some());
    let state = client.get_state();
    let job = state.metrics_job.expect("job");
    assert_eq!(job.state, MetricsJobState::Done);
    assert_eq!(job.percent, 100);

    // После завершения слот свободен — новый запуск проходит.
    let (_started2, events2) = run_once(&mut client, json!({"suite": "speed"}));
    assert!(events2.error.is_none(), "{:?}", events2.error);
    assert!(events2.result.is_some());
}

#[test]
fn backend_error_fails_job_with_metrics_error_and_clears_slot() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("error", backend.clone());
    let mut client = env.client();
    client.subscribe_metrics();

    backend.set_fail(Some("dns"));
    let started = client
        .start_run(json!({"suite": "quick"}))
        .expect("запуск quick");
    let events = client.collect_run(&started.job_id, WAIT);
    assert!(events.result.is_none());
    let error = events.error.expect("metrics.error");
    assert_eq!(error.job_id, started.job_id);
    assert!(
        error.message.contains("mock: сбой этапа dns"),
        "{}",
        error.message
    );
    let state = client.get_state();
    let job = state.metrics_job.expect("metrics_job");
    assert_eq!(job.job_id, started.job_id);
    assert_eq!(job.state, MetricsJobState::Failed);
    assert_eq!(job.stage.as_deref(), Some("error"));
    assert!(job
        .message
        .as_deref()
        .unwrap_or("")
        .contains("mock: сбой этапа dns"));
    assert!(job.finished_at.is_some());
    assert!(client.metrics_history().runs.is_empty());
    assert!(client.metrics_state().latest.is_none());

    // Слот освобождён: после снятия ошибки новый запуск проходит.
    backend.set_fail(None);
    let (_started2, events2) = run_once(&mut client, json!({"suite": "speed"}));
    assert!(events2.error.is_none(), "{:?}", events2.error);
    assert_eq!(client.metrics_history().runs.len(), 1);

    // Паника бэкенда ловится: failed + metrics.error, слот освобождён.
    backend.set_panic(Some("ping"));
    let started3 = client
        .start_run(json!({"suite": "ping", "samples": 1}))
        .expect("запуск ping");
    let events3 = client.collect_run(&started3.job_id, WAIT);
    let error3 = events3.error.expect("metrics.error при panic");
    assert!(error3.message.contains("panic"), "{}", error3.message);
    let state = client.get_state();
    let job = state.metrics_job.expect("job");
    assert_eq!(job.state, MetricsJobState::Failed);
    assert_eq!(
        job.message.as_deref(),
        Some("внутренняя ошибка замера (panic)")
    );
    backend.set_panic(None);
    let (_started4, events4) = run_once(&mut client, json!({"suite": "speed"}));
    assert!(events4.error.is_none(), "{:?}", events4.error);
}

#[test]
fn bad_requests_are_rejected_without_starting_job() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("bad", backend);
    let mut client = env.client();
    client.subscribe_metrics();

    let cases: Vec<(Value, &str)> = vec![
        (json!({}), ""),
        (json!({"suite": "warp"}), "неизвестный набор"),
        (
            json!({"suite": "quick", "targets": ["example.com"]}),
            "targets",
        ),
        (
            json!({"suite": "full", "targets": ["example.com"]}),
            "targets",
        ),
        (
            json!({"suite": "speed", "targets": ["example.com"]}),
            "targets",
        ),
        (
            json!({"suite": "dns", "targets": ["example.com"]}),
            "targets",
        ),
        (
            json!({"suite": "ab", "targets": ["example.com"]}),
            "targets",
        ),
        (
            json!({"suite": "ping", "targets": vec!["example.com"; MAX_METRICS_TARGETS + 1]}),
            "слишком много целей",
        ),
        (
            json!({"suite": "ping", "targets": ["https://user:secret-pass@example.com/"]}),
            "учётными данными",
        ),
        (
            json!({"suite": "ping", "targets": ["https://example.com/?token=topsecret"]}),
            "query",
        ),
        (
            json!({"suite": "ping", "targets": ["ftp://example.com/"]}),
            "",
        ),
        (json!({"suite": "ping", "targets": [""]}), ""),
        (json!({"suite": "ping", "samples": 0}), "samples"),
        (json!({"suite": "ping", "samples": 21}), "samples"),
        (json!({"suite": "quick", "samples": 5}), "samples"),
        (json!({"suite": "route", "samples": 1}), "samples"),
        (
            json!({"suite": "route", "targets": ["a.example", "b.example"]}),
            "одна цель",
        ),
        (
            json!({"suite": "route", "targets": ["https://example.com/"]}),
            "маршрута",
        ),
    ];
    for (index, (params, needle)) in cases.into_iter().enumerate() {
        let error = client
            .start_run(params.clone())
            .expect_err("ожидалась ошибка BadRequest");
        assert_eq!(error["code"], "bad_request", "params={params}");
        let message = error["message"].as_str().unwrap_or("");
        assert!(message.contains(needle), "params={params}: {message}");
        assert!(!message.contains("secret-pass"), "{message}");
        assert!(!message.contains("topsecret"), "{message}");
        let _ = index;
    }
    let state = client.get_state();
    assert!(state.metrics_job.is_none());
    assert!(client.metrics_history().runs.is_empty());
}

#[test]
fn export_report_includes_last_measurements() {
    let backend = MockMetricsBackend::new();
    let env = TestEnv::start("report", backend);
    let mut client = env.client();
    client.subscribe_metrics();

    let (started, events) = run_once(&mut client, json!({"suite": "quick"}));
    assert!(events.error.is_none(), "{:?}", events.error);
    let run = events.result.expect("run");
    let envelope = client.request("report", methods::EXPORT_REPORT, json!({}));
    let report: ExportReportResult =
        serde_json::from_value(ok_result(&envelope)).expect("ExportReportResult");
    let path = PathBuf::from(&report.path);
    assert!(path.is_file(), "{}", path.display());
    let bytes = fs::read(&path).expect("zip bytes");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("last_measurements.json"),
        "в архиве нет last_measurements.json"
    );
    let _ = started;
    let _ = run;
    let _ = &env.shared;
}

#[test]
fn system_metrics_backend_builds_without_network() {
    // Системный бэкенд конструируется без сети; фоновые вызовы в тестах не
    // выполняются (в тестах рантайма используется mock).
    let backend = SystemMetricsBackend::new();
    let debug = format!("{backend:?}");
    assert!(debug.contains("SystemMetricsBackend"));
}
