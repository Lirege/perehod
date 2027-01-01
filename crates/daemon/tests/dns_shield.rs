//! Интеграционные тесты DNS-щита (T6.2.5) через IPC-канал: доверенный/
//! недоверенный клиент, события `dns.state`, сохранение конфига, `dns.benchmark`,
//! краш-восстановление при старте и watchdog fail-open. Все системные операции
//! (DNS-бэкенд, движок, метрики) — mock, без сети/netsh/ProgramData.

use std::collections::VecDeque;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    seed_services, ClientKind, Config, DaemonPaths, DnsGuardConfig, DnsShieldState,
    DnsStatusResult, DnsStatusView, Envelope, EnvelopeKind, GetStateResult, HelloParams,
    PoisonCheckResult, ProbeDef, ProbeResult, State, SubscribeParams, SubscribeTopic,
};
use perehod_core::dns_bench::DnsBenchOptions;
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_core::ping::PingTargetOutcome;
use perehod_core::speed::{SpeedOptions, SpeedtestOutcome};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend, PreflightProvider};
use perehod_daemon::dns_shield_runtime::{
    DnsShieldPersistedState, DnsSystemBackend, ShieldEngine, ShieldEngineFactory,
    ShieldEngineStats, DNS_SHIELD_STATE_SCHEMA_VERSION,
};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::metrics_runtime::MetricsBackend;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{IfaceDns, NetSnapshot};
use perehod_win::pipe::{ClientIdentity, PipeClient, PipeError, PipeServer};
use perehod_win::preflight::PreflightReport;
use serde::Deserialize;
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-dns-shield-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-dns-shield-it-{tag}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp dir");
        fs::create_dir_all(path.join("pd").join("Perehod").join("run")).expect("temp dir");
        fs::create_dir_all(path.join("lad")).expect("temp dir");
        Self { path }
    }

    fn paths(&self) -> DaemonPaths {
        DaemonPaths::from_bases(&self.path.join("pd"), &self.path.join("lad"))
    }

    fn _run_dir(&self) -> PathBuf {
        self.path.join("pd").join("Perehod").join("run")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct MockFactory {
    created: AtomicUsize,
    started: AtomicUsize,
    stopped: AtomicUsize,
    flush_calls: AtomicUsize,
    poison_calls: AtomicUsize,
    cache_entries: AtomicUsize,
    dead: AtomicBool,
    configs: Mutex<Vec<DnsGuardConfig>>,
    fallbacks: Mutex<Vec<Vec<IpAddr>>>,
}

struct MockShieldEngine {
    factory: Arc<MockFactory>,
}

impl ShieldEngine for MockShieldEngine {
    fn start(&mut self, port: u16) -> Result<String, String> {
        self.factory.started.fetch_add(1, Ordering::SeqCst);
        Ok(format!("127.0.0.1:{port}"))
    }

    fn handle_query(&mut self, _packet: &[u8]) -> Result<Vec<u8>, String> {
        Err("mock".to_owned())
    }

    fn flush_cache(&mut self) {
        self.factory.flush_calls.fetch_add(1, Ordering::SeqCst);
        self.factory.cache_entries.store(0, Ordering::SeqCst);
    }

    fn stats(&self) -> ShieldEngineStats {
        ShieldEngineStats {
            cache_entries: u32::try_from(self.factory.cache_entries.load(Ordering::SeqCst))
                .unwrap_or(0),
            cache_hits: 11,
            cache_misses: 2,
        }
    }

    fn check_poison(&mut self, _budget_ms: u64) -> PoisonCheckResult {
        self.factory.poison_calls.fetch_add(1, Ordering::SeqCst);
        PoisonCheckResult {
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            spoofed: false,
            mismatches: 0,
            details: Vec::new(),
            error: None,
        }
    }

    fn update_config(&mut self, _upstreams: &[String], _prefer: &[String]) {}

    fn alive(&self) -> bool {
        !self.factory.dead.load(Ordering::SeqCst)
    }

    fn stop(&mut self) {
        self.factory.stopped.fetch_add(1, Ordering::SeqCst);
    }

    fn ipv6_listening(&self) -> bool {
        false
    }
}

struct TestFactory {
    inner: Arc<MockFactory>,
}

impl ShieldEngineFactory for TestFactory {
    fn create(
        &self,
        config: &DnsGuardConfig,
        fallback_servers: &[IpAddr],
    ) -> Result<Box<dyn ShieldEngine>, String> {
        self.inner.created.fetch_add(1, Ordering::SeqCst);
        self.inner
            .configs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(config.clone());
        self.inner
            .fallbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(fallback_servers.to_vec());
        Ok(Box::new(MockShieldEngine {
            factory: Arc::clone(&self.inner),
        }))
    }
}

#[derive(Default)]
struct BackendLog {
    captured: usize,
    apply_calls: usize,
    restore_calls: usize,
    flush_calls: usize,
    apply_error: Option<String>,
    restore_error: Option<String>,
    last_applied: Option<Vec<IfaceDns>>,
    last_restored: Option<Vec<IfaceDns>>,
}

struct MockBackend {
    log: Arc<Mutex<BackendLog>>,
    interfaces: Vec<IfaceDns>,
}

impl DnsSystemBackend for MockBackend {
    fn capture(&self) -> Result<Vec<IfaceDns>, String> {
        let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
        log.captured += 1;
        Ok(self.interfaces.clone())
    }

    fn apply_loopback(&self, interfaces: &[IfaceDns], _enable_ipv6: bool) -> Result<(), String> {
        let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
        log.apply_calls += 1;
        log.last_applied = Some(interfaces.to_vec());
        if let Some(error) = &log.apply_error {
            return Err(error.clone());
        }
        Ok(())
    }

    fn restore(&self, interfaces: &[IfaceDns]) -> Result<(), String> {
        let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
        log.restore_calls += 1;
        log.last_restored = Some(interfaces.to_vec());
        if let Some(error) = &log.restore_error {
            return Err(error.clone());
        }
        Ok(())
    }

    fn flush_cache(&self) -> Result<(), String> {
        self.log
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .flush_calls += 1;
        Ok(())
    }
}

struct MockMetrics;

impl MetricsBackend for MockMetrics {
    fn run_ping(
        &self,
        _targets: &[perehod_common::PingTarget],
        _options: &perehod_common::PingOptions,
    ) -> Result<Vec<PingTargetOutcome>, String> {
        Ok(Vec::new())
    }

    fn run_speed(
        &self,
        _endpoints: &perehod_common::SpeedtestEndpointsFile,
        _options: &SpeedOptions,
    ) -> Result<SpeedtestOutcome, String> {
        Err("mock".to_owned())
    }

    fn run_dns(
        &self,
        _providers: &perehod_common::DnsProvidersFile,
        _domains: &[String],
        _options: &DnsBenchOptions,
    ) -> Result<Vec<perehod_common::DnsBenchEntry>, String> {
        Ok(vec![
            perehod_common::DnsBenchEntry {
                resolver: "system".to_owned(),
                kind: perehod_common::DnsResolverKind::System,
                p50_ms: Some(10.0),
                ok: true,
                ..perehod_common::DnsBenchEntry::default()
            },
            perehod_common::DnsBenchEntry {
                resolver: "dns.google".to_owned(),
                kind: perehod_common::DnsResolverKind::Doh,
                p50_ms: Some(20.0),
                ok: true,
                ..perehod_common::DnsBenchEntry::default()
            },
        ])
    }

    fn run_mtu(
        &self,
        _iface_mtu: Option<u32>,
        _targets: &[String],
        _timeout: Duration,
    ) -> Result<perehod_common::MtuResult, String> {
        Err("mock".to_owned())
    }

    fn run_trace(
        &self,
        _target: &str,
        _max_hops: u8,
        _timeout: Duration,
    ) -> Result<perehod_common::RouteResult, String> {
        Err("mock".to_owned())
    }
}

struct MockDpiEngine {
    running: Option<String>,
}

impl DpiEngine for MockDpiEngine {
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

impl DpiEngineDiagnostics for MockDpiEngine {
    fn process_status(&self) -> perehod_common::EngineProcessStatus {
        perehod_common::EngineProcessStatus {
            running: self.running.is_some(),
            pid: None,
            version: Some("test".to_owned()),
            detail: None,
        }
    }
}

struct MockProbes;

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Ok {
            latency_ms: 10,
            mbps: None,
            timings: None,
        }
    }
}

struct MockNetGuard;

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        Ok(NetSnapshot::default())
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        Ok(())
    }
}

struct MockPreflight;

impl PreflightProvider for MockPreflight {
    fn detect(&self) -> PreflightReport {
        PreflightReport::default()
    }
}

struct TestClient {
    client: PipeClient,
    events: VecDeque<Envelope>,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("pipe");
        Self {
            client,
            events: VecDeque::new(),
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).expect("json"))
            .expect("send");
        let deadline = Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет ответа на {method}");
            match self.client.recv_line(remaining) {
                Ok(Some(line)) => {
                    let env: Envelope = serde_json::from_str(&line).expect("envelope");
                    if env.kind == EnvelopeKind::Resp && env.id == id {
                        return env;
                    }
                    self.events.push_back(env);
                }
                Ok(None) => {}
                Err(PipeError::Disconnected) => panic!("pipe закрыт до ответа на {method}"),
                Err(error) => panic!("ошибка pipe: {error}"),
            }
        }
    }

    fn call<T: for<'de> Deserialize<'de>>(
        &mut self,
        id: &str,
        method: &str,
        params: Value,
    ) -> Result<T, Value> {
        let env = self.request(id, method, params);
        if env.params.get("ok") == Some(&json!(true)) {
            let result = env.params.get("result").cloned().unwrap_or(Value::Null);
            Ok(serde_json::from_value(result).expect("результат IPC"))
        } else {
            Err(env.params.get("error").cloned().unwrap_or(Value::Null))
        }
    }

    fn next_dns_event(&mut self) -> Option<DnsStatusView> {
        while let Some(env) = self.events.pop_front() {
            if env.kind == EnvelopeKind::Evt && env.method == events::DNS_STATE {
                let event: perehod_common::DnsStateEvent =
                    serde_json::from_value(env.params).expect("dns.state");
                return Some(event.status);
            }
        }
        None
    }

    fn wait_dns_event_where(
        &mut self,
        predicate: impl Fn(&DnsStatusView) -> bool,
    ) -> DnsStatusView {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.next_dns_event() {
                if predicate(&status) {
                    return status;
                }
                continue;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет подходящего события dns.state");
            match self.client.recv_line(remaining) {
                Ok(Some(line)) => {
                    let env: Envelope = serde_json::from_str(&line).expect("envelope");
                    if env.kind == EnvelopeKind::Evt && env.method == events::DNS_STATE {
                        let event: perehod_common::DnsStateEvent =
                            serde_json::from_value(env.params).expect("dns.state");
                        if predicate(&event.status) {
                            return event.status;
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => panic!("ошибка pipe: {error}"),
            }
        }
    }
}

struct Harness {
    shared: Arc<DaemonShared<MockDpiEngine, MockProbes, NoProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    dir: TempDir,
    paths: DaemonPaths,
    backend: Arc<Mutex<BackendLog>>,
    factory: Arc<MockFactory>,
}

struct BuildOptions {
    trusted: bool,
    config: Config,
    interfaces: Vec<IfaceDns>,
    prepopulate_state: Option<DnsShieldPersistedState>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            trusted: true,
            config: Config::default(),
            interfaces: sample_interfaces(),
            prepopulate_state: None,
        }
    }
}

fn sample_interfaces() -> Vec<IfaceDns> {
    vec![IfaceDns {
        luid: 7,
        name: "Ethernet".to_owned(),
        servers_v4: vec!["192.168.0.1".to_owned()],
        servers_v6: vec!["fd00::1".to_owned()],
    }]
}

fn build_harness(tag: &str, options: BuildOptions) -> Harness {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    if let Some(state) = &options.prepopulate_state {
        let text = serde_json::to_string_pretty(state).expect("json");
        fs::write(paths.dns_shield_state_file(), text).expect("state fixture");
    }
    let pipe = unique_pipe(tag);
    let backend_log = Arc::new(Mutex::new(BackendLog::default()));
    let backend: Arc<dyn DnsSystemBackend> = Arc::new(MockBackend {
        log: Arc::clone(&backend_log),
        interfaces: options.interfaces,
    });
    let factory = Arc::new(MockFactory {
        created: AtomicUsize::new(0),
        started: AtomicUsize::new(0),
        stopped: AtomicUsize::new(0),
        flush_calls: AtomicUsize::new(0),
        poison_calls: AtomicUsize::new(0),
        cache_entries: AtomicUsize::new(4),
        dead: AtomicBool::new(false),
        configs: Mutex::new(Vec::new()),
        fallbacks: Mutex::new(Vec::new()),
    });
    let engine_factory: Arc<dyn ShieldEngineFactory> = Arc::new(TestFactory {
        inner: Arc::clone(&factory),
    });
    let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
    init.dns_shield_backend = Some(backend);
    init.dns_shield_engine_factory = Some(engine_factory);
    init.metrics_backend = Some(Arc::new(MockMetrics));
    init.preflight_provider = Some(Arc::new(MockPreflight));
    let identity = if options.trusted {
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
            image_path: Some(r"C:\Windows\System32\evil.exe".to_owned()),
        }
    };
    init.client_identity_provider = Some(Arc::new(move |_, _| Some(identity.clone())));
    perehod_daemon::config::ConfigStore::new(paths.clone())
        .save_config(&options.config, &serde_json::Map::new())
        .expect("save config fixture");
    let shared = DaemonShared::new(
        init,
        options.config,
        State::default(),
        seed_services(),
        Vec::new(),
        MockDpiEngine { running: None },
        MockProbes,
        NoProxy,
        Box::new(MockNetGuard),
    );
    shared.initialize_startup(None);
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    Harness {
        shared,
        server: Some(server),
        pipe,
        dir,
        paths,
        backend: backend_log,
        factory,
    }
}

impl Harness {
    fn client(&self) -> TestClient {
        let mut client = TestClient::connect(&self.pipe);
        let hello = client.call::<Value>(
            "hello",
            methods::HELLO,
            json!(HelloParams {
                client: ClientKind::Ctl,
                version: "test".to_owned()
            }),
        );
        assert!(hello.is_ok());
        let sub = client.call::<Value>(
            "sub",
            methods::SUBSCRIBE,
            json!(SubscribeParams {
                topics: vec![SubscribeTopic::Dns],
            }),
        );
        assert!(sub.is_ok());
        // Дождаться возможных событий старта не нужно: subscribe после старта.
        client
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        let _ = &self.dir;
    }
}

fn saved_config(paths: &DaemonPaths) -> Config {
    perehod_daemon::config::ConfigStore::new(paths.clone())
        .load_config()
        .config
}

#[test]
fn dns_ipc_enable_status_disable_events_config_and_benchmark() {
    let harness = build_harness("flow", BuildOptions::default());
    let mut client = harness.client();

    let status: DnsStatusView = client
        .call("st0", methods::DNS_STATUS, json!({}))
        .expect("dns.status");
    assert!(!status.enabled);
    assert_eq!(status.state, DnsShieldState::Off);
    assert_eq!(status.upstreams, vec!["google", "cloudflare"]);
    let state: GetStateResult = client
        .call("state0", methods::GET_STATE, json!({}))
        .expect("get_state");
    let guard = state.dns_guard.expect("get_state.dns_guard");
    assert!(!guard.enabled);
    assert_eq!(guard.state, DnsShieldState::Off);
    assert_eq!(guard.upstreams, vec!["google", "cloudflare"]);

    let enabled: DnsStatusResult = client
        .call(
            "en",
            methods::DNS_ENABLE,
            json!({"upstreams": ["google"], "prefer_ipv4_domains": ["youtube.com"]}),
        )
        .expect("dns.enable");
    assert!(enabled.status.enabled);
    assert_eq!(enabled.status.state, DnsShieldState::Running);
    assert_eq!(enabled.status.listen_addr.as_deref(), Some("127.0.0.1:53"));
    assert_eq!(enabled.status.upstreams, vec!["google"]);
    assert_eq!(enabled.status.prefer_ipv4_domains, vec!["youtube.com"]);
    assert_eq!(enabled.status.cache_entries, 4);
    {
        let log = harness.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.captured, 1);
        assert_eq!(log.apply_calls, 1);
        assert_eq!(log.flush_calls, 1);
        assert_eq!(log.restore_calls, 0);
        assert_eq!(log.last_applied.as_ref().unwrap(), &sample_interfaces());
    }
    assert!(harness.paths.dns_shield_state_file().exists());
    let persisted = saved_config(&harness.paths).dns_guard;
    assert!(persisted.enabled);
    assert_eq!(persisted.upstreams, vec!["google"]);
    assert_eq!(persisted.prefer_ipv4_domains, vec!["youtube.com"]);
    let event = client.wait_dns_event_where(|status| status.enabled);
    assert_eq!(event.state, DnsShieldState::Running);
    let state: GetStateResult = client
        .call("state1", methods::GET_STATE, json!({}))
        .expect("get_state");
    let guard = state.dns_guard.expect("dns_guard");
    assert!(guard.enabled);
    assert_eq!(guard.state, DnsShieldState::Running);

    let created_before = harness.factory.created.load(Ordering::SeqCst);
    let poison: perehod_common::DnsPoisonCheckResult = client
        .call("pc", methods::DNS_POISON_CHECK, json!({}))
        .expect("dns.poison_check");
    assert!(!poison.result.spoofed);
    assert!(poison
        .result
        .details
        .iter()
        .any(|line| line.contains("DNS-щит включён")));
    assert_eq!(
        harness.factory.created.load(Ordering::SeqCst),
        created_before
    );

    let flushed: perehod_common::DnsFlushResult = client
        .call("fl", methods::DNS_FLUSH, json!({}))
        .expect("dns.flush");
    assert!(flushed.cleared);
    let status: DnsStatusView = client
        .call("st1", methods::DNS_STATUS, json!({}))
        .expect("dns.status");
    assert_eq!(status.cache_entries, 0);

    let bench: perehod_common::DnsBenchmarkResult = client
        .call("bm", methods::DNS_BENCHMARK, json!({}))
        .expect("dns.benchmark");
    assert_eq!(bench.entries.len(), 2);
    assert_eq!(bench.entries[1].resolver, "dns.google");

    let disabled: DnsStatusResult = client
        .call("dis", methods::DNS_DISABLE, json!({}))
        .expect("dns.disable");
    assert!(!disabled.status.enabled);
    assert_eq!(disabled.status.state, DnsShieldState::Off);
    {
        let log = harness.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restore_calls, 1);
        assert_eq!(log.last_restored.as_ref().unwrap(), &sample_interfaces());
    }
    assert!(!harness.paths.dns_shield_state_file().exists());
    assert!(!saved_config(&harness.paths).dns_guard.enabled);
    let event = client.wait_dns_event_where(|status| status.state == DnsShieldState::Off);
    assert!(!event.enabled);
    let state: GetStateResult = client
        .call("state2", methods::GET_STATE, json!({}))
        .expect("get_state");
    assert!(!state.dns_guard.expect("dns_guard").enabled);
}

#[test]
fn dns_ipc_trust_forbidden_and_param_validation() {
    let untrusted = build_harness(
        "forbidden",
        BuildOptions {
            trusted: false,
            ..BuildOptions::default()
        },
    );
    let mut client = untrusted.client();
    let denied = client
        .call::<Value>("en", methods::DNS_ENABLE, json!({}))
        .expect_err("Forbidden для dns.enable");
    assert_eq!(denied["code"], json!("forbidden"));
    let denied = client
        .call::<Value>("dis", methods::DNS_DISABLE, json!({}))
        .expect_err("Forbidden для dns.disable");
    assert_eq!(denied["code"], json!("forbidden"));
    let status: DnsStatusView = client
        .call("st", methods::DNS_STATUS, json!({}))
        .expect("dns.status доступен");
    assert!(!status.enabled);
    {
        let log = untrusted.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.apply_calls, 0);
    }

    let trusted = build_harness("validation", BuildOptions::default());
    let mut client = trusted.client();
    let bad = client
        .call::<Value>("u1", methods::DNS_ENABLE, json!({"upstreams": ["unknown"]}))
        .expect_err("неизвестный апстрим");
    assert_eq!(bad["code"], json!("bad_request"));
    let bad = client
        .call::<Value>(
            "u2",
            methods::DNS_ENABLE,
            json!({"prefer_ipv4_domains": ["1.1.1.1"]}),
        )
        .expect_err("IP в prefer_ipv4");
    assert_eq!(bad["code"], json!("bad_request"));
    let bad = client
        .call::<Value>("u3", methods::DNS_ENABLE, json!({"upstreams": []}))
        .expect_err("пустой список апстримов");
    assert_eq!(bad["code"], json!("bad_request"));
    let status: DnsStatusView = client
        .call("st", methods::DNS_STATUS, json!({}))
        .expect("dns.status");
    assert!(!status.enabled);
    assert_eq!(status.state, DnsShieldState::Off);
    {
        let log = trusted.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.apply_calls, 0);
        assert_eq!(log.captured, 0);
    }
    assert!(!saved_config(&trusted.paths).dns_guard.enabled);
    assert!(!trusted.paths.dns_shield_state_file().exists());
}

#[test]
fn dns_startup_recovers_crash_dns_and_reenables_when_configured() {
    let saved = DnsShieldPersistedState {
        schema_version: DNS_SHIELD_STATE_SCHEMA_VERSION,
        enabled: true,
        listen_port: 53,
        interfaces: sample_interfaces(),
        created_at: "2026-12-31T10:00:00Z".to_owned(),
    };
    let harness = build_harness(
        "recover-off",
        BuildOptions {
            prepopulate_state: Some(saved.clone()),
            ..BuildOptions::default()
        },
    );
    {
        let log = harness.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restore_calls, 1);
        assert_eq!(log.last_restored.as_ref().unwrap(), &sample_interfaces());
        assert_eq!(log.apply_calls, 0);
    }
    assert!(!harness.paths.dns_shield_state_file().exists());
    let status = harness.shared.dns_status();
    assert_eq!(status.state, DnsShieldState::Off);
    assert!(!status.enabled);
    let state: GetStateResult = harness.shared.op_get_state();
    assert!(!state.dns_guard.expect("dns_guard").enabled);

    let config = Config {
        dns_guard: DnsGuardConfig {
            enabled: true,
            ..DnsGuardConfig::default()
        },
        ..Config::default()
    };
    let harness = build_harness(
        "recover-on",
        BuildOptions {
            config,
            prepopulate_state: Some(saved),
            ..BuildOptions::default()
        },
    );
    {
        let log = harness.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restore_calls, 1, "сначала восстановление после краша");
        assert_eq!(log.apply_calls, 1, "затем включение щита");
        assert_eq!(log.captured, 1);
    }
    assert!(harness.paths.dns_shield_state_file().exists());
    let status = harness.shared.dns_status();
    assert!(status.enabled);
    assert_eq!(status.state, DnsShieldState::Running);
    assert_eq!(status.upstreams, vec!["google", "cloudflare"]);
    assert!(saved_config(&harness.paths).dns_guard.enabled);
}

#[test]
fn dns_watchdog_fail_open_on_repeated_crashes_disables_and_restores() {
    let config = Config {
        dns_guard: DnsGuardConfig {
            enabled: true,
            ..DnsGuardConfig::default()
        },
        ..Config::default()
    };
    let harness = build_harness(
        "watchdog",
        BuildOptions {
            config,
            ..BuildOptions::default()
        },
    );
    assert!(harness.shared.dns_status().enabled);
    harness.factory.dead.store(true, Ordering::SeqCst);
    let now = std::time::SystemTime::now();
    for _ in 0..3 {
        harness.shared.tick_once(now);
    }
    let status = harness.shared.dns_status();
    assert!(!status.enabled);
    assert_eq!(status.state, DnsShieldState::Error);
    assert!(status
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("повторные сбои"));
    {
        let log = harness.backend.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restore_calls, 1, "DNS возвращены при fail-open");
    }
    assert!(!harness.paths.dns_shield_state_file().exists());
    assert!(!saved_config(&harness.paths).dns_guard.enabled);
    let state = harness.shared.op_get_state();
    let guard = state.dns_guard.expect("dns_guard");
    assert!(!guard.enabled);
    assert_eq!(guard.state, DnsShieldState::Error);
    assert!(harness.factory.created.load(Ordering::SeqCst) >= 3);
}
