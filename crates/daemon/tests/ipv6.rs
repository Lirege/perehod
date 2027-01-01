//! Интеграционные тесты IPv6 end-to-end (T6.2.4): определение IPv6 в сети,
//! политика auto/system/prefer_ipv4, эффективные AAAA-домены DNS-щита,
//! переключение при смене сети, IPC `ipv6.status`/`ipv6.set_policy`,
//! событие `ipv6.state` и сохранение конфига. Всё через mock, без сети/netsh.

use std::collections::VecDeque;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    seed_services, ClientKind, Config, DaemonPaths, DnsGuardConfig, DnsStatusResult, DnsStatusView,
    Envelope, EnvelopeKind, GetStateResult, HelloParams, Ipv6EffectiveMode, Ipv6Mode,
    Ipv6StateEvent, Ipv6StatusView, Mode, NetworkCapabilities, NetworkKind, NetworkObservation,
    PoisonCheckResult, ProbeDef, ProbeResult, ServiceConfig, ServiceRoute, State, SubscribeParams,
    SubscribeTopic,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend, PreflightProvider};
use perehod_daemon::config::ConfigStore;
use perehod_daemon::dns_shield_runtime::{
    DnsSystemBackend, ShieldEngine, ShieldEngineFactory, ShieldEngineStats,
};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::network_profiles::{Ipv6Probe, Ipv6ProbeOutcome, NetworkSource};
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
    format!("perehod-ipv6-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("perehod-ipv6-it-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp dir");
        fs::create_dir_all(path.join("pd").join("Perehod").join("run")).expect("temp dir");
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

struct MockSource {
    observation: Mutex<NetworkObservation>,
}

impl MockSource {
    fn new(observation: NetworkObservation) -> Arc<Self> {
        Arc::new(Self {
            observation: Mutex::new(observation),
        })
    }

    fn set(&self, observation: NetworkObservation) {
        *self.observation.lock().unwrap_or_else(|p| p.into_inner()) = observation;
    }
}

impl NetworkSource for MockSource {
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

#[derive(Default)]
struct EngineFactoryLog {
    created: AtomicUsize,
    started: AtomicUsize,
    stopped: AtomicUsize,
    configured: Mutex<Vec<(Vec<String>, Vec<String>)>>,
    initial_configs: Mutex<Vec<DnsGuardConfig>>,
    flushes: AtomicUsize,
}

struct MockShieldEngine {
    log: Arc<EngineFactoryLog>,
    upstreams: Vec<String>,
    prefer: Vec<String>,
    dead: Arc<AtomicBool>,
}

impl ShieldEngine for MockShieldEngine {
    fn start(&mut self, port: u16) -> Result<String, String> {
        self.log.started.fetch_add(1, Ordering::SeqCst);
        Ok(format!("127.0.0.1:{port}"))
    }

    fn handle_query(&mut self, _packet: &[u8]) -> Result<Vec<u8>, String> {
        Err("mock".to_owned())
    }

    fn flush_cache(&mut self) {
        self.log.flushes.fetch_add(1, Ordering::SeqCst);
    }

    fn stats(&self) -> ShieldEngineStats {
        ShieldEngineStats::default()
    }

    fn check_poison(&mut self, _budget_ms: u64) -> PoisonCheckResult {
        PoisonCheckResult {
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            spoofed: false,
            mismatches: 0,
            details: Vec::new(),
            error: None,
        }
    }

    fn update_config(&mut self, upstreams: &[String], prefer: &[String]) {
        self.upstreams = upstreams.to_vec();
        self.prefer = prefer.to_vec();
        self.log
            .configured
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((upstreams.to_vec(), prefer.to_vec()));
        self.log
            .initial_configs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(DnsGuardConfig {
                enabled: true,
                upstreams: self.upstreams.clone(),
                prefer_ipv4_domains: self.prefer.clone(),
                listen_port: 53,
            });
    }

    fn alive(&self) -> bool {
        !self.dead.load(Ordering::SeqCst)
    }

    fn stop(&mut self) {
        self.log.stopped.fetch_add(1, Ordering::SeqCst);
    }
}

struct MockFactory {
    log: Arc<EngineFactoryLog>,
    dead: Arc<AtomicBool>,
}

impl ShieldEngineFactory for MockFactory {
    fn create(
        &self,
        config: &DnsGuardConfig,
        _fallback_servers: &[IpAddr],
    ) -> Result<Box<dyn ShieldEngine>, String> {
        self.log.created.fetch_add(1, Ordering::SeqCst);
        self.log
            .initial_configs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(config.clone());
        Ok(Box::new(MockShieldEngine {
            log: Arc::clone(&self.log),
            upstreams: config.upstreams.clone(),
            prefer: config.prefer_ipv4_domains.clone(),
            dead: Arc::clone(&self.dead),
        }))
    }
}

struct MockBackend {
    interfaces: Vec<IfaceDns>,
}

impl DnsSystemBackend for MockBackend {
    fn capture(&self) -> Result<Vec<IfaceDns>, String> {
        Ok(self.interfaces.clone())
    }

    fn apply_loopback(&self, _interfaces: &[IfaceDns], _enable_ipv6: bool) -> Result<(), String> {
        Ok(())
    }

    fn restore(&self, _interfaces: &[IfaceDns]) -> Result<(), String> {
        Ok(())
    }

    fn flush_cache(&self) -> Result<(), String> {
        Ok(())
    }
}

struct MockDpiEngine;

impl DpiEngine for MockDpiEngine {
    fn start(&mut self, _strategy_id: &str) -> Result<(), EngineError> {
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        None
    }
}

impl DpiEngineDiagnostics for MockDpiEngine {
    fn process_status(&self) -> perehod_common::EngineProcessStatus {
        perehod_common::EngineProcessStatus {
            running: false,
            pid: None,
            version: None,
            detail: None,
        }
    }
}

struct MockProbes;

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Unknown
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
    fn connect(pipe: &str, topics: &[SubscribeTopic]) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("pipe");
        let mut this = Self {
            client,
            events: VecDeque::new(),
        };
        let hello = this.call::<Value>(
            "hello",
            methods::HELLO,
            json!(HelloParams {
                client: ClientKind::Ctl,
                version: "test".to_owned(),
            }),
        );
        assert!(hello.is_ok());
        let sub = this.call::<Value>(
            "sub",
            methods::SUBSCRIBE,
            json!(SubscribeParams {
                topics: topics.to_vec(),
            }),
        );
        assert!(sub.is_ok());
        this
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

    fn wait_ipv6_event_where(
        &mut self,
        predicate: impl Fn(&Ipv6StatusView) -> bool,
    ) -> Ipv6StatusView {
        let deadline = Instant::now() + WAIT;
        loop {
            while let Some(env) = self.events.pop_front() {
                if env.kind == EnvelopeKind::Evt && env.method == events::IPV6_STATE {
                    let event: Ipv6StateEvent =
                        serde_json::from_value(env.params).expect("ipv6.state");
                    if predicate(&event.status) {
                        return event.status;
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет подходящего события ipv6.state");
            match self.client.recv_line(remaining) {
                Ok(Some(line)) => {
                    let env: Envelope = serde_json::from_str(&line).expect("envelope");
                    if env.kind == EnvelopeKind::Evt && env.method == events::IPV6_STATE {
                        let event: Ipv6StateEvent =
                            serde_json::from_value(env.params).expect("ipv6.state");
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
    source: Arc<MockSource>,
    probe_outcome: Arc<Mutex<Ipv6ProbeOutcome>>,
    probe_calls: Arc<AtomicUsize>,
    factory: Arc<EngineFactoryLog>,
}

struct Options {
    config: Config,
    observation: NetworkObservation,
    probe: Ipv6ProbeOutcome,
    trusted: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config: Config::default(),
            observation: wifi_observation("HomeNet", false),
            probe: Ipv6ProbeOutcome::default(),
            trusted: true,
        }
    }
}

fn wifi_observation(ssid: &str, ipv6_global: bool) -> NetworkObservation {
    NetworkObservation {
        kind: NetworkKind::Wifi,
        ssid: Some(ssid.to_owned()),
        bssid_hash: Some("sha256:00112233445566778899aabbccddeeff".to_owned()),
        gateway_oui: Some("aa-bb-cc".to_owned()),
        gateway_ip: Some("192.168.1.1".to_owned()),
        subnet: Some("192.168.1.0/24".to_owned()),
        dns_v4: vec!["192.168.1.1".to_owned()],
        dns_v6: Vec::new(),
        mtu: Some(1500),
        iface_alias: Some("Wi-Fi".to_owned()),
        iface_luid_hash: Some("sha256:luid-wifi".to_owned()),
        capabilities: NetworkCapabilities {
            ipv4: true,
            ipv6_global,
            ipv6_working: None,
        },
    }
}

fn ethernet_observation() -> NetworkObservation {
    NetworkObservation {
        kind: NetworkKind::Ethernet,
        ssid: None,
        bssid_hash: None,
        gateway_oui: Some("11-22-33".to_owned()),
        gateway_ip: Some("10.0.0.1".to_owned()),
        subnet: Some("10.0.0.0/24".to_owned()),
        dns_v4: vec!["10.0.0.1".to_owned()],
        dns_v6: Vec::new(),
        mtu: Some(1500),
        iface_alias: Some("Ethernet".to_owned()),
        iface_luid_hash: Some("sha256:luid-eth".to_owned()),
        capabilities: NetworkCapabilities {
            ipv4: true,
            ipv6_global: true,
            ipv6_working: None,
        },
    }
}

fn sample_now(offset_secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_798_365_600 + offset_secs)
}

fn build_harness(tag: &str, options: Options) -> Harness {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    ConfigStore::new(paths.clone())
        .save_config(&options.config, &serde_json::Map::new())
        .expect("save config");
    let pipe = unique_pipe(tag);
    let source = MockSource::new(options.observation);
    let probe_outcome = Arc::new(Mutex::new(options.probe));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let probe_state = Arc::clone(&probe_outcome);
    let probe_counter = Arc::clone(&probe_calls);
    let probe: Ipv6Probe = Arc::new(move || {
        probe_counter.fetch_add(1, Ordering::SeqCst);
        *probe_state.lock().unwrap_or_else(|p| p.into_inner())
    });
    let factory_log = Arc::new(EngineFactoryLog::default());
    let dead = Arc::new(AtomicBool::new(false));
    let factory: Arc<dyn ShieldEngineFactory> = Arc::new(MockFactory {
        log: Arc::clone(&factory_log),
        dead: Arc::clone(&dead),
    });
    let backend: Arc<dyn DnsSystemBackend> = Arc::new(MockBackend {
        interfaces: vec![IfaceDns {
            luid: 7,
            name: "Ethernet".to_owned(),
            servers_v4: vec!["192.168.0.1".to_owned()],
            servers_v6: vec!["fd00::1".to_owned()],
        }],
    });
    let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
    init.network_source = Some(source.clone());
    init.ipv6_probe = Some(probe);
    init.dns_shield_backend = Some(backend);
    init.dns_shield_engine_factory = Some(factory);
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
    let shared = DaemonShared::new(
        init,
        options.config,
        State {
            last_mode: Mode::Off,
            ..State::default()
        },
        seed_services(),
        Vec::new(),
        MockDpiEngine,
        MockProbes,
        NoProxy,
        Box::new(MockNetGuard),
    );
    shared.initialize_startup(Some("legacy-ipv6"));
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    Harness {
        shared,
        server: Some(server),
        pipe,
        dir,
        paths,
        source,
        probe_outcome,
        probe_calls,
        factory: factory_log,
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
    ConfigStore::new(paths.clone()).load_config().config
}

fn profiles_json(paths: &DaemonPaths) -> Value {
    let text = fs::read_to_string(paths.network_profiles_file()).expect("network-profiles.json");
    serde_json::from_str(&text).expect("JSON профилей")
}

fn config_with_youtube_vpn(mut config: Config) -> Config {
    config.services.insert(
        "youtube".to_owned(),
        ServiceConfig {
            enabled: true,
            route: ServiceRoute::Vpn,
        },
    );
    config
}

#[test]
fn auto_broken_ipv6_prefers_ipv4_through_dns_shield_and_persists_policy() {
    let mut config = config_with_youtube_vpn(Config::default());
    config.ipv6_policy.domains = vec!["extra.example".to_owned()];
    let harness = build_harness(
        "broken",
        Options {
            config,
            observation: wifi_observation("HomeNet", true),
            probe: Ipv6ProbeOutcome {
                global: true,
                working: Some(false),
            },
            trusted: true,
        },
    );
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), 1);
    // Профиль сети сохранил глобальный IPv6 и сломанный статус.
    let profiles = profiles_json(&harness.paths);
    assert_eq!(profiles["profiles"][0]["capabilities"]["ipv6_global"], true);
    assert_eq!(
        profiles["profiles"][0]["capabilities"]["ipv6_working"],
        json!(false)
    );

    let mut client = TestClient::connect(&harness.pipe, &[SubscribeTopic::Ipv6]);
    let status: Ipv6StatusView = client
        .call("st", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert!(status.global);
    assert_eq!(status.working, Some(false));
    assert_eq!(status.mode, Ipv6Mode::Auto);
    assert_eq!(status.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert!(!status.dns_shield_enabled);
    assert!(status
        .prefer_ipv4_domains
        .contains(&"youtube.com".to_owned()));
    assert!(status
        .prefer_ipv4_domains
        .contains(&"extra.example".to_owned()));
    assert!(!status
        .prefer_ipv4_domains
        .contains(&"example.com".to_owned()));
    assert_eq!(
        status.hint.as_deref(),
        Some(perehod_common::IPV6_DNS_SHIELD_HINT)
    );
    let state: GetStateResult = client
        .call("gs", methods::GET_STATE, json!({}))
        .expect("get_state");
    let state_ipv6 = state.ipv6.expect("get_state.ipv6");
    assert_eq!(state_ipv6.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert_eq!(state_ipv6, status);

    // dns.enable применяет эффективный список (политика + цели), а не только ручной.
    let enabled: DnsStatusResult = client
        .call("en", methods::DNS_ENABLE, json!({}))
        .expect("dns.enable");
    assert!(enabled.status.enabled);
    assert_eq!(
        enabled.status.ipv6_mode,
        Some(Ipv6EffectiveMode::PreferIpv4)
    );
    assert_eq!(
        enabled.status.prefer_ipv4_domains,
        status.prefer_ipv4_domains
    );
    let created_config = {
        let log = harness.factory.initial_configs.lock().unwrap();
        log.last().cloned().expect("конфиг движка")
    };
    assert_eq!(
        created_config.prefer_ipv4_domains,
        status.prefer_ipv4_domains
    );
    // В config.json ручной список пуст (домены политики не закрепляются).
    let saved = saved_config(&harness.paths);
    assert!(saved.dns_guard.enabled);
    assert!(saved.dns_guard.prefer_ipv4_domains.is_empty());

    let status_after: Ipv6StatusView = client
        .call("st2", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert!(status_after.dns_shield_enabled);
    assert_eq!(status_after.hint, None);
    let dns_status: DnsStatusView = client
        .call("ds", methods::DNS_STATUS, json!({}))
        .expect("dns.status");
    assert_eq!(dns_status.prefer_ipv4_domains, status.prefer_ipv4_domains);
    assert_eq!(dns_status.ipv6_mode, Some(Ipv6EffectiveMode::PreferIpv4));

    // Смена политики на system на лету: DNS-щит получает новый список (без политики),
    // ipv6.state публикуется, config.json обновлён.
    let system_status: Ipv6StatusView = client
        .call("pol1", methods::IPV6_SET_POLICY, json!({"mode": "system"}))
        .expect("ipv6.set_policy system");
    assert_eq!(system_status.mode, Ipv6Mode::System);
    assert_eq!(system_status.effective_mode, Ipv6EffectiveMode::System);
    assert!(system_status.prefer_ipv4_domains.is_empty());
    assert_eq!(
        saved_config(&harness.paths).ipv6_policy.mode,
        Ipv6Mode::System
    );
    let event = client.wait_ipv6_event_where(|s| s.mode == Ipv6Mode::System);
    assert_eq!(event.effective_mode, Ipv6EffectiveMode::System);
    {
        let log = harness.factory.configured.lock().unwrap();
        let last = log.last().expect("update_config при смене политики");
        assert!(
            last.1.is_empty(),
            "system не должен резать AAAA: {:?}",
            last.1
        );
    }

    // Возврат auto → снова prefer_ipv4 для целей.
    let auto_status: Ipv6StatusView = client
        .call("pol2", methods::IPV6_SET_POLICY, json!({"mode": "auto"}))
        .expect("ipv6.set_policy auto");
    assert_eq!(auto_status.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert_eq!(auto_status.prefer_ipv4_domains, status.prefer_ipv4_domains);

    // dns.disable не закрепляет эффективные домены в ручном списке конфига.
    let disabled: DnsStatusResult = client
        .call("dis", methods::DNS_DISABLE, json!({}))
        .expect("dns.disable");
    assert!(!disabled.status.enabled);
    let saved = saved_config(&harness.paths);
    assert!(!saved.dns_guard.enabled);
    assert!(saved.dns_guard.prefer_ipv4_domains.is_empty());
    let status_off: Ipv6StatusView = client
        .call("st3", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert!(!status_off.dns_shield_enabled);
    assert_eq!(
        status_off.hint.as_deref(),
        Some(perehod_common::IPV6_DNS_SHIELD_HINT)
    );
    // Хук сохранился после выключения щита и снова применяется при включении.
    let reenabled: DnsStatusResult = client
        .call("en_auto", methods::DNS_ENABLE, json!({}))
        .expect("dns.enable после disable");
    assert_eq!(
        reenabled.status.prefer_ipv4_domains,
        status.prefer_ipv4_domains
    );
    assert_eq!(
        reenabled.status.ipv6_mode,
        Some(Ipv6EffectiveMode::PreferIpv4)
    );
    let _disabled_again: DnsStatusResult = client
        .call("dis_again", methods::DNS_DISABLE, json!({}))
        .expect("dns.disable");

    // Ручной prefer_ipv4 + свои домены: применяются даже без probe.
    let manual: Ipv6StatusView = client
        .call(
            "pol3",
            methods::IPV6_SET_POLICY,
            json!({"mode": "prefer_ipv4", "domains": ["Manual.Example."]}),
        )
        .expect("ipv6.set_policy prefer_ipv4");
    assert_eq!(manual.mode, Ipv6Mode::PreferIpv4);
    assert_eq!(manual.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert!(manual
        .prefer_ipv4_domains
        .contains(&"manual.example".to_owned()));
    assert!(manual
        .prefer_ipv4_domains
        .contains(&"youtube.com".to_owned()));
    assert_eq!(
        saved_config(&harness.paths).ipv6_policy.domains,
        vec!["manual.example".to_owned()]
    );
    let _enabled_again: DnsStatusResult = client
        .call("en2", methods::DNS_ENABLE, json!({}))
        .expect("dns.enable с ручной политикой");
    let created_config = {
        let log = harness.factory.initial_configs.lock().unwrap();
        log.last().cloned().expect("конфиг движка")
    };
    assert!(created_config
        .prefer_ipv4_domains
        .contains(&"manual.example".to_owned()));
    assert!(created_config
        .prefer_ipv4_domains
        .contains(&"youtube.com".to_owned()));
    assert!(!created_config
        .prefer_ipv4_domains
        .contains(&"example.com".to_owned()));

    // Невалидные домены → BadRequest, конфиг не меняется.
    let bad = client
        .call::<Value>(
            "bad",
            methods::IPV6_SET_POLICY,
            json!({"mode": "auto", "domains": ["1.1.1.1"]}),
        )
        .expect_err("IP-адрес недопустим");
    assert_eq!(bad["code"], json!("bad_request"));
    assert_eq!(
        saved_config(&harness.paths).ipv6_policy.mode,
        Ipv6Mode::PreferIpv4
    );
}

#[test]
fn auto_working_ipv6_keeps_system_and_only_manual_domains() {
    let mut config = config_with_youtube_vpn(Config::default());
    config.ipv6_policy.domains = vec!["extra.example".to_owned()];
    config.dns_guard.prefer_ipv4_domains = vec!["manual.example".to_owned()];
    let harness = build_harness(
        "working",
        Options {
            config,
            observation: wifi_observation("HomeNet", true),
            probe: Ipv6ProbeOutcome {
                global: true,
                working: Some(true),
            },
            trusted: true,
        },
    );
    let mut client = TestClient::connect(&harness.pipe, &[]);
    let status: Ipv6StatusView = client
        .call("st", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert_eq!(status.working, Some(true));
    assert_eq!(status.mode, Ipv6Mode::Auto);
    assert_eq!(status.effective_mode, Ipv6EffectiveMode::System);
    // Рабочий IPv6: AAAA-политика политики/целей не применяется; ручной домен
    // DNS-щита остаётся как был настроен.
    assert_eq!(
        status.prefer_ipv4_domains,
        vec!["manual.example".to_owned()]
    );
    assert!(!status
        .prefer_ipv4_domains
        .contains(&"youtube.com".to_owned()));
    assert!(!status
        .prefer_ipv4_domains
        .contains(&"extra.example".to_owned()));
    // Экспериментальные v6-фрагменты разрешены контекстом композитора (нет паники/ошибок).
    let state: GetStateResult = client
        .call("gs", methods::GET_STATE, json!({}))
        .expect("get_state");
    assert_eq!(
        state.ipv6.expect("ipv6").effective_mode,
        Ipv6EffectiveMode::System
    );
    // system при рабочем IPv6 не трогает чужие AAAA; ручной список уходит в щит.
    let enabled: DnsStatusResult = client
        .call("en", methods::DNS_ENABLE, json!({}))
        .expect("dns.enable");
    assert_eq!(
        enabled.status.prefer_ipv4_domains,
        vec!["manual.example".to_owned()]
    );
    assert_eq!(enabled.status.ipv6_mode, Some(Ipv6EffectiveMode::System));
}

#[test]
fn network_change_reprobes_ipv6_and_recalculates_policy() {
    let config = config_with_youtube_vpn(Config::default());
    let harness = build_harness(
        "switch",
        Options {
            config,
            observation: wifi_observation("HomeNet", true),
            probe: Ipv6ProbeOutcome {
                global: true,
                working: Some(false),
            },
            trusted: true,
        },
    );
    let mut client = TestClient::connect(&harness.pipe, &[SubscribeTopic::Ipv6]);
    let status: Ipv6StatusView = client
        .call("st", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert_eq!(status.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), 1);

    // Новая сеть: IPv6 работает.
    *harness.probe_outcome.lock().unwrap() = Ipv6ProbeOutcome {
        global: true,
        working: Some(true),
    };
    harness.source.set(ethernet_observation());
    let base = Instant::now();
    let mut applied = None;
    let mut ms = 500u64;
    while ms <= 6000 {
        if let Some(outcome) = harness
            .shared
            .network_tick(base + Duration::from_millis(ms), sample_now(ms / 1000))
        {
            applied = Some(outcome);
            break;
        }
        ms += 500;
    }
    let outcome = applied.expect("смена сети должна примениться");
    assert!(outcome.switched);
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), 2);
    let after: Ipv6StatusView = client
        .call("st2", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status после смены сети");
    assert_eq!(after.working, Some(true));
    assert_eq!(after.effective_mode, Ipv6EffectiveMode::System);
    assert!(after.prefer_ipv4_domains.is_empty());
    let event = client.wait_ipv6_event_where(|s| s.working == Some(true));
    assert_eq!(event.effective_mode, Ipv6EffectiveMode::System);
    // Новый профиль сети B сохранил результат зонда.
    let profiles = profiles_json(&harness.paths);
    let profile_b = profiles["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["id"] == outcome.profile_id)
        .expect("профиль B");
    assert_eq!(profile_b["capabilities"]["ipv6_global"], true);
    assert_eq!(profile_b["capabilities"]["ipv6_working"], json!(true));

    // Периодичность: до 90 с повторный зонд не запускается, после — запускается.
    let calls_before = harness.probe_calls.load(Ordering::SeqCst);
    let now = sample_now(60);
    let _ = harness.shared.refresh_ipv6_detection(now, false);
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), calls_before);
    *harness.probe_outcome.lock().unwrap() = Ipv6ProbeOutcome {
        global: true,
        working: Some(false),
    };
    let refreshed = harness
        .shared
        .refresh_ipv6_detection(now + Duration::from_secs(91), false);
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), calls_before + 1);
    assert_eq!(refreshed.working, Some(false));
    assert_eq!(refreshed.effective_mode, Ipv6EffectiveMode::PreferIpv4);

    // Смена только политики (system) всегда системная, даже при сломанном IPv6.
    let forced: Ipv6StatusView = client
        .call("pol", methods::IPV6_SET_POLICY, json!({"mode": "system"}))
        .expect("system");
    assert_eq!(forced.effective_mode, Ipv6EffectiveMode::System);
    assert!(forced.prefer_ipv4_domains.is_empty());
}

#[test]
fn ipv6_policy_is_not_sensitive_and_validates_input() {
    let harness = build_harness(
        "untrusted",
        Options {
            config: Config::default(),
            observation: wifi_observation("HomeNet", false),
            probe: Ipv6ProbeOutcome::default(),
            trusted: false,
        },
    );
    let mut client = TestClient::connect(&harness.pipe, &[]);
    // ipv6.status и ipv6.set_policy доступны недоверенному клиенту (как настройки).
    let status: Ipv6StatusView = client
        .call("st", methods::IPV6_STATUS, json!({}))
        .expect("ipv6.status");
    assert_eq!(status.working, None);
    assert!(!status.global);
    assert_eq!(status.effective_mode, Ipv6EffectiveMode::System);
    // ipv6.set_policy не sensitive (как настройки), режим в IPC — snake_case.
    let updated: Ipv6StatusView = client
        .call(
            "pol",
            methods::IPV6_SET_POLICY,
            json!({"mode": "prefer_ipv4", "domains": ["youtube.com"]}),
        )
        .expect("prefer_ipv4");
    assert_eq!(updated.mode, Ipv6Mode::PreferIpv4);
    assert_eq!(updated.effective_mode, Ipv6EffectiveMode::PreferIpv4);
    assert_eq!(updated.prefer_ipv4_domains, vec!["youtube.com".to_owned()]);
    assert_eq!(
        saved_config(&harness.paths).ipv6_policy.mode,
        Ipv6Mode::PreferIpv4
    );
    // Неверный режим и пустой домен → BadRequest.
    let bad_mode = client
        .call::<Value>(
            "bad1",
            methods::IPV6_SET_POLICY,
            json!({"mode": "prefer-ipv4"}),
        )
        .expect_err("неверный режим");
    assert_eq!(bad_mode["code"], json!("bad_request"));
    let bad_domain = client
        .call::<Value>(
            "bad2",
            methods::IPV6_SET_POLICY,
            json!({"mode": "auto", "domains": [""]}),
        )
        .expect_err("пустой домен");
    assert_eq!(bad_domain["code"], json!("bad_request"));
    // dns.enable по-прежнему опасный метод для недоверенного клиента.
    let denied = client
        .call::<Value>("en", methods::DNS_ENABLE, json!({}))
        .expect_err("Forbidden для dns.enable");
    assert_eq!(denied["code"], json!("forbidden"));
    assert_eq!(
        saved_config(&harness.paths).ipv6_policy.domains,
        vec!["youtube.com".to_owned()]
    );
}
