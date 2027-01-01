//! Интеграционные тесты сетевых профилей v2 (T6.0.4): детерминированные
//! профили Wi-Fi/Ethernet, миграция legacy-истории, watcher с fake clock и
//! debounce, отмена активного подбора, авто-применение best нового профиля и
//! полный подбор при отсутствии истории. Без реальной сети/админа.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::{
    seed_services, Config, CoreState, CustomSiteKind, DaemonPaths, EngineProcessStatus, Mode,
    NetworkCapabilities, NetworkKind, NetworkObservation, PickProgressState, ProbeDef, ProbeResult,
    ServiceHistory, ServiceRuntime, State, StrategyProfile,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared};
use perehod_daemon::network_profiles::{NetworkProfilesStore, NetworkSource};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-netprof-it-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-netprof-it-{tag}-{}-{n}",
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

#[derive(Default)]
struct EngineObserved {
    starts: Vec<String>,
    stops: usize,
}

struct MockEngine {
    running: Option<String>,
    observed: Arc<Mutex<EngineObserved>>,
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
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
            pid: self.running.is_some().then_some(4242),
            version: Some("2.0.0-test".to_owned()),
            detail: self
                .running
                .as_ref()
                .map(|strategy| format!("стратегия «{strategy}»")),
        }
    }
}

struct GateState {
    entered: bool,
    released: bool,
}

struct ProbeGate {
    state: Mutex<GateState>,
    condvar: Condvar,
}

impl ProbeGate {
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
}

struct MockProbes {
    calls: Arc<Mutex<usize>>,
    gate: Option<Arc<ProbeGate>>,
}

impl MockProbes {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(0)),
            gate: None,
        }
    }

    fn with_gate(mut self, gate: Arc<ProbeGate>) -> Self {
        self.gate = Some(gate);
        self
    }
}

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        *self.calls.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        if let Some(gate) = &self.gate {
            let mut state = gate.state.lock().unwrap_or_else(|p| p.into_inner());
            state.entered = true;
            gate.condvar.notify_all();
            while !state.released {
                state = gate.condvar.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        }
        ProbeResult::Ok {
            latency_ms: 20,
            mbps: Some(30.0),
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

impl perehod_daemon::app::NetGuardBackend for MockNetGuard {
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
            dns_servers: vec!["192.168.1.1".to_owned()],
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

struct MockSourceState {
    observation: NetworkObservation,
    legacy_fingerprint: Option<String>,
    fingerprint_calls: usize,
    observation_calls: usize,
}

struct MockSource {
    state: Mutex<MockSourceState>,
}

impl MockSource {
    fn new(observation: NetworkObservation, legacy_fingerprint: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockSourceState {
                observation,
                legacy_fingerprint: legacy_fingerprint.map(str::to_owned),
                fingerprint_calls: 0,
                observation_calls: 0,
            }),
        })
    }

    fn set_observation(&self, observation: NetworkObservation) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .observation = observation;
    }

    fn fingerprint_calls(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fingerprint_calls
    }

    fn observation_calls(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .observation_calls
    }
}

impl NetworkSource for MockSource {
    fn fingerprint(&self) -> String {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.fingerprint_calls += 1;
        state.observation.fingerprint_key()
    }

    fn observation(&self) -> NetworkObservation {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.observation_calls += 1;
        state.observation.clone()
    }

    fn legacy_fingerprint(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .legacy_fingerprint
            .clone()
    }
}

fn wifi_observation(ssid: &str, dns: &str) -> NetworkObservation {
    NetworkObservation {
        kind: NetworkKind::Wifi,
        ssid: Some(ssid.to_owned()),
        bssid_hash: Some("sha256:00112233445566778899aabbccddeeff".to_owned()),
        gateway_oui: Some("aa-bb-cc".to_owned()),
        gateway_ip: Some("192.168.1.1".to_owned()),
        subnet: Some("192.168.1.0/24".to_owned()),
        dns_v4: vec![dns.to_owned()],
        dns_v6: Vec::new(),
        mtu: Some(1500),
        iface_alias: Some("Wi-Fi".to_owned()),
        iface_luid_hash: Some("sha256:luid-wifi".to_owned()),
        capabilities: NetworkCapabilities {
            ipv4: true,
            ipv6_global: false,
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

fn load_profile(id: &str) -> StrategyProfile {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../assets/seed/profiles")
        .join(format!("{id}.json"));
    let text = fs::read_to_string(path).expect("профиль seed");
    serde_json::from_str(&text).expect("валидный JSON профиля")
}

fn sample_now(offset_secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_798_365_600 + offset_secs)
}

struct Harness {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    source: Arc<MockSource>,
    engine: Arc<Mutex<EngineObserved>>,
    probe_calls: Arc<Mutex<usize>>,
    netguard: Arc<Mutex<NetGuardCounts>>,
    _dir: TempDir,
}

impl Harness {
    fn start(
        tag: &str,
        mode: Mode,
        state: State,
        profiles: Vec<StrategyProfile>,
        probes: MockProbes,
        observation: NetworkObservation,
        legacy_fingerprint: Option<&str>,
    ) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let source = MockSource::new(observation, legacy_fingerprint);
        let engine = Arc::new(Mutex::new(EngineObserved::default()));
        let netguard = Arc::new(Mutex::new(NetGuardCounts::default()));
        let probe_calls = Arc::clone(&probes.calls);
        let mut init = DaemonInit::new(paths, unique_pipe(tag), false);
        init.network_source = Some(source.clone());
        let shared = DaemonShared::new(
            init,
            Config {
                mode,
                ..Config::default()
            },
            state,
            seed_services(),
            profiles,
            MockEngine {
                running: None,
                observed: Arc::clone(&engine),
            },
            probes,
            NoProxy,
            Box::new(MockNetGuard {
                counts: Arc::clone(&netguard),
            }),
        );
        // Запуск как у службы: передаём legacy-отпечаток (как run_daemon).
        shared.initialize_startup(Some(legacy_fingerprint.unwrap_or("startup")));
        Self {
            shared,
            source,
            engine,
            probe_calls,
            netguard,
            _dir: dir,
        }
    }

    fn starts(&self) -> Vec<String> {
        self.engine
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .clone()
    }

    fn wait_pick_done(&self) {
        let deadline = Instant::now() + WAIT;
        while self.shared.is_pick_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !self.shared.is_pick_running(),
            "подбор не завершился за {WAIT:?}"
        );
    }

    fn state_on_disk(&self) -> State {
        let text = fs::read_to_string(self.shared.paths().state_file()).expect("state.json");
        serde_json::from_str(&text).expect("валидный state.json")
    }

    fn profiles_file_json(&self) -> serde_json::Value {
        let text = fs::read_to_string(self.shared.paths().network_profiles_file())
            .expect("network-profiles.json");
        serde_json::from_str(&text).expect("валидный JSON профилей")
    }

    /// Прогоняет цикл тиков watcher'а (500 мс) от `base`; возвращает момент
    /// первого применения смены сети и его итог.
    fn drive_until_applied(
        &self,
        base: Instant,
        start_ms: u64,
        max_ms: u64,
    ) -> Option<(Instant, perehod_daemon::app::NetworkChangeOutcome)> {
        let mut ms = start_ms;
        while ms <= max_ms {
            let now = base + Duration::from_millis(ms);
            if let Some(outcome) = self.shared.network_tick(now, sample_now(ms / 1000)) {
                return Some((now, outcome));
            }
            ms += 500;
        }
        None
    }
}

fn runtime_of(state: &perehod_common::GetStateResult, id: &str) -> ServiceRuntime {
    state
        .services
        .iter()
        .find(|service| service.id == id)
        .unwrap_or_else(|| panic!("сервис «{id}»"))
        .runtime
        .clone()
}

#[test]
fn startup_creates_wifi_profile_and_migrates_legacy_history() {
    let obs = wifi_observation("HomeNet", "192.168.1.1");
    let expected_id = obs.profile_id();
    let mut state = State::default();
    state.network.fingerprint =
        "route:0.0.0.0/0 via 192.168.1.1 (if 9, metric 0)|dns:192.168.1.1".to_owned();
    let mut history = BTreeMap::new();
    history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("general".to_owned()),
            bad_strategies: vec!["bad-1".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    history.insert(
        "discord".to_owned(),
        ServiceHistory {
            best_strategy: Some("general-alt".to_owned()),
            bad_strategies: vec!["bad-2".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    state.network.history = history.clone();

    let harness = Harness::start(
        "startup-migrate",
        Mode::Off,
        state,
        Vec::new(),
        MockProbes::new(),
        obs.clone(),
        Some("route:0.0.0.0/0 via 192.168.1.1 (if 9, metric 0)|dns:192.168.1.1"),
    );

    let listed = harness.shared.op_network_profiles();
    assert_eq!(listed.profiles.len(), 1);
    assert_eq!(listed.current_id.as_deref(), Some(expected_id.as_str()));
    assert_eq!(listed.current_label.as_deref(), Some("Wi-Fi HomeNet"));
    let profile = &listed.profiles[0];
    assert_eq!(profile.id, expected_id);
    assert_eq!(profile.label, "Wi-Fi HomeNet");
    assert_eq!(profile.kind, NetworkKind::Wifi);
    assert_eq!(profile.ssid.as_deref(), Some("HomeNet"));
    assert!(profile
        .bssid_hash
        .as_deref()
        .is_some_and(|hash| hash.starts_with("sha256:")));
    assert_eq!(profile.gateway_oui.as_deref(), Some("aa-bb-cc"));
    assert_eq!(profile.gateway_ip.as_deref(), Some("192.168.1.1"));
    assert_eq!(profile.subnet.as_deref(), Some("192.168.1.0/24"));
    assert_eq!(profile.dns_v4, vec!["192.168.1.1".to_owned()]);
    assert!(profile.dns_v6.is_empty());
    assert_eq!(profile.mtu, Some(1500));
    assert_eq!(profile.iface_alias.as_deref(), Some("Wi-Fi"));
    assert_eq!(profile.iface_luid_hash.as_deref(), Some("sha256:luid-wifi"));
    assert!(profile.capabilities.ipv4);
    assert!(!profile.capabilities.ipv6_global);
    assert_eq!(profile.capabilities.ipv6_working, None);
    assert_eq!(profile.preferred_scenario, "auto");
    assert!(!profile.last_seen_at.is_empty());
    // История мигрирована полностью: best/bad по сервисам сохранены.
    assert_eq!(profile.history.service_history, history);
    assert_eq!(profile.history.best_strategy.as_deref(), Some("general"));
    assert_eq!(
        profile.history.bad_strategies,
        vec!["bad-1".to_owned(), "bad-2".to_owned()]
    );

    // Legacy-поле state.network.fingerprint продолжает работать (id профиля),
    // history синхронизирована.
    let persisted = harness.state_on_disk();
    assert_eq!(persisted.network.fingerprint, expected_id);
    assert_eq!(persisted.network.history, history);

    // Файл профилей — schema_version 2, атомарно, без временных файлов.
    let value = harness.profiles_file_json();
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(value["profiles"][0]["id"], expected_id);
    let dir_names: Vec<String> = fs::read_dir(harness.shared.paths().program_data())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(dir_names.iter().any(|name| name == "network-profiles.json"));
    assert!(!dir_names
        .iter()
        .any(|name| name.contains("network-profiles.json.tmp")));

    // В Off ничего не подбирается и пробы не выполняются.
    assert_eq!(*harness.probe_calls.lock().unwrap(), 0);
    assert!(harness.starts().is_empty());
    assert_eq!(harness.netguard.lock().unwrap().captures, 0);
}

#[test]
fn corrupt_profiles_file_is_recreated_on_startup() {
    let dir = TempDir::new("corrupt");
    let paths = dir.paths();
    fs::create_dir_all(paths.program_data()).unwrap();
    fs::write(paths.network_profiles_file(), b"{broken json").unwrap();
    let obs = wifi_observation("HomeNet", "192.168.1.1");
    let source = MockSource::new(obs.clone(), Some("legacy"));
    let mut init = DaemonInit::new(paths.clone(), unique_pipe("corrupt"), false);
    init.network_source = Some(source);
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Off,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        Vec::new(),
        MockEngine {
            running: None,
            observed: Arc::new(Mutex::new(EngineObserved::default())),
        },
        MockProbes::new(),
        NoProxy,
        Box::new(MockNetGuard {
            counts: Arc::new(Mutex::new(NetGuardCounts::default())),
        }),
    );
    shared.initialize_startup(Some("legacy"));
    // Файл пересоздан валидным и содержит созданный профиль.
    let listed = shared.op_network_profiles();
    assert_eq!(listed.profiles.len(), 1);
    assert_eq!(
        listed.current_id.as_deref(),
        Some(obs.profile_id().as_str())
    );
    let text = fs::read_to_string(paths.network_profiles_file()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["profiles"][0]["id"], obs.profile_id());
}

#[test]
fn network_change_detected_within_five_seconds_and_histories_stay_separate() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let id_a = obs_a.profile_id();
    let mut state = State::default();
    state.network.fingerprint = "legacy-old".to_owned();
    let mut history_a = BTreeMap::new();
    history_a.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("general".to_owned()),
            bad_strategies: vec!["bad-a".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    state.network.history = history_a.clone();

    let harness = Harness::start(
        "switch",
        Mode::Off,
        state,
        Vec::new(),
        MockProbes::new(),
        obs_a.clone(),
        Some("legacy-old"),
    );
    assert_eq!(harness.shared.op_network_profiles().profiles.len(), 1);
    let base = Instant::now();
    // Первый опрос фиксирует сеть A (без изменений).
    assert!(harness.shared.network_tick(base, sample_now(0)).is_none());

    // Смена сети сразу после опроса: Wi-Fi HomeNet → Ethernet.
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    harness.source.set_observation(obs_b.clone());
    let changed_at = base;

    // Тик 1.0 с: период опроса 3 с ещё не истёк; опрос источника не делается.
    let calls_before = harness.source.fingerprint_calls();
    assert!(harness
        .shared
        .network_tick(base + Duration::from_secs(1), sample_now(1))
        .is_none());
    assert_eq!(harness.source.fingerprint_calls(), calls_before);

    // Далее цикл каждые 500 мс до 5 с: смена должна примениться ≤ 5 с.
    let (applied_at, outcome) = harness
        .drive_until_applied(base, 1500, 5000)
        .expect("смена сети должна быть обнаружена за ≤ 5 с");
    let latency = applied_at.duration_since(changed_at);
    assert!(
        latency <= Duration::from_secs(5),
        "обнаружение+применение смены сети заняло {latency:?} (> 5 с)"
    );
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.is_new);
    assert!(outcome.switched);
    assert_eq!(outcome.label, "Ethernet");
    // Лёгкий fingerprint опрашивался несколько раз (pending-опрос), полное
    // наблюдение — только при старте и при подтверждённой смене.
    assert!(harness.source.fingerprint_calls() >= 4);
    assert_eq!(harness.source.observation_calls(), 2);

    // После смены: текущий профиль B, его история пуста; профиль A сохранён
    // со своей историей (best/bad не потеряны).
    let listed = harness.shared.op_network_profiles();
    assert_eq!(listed.profiles.len(), 2);
    assert_eq!(listed.current_id.as_deref(), Some(id_b.as_str()));
    assert_eq!(listed.current_label.as_deref(), Some("Ethernet"));
    let profile_a = listed
        .profiles
        .iter()
        .find(|profile| profile.id == id_a)
        .expect("профиль A сохранён");
    assert_eq!(profile_a.history.service_history, history_a);
    let profile_b = listed
        .profiles
        .iter()
        .find(|profile| profile.id == id_b)
        .expect("профиль B создан");
    assert!(profile_b.history.service_history.is_empty());
    assert_eq!(profile_b.ssid, None);
    assert_eq!(profile_b.bssid_hash, None);
    assert!(profile_b.capabilities.ipv6_global);

    let persisted = harness.state_on_disk();
    assert_eq!(persisted.network.fingerprint, id_b);
    assert!(persisted.network.history.is_empty());
    let value = harness.profiles_file_json();
    assert_eq!(value["profiles"].as_array().unwrap().len(), 2);

    // Повторные опросы без изменений: ни новых профилей, ни записей, ни подборов.
    let calls_after_apply = harness.source.fingerprint_calls();
    let obs_calls_after = harness.source.observation_calls();
    for step in 1..=6 {
        let now = applied_at + Duration::from_secs(3 * step);
        assert!(harness
            .shared
            .network_tick(now, sample_now(60 + step * 3))
            .is_none());
    }
    assert_eq!(harness.shared.op_network_profiles().profiles.len(), 2);
    assert_eq!(harness.source.observation_calls(), obs_calls_after);
    assert!(harness.source.fingerprint_calls() > calls_after_apply);
    assert!(harness.starts().is_empty());
    assert_eq!(*harness.probe_calls.lock().unwrap(), 0);
    let persisted_again = harness.state_on_disk();
    assert_eq!(persisted_again.network.fingerprint, id_b);
}

#[test]
fn network_change_cancels_active_pick_before_new_network_profile() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    let gate = ProbeGate::new();
    let harness = Harness::start(
        "cancel-pick",
        Mode::Dpi,
        State::default(),
        vec![load_profile("general"), load_profile("general-alt")],
        MockProbes::new().with_gate(Arc::clone(&gate)),
        obs_a,
        Some("legacy-dpi"),
    );
    let base = Instant::now();
    // Фиксируем текущую сеть A до запуска подбора.
    assert!(harness.shared.network_tick(base, sample_now(0)).is_none());

    let pick = harness
        .shared
        .op_pick_strategy(None)
        .expect("запуск ручного подбора");
    assert!(gate.wait_entered(WAIT), "подбор должен войти в пробу");

    // Сеть меняется, пока подбор висит на пробе.
    harness.source.set_observation(obs_b.clone());
    // t+3с: обнаружено изменение (pending), ядро ещё не трогаем.
    assert!(harness
        .shared
        .network_tick(base + Duration::from_secs(3), sample_now(3))
        .is_none());
    assert!(harness.shared.is_pick_running());
    // t+4с: сеть стабильна — watcher выставляет pick_cancel и ждёт мьютекс ядра.
    let shared_for_tick = Arc::clone(&harness.shared);
    let tick_thread = std::thread::spawn(move || {
        shared_for_tick.network_tick(base + Duration::from_secs(4), sample_now(4))
    });
    let deadline = Instant::now() + WAIT;
    while !harness.shared.is_pick_cancel_requested() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        harness.shared.is_pick_cancel_requested(),
        "смена сети должна запросить отмену активного подбора"
    );

    // Отпускаем пробу: подбор видит отмену и завершается без применения стратегии.
    gate.release();
    let outcome = tick_thread
        .join()
        .expect("поток network_tick")
        .expect("после отмены подбора профиль B применяется");
    harness.wait_pick_done();
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.switched);

    let state = harness.shared.op_get_state();
    let progress = state.pick.as_ref().expect("прогресс подбора");
    assert_eq!(progress.job_id, pick.job_id);
    assert_eq!(progress.state, PickProgressState::Cancelled);
    assert_eq!(runtime_of(&state, "youtube"), ServiceRuntime::Direct);
    // Режим Dpi: автоподбор после смены сети не запускается.
    assert_eq!(*harness.probe_calls.lock().unwrap(), 1);
    assert_eq!(harness.starts().len(), 1);
    assert_eq!(
        harness.state_on_disk().network.fingerprint,
        id_b,
        "state.network.fingerprint синхронизирован с профилем B"
    );
    assert!(harness.netguard.lock().unwrap().restores >= 1);
}

#[test]
fn auto_mode_applies_best_strategy_of_new_profile_after_network_change() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    let dir = TempDir::new("auto-best");
    let paths = dir.paths();
    fs::create_dir_all(paths.program_data()).unwrap();
    // Заранее сохраняем профиль B с лучшей стратегией для youtube.
    {
        let mut store = NetworkProfilesStore::open_at(paths.network_profiles_file());
        let applied = store
            .apply_observation(&obs_b, sample_now(0), None, &BTreeMap::new(), None)
            .unwrap();
        assert_eq!(applied.profile.id, id_b);
        let mut history_b = BTreeMap::new();
        history_b.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general-alt".to_owned()),
                bad_strategies: vec!["bad-x".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        assert!(store.sync_history(&id_b, &history_b).unwrap());
    }

    // Собираем harness вручную на этом же каталоге (TempDir из Harness создал бы новый).
    let source = MockSource::new(obs_a.clone(), Some("legacy-a"));
    let engine = Arc::new(Mutex::new(EngineObserved::default()));
    let netguard = Arc::new(Mutex::new(NetGuardCounts::default()));
    let probes = MockProbes::new();
    let mut init = DaemonInit::new(paths.clone(), unique_pipe("auto-best"), false);
    init.network_source = Some(source.clone());
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Auto,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        vec![load_profile("general"), load_profile("general-alt")],
        MockEngine {
            running: None,
            observed: Arc::clone(&engine),
        },
        probes,
        NoProxy,
        Box::new(MockNetGuard {
            counts: Arc::clone(&netguard),
        }),
    );
    shared.initialize_startup(Some("legacy-a"));
    // Текущая сеть A; профиль B ждёт в хранилище.
    assert_eq!(
        shared.op_network_profiles().current_id.as_deref(),
        Some(obs_a.profile_id().as_str())
    );
    assert_eq!(shared.op_network_profiles().profiles.len(), 2);

    let base = Instant::now();
    assert!(shared.network_tick(base, sample_now(0)).is_none());
    source.set_observation(obs_b.clone());
    let (applied_at, outcome) = {
        let mut found = None;
        let mut ms = 500;
        while ms <= 5000 {
            let now = base + Duration::from_millis(ms);
            if let Some(outcome) = shared.network_tick(now, sample_now(ms / 1000)) {
                found = Some((now, outcome));
                break;
            }
            ms += 500;
        }
        found.expect("смена сети должна примениться")
    };
    assert!(applied_at.duration_since(base) <= Duration::from_secs(5));
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.switched);

    // Автоприменение best нового профиля: только кандидат general-alt.
    let deadline = Instant::now() + WAIT;
    while shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!shared.is_pick_running());
    let starts = engine.lock().unwrap().starts.clone();
    assert!(!starts.is_empty(), "автоподбор должен запуститься");
    assert!(
        starts.iter().all(|strategy| strategy == "general-alt"),
        "должен применяться только best нового профиля, получено: {starts:?}"
    );
    let state = shared.op_get_state();
    assert_eq!(
        runtime_of(&state, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "general-alt".to_owned()
        }
    );
    let listed = shared.op_network_profiles();
    assert_eq!(listed.current_id.as_deref(), Some(id_b.as_str()));
    let profile_b = listed
        .profiles
        .iter()
        .find(|profile| profile.id == id_b)
        .unwrap();
    assert_eq!(
        profile_b.history.best_strategy.as_deref(),
        Some("general-alt")
    );
    assert_eq!(
        profile_b
            .history
            .service_history
            .get("youtube")
            .and_then(|history| history.bad_strategies.first())
            .map(String::as_str),
        Some("bad-x")
    );

    // Повторные тики без изменений не запускают новый подбор и не плодят профили.
    let starts_before = starts.len();
    let obs_calls_before = source.observation_calls();
    for step in 1..=4 {
        let now = applied_at + Duration::from_secs(3 * step);
        assert!(shared
            .network_tick(now, sample_now(30 + step * 3))
            .is_none());
    }
    assert_eq!(engine.lock().unwrap().starts.len(), starts_before);
    assert_eq!(source.observation_calls(), obs_calls_before);
    assert_eq!(shared.op_network_profiles().profiles.len(), 2);
    assert!(netguard.lock().unwrap().captures >= 1);
}

#[test]
fn network_change_during_pick_in_auto_mode_cancels_and_applies_best_of_new_profile() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    let dir = TempDir::new("auto-cancel");
    let paths = dir.paths();
    fs::create_dir_all(paths.program_data()).unwrap();
    {
        let mut store = NetworkProfilesStore::open_at(paths.network_profiles_file());
        store
            .apply_observation(&obs_b, sample_now(0), None, &BTreeMap::new(), None)
            .unwrap();
        let mut history_b = BTreeMap::new();
        history_b.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general-alt".to_owned()),
                bad_strategies: Vec::new(),
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        assert!(store.sync_history(&id_b, &history_b).unwrap());
    }
    let source = MockSource::new(obs_a.clone(), Some("legacy-auto"));
    let gate = ProbeGate::new();
    let engine = Arc::new(Mutex::new(EngineObserved::default()));
    let probes = MockProbes::new().with_gate(Arc::clone(&gate));
    let calls = Arc::clone(&probes.calls);
    let mut init = DaemonInit::new(paths.clone(), unique_pipe("auto-cancel"), false);
    init.network_source = Some(source.clone());
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Auto,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        vec![load_profile("general"), load_profile("general-alt")],
        MockEngine {
            running: None,
            observed: Arc::clone(&engine),
        },
        probes,
        NoProxy,
        Box::new(MockNetGuard {
            counts: Arc::new(Mutex::new(NetGuardCounts::default())),
        }),
    );
    shared.initialize_startup(Some("legacy-auto"));
    assert_eq!(
        shared.op_network_profiles().current_id.as_deref(),
        Some(obs_a.profile_id().as_str())
    );

    // На текущей сети A истории нет: ручной подбор начинает кандидата general
    // и зависает на первой пробе.
    let _pick = shared.op_pick_strategy(None).expect("ручной подбор");
    assert!(gate.wait_entered(WAIT), "подбор должен войти в пробу");
    let base = Instant::now();
    assert!(shared.network_tick(base, sample_now(0)).is_none());

    // Сеть меняется на B (в профиле B сохранён best general-alt).
    source.set_observation(obs_b.clone());
    assert!(shared
        .network_tick(base + Duration::from_secs(3), sample_now(3))
        .is_none());
    let shared_for_tick = Arc::clone(&shared);
    let tick_thread = std::thread::spawn(move || {
        shared_for_tick.network_tick(base + Duration::from_secs(4), sample_now(4))
    });
    let deadline = Instant::now() + WAIT;
    while !shared.is_pick_cancel_requested() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        shared.is_pick_cancel_requested(),
        "активный подбор должен быть отменён"
    );
    gate.release();
    let outcome = tick_thread
        .join()
        .expect("поток network_tick")
        .expect("профиль B должен примениться");
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.switched);

    // После отмены старого подбора автоматически применяется best профиля B.
    let deadline = Instant::now() + WAIT;
    loop {
        let state = shared.op_get_state();
        let active = runtime_of(&state, "youtube")
            == ServiceRuntime::Dpi {
                strategy_id: "general-alt".to_owned(),
            };
        if active && !shared.is_pick_running() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "автоподбор best нового профиля не завершился: {state:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let starts = engine.lock().unwrap().starts.clone();
    // Старый подбор стартовал первого кандидата (композицию) ровно один раз и был
    // отменён после первой пробы (без подтверждающего второго прогона).
    let first_candidate = starts.first().cloned().expect("хотя бы один старт");
    assert!(
        first_candidate.starts_with("composed-"),
        "первый кандидат подбора — композиция: {starts:?}"
    );
    assert_eq!(
        starts.iter().filter(|id| **id == first_candidate).count(),
        1,
        "старый подбор не отменён: {starts:?}"
    );
    assert!(starts.iter().any(|id| id == "general-alt"));
    assert!(*calls.lock().unwrap() >= 2);

    let state = shared.op_get_state();
    assert_eq!(
        runtime_of(&state, "discord"),
        ServiceRuntime::Dpi {
            strategy_id: "general-alt".to_owned()
        }
    );
    let progress = state.pick.as_ref().expect("прогресс автоподбора");
    assert_eq!(progress.state, PickProgressState::Done);
    assert_eq!(progress.candidate_id.as_deref(), Some("general-alt"));
    let listed = shared.op_network_profiles();
    assert_eq!(listed.current_id.as_deref(), Some(id_b.as_str()));
    let profile_b = listed
        .profiles
        .iter()
        .find(|profile| profile.id == id_b)
        .unwrap();
    assert_eq!(
        profile_b.history.best_strategy.as_deref(),
        Some("general-alt")
    );
}

#[test]
fn network_change_takes_priority_over_reapply_queue() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    let dir = TempDir::new("auto-priority");
    let paths = dir.paths();
    fs::create_dir_all(paths.program_data()).unwrap();
    // Профиль B с лучшей стратегией general-alt; текущая сеть A без истории.
    {
        let mut store = NetworkProfilesStore::open_at(paths.network_profiles_file());
        store
            .apply_observation(&obs_b, sample_now(0), None, &BTreeMap::new(), None)
            .unwrap();
        let mut history_b = BTreeMap::new();
        history_b.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general-alt".to_owned()),
                bad_strategies: Vec::new(),
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        assert!(store.sync_history(&id_b, &history_b).unwrap());
    }
    let lists_dir = paths
        .program_data()
        .join("engines")
        .join("zapret")
        .join("2.0.0")
        .join("lists");
    fs::create_dir_all(&lists_dir).unwrap();
    let list_path = lists_dir.join("list-general-user.txt");

    let source = MockSource::new(obs_a.clone(), Some("legacy-priority"));
    let gate = ProbeGate::new();
    let engine = Arc::new(Mutex::new(EngineObserved::default()));
    let probes = MockProbes::new().with_gate(Arc::clone(&gate));
    let mut init = DaemonInit::new(paths.clone(), unique_pipe("auto-priority"), false);
    init.network_source = Some(source.clone());
    let shared = DaemonShared::new(
        init,
        Config {
            mode: Mode::Auto,
            ..Config::default()
        },
        State::default(),
        seed_services(),
        vec![load_profile("general"), load_profile("general-alt")],
        MockEngine {
            running: None,
            observed: Arc::clone(&engine),
        },
        probes,
        NoProxy,
        Box::new(MockNetGuard {
            counts: Arc::new(Mutex::new(NetGuardCounts::default())),
        }),
    );
    shared.initialize_startup(Some("legacy-priority"));

    // Ручной подбор на сети A зависает на первой пробе.
    let pick = shared.op_pick_strategy(None).expect("подбор на сети A");
    assert!(gate.wait_entered(WAIT), "подбор должен войти в пробу");
    // Во время подбора меняем свои сайты — запрос уходит в очередь reapply.
    let added = shared
        .op_custom_sites_add("During", CustomSiteKind::Site, "during.example.com", None)
        .expect("добавление во время pick");
    assert_eq!(added.site.id, "custom-1");
    assert!(shared.is_pick_running());
    assert_eq!(shared.reapply_pending().len(), 1);

    // Сеть меняется на B, пока подбор ещё висит на пробе.
    let base = Instant::now();
    assert!(shared.network_tick(base, sample_now(0)).is_none());
    source.set_observation(obs_b.clone());
    assert!(shared
        .network_tick(base + Duration::from_secs(3), sample_now(3))
        .is_none());
    let shared_for_tick = Arc::clone(&shared);
    let tick_thread = std::thread::spawn(move || {
        shared_for_tick.network_tick(base + Duration::from_secs(4), sample_now(4))
    });
    let deadline = Instant::now() + WAIT;
    while !shared.is_pick_cancel_requested() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(shared.is_pick_cancel_requested());
    gate.release();
    let outcome = tick_thread
        .join()
        .expect("поток network_tick")
        .expect("профиль B должен примениться");
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.switched);

    // Приоритет: сначала auto_start_on_boot для сети B (best general-alt), затем
    // после его завершения — отложенный reapply очереди (ещё один SingleCandidate
    // general-alt). Итого: 1 старт general (отменённый pick) + 4 старта general-alt
    // (network pick trial+commit и reapply trial+commit).
    let deadline = Instant::now() + WAIT;
    loop {
        let starts = engine
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .starts
            .clone();
        let alt_count = starts
            .iter()
            .filter(|id| id.as_str() == "general-alt")
            .count();
        let state = shared.op_get_state();
        let done = state
            .pick
            .as_ref()
            .is_some_and(|p| p.job_id != pick.job_id && p.state == PickProgressState::Done);
        if alt_count >= 4
            && done
            && !shared.is_pick_running()
            && shared.reapply_pending().is_empty()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "network pick + reapply не завершились: starts={starts:?}, state={state:?}, pending={:?}",
            shared.reapply_pending()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let starts = engine
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .starts
        .clone();
    let first_candidate = starts.first().cloned().expect("хотя бы один старт");
    assert!(
        first_candidate.starts_with("composed-"),
        "отменённый pick на A должен пробовать композицию: {starts:?}"
    );
    assert_eq!(
        starts.iter().filter(|id| **id == first_candidate).count(),
        1,
        "отменённый pick на A: {starts:?}"
    );
    assert_eq!(
        starts
            .iter()
            .filter(|id| id.as_str() == "general-alt")
            .count(),
        4,
        "network pick (2) + reapply (2): {starts:?}"
    );
    assert!(shared.reapply_pending().is_empty());
    let state = shared.op_get_state();
    assert_eq!(
        runtime_of(&state, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "general-alt".to_owned()
        }
    );
    assert!(fs::read_to_string(&list_path)
        .unwrap()
        .contains("during.example.com"));
}

#[test]
fn auto_mode_without_profile_history_starts_full_pick_after_network_change() {
    let obs_a = wifi_observation("HomeNet", "192.168.1.1");
    let obs_b = ethernet_observation();
    let id_b = obs_b.profile_id();
    let harness = Harness::start(
        "auto-full",
        Mode::Auto,
        State::default(),
        vec![load_profile("general"), load_profile("general-alt")],
        MockProbes::new(),
        obs_a,
        Some("legacy-auto"),
    );
    let base = Instant::now();
    assert!(harness.shared.network_tick(base, sample_now(0)).is_none());
    harness.source.set_observation(obs_b.clone());
    let (_, outcome) = harness
        .drive_until_applied(base, 500, 5000)
        .expect("смена сети должна примениться");
    assert_eq!(outcome.profile_id, id_b);
    assert!(outcome.is_new);
    assert!(outcome.switched);

    harness.wait_pick_done();
    let state = harness.shared.op_get_state();
    let progress = state.pick.as_ref().expect("полный подбор запущен");
    assert_eq!(progress.state, PickProgressState::Done);
    assert!(progress.candidate_total >= 2);
    assert!(!harness.starts().is_empty());
    // Профиль B получил историю после полного подбора (синхронизация в файл).
    let listed = harness.shared.op_network_profiles();
    let profile_b = listed
        .profiles
        .iter()
        .find(|profile| profile.id == id_b)
        .expect("профиль B");
    assert!(profile_b
        .history
        .service_history
        .values()
        .any(|history| history.best_strategy.is_some()));
    let _ = harness.netguard.lock().unwrap().captures;
    assert_eq!(harness.shared.op_get_state().core_state, CoreState::Active);
}
