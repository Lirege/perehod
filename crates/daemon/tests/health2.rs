//! Интеграционные тесты Health 2.0 в демоне: канарейка в `tick_once`, запись
//! инцидентов «чёрного ящика» в `incidents/`, фоновая проверка warm standby.
//! Без сети, администратора и реальных движков.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use perehod_common::{
    seed_services, Config, DaemonPaths, EngineProcessStatus, IncidentRecord, Mode, ProbeClass,
    ProbeDef, ProbeResult, ServiceRuntime, State, StrategyProfile,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};

const WAIT: Duration = Duration::from_secs(10);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-health2-{tag}-{}-{n}",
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
            pid: self.running.is_some().then_some(4242),
            version: Some("2.0.0-test".to_owned()),
            detail: self
                .running
                .as_ref()
                .map(|strategy| format!("стратегия «{strategy}»")),
        }
    }
}

struct MockProbes {
    fail_canary: Arc<AtomicBool>,
    calls: Arc<AtomicU64>,
}

impl ProbeExecutor for MockProbes {
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_canary.load(Ordering::SeqCst)
            && probe.name == "canary"
            && service_id == "youtube"
        {
            return ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 3000,
            };
        }
        ProbeResult::Ok {
            latency_ms: 20,
            mbps: Some(12.0),
            timings: None,
        }
    }
}

struct MockNetGuard;

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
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
        Ok(())
    }
}

struct Harness {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    engine: Arc<Mutex<EngineObserved>>,
    fail_canary: Arc<AtomicBool>,
    paths: DaemonPaths,
    _dir: TempDir,
}

impl Harness {
    fn start(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let engine = Arc::new(Mutex::new(EngineObserved::default()));
        let fail_canary = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicU64::new(0));
        let config = Config {
            mode: Mode::Auto,
            ..Config::default()
        };
        let init = DaemonInit::new(paths.clone(), format!("perehod-health2-{tag}"), false);
        let shared = DaemonShared::new(
            init,
            config,
            State::default(),
            seed_services(),
            vec![load_profile("general"), load_profile("general-alt")],
            MockEngine {
                running: None,
                observed: Arc::clone(&engine),
            },
            MockProbes {
                fail_canary: Arc::clone(&fail_canary),
                calls,
            },
            NoProxy,
            Box::new(MockNetGuard),
        );
        shared.initialize_startup(None);
        Self {
            shared,
            engine,
            fail_canary,
            paths,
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
            "задача подбора не завершилась за {WAIT:?}"
        );
    }

    fn wait_active(&self) -> perehod_common::GetStateResult {
        self.wait_pick_done();
        let state = self.shared.op_get_state();
        assert!(
            state
                .services
                .iter()
                .any(|service| matches!(service.runtime, ServiceRuntime::Dpi { .. })),
            "нет активного DPI-маршрута: {state:?}"
        );
        state
    }
}

fn load_profile(id: &str) -> StrategyProfile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../assets/seed/profiles")
        .join(format!("{id}.json"));
    let text = fs::read_to_string(path).expect("профиль seed");
    serde_json::from_str(&text).expect("валидный JSON профиля")
}

fn runtime_of(state: &perehod_common::GetStateResult, id: &str) -> ServiceRuntime {
    state
        .services
        .iter()
        .find(|service| service.id == id)
        .unwrap_or_else(|| panic!("сервис «{id}» в состоянии"))
        .runtime
        .clone()
}

fn active_strategy_of(state: &perehod_common::GetStateResult) -> Option<String> {
    state
        .services
        .iter()
        .find_map(|service| match &service.runtime {
            ServiceRuntime::Dpi { strategy_id } => Some(strategy_id.clone()),
            _ => None,
        })
}

#[test]
fn canary_failure_switches_strategy_and_writes_redacted_incident() {
    let harness = Harness::start("incident");
    let pick = harness
        .shared
        .auto_start_on_boot()
        .expect("автостарт подбора");
    assert!(pick.job_id.starts_with("job-"));
    let initial = harness.wait_active();
    let active = active_strategy_of(&initial).expect("активная стратегия");
    assert!(
        active.starts_with("composed-"),
        "полный подбор должен выбрать композицию: {active}"
    );

    // Провал канарейки по youtube (2 подряд: цикл + ретрай через 2 с).
    harness.fail_canary.store(true, Ordering::SeqCst);
    let base = SystemTime::now();
    harness.shared.tick_once(base + Duration::from_secs(16));
    let incidents_dir = harness.paths.incidents_dir();
    assert!(
        !incidents_dir.exists() || fs::read_dir(&incidents_dir).unwrap().next().is_none(),
        "после первого провала (ретрай впереди) инцидент ещё не пишется"
    );
    harness.shared.tick_once(base + Duration::from_secs(18));
    let after = harness.wait_active();
    let new_active = active_strategy_of(&after).expect("новая активная стратегия");
    assert_ne!(new_active, active);
    assert_eq!(
        runtime_of(&after, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: new_active.clone()
        }
    );

    // Инцидент записан в incidents/incident-<ts>.json с пробами и версиями движка.
    let files: Vec<PathBuf> = fs::read_dir(&incidents_dir)
        .expect("каталог инцидентов")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("incident-") && name.ends_with(".json"))
        })
        .collect();
    assert_eq!(files.len(), 1, "ожидался один файл инцидента: {files:?}");
    let text = fs::read_to_string(&files[0]).expect("чтение инцидента");
    assert!(text.len() <= perehod_daemon::incidents::MAX_INCIDENT_BYTES);
    let record: IncidentRecord = serde_json::from_str(&text).expect("JSON инцидента");
    assert_eq!(record.action.as_str(), "canary_failure");
    assert_eq!(record.outcome.as_str(), "picked");
    assert_eq!(record.active_strategy.as_deref(), Some(active.as_str()));
    assert_eq!(record.candidate.as_deref(), Some(new_active.as_str()));
    assert!(
        !record.probes.is_empty(),
        "инцидент должен содержать последние пробы: {record:?}"
    );
    assert_eq!(
        record.engine_versions.get("dpi").map(String::as_str),
        Some("2.0.0-test")
    );
    assert!(!record.log_tail.is_empty());
    assert!(record
        .log_tail
        .iter()
        .any(|line| line.contains("канарейка")));
    // Health отдаёт число инцидентов за 24 ч.
    assert!(after.health.incident_count_24h >= 1);
    // В файле нет секретов (базовая проверка на типовые маркеры).
    for marker in ["password", "private_key", "secret="] {
        assert!(!text.contains(marker), "маркер {marker} в инциденте");
    }
    harness.shared.shutdown();
}

#[test]
fn background_standby_validation_runs_via_tick_without_changing_active() {
    let harness = Harness::start("standby");
    let pick = harness
        .shared
        .auto_start_on_boot()
        .expect("автостарт подбора");
    assert!(pick.job_id.starts_with("job-"));
    let initial = harness.wait_active();
    let active = active_strategy_of(&initial).expect("активная стратегия");
    assert!(
        active.starts_with("composed-"),
        "полный подбор должен выбрать композицию: {active}"
    );
    assert!(initial.health.standby.is_none());

    // Тик через 61 с: сеть стабильна ≥ 60 с, тик запускает фоновую проверку standby.
    let later = SystemTime::now() + Duration::from_secs(61);
    harness.shared.tick_once(later);
    let deadline = Instant::now() + WAIT;
    let mut standby = None;
    while Instant::now() < deadline {
        let state = harness.shared.op_get_state();
        if let Some(info) = state.health.standby.clone() {
            standby = Some((state, info));
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (state, standby) = standby.expect("фоновая проверка standby не завершилась");
    assert_ne!(standby.id, active);
    assert!(standby.validated_at.ends_with('Z'));
    assert!(standby.score.is_finite());
    // Активная стратегия не изменилась; проверка standby запускала кандидата и вернула active.
    assert_eq!(active_strategy_of(&state).as_deref(), Some(active.as_str()));
    assert_eq!(
        runtime_of(&state, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: active.clone()
        }
    );
    let starts = harness.starts();
    let standby_pos = starts
        .iter()
        .position(|id| id == &standby.id)
        .expect("запуск кандидата standby");
    assert_eq!(starts.last().map(String::as_str), Some(active.as_str()));
    assert!(standby_pos < starts.len() - 1);
    // История best/bad не испорчена проверкой standby.
    let state_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(harness.paths.state_file()).expect("state.json"))
            .expect("JSON state");
    assert_eq!(
        state_json["network"]["history"]["youtube"]["best_strategy"],
        serde_json::json!(active)
    );
    assert_eq!(
        state_json["network"]["history"]["youtube"]["bad_strategies"],
        serde_json::json!([])
    );
    harness.shared.shutdown();
}
