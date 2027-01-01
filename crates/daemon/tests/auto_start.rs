//! Тесты авто-применения `best_strategy` из истории при старте службы (режим auto),
//! а также «грязного старта» без висящего NetGuard-снапшота. Без сети и админа.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::{
    seed_services, Config, DaemonPaths, EngineProcessStatus, Mode, ProbeClass, ProbeDef,
    ProbeResult, ServiceHistory, ServiceRuntime, State, StrategyProfile,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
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
            "perehod-daemon-autostart-{tag}-{}-{n}",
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

struct MockProbes {
    fail_youtube: bool,
    calls: Arc<AtomicUsize>,
}

impl ProbeExecutor for MockProbes {
    fn run(&mut self, service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_youtube && service_id == "youtube" {
            ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000,
            }
        } else {
            ProbeResult::Ok {
                latency_ms: 20,
                mbps: Some(12.0),
                timings: None,
            }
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

struct Harness {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    engine: Arc<Mutex<EngineObserved>>,
    netguard: Arc<Mutex<NetGuardCounts>>,
    probe_calls: Arc<AtomicUsize>,
    _dir: TempDir,
}

impl Harness {
    fn start(
        tag: &str,
        mode: Mode,
        state: State,
        profiles: Vec<StrategyProfile>,
        fail_youtube: bool,
    ) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let engine = Arc::new(Mutex::new(EngineObserved::default()));
        let netguard = Arc::new(Mutex::new(NetGuardCounts::default()));
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let config = Config {
            mode,
            ..Config::default()
        };
        let init = DaemonInit::new(paths, format!("perehod-autostart-{tag}"), false);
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
            MockProbes {
                fail_youtube,
                calls: Arc::clone(&probe_calls),
            },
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
            probe_calls,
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
}

fn load_profile(id: &str) -> StrategyProfile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../assets/seed/profiles")
        .join(format!("{id}.json"));
    let text = fs::read_to_string(path).expect("профиль seed");
    serde_json::from_str(&text).expect("валидный JSON профиля")
}

fn state_with_best(service: &str, best: &str, bad: &[&str]) -> State {
    let mut state = State::default();
    state.network.fingerprint = "net-test".to_owned();
    let mut history = BTreeMap::new();
    history.insert(
        service.to_owned(),
        ServiceHistory {
            best_strategy: Some(best.to_owned()),
            bad_strategies: bad.iter().map(|id| (*id).to_owned()).collect(),
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    state.network.history = history;
    state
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

#[test]
fn auto_start_applies_only_history_best_strategy_in_auto_mode() {
    let harness = Harness::start(
        "best",
        Mode::Auto,
        state_with_best("youtube", "general", &[]),
        vec![load_profile("general-alt"), load_profile("general")],
        false,
    );
    // До автостарта: Active/Direct и чистый NetGuard (снапшота в памяти нет).
    let before = harness.shared.op_get_state();
    assert!(before.pick.is_none());
    assert_eq!(runtime_of(&before, "youtube"), ServiceRuntime::Direct);
    assert!(harness
        .shared
        .op_get_diagnostics()
        .netguard_snapshot_summary
        .is_none());

    let pick = harness
        .shared
        .auto_apply_startup_best()
        .expect("автостарт должен запустить подбор best_strategy");
    assert!(pick.job_id.starts_with("job-"));
    harness.wait_pick_done();

    let state = harness.shared.op_get_state();
    let progress = state.pick.as_ref().expect("прогресс подбора");
    assert_eq!(progress.state, perehod_common::PickProgressState::Done);
    assert_eq!(progress.candidate_id.as_deref(), Some("general"));
    assert_eq!(
        runtime_of(&state, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "general".to_owned()
        }
    );
    // best для youtube покрывает и discord (включён по умолчанию) — применён к обеим целям.
    assert_eq!(
        runtime_of(&state, "discord"),
        ServiceRuntime::Dpi {
            strategy_id: "general".to_owned()
        }
    );
    assert_eq!(
        harness.starts(),
        vec!["general".to_owned(), "general".to_owned()],
        "должен проверяться и запускаться только кандидат best"
    );
    assert_eq!(
        harness
            .netguard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .captures,
        1
    );

    // Повторный вызов при уже активном/выполненном подборе не запускает новый:
    // после завершения кандидат ещё есть в истории, но автостарт — однократная
    // стартовая операция; проверяем, что ручной pick всё ещё работает и даёт job.
    let manual = harness
        .shared
        .op_pick_strategy(None)
        .expect("ручной подбор после автостарта");
    assert!(manual.job_id.starts_with("job-"));
    harness.wait_pick_done();
    harness.shared.shutdown();
}

#[test]
fn auto_start_skips_without_best_wrong_mode_or_bad_strategy() {
    // Нет истории best.
    let harness = Harness::start(
        "no-best",
        Mode::Auto,
        State::default(),
        vec![load_profile("general")],
        false,
    );
    assert!(harness.shared.auto_apply_startup_best().is_none());
    assert!(!harness.shared.is_pick_running());
    assert!(harness.starts().is_empty());
    assert_eq!(harness.probe_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        runtime_of(&harness.shared.op_get_state(), "youtube"),
        ServiceRuntime::Direct
    );
    assert_eq!(
        harness
            .netguard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .captures,
        0
    );
    harness.shared.shutdown();

    // Best помечен плохим для целевого сервиса.
    let harness = Harness::start(
        "bad",
        Mode::Auto,
        state_with_best("youtube", "general", &["general"]),
        vec![load_profile("general-alt"), load_profile("general")],
        false,
    );
    assert!(harness.shared.auto_apply_startup_best().is_none());
    assert!(harness.starts().is_empty());
    harness.shared.shutdown();

    // Режим Dpi — автостарт не выполняется (только Auto по решению T4.8).
    let harness = Harness::start(
        "dpi",
        Mode::Dpi,
        state_with_best("youtube", "general", &[]),
        vec![load_profile("general")],
        false,
    );
    assert!(harness.shared.auto_apply_startup_best().is_none());
    assert!(harness.starts().is_empty());
    assert_eq!(
        runtime_of(&harness.shared.op_get_state(), "youtube"),
        ServiceRuntime::Direct
    );
    harness.shared.shutdown();

    // Режим Off — CoreState Off, автостарт не выполняется.
    let harness = Harness::start(
        "off",
        Mode::Off,
        state_with_best("youtube", "general", &[]),
        vec![load_profile("general")],
        false,
    );
    assert!(harness.shared.auto_apply_startup_best().is_none());
    assert!(harness.starts().is_empty());
    harness.shared.shutdown();
}

#[test]
fn auto_start_failed_best_falls_back_to_full_pick_and_failed_direct() {
    let harness = Harness::start(
        "fail",
        Mode::Auto,
        state_with_best("youtube", "general", &[]),
        vec![load_profile("general-alt"), load_profile("general")],
        true,
    );
    let pick = harness
        .shared
        .auto_apply_startup_best()
        .expect("автостарт должен попробовать best");
    assert!(pick.job_id.starts_with("job-"));
    // После провала best автоматически запускается полный подбор остальных
    // кандидатов (general уже пробовали, затем general-alt).
    let deadline = Instant::now() + WAIT;
    while (harness.starts().len() < 3 || harness.shared.is_pick_running())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !harness.shared.is_pick_running(),
        "задача подбора не завершилась за {WAIT:?}"
    );

    let state = harness.shared.op_get_state();
    let progress = state.pick.as_ref().expect("прогресс подбора");
    assert_eq!(progress.state, perehod_common::PickProgressState::Failed);
    assert_ne!(
        progress.job_id, pick.job_id,
        "должен быть запущен новый подбор"
    );
    assert!(
        progress.candidate_total >= 2,
        "полный подбор должен включать seed-кандидаты и композиции: {progress:?}"
    );
    let starts = harness.starts();
    assert_eq!(
        starts.first().map(String::as_str),
        Some("general"),
        "первым должен пробоваться best из истории: {starts:?}"
    );
    assert!(
        starts.iter().any(|id| id == "general-alt"),
        "после провала best должен запускаться полный перебор кандидатов: {starts:?}"
    );
    assert!(
        starts.iter().any(|id| id == "general"),
        "seed-профиль должен участвовать в полном переборе: {starts:?}"
    );
    assert!(
        matches!(runtime_of(&state, "youtube"), ServiceRuntime::Failed { .. }),
        "провал подбора должен оставить Failed+Direct: {:?}",
        runtime_of(&state, "youtube")
    );
    assert!(matches!(
        runtime_of(&state, "discord"),
        ServiceRuntime::Failed { .. }
    ));
    let diag = harness.shared.op_get_diagnostics();
    let dpi = diag.engine_status.dpi.expect("статус dpi");
    assert!(!dpi.running);
    assert!(diag.netguard_snapshot_summary.is_none());
    // Первый (single best) и fallback (полный) подборы снимают и восстанавливают
    // снапшот NetGuard каждый раз, когда активной стратегии нет.
    let counts = harness.netguard.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(counts.captures, 2);
    assert_eq!(counts.restores, 2);
    drop(counts);
    harness.shared.shutdown();
}

#[test]
fn auto_start_on_boot_without_history_best_runs_full_pick() {
    // Нет истории best, но есть покрывающий профиль: при старте службы в auto
    // запускается полный подбор, а не простой Direct.
    let harness = Harness::start(
        "boot-full",
        Mode::Auto,
        State::default(),
        vec![load_profile("general-mixed")],
        false,
    );
    let pick = harness
        .shared
        .auto_start_on_boot()
        .expect("авто-старт без истории best должен запустить полный подбор");
    assert!(pick.job_id.starts_with("job-"));
    harness.wait_pick_done();
    let state = harness.shared.op_get_state();
    let progress = state.pick.as_ref().expect("прогресс подбора");
    assert_eq!(progress.state, perehod_common::PickProgressState::Done);
    let candidate_id = progress
        .candidate_id
        .clone()
        .expect("победитель полного подбора");
    assert!(
        candidate_id.starts_with("composed-"),
        "композитор должен собрать стратегию из фрагментов: {candidate_id}"
    );
    assert_eq!(
        runtime_of(&state, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: candidate_id
        }
    );
    harness.shared.shutdown();

    // В режиме Off/Dpi или без профилей авто-старт не запускается.
    for (tag, mode) in [("boot-off", Mode::Off), ("boot-dpi", Mode::Dpi)] {
        let harness = Harness::start(
            tag,
            mode,
            State::default(),
            vec![load_profile("general-mixed")],
            false,
        );
        assert!(harness.shared.auto_start_on_boot().is_none());
        assert!(!harness.shared.is_pick_running());
        harness.shared.shutdown();
    }
    let harness = Harness::start(
        "boot-noprofiles",
        Mode::Auto,
        State::default(),
        Vec::new(),
        false,
    );
    assert!(harness.shared.auto_start_on_boot().is_none());
    assert!(!harness.shared.is_pick_running());
    harness.shared.shutdown();
}
