//! Интеграционные тесты state machine оркестратора на mock-движке/пробах/proxy.

mod support;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use perehod_common::{
    seed_services, Config, CoreState, FragmentRef, IncidentAction, IncidentOutcome, LogLevel, Mode,
    PickProgressState, ProbeClass, ProbeDef, ProbeKind, ProbeResult, QuicPolicy, ServiceHistory,
    ServiceRoute, ServiceRuntime, State, StrategyProfile, StrategyRecipe, SubscribeTopic,
    ToastLevel,
};
use perehod_core::fragments::seed_fragments;
use perehod_core::orchestrator::{
    canary_interval_secs, canary_probe_for_service, host_port_from_url, repick_backoff_secs,
    CanaryTickResult, CoreEvent, DpiEngine, EngineError, HealthTickResult, NetGuardAction,
    PickOutcome, PickProgressUpdate, ProbeExecutor, ProxyStub, StandbyOutcome,
    AUTO_RESTART_MIN_INTERVAL_SECS, CANARY_INTERVAL_SECS, CANARY_RETRY_DELAY_SECS,
    HEALTH_REPICK_COOLDOWN_SECS, PICK_BUDGET_MS, PICK_MAX_PASSED_CANDIDATES,
    PICK_SECOND_CANDIDATE_MIN_REMAINING_MS, STANDBY_MAX_AGE_SECS, STANDBY_STABILITY_SECS,
};
use perehod_core::strategy::{compose_candidates, ComposeContext, ComposeError};
use perehod_core::{Orchestrator, SCORING_RUNS};

fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_798_365_600)
}

fn after(seconds: u64) -> SystemTime {
    t0() + Duration::from_secs(seconds)
}

fn config_auto() -> Config {
    Config {
        mode: Mode::Auto,
        ..Config::default()
    }
}

fn profile(id: &str) -> StrategyProfile {
    StrategyProfile {
        id: id.to_owned(),
        engine: "winws2".to_owned(),
        title: format!("Профиль {id}"),
        for_services: vec![
            "youtube".to_owned(),
            "discord".to_owned(),
            "general".to_owned(),
        ],
        isp_hints: Vec::new(),
        capture: Default::default(),
        filters: Vec::new(),
        raw_args: None,
        schema_version: 1,
        app_filter: None,
    }
}

fn ok(latency_ms: u32, mbps: Option<f32>) -> ProbeResult {
    ProbeResult::Ok {
        latency_ms,
        mbps,
        timings: None,
    }
}

fn fail(class: ProbeClass) -> ProbeResult {
    ProbeResult::Fail {
        class,
        latency_ms: 4000,
    }
}

fn timeout() -> ProbeResult {
    fail(ProbeClass::Timeout)
}

#[derive(Default)]
struct EngineObserved {
    running: Option<String>,
    starts: Vec<String>,
    stops: usize,
}

struct MockEngine {
    running: Option<String>,
    fail_starts: BTreeSet<String>,
    observed: Rc<RefCell<EngineObserved>>,
}

impl MockEngine {
    fn new(observed: Rc<RefCell<EngineObserved>>) -> Self {
        Self {
            running: None,
            fail_starts: BTreeSet::new(),
            observed,
        }
    }
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        let mut observed = self.observed.borrow_mut();
        observed.starts.push(strategy_id.to_owned());
        if self.fail_starts.contains(strategy_id) {
            return Err(EngineError::Start("mock start failure".to_owned()));
        }
        self.running = Some(strategy_id.to_owned());
        observed.running = Some(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        let mut observed = self.observed.borrow_mut();
        observed.stops += 1;
        observed.running = None;
        self.running = None;
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        self.running.as_deref()
    }
}

struct ScriptedProbes {
    observed: Rc<RefCell<EngineObserved>>,
    default: ProbeResult,
    queues: BTreeMap<(String, String, String), VecDeque<ProbeResult>>,
    calls: Vec<(String, String, String)>,
    cancel_after_call: Option<(usize, Rc<AtomicBool>)>,
    /// Имитация времени: общий счётчик миллисекунд, растущий на `advance_ms` за пробу.
    clock: Option<(Arc<AtomicU64>, u64)>,
}

impl ScriptedProbes {
    fn new(observed: Rc<RefCell<EngineObserved>>) -> Self {
        Self {
            observed,
            default: ok(50, None),
            queues: BTreeMap::new(),
            calls: Vec::new(),
            cancel_after_call: None,
            clock: None,
        }
    }

    fn set_clock(&mut self, clock: Arc<AtomicU64>, advance_ms_per_probe: u64) {
        self.clock = Some((clock, advance_ms_per_probe));
    }

    /// Выставляет `flag` в `true` после указанного (1-based) по счёту вызова пробы.
    fn cancel_after_call(&mut self, call_index: usize, flag: Rc<AtomicBool>) {
        self.cancel_after_call = Some((call_index, flag));
    }

    /// Кладёт результаты для конкретной стратегии (или "*" — для любой).
    fn enqueue(
        &mut self,
        strategy: &str,
        service: &str,
        probe: &str,
        results: impl IntoIterator<Item = ProbeResult>,
    ) {
        let queue = self
            .queues
            .entry((strategy.to_owned(), service.to_owned(), probe.to_owned()))
            .or_default();
        queue.extend(results);
    }

    fn enqueue_fail(
        &mut self,
        strategy: &str,
        service: &str,
        probe: &str,
        times: usize,
        class: ProbeClass,
    ) {
        for _ in 0..times {
            self.enqueue(strategy, service, probe, [fail(class)]);
        }
    }

    fn count_calls(&self, strategy: &str, service: &str, probe: &str) -> usize {
        self.calls
            .iter()
            .filter(|(s, svc, p)| s == strategy && svc == service && p == probe)
            .count()
    }

    fn count_probe_calls(&self, service: &str, probe: &str) -> usize {
        self.calls
            .iter()
            .filter(|(_, svc, p)| svc == service && p == probe)
            .count()
    }

    fn total_calls(&self) -> usize {
        self.calls.len()
    }
}

impl ProbeExecutor for ScriptedProbes {
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        let strategy = self
            .observed
            .borrow()
            .running
            .clone()
            .unwrap_or_else(|| "none".to_owned());
        self.calls
            .push((strategy.clone(), service_id.to_owned(), probe.name.clone()));
        let key = (strategy, service_id.to_owned(), probe.name.clone());
        let result = if let Some(result) = self
            .queues
            .get_mut(&key)
            .and_then(|queue| queue.pop_front())
        {
            result
        } else {
            let any_key = ("*".to_owned(), service_id.to_owned(), probe.name.clone());
            self.queues
                .get_mut(&any_key)
                .and_then(|queue| queue.pop_front())
                .unwrap_or_else(|| self.default.clone())
        };
        if let Some((index, flag)) = &self.cancel_after_call {
            if self.calls.len() == *index {
                flag.store(true, Ordering::SeqCst);
            }
        }
        if let Some((clock, advance_ms)) = &self.clock {
            clock.fetch_add(*advance_ms, Ordering::SeqCst);
        }
        result
    }
}

struct MockProxy {
    available: bool,
}

impl ProxyStub for MockProxy {
    fn available(&self) -> bool {
        self.available
    }

    fn group(&self) -> Option<String> {
        Some("sub-test".to_owned())
    }
}

type TestOrchestrator = Orchestrator<MockEngine, ScriptedProbes, MockProxy>;

fn setup(profiles: Vec<StrategyProfile>, proxy_available: bool) -> TestOrchestrator {
    setup_with(profiles, proxy_available, config_auto(), State::default())
}

fn setup_with(
    profiles: Vec<StrategyProfile>,
    proxy_available: bool,
    config: Config,
    state: State,
) -> TestOrchestrator {
    let observed = Rc::new(RefCell::new(EngineObserved::default()));
    let engine = MockEngine::new(observed.clone());
    let probes = ScriptedProbes::new(observed);
    let proxy = MockProxy {
        available: proxy_available,
    };
    Orchestrator::new(
        config,
        seed_services(),
        profiles,
        state,
        engine,
        probes,
        proxy,
    )
}

/// Оркестратор с управляемым временем: каждая проба «занимает»
/// `advance_ms_per_probe` мс виртуального монотонного времени.
fn setup_with_clock(
    profiles: Vec<StrategyProfile>,
    proxy_available: bool,
    advance_ms_per_probe: u64,
) -> (TestOrchestrator, Arc<AtomicU64>) {
    let observed = Rc::new(RefCell::new(EngineObserved::default()));
    let engine = MockEngine::new(observed.clone());
    let mut probes = ScriptedProbes::new(observed);
    let clock = Arc::new(AtomicU64::new(0));
    probes.set_clock(Arc::clone(&clock), advance_ms_per_probe);
    let proxy = MockProxy {
        available: proxy_available,
    };
    let mut orch = Orchestrator::new(
        config_auto(),
        seed_services(),
        profiles,
        State::default(),
        engine,
        probes,
        proxy,
    );
    let clock_for_orch = Arc::clone(&clock);
    orch.set_pick_clock(Box::new(move || {
        Duration::from_millis(clock_for_orch.load(Ordering::SeqCst))
    }));
    (orch, clock)
}

fn targets(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn running(orch: &TestOrchestrator) -> Option<String> {
    orch.dpi_engine().running_strategy().map(str::to_owned)
}

fn starts(orch: &TestOrchestrator) -> Vec<String> {
    orch.dpi_engine().observed.borrow().starts.clone()
}

fn runtime(orch: &TestOrchestrator, id: &str) -> ServiceRuntime {
    orch.service_runtime(id).cloned().unwrap_or_default()
}

fn has_toast(events: &[CoreEvent], level: ToastLevel) -> bool {
    events
        .iter()
        .any(|event| matches!(event, CoreEvent::Toast(toast) if toast.level == level))
}

// --- Автоподбор -------------------------------------------------------------------------

#[test]
fn set_quic_policy_updates_config() {
    let mut orch = setup(vec![profile("alpha")], false);
    assert_eq!(orch.config().quic_policy, QuicPolicy::Fake);
    orch.set_quic_policy(QuicPolicy::BlockUdp443);
    assert_eq!(orch.config().quic_policy, QuicPolicy::BlockUdp443);
    orch.set_quic_policy(QuicPolicy::Fake);
    assert_eq!(orch.config().quic_policy, QuicPolicy::Fake);
}

#[test]
fn pick_selects_best_candidate_and_marks_bad_after_two_failures() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    // Один провальный подбор даёт кандидату один инкремент счётчика (ранний выход),
    // поэтому для пометки «плохой» нужны два последовательных подбора.
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score,
            score_v2,
        } => {
            assert_eq!(strategy_id, "beta");
            assert!(score.is_finite());
            assert!(score_v2.is_some_and(|value| (0.0..=1.0).contains(&value)));
        }
        other => panic!("ожидался Dpi, получено {other:?}"),
    }

    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(running(&orch).as_deref(), Some("beta"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "beta".to_owned()
        }
    );
    // alpha провалился, beta прошла и сразу выбрана (ранний останов).
    let starts_list = starts(&orch);
    assert!(starts_list.iter().any(|id| id == "alpha"));
    assert!(starts_list.iter().any(|id| id == "beta"));

    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert!(
        !history.bad_strategies.contains(&"alpha".to_owned()),
        "один провальный подбор не должен помечать стратегию плохой"
    );

    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(event, CoreEvent::ServiceStatus(status) if status.id == "youtube" && matches!(status.runtime, ServiceRuntime::Probing))));
    assert!(events.iter().any(|event| matches!(event, CoreEvent::ServiceStatus(status) if status.id == "youtube" && matches!(&status.runtime, ServiceRuntime::Dpi { strategy_id } if strategy_id == "beta"))));
    assert!(events
        .iter()
        .any(|event| matches!(event, CoreEvent::ProbeResult(_))));
    assert!(events
        .iter()
        .any(|event| matches!(event, CoreEvent::Log(_))));

    let actions = orch.drain_netguard_actions();
    assert_eq!(actions, vec![NetGuardAction::Snapshot]);

    // Второй провал alpha подряд (явный порядок кандидатов, т.к. best_strategy beta
    // теперь пробуется первой) → стратегия помечается плохой для сети.
    let outcome = orch.pick_and_enable_strategy(
        &targets(&["youtube"]),
        Some(&targets(&["alpha", "beta"])),
        t0(),
    );
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"),
        "ожидался Dpi beta, получено {outcome:?}"
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert!(!history.bad_strategies.contains(&"beta".to_owned()));
}

#[test]
fn single_failed_pick_stops_early_and_does_not_mark_bad() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut().enqueue(
        "alpha",
        "youtube",
        "web",
        [timeout(), ok(40, None), ok(40, None)],
    );

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert!(
        !history.bad_strategies.contains(&"alpha".to_owned()),
        "один провальный подбор не должен помечать стратегию плохой"
    );
    // Ранний выход: после провала web оставшиеся пробы и прогоны alpha не выполняются;
    // оставшиеся в очереди ok для alpha не потребляются.
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        1
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "youtube", "video"),
        0
    );
}

#[test]
fn two_consecutive_failed_picks_mark_bad() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut().enqueue(
        "alpha",
        "youtube",
        "web",
        [timeout(), timeout(), ok(40, None)],
    );

    let first = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(first, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    // Первый провал не пометил alpha плохой — во втором подборе явно пробуем
    // alpha, beta (best_strategy beta иначе остановил бы перебор на beta) и получаем
    // второй инкремент счётчика → «плохая для этой сети».
    let second = orch.pick_and_enable_strategy(
        &targets(&["youtube"]),
        Some(&targets(&["alpha", "beta"])),
        t0(),
    );
    assert!(matches!(second, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(
        history.bad_strategies.contains(&"alpha".to_owned()),
        "2 провала подряд на цели должны пометить стратегию плохой"
    );
}

#[test]
fn failed_target_probe_skips_remaining_probes_of_service() {
    let mut orch = setup(vec![profile("alpha")], false);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Failed { .. }));

    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        1
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "youtube", "video"),
        0,
        "после провала youtube/web youtube/video не должна вызываться"
    );
    // Не зелёный прогон прекращает оценку кандидата: контрольные пробы выполнены
    // один раз (не 2 прогона).
    for control in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        assert_eq!(
            orch.probe_executor().count_calls("alpha", control, "web"),
            1,
            "контрольная проба {control} должна выполниться один раз"
        );
    }
    assert_eq!(orch.probe_executor().total_calls(), 1 + 5);
}

#[test]
fn failed_target_skips_remaining_targets_but_runs_controls() {
    let mut orch = setup(vec![profile("alpha")], false);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube", "discord"]), None, t0());
    match outcome {
        PickOutcome::Failed { services, .. } => {
            assert_eq!(services, vec!["youtube".to_owned(), "discord".to_owned()]);
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "discord", "gateway"),
        0,
        "после провала youtube остальные целевые сервисы не проверяются"
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "discord", "voice"),
        0
    );
    for control in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        assert_eq!(
            orch.probe_executor().count_calls("alpha", control, "web"),
            1,
            "контрольная проба {control} всё равно должна выполниться"
        );
    }
    assert_eq!(orch.probe_executor().total_calls(), 1 + 5);
}

#[test]
fn red_control_still_aborts_after_failed_target_in_same_run() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue("alpha", "opencode", "web", [timeout()]);

    let outcome = orch.pick_and_enable_strategy(
        &targets(&["youtube"]),
        Some(&targets(&["alpha", "beta"])),
        t0(),
    );
    match outcome {
        PickOutcome::Failed { services, reason } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
            assert!(reason.contains("контрольная"), "reason={reason}");
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned()],
        "красный контроль должен прервать подбор до следующего кандидата"
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "youtube", "video"),
        0
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "opencode", "web"),
        1
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
}

#[test]
fn cancelled_pick_before_start_keeps_previous_state() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();
    let starts_before = starts(&orch);

    let cancel = AtomicBool::new(true);
    let outcome =
        orch.pick_and_enable_strategy_cancellable(&targets(&["youtube"]), None, t0(), &cancel);
    match outcome {
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => {
            assert_eq!(strategy_id.as_deref(), Some("alpha"));
            assert_eq!(reason, "подбор отменён");
        }
        other => panic!("ожидался RolledBack, получено {other:?}"),
    }
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    assert_eq!(
        starts(&orch),
        starts_before,
        "отмена до старта не должна трогать движок"
    );
    assert!(orch.drain_netguard_actions().is_empty());
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.is_empty())
        .unwrap_or(true));
}

#[test]
fn cancelled_pick_restores_previous_working_strategy_and_does_not_mark_bad() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();
    let calls_before = orch.probe_executor().total_calls();
    let beta_web_before = orch.probe_executor().count_calls("beta", "youtube", "web");
    let beta_video_before = orch
        .probe_executor()
        .count_calls("beta", "youtube", "video");
    let beta_control_before = orch.probe_executor().count_calls("beta", "opencode", "web");
    let cancel = Rc::new(AtomicBool::new(false));
    orch.probe_executor_mut()
        .cancel_after_call(calls_before + 1, cancel.clone());
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 1, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy_cancellable(
        &targets(&["youtube"]),
        Some(&targets(&["beta"])),
        t0(),
        &cancel,
    );
    match outcome {
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => {
            assert_eq!(strategy_id.as_deref(), Some("alpha"));
            assert_eq!(reason, "подбор отменён");
        }
        other => panic!("ожидался RolledBack, получено {other:?}"),
    }
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    // beta прерван на первой пробе: остальные пробы и разметка bad не выполнялись.
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        beta_web_before + 1
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("beta", "youtube", "video"),
        beta_video_before
    );
    assert_eq!(
        orch.probe_executor().count_calls("beta", "opencode", "web"),
        beta_control_before
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"beta".to_owned()))
        .unwrap_or(false));
    assert!(
        orch.drain_netguard_actions().is_empty(),
        "обход продолжает работать — Restore не нужен"
    );
}

#[test]
fn cancelled_pick_without_previous_restores_direct_and_restores_netguard() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    let cancel = Rc::new(AtomicBool::new(false));
    orch.probe_executor_mut()
        .cancel_after_call(1, cancel.clone());

    let outcome = orch.pick_and_enable_strategy_cancellable(
        &targets(&["youtube"]),
        Some(&targets(&["alpha", "beta"])),
        t0(),
        &cancel,
    );
    match outcome {
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => {
            assert_eq!(strategy_id, None);
            assert_eq!(reason, "подбор отменён");
        }
        other => panic!("ожидался RolledBack, получено {other:?}"),
    }
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(starts(&orch), vec!["alpha".to_owned()]);
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        1
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "youtube", "video"),
        0
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "opencode", "web"),
        0
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    // После отмены можно снова запустить подбор: маршрут не залип в Probing.
    let outcome =
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&targets(&["alpha"])), t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"),
        "ожидался Dpi alpha, получено {outcome:?}"
    );
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
}

#[test]
fn cancelled_after_last_probe_does_not_start_selected_strategy() {
    let mut orch = setup(vec![profile("alpha")], false);
    let cancel = Rc::new(AtomicBool::new(false));
    // 2 прогона × (2 пробы youtube + 5 контрольных проб) = 14 вызовов проб.
    orch.probe_executor_mut()
        .cancel_after_call(14, cancel.clone());

    let outcome =
        orch.pick_and_enable_strategy_cancellable(&targets(&["youtube"]), None, t0(), &cancel);
    match outcome {
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => {
            assert_eq!(strategy_id, None);
            assert_eq!(reason, "подбор отменён");
        }
        other => panic!("ожидался RolledBack, получено {other:?}"),
    }
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned()],
        "после отмены перед выбором выбранная стратегия не запускается"
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
}

#[test]
fn red_control_probe_aborts_immediately_and_rolls_back() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut()
        .enqueue("alpha", "opencode", "web", [timeout()]);

    let outcome = orch.pick_and_enable_strategy(
        &targets(&["youtube"]),
        Some(&targets(&["alpha", "beta"])),
        t0(),
    );
    match outcome {
        PickOutcome::Failed { services, reason } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
            assert!(reason.contains("контрольная"), "reason={reason}");
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned()],
        "после красной контрольной пробы подбор должен прерваться немедленно"
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    assert!(orch
        .history_for("youtube")
        .map(|history| history.best_strategy.is_none() && history.bad_strategies.is_empty())
        .unwrap_or(true));
    let actions = orch.drain_netguard_actions();
    assert_eq!(
        actions,
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
    let events = orch.drain_events();
    assert!(has_toast(&events, ToastLevel::Error));
}

#[test]
fn start_failure_moves_to_next_candidate() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.dpi_engine_mut().fail_starts.insert("alpha".to_owned());

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    assert_eq!(running(&orch).as_deref(), Some("beta"));
    assert_eq!(orch.active_strategy(), Some("beta"));
    let starts_list = starts(&orch);
    assert!(starts_list.iter().filter(|id| *id == "alpha").count() == 1);
    assert!(starts_list.iter().any(|id| id == "beta"));
}

#[test]
fn all_candidates_start_fail_falls_back_to_failed_direct() {
    let mut orch = setup(vec![profile("alpha")], false);
    orch.dpi_engine_mut().fail_starts.insert("alpha".to_owned());

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    match outcome {
        PickOutcome::Failed { services, .. } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
}

#[test]
fn all_candidates_fail_uses_proxy_fallback_when_available() {
    let mut orch = setup(vec![profile("alpha")], true);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 3, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert_eq!(
        outcome,
        PickOutcome::ProxyFallback {
            services: vec!["youtube".to_owned()]
        }
    );
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Proxy {
            group: "sub-test".to_owned()
        }
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );
    assert!(
        !orch
            .history_for("youtube")
            .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
            .unwrap_or(false),
        "один провальный подбор не помечает стратегию плохой"
    );
    // Второй провал подряд при отсутствии рабочей альтернативы тоже не помечает
    // alpha плохой: причина может быть в сети, а не в стратегии (защита от
    // «отравления» истории серией сбоев).
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert_eq!(
        outcome,
        PickOutcome::ProxyFallback {
            services: vec!["youtube".to_owned()]
        }
    );
    assert!(
        !orch
            .history_for("youtube")
            .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
            .unwrap_or(false),
        "неудачный подбор без рабочей альтернативы не должен помечать стратегию плохой"
    );

    // В режиме «Только DPI» proxy-фолбэк запрещён → Failed + Direct.
    let mut config = config_auto();
    config.mode = Mode::Dpi;
    let mut orch = setup_with(vec![profile("alpha")], true, config, State::default());
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 3, ProbeClass::Timeout);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Failed { .. }));
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
}

#[test]
fn pick_skips_bad_strategy_from_history() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: None,
            bad_strategies: vec!["alpha".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        state,
    );
    assert_eq!(
        orch.eligible_candidates(&targets(&["youtube"])),
        vec!["beta".to_owned()]
    );
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    assert_eq!(starts(&orch), vec!["beta".to_owned(), "beta".to_owned()]);
}

#[test]
fn all_candidates_bad_is_self_healed_on_pick() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: None,
            bad_strategies: vec!["alpha".to_owned(), "beta".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        state,
    );
    assert!(orch.eligible_candidates(&targets(&["youtube"])).is_empty());
    // Если плохими помечены все кандидаты, подбор сбрасывает историю bad и пробует снова.
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { .. }));
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(!history.bad_strategies.contains(&"alpha".to_owned()));
    assert!(!history.bad_strategies.contains(&"beta".to_owned()));
    assert!(history.best_strategy.is_some());
}

#[test]
fn failed_repick_restores_previous_working_strategy() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();

    // Повторный подбор только с beta: beta проваливается → откат к рабочей alpha.
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 3, ProbeClass::Timeout);
    let outcome =
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&targets(&["beta"])), t0());
    match outcome {
        PickOutcome::RolledBack { strategy_id, .. } => {
            assert_eq!(strategy_id.as_deref(), Some("alpha"));
        }
        other => panic!("ожидался RolledBack, получено {other:?}"),
    }
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    // Снапшот остаётся активным (обход продолжает работать).
    assert!(orch.drain_netguard_actions().is_empty());
    assert!(orch
        .history_for("youtube")
        .map(|history| history.best_strategy.as_deref() == Some("alpha"))
        .unwrap_or(false));
}

#[test]
fn pick_orders_best_strategy_first_and_skips_bad() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("beta".to_owned()),
            bad_strategies: vec!["alpha".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
        config_auto(),
        state,
    );
    assert_eq!(
        orch.eligible_candidates(&targets(&["youtube"])),
        vec!["beta".to_owned(), "gamma".to_owned()]
    );
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"),
        "ожидался Dpi beta, получено {outcome:?}"
    );
    // beta первая и прошла; при достаточном бюджете проверяется следующий
    // кандидат gamma (2-й прошедший), при равенстве score_v2/score побеждает
    // beta по порядку; alpha (bad) не запускалась.
    assert_eq!(
        starts(&orch),
        vec!["beta".to_owned(), "gamma".to_owned(), "beta".to_owned()]
    );
    assert_eq!(
        orch.probe_executor().count_calls("gamma", "youtube", "web"),
        2
    );
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        0
    );
}

#[test]
fn pick_prioritizes_best_for_any_target_and_ignores_best_bad_for_other() {
    // beta — best для youtube, но плохая для discord; gamma — best для discord.
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("beta".to_owned()),
            bad_strategies: vec![],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    state.network.history.insert(
        "discord".to_owned(),
        ServiceHistory {
            best_strategy: Some("gamma".to_owned()),
            bad_strategies: vec!["beta".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
        config_auto(),
        state,
    );
    assert_eq!(
        orch.eligible_candidates(&targets(&["youtube", "discord"])),
        vec!["gamma".to_owned(), "alpha".to_owned()]
    );
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube", "discord"]), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "gamma"),
        "ожидался Dpi gamma, получено {outcome:?}"
    );
}

#[test]
fn pick_compares_next_candidate_within_budget_and_stops_after_two_passed() {
    // Первый прошедший (alpha) + следующий кандидат (beta) при достаточном
    // бюджете; при равенстве оценок побеждает первый по порядку. Третий
    // кандидат (gamma) не проверяется: достигнут лимит 2 прошедших.
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"));
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned(), "beta".to_owned(), "alpha".to_owned()]
    );
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        2
    );
    assert_eq!(
        orch.probe_executor().count_calls("gamma", "youtube", "web"),
        0
    );

    // Если первый кандидат провалился, проверяется второй; после первого
    // прошедшего (beta) проверяется ещё один (gamma), а delta уже нет.
    let mut orch = setup(
        vec![
            profile("alpha"),
            profile("beta"),
            profile("gamma"),
            profile("delta"),
        ],
        false,
    );
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"),
        "ожидался Dpi beta, получено {outcome:?}"
    );
    assert_eq!(
        starts(&orch),
        vec![
            "alpha".to_owned(),
            "beta".to_owned(),
            "gamma".to_owned(),
            "beta".to_owned()
        ]
    );
    assert_eq!(
        orch.probe_executor().count_calls("gamma", "youtube", "web"),
        2
    );
    assert_eq!(
        orch.probe_executor().count_calls("delta", "youtube", "web"),
        0
    );
}

#[test]
fn scoring_runs_two_green_passes_and_flaky_second_run_rejected() {
    assert_eq!(SCORING_RUNS, 2);

    // Два зелёных прогона: youtube/web и youtube/video и контрольные — по 2 раза.
    let mut orch = setup(vec![profile("alpha")], false);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { .. }));
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        2
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "youtube", "video"),
        2
    );
    assert_eq!(
        orch.probe_executor()
            .count_calls("alpha", "opencode", "web"),
        2
    );

    // Моргающий кандидат: 1-й прогон зелёный, 2-й подтверждающий провален → не выигрывает.
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "web", [ok(40, None), timeout()]);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"),
        "моргающий alpha не должен выигрывать, получено {outcome:?}"
    );
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        2
    );
    assert_eq!(
        orch.history_for("youtube")
            .and_then(|h| h.best_strategy.as_deref()),
        Some("beta")
    );
}

#[test]
fn unknown_target_probe_does_not_penalize_history_and_does_not_pass() {
    let mut orch = setup(vec![profile("alpha")], false);
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "web", [ProbeResult::Unknown]);
    let first = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(first, PickOutcome::Failed { .. }));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        1
    );
    // Контрольные пробы всё равно выполнены.
    for control in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
        assert_eq!(
            orch.probe_executor().count_calls("alpha", control, "web"),
            1
        );
    }

    // Повторный Unknown не накапливает провалы подряд → не «плохая».
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "web", [ProbeResult::Unknown]);
    let second = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(second, PickOutcome::Failed { .. }));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log)
            if log.level == LogLevel::Warn
                && log.message.contains("youtube/web")
                && log.message.contains("Unknown")
    )));
}

#[test]
fn unknown_target_does_not_make_candidate_pass_but_next_candidate_works() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "web", [ProbeResult::Unknown]);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"),
        "alpha с Unknown не прошёл, ожидался beta: {outcome:?}"
    );
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned(), "beta".to_owned(), "beta".to_owned()]
    );
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        1
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
}

#[test]
fn unknown_between_real_failures_does_not_increment_streak() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut().enqueue(
        "alpha",
        "youtube",
        "web",
        [timeout(), ProbeResult::Unknown, timeout()],
    );
    let candidates = vec!["alpha".to_owned(), "beta".to_owned()];
    // Пометки «плохая» фиксируются в истории только когда подбор выбрал рабочую
    // стратегию (beta проходит, alpha — нет).
    // 1-й реальный Fail alpha: streak=1, ещё не bad.
    assert!(matches!(
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&candidates), t0()),
        PickOutcome::Dpi { .. }
    ));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    // Unknown: streak не увеличивается и не сбрасывается.
    assert!(matches!(
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&candidates), t0()),
        PickOutcome::Dpi { .. }
    ));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    // 2-й реальный Fail подряд (с учётом 1-го) → bad при успешном выборе beta.
    assert!(matches!(
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&candidates), t0()),
        PickOutcome::Dpi { .. }
    ));
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
}

#[test]
fn pick_with_progress_reports_candidates_probes_and_final_state() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let cancel = AtomicBool::new(false);
    let outcome = orch.pick_and_enable_strategy_with_progress(
        &targets(&["youtube"]),
        None,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    assert!(matches!(outcome, PickOutcome::Dpi { .. }));

    let first = updates.first().expect("старт подбора");
    assert_eq!(first.state, PickProgressState::Running);
    assert_eq!(first.candidate_total, 2);
    assert_eq!(first.candidate_index, 0);
    assert_eq!(first.run, 0);
    assert_eq!(first.runs_total, 2);
    assert!(first.candidate_id.is_none());

    // Перед стартом кандидата: индекс с 1, run=0.
    assert!(updates.iter().any(|update| {
        update.state == PickProgressState::Running
            && update.candidate_id.as_deref() == Some("alpha")
            && update.candidate_index == 1
            && update.candidate_total == 2
            && update.run == 0
    }));
    // Перед пробами: run 1/2 и 2/2, service_id/probe_name заполнены.
    for run in [1_u8, 2_u8] {
        assert!(updates.iter().any(|update| {
            update.state == PickProgressState::Running
                && update.candidate_id.as_deref() == Some("alpha")
                && update.run == run
                && update.runs_total == 2
                && update.service_id.as_deref() == Some("youtube")
                && update.probe_name.as_deref() == Some("web")
        }));
    }
    // После прогона: проба сброшена, run остаётся.
    assert!(updates.iter().any(|update| {
        update.state == PickProgressState::Running
            && update.candidate_id.as_deref() == Some("alpha")
            && update.run == 1
            && update.service_id.is_none()
            && update.probe_name.is_none()
    }));
    // Второй кандидат beta проверяется в пределах бюджета; после оценки у
    // обоих кандидатов в прогрессе есть score/score_v2.
    assert!(updates
        .iter()
        .any(|update| update.candidate_id.as_deref() == Some("beta")));
    assert!(updates.iter().any(|update| {
        update.candidate_id.as_deref() == Some("alpha")
            && update.score.is_some()
            && update.score_v2.is_some()
    }));
    assert!(updates.iter().any(|update| {
        update.candidate_id.as_deref() == Some("beta")
            && update.score.is_some()
            && update.score_v2.is_some()
    }));
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.state, PickProgressState::Done);
    assert_eq!(last.candidate_id.as_deref(), Some("alpha"));
    assert_eq!(last.service_id, None);
    assert_eq!(last.probe_name, None);
    assert!(last.score.is_some());
    assert!(last.score_v2.is_some());
    assert!(last
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("alpha"));
    assert!(last
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("score_v2"));
}

#[test]
fn pick_with_progress_reports_cancelled_state() {
    let mut orch = setup(vec![profile("alpha")], false);
    let cancel = AtomicBool::new(true);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let outcome = orch.pick_and_enable_strategy_with_progress(
        &targets(&["youtube"]),
        None,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    assert!(matches!(outcome, PickOutcome::RolledBack { .. }));
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.state, PickProgressState::Cancelled);
    assert!(last
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("отменён"));
}

// --- Качество стратегии v2 (T6.1.6): score_v2, второй кандидат, бюджет ---------------

#[test]
fn pick_budget_constants_are_sane() {
    assert_eq!(PICK_BUDGET_MS, 20_000);
    assert_eq!(PICK_MAX_PASSED_CANDIDATES, 2);
    assert_eq!(PICK_SECOND_CANDIDATE_MIN_REMAINING_MS, 7_000);
    let mut orch = setup(vec![profile("alpha")], false);
    assert_eq!(orch.pick_budget_ms(), PICK_BUDGET_MS);
    orch.set_pick_budget_ms(5_000);
    assert_eq!(orch.pick_budget_ms(), 5_000);
}

#[test]
fn pick_skips_second_candidate_when_budget_remaining_is_small() {
    // 14 проб первого кандидата × 1000 мс = 14 с; остаток 6 с < порога 7 с —
    // второй кандидат не пробуется, сразу фиксируется первый прошедший.
    let (mut orch, clock) = setup_with_clock(vec![profile("alpha"), profile("beta")], false, 1_000);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let cancel = AtomicBool::new(false);
    let outcome = orch.pick_and_enable_strategy_with_progress(
        &targets(&["youtube"]),
        None,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, "alpha");
            let value = score_v2.expect("score_v2 первого прошедшего");
            assert!((0.0..=1.0).contains(&value));
        }
        other => panic!("ожидался Dpi alpha, получено {other:?}"),
    }
    assert_eq!(starts(&orch), vec!["alpha".to_owned(), "alpha".to_owned()]);
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        0,
        "при малом остатке бюджета второй кандидат не должен проверяться"
    );
    assert_eq!(clock.load(Ordering::SeqCst), 14_000);
    let history = orch.history_for("youtube").expect("история youtube");
    let best_score = history.best_score_v2.expect("best_score_v2 в истории");
    assert!((0.0..=1.0).contains(&best_score));
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.state, PickProgressState::Done);
    assert_eq!(last.candidate_id.as_deref(), Some("alpha"));
    assert_eq!(last.score_v2, Some(best_score));
    assert!(last
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("score_v2"));
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log)
            if log.message.contains("alpha")
                && log.message.contains("score_v2")
    )));
}

#[test]
fn pick_chooses_second_candidate_with_better_score_v2() {
    // 500 мс/проба: первый кандидат ~7 с, остаток 13 с ≥ 7 с → проверяется второй.
    let (mut orch, _clock) = setup_with_clock(vec![profile("alpha"), profile("beta")], false, 500);
    let probes = orch.probe_executor_mut();
    probes.enqueue("beta", "youtube", "web", [ok(20, None), ok(20, None)]);
    probes.enqueue(
        "beta",
        "youtube",
        "video",
        [ok(20, Some(30.0)), ok(20, Some(30.0))],
    );

    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let cancel = AtomicBool::new(false);
    let outcome = orch.pick_and_enable_strategy_with_progress(
        &targets(&["youtube"]),
        None,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    let winner_score_v2 = match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, "beta", "второй кандидат лучше по score_v2");
            score_v2.expect("score_v2 победителя")
        }
        other => panic!("ожидался Dpi beta, получено {other:?}"),
    };
    // beta: p50=20, jitter=0, max_mbps=30, stability=1.0 → 0.904.
    assert!((winner_score_v2 - 0.904).abs() < 1e-9, "{winner_score_v2}");
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned(), "beta".to_owned(), "beta".to_owned()]
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert_eq!(history.best_score_v2, Some(winner_score_v2));
    assert!(history.bad_strategies.is_empty());
    // score_v2 сохранён в state.json (аддитивное поле).
    let state_json = serde_json::to_value(orch.state()).expect("state json");
    assert_eq!(
        state_json["network"]["history"]["youtube"]["best_score_v2"].as_f64(),
        Some(winner_score_v2)
    );
    assert_eq!(state_json["network"]["history_version"], 3);
    // Оба кандидата оставили оценку в прогрессе.
    for id in ["alpha", "beta"] {
        assert!(updates.iter().any(|update| {
            update.candidate_id.as_deref() == Some(id)
                && update.score.is_some()
                && update.score_v2.is_some()
        }));
    }
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.candidate_id.as_deref(), Some("beta"));
    assert_eq!(last.score_v2, Some(winner_score_v2));
}

#[test]
fn pick_keeps_first_candidate_when_second_has_worse_score_v2() {
    let (mut orch, _clock) = setup_with_clock(vec![profile("alpha"), profile("beta")], false, 500);
    let probes = orch.probe_executor_mut();
    probes.enqueue("alpha", "youtube", "web", [ok(20, None), ok(20, None)]);
    probes.enqueue(
        "alpha",
        "youtube",
        "video",
        [ok(20, Some(30.0)), ok(20, Some(30.0))],
    );

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    let winner_score_v2 = match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, "alpha");
            score_v2.expect("score_v2 победителя")
        }
        other => panic!("ожидался Dpi alpha, получено {other:?}"),
    };
    assert!((winner_score_v2 - 0.904).abs() < 1e-9, "{winner_score_v2}");
    // Второй кандидат проверялся (2 прогона) и проиграл по качеству.
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned(), "beta".to_owned(), "alpha".to_owned()]
    );
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        2
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("alpha"));
    assert_eq!(history.best_score_v2, Some(winner_score_v2));
}

#[test]
fn pick_keeps_first_candidate_when_second_fails() {
    let (mut orch, _clock) = setup_with_clock(vec![profile("alpha"), profile("beta")], false, 500);
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 1, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, "alpha");
            assert!(score_v2.is_some());
        }
        other => panic!("ожидался Dpi alpha, получено {other:?}"),
    }
    assert_eq!(
        starts(&orch),
        vec!["alpha".to_owned(), "beta".to_owned(), "alpha".to_owned()]
    );
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        1
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("alpha"));
    assert!(
        !history.bad_strategies.contains(&"beta".to_owned()),
        "один провал второго кандидата не помечает его плохим"
    );
}

#[test]
fn pick_budget_exhausted_before_first_pass_fails_without_poisoning_history() {
    let (mut orch, _clock) =
        setup_with_clock(vec![profile("alpha"), profile("beta")], false, 1_000);
    orch.set_pick_budget_ms(2_000);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let cancel = AtomicBool::new(false);
    let outcome = orch.pick_and_enable_strategy_with_progress(
        &targets(&["youtube"]),
        None,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    match outcome {
        PickOutcome::Failed { services, reason } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
            assert!(reason.contains("бюджет"), "reason={reason}");
        }
        other => panic!("ожидался Failed по бюджету, получено {other:?}"),
    }
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    // Как при обычном провале полного подбора: сервис без proxy → Failed + Direct.
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    // Кандидат прерван до оценки: ни best, ни bad, ни second не запускались.
    assert_eq!(starts(&orch), vec!["alpha".to_owned()]);
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        0
    );
    let history = orch.history_for("youtube");
    assert!(
        history
            .map(|entry| entry.best_strategy.is_none()
                && entry.best_score_v2.is_none()
                && entry.bad_strategies.is_empty())
            .unwrap_or(true),
        "бюджетный провал не должен отравлять историю"
    );
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.state, PickProgressState::Failed);
    assert!(last
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("бюджет"));
    assert_eq!(last.score_v2, None);
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.message.contains("бюджет подбора")
    )));
}

#[test]
fn pick_all_candidates_fail_before_budget_keeps_previous_behavior() {
    let (mut orch, clock) = setup_with_clock(vec![profile("alpha"), profile("beta")], false, 100);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 1, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    match outcome {
        PickOutcome::Failed { services, reason } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
            assert!(!reason.contains("бюджет"), "reason={reason}");
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(starts(&orch), vec!["alpha".to_owned(), "beta".to_owned()]);
    assert!(clock.load(Ordering::SeqCst) < PICK_BUDGET_MS);
    assert!(orch
        .history_for("youtube")
        .map(|entry| entry.best_strategy.is_none() && entry.bad_strategies.is_empty())
        .unwrap_or(true));
}

#[test]
fn single_candidate_apply_does_not_scan_other_candidates() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let cancel = AtomicBool::new(false);
    let outcome = orch.apply_candidate_with_progress(
        &targets(&["youtube"]),
        "alpha",
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, "alpha");
            assert!(score_v2.is_some());
        }
        other => panic!("ожидался Dpi alpha, получено {other:?}"),
    }
    assert_eq!(starts(&orch), vec!["alpha".to_owned(), "alpha".to_owned()]);
    assert_eq!(
        orch.probe_executor().count_calls("beta", "youtube", "web"),
        0,
        "SingleCandidate не должен проверять других кандидатов"
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("alpha"));
    assert!(history.best_score_v2.is_some());
    let last = updates.last().expect("финальное обновление");
    assert_eq!(last.state, PickProgressState::Done);
    assert_eq!(last.candidate_id.as_deref(), Some("alpha"));
}

// --- Health -------------------------------------------------------------------------------

fn activate_alpha(orch: &mut TestOrchestrator, target_ids: &[&str]) {
    let outcome = orch.pick_and_enable_strategy(&targets(target_ids), None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"),
        "ожидалась активация alpha, получено {outcome:?}"
    );
    let _ = orch.drain_events();
}

#[test]
fn health_green_cycles_and_video_every_third_cycle() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);

    // Во время автоподбора youtube_video уже вызывался (2 прогона) — считаем дельту.
    let web_before = orch.probe_executor().count_probe_calls("youtube", "web");
    let video_before = orch.probe_executor().count_probe_calls("youtube", "video");

    // До 45 с тик пропускается.
    let before = orch.probe_executor().total_calls();
    assert!(matches!(
        orch.health_tick(after(44)),
        HealthTickResult::Skipped(_)
    ));
    assert_eq!(orch.probe_executor().total_calls(), before);

    // Цикл 1 — без youtube_video.
    assert_eq!(
        orch.health_tick(after(45)),
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "web"),
        web_before + 1
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "video"),
        video_before
    );
    assert_eq!(
        orch.health_summary().last_check_at.as_deref(),
        Some("2026-12-27T10:00:45Z")
    );
    assert!(orch.health_summary().healthy);

    // Цикл 2 — без youtube_video.
    assert_eq!(
        orch.health_tick(after(90)),
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "video"),
        video_before
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "web"),
        web_before + 2
    );

    // Цикл 3 — включает youtube_video.
    assert_eq!(
        orch.health_tick(after(135)),
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "video"),
        video_before + 1
    );
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "web"),
        web_before + 3
    );
    assert_eq!(
        orch.health_summary().last_check_at.as_deref(),
        Some("2026-12-27T10:02:15Z")
    );
    // Контрольные пробы выполняются каждый цикл (3 раза во время health + 2 в подборе).
    assert!(
        orch.probe_executor()
            .count_calls("alpha", "opencode", "web")
            >= 5
    );
}

#[test]
fn health_failure_retried_successfully_changes_nothing() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let before_web = orch.probe_executor().count_calls("alpha", "youtube", "web");
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "web", [timeout(), ok(30, None)]);

    let result = orch.health_tick(after(45));
    assert_eq!(
        result,
        HealthTickResult::Healthy {
            recovered_after_retry: true
        }
    );
    assert_eq!(
        orch.probe_executor().count_calls("alpha", "youtube", "web"),
        before_web + 2,
        "провал должен быть немедленно повторён один раз"
    );
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    assert!(orch.health_summary().healthy);
    assert_eq!(orch.health_summary().last_failure, None);
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.is_empty())
        .unwrap_or(true));
}

#[test]
fn health_one_control_failure_does_not_trip_two_trigger_rollback() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);

    // Первый провал контроля (после ретрая) — стратегия остаётся.
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);
    let result = orch.health_tick(after(45));
    assert_eq!(
        result,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi { .. }
    ));
    assert!(!orch.drain_events().iter().any(|event| matches!(
        event,
        CoreEvent::Toast(toast) if toast.level == ToastLevel::Error
    )));

    // Второй подряд провал контроля → откат к Direct + проверка Direct (успешна).
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);
    let result = orch.health_tick(after(90));
    assert_eq!(
        result,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert!(orch
        .drain_netguard_actions()
        .contains(&NetGuardAction::Restore));
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Toast(toast) if toast.level == ToastLevel::Warn && toast.text.contains("откат")
    )));
    assert!(!events.iter().any(|event| matches!(
        event,
        CoreEvent::Toast(toast) if toast.level == ToastLevel::Error
    )));
}

#[test]
fn health_two_control_failures_with_bad_direct_enter_safe_mode() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);

    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);
    assert!(matches!(
        orch.health_tick(after(45)),
        HealthTickResult::Unhealthy { .. }
    ));

    // Второй провал контроля + провал Direct-проверки (движок остановлен → стратегия "none").
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue("none", "opencode", "web", [timeout()]);
    let result = orch.health_tick(after(90));
    assert!(matches!(
        result,
        HealthTickResult::SafeMode {
            class: ProbeClass::Timeout
        }
    ));
    assert!(matches!(orch.core_state(), CoreState::SafeMode));
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    let events = orch.drain_events();
    assert!(has_toast(&events, ToastLevel::Error));
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::State(state) if state.core_state == CoreState::SafeMode
    )));
    assert!(!orch.health_summary().healthy);

    // В SafeMode тик до интервала ничего не делает.
    assert!(matches!(
        orch.health_tick(after(120)),
        HealthTickResult::Skipped(_)
    ));

    // Через 45 с Direct-проверка проходит → выход из SafeMode.
    let result = orch.health_tick(after(135));
    assert_eq!(
        result,
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert!(orch.health_summary().healthy);
    let events = orch.drain_events();
    assert!(events
        .iter()
        .any(|event| matches!(event, CoreEvent::Toast(toast) if toast.level == ToastLevel::Info)));
}

#[test]
fn health_detects_dead_engine_and_repicks() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    // Имитируем падение процесса движка вне оркестратора.
    orch.dpi_engine_mut().stop().expect("mock stop");
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), Some("alpha"));

    let result = orch.health_tick(after(45));
    assert_eq!(
        result,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Engine
        }
    );
    // Движок перезапущен/переподобран (alpha снова первый кандидат).
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    assert_eq!(orch.health_summary().last_failure, Some(ProbeClass::Engine));
}

#[test]
fn health_two_target_failures_mark_bad_and_repick_next_candidate() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);

    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
    let first = orch.health_tick(after(45));
    assert_eq!(
        first,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
    let second = orch.health_tick(after(90));
    assert_eq!(
        second,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(running(&orch).as_deref(), Some("beta"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "beta".to_owned()
        }
    );
    assert!(starts(&orch).iter().any(|id| id == "beta"));

    // После переподбора health снова работает с beta.
    let third = orch.health_tick(after(135));
    assert_eq!(
        third,
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert!(orch
        .probe_executor()
        .calls
        .iter()
        .any(|(strategy, service, probe)| strategy == "beta"
            && service == "youtube"
            && probe == "web"));
}

#[test]
fn health_two_target_failures_without_more_candidates_falls_back() {
    // Без подписки → Failed + Direct.
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 50, ProbeClass::Timeout);
    for tick in [45_u64, 90] {
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    // Единственный кандидат помечен плохим после двух провалов, но health-переподбор
    // сбрасывает bad_strategies (самолечение), повторно проверяет alpha и, раз он
    // снова не прошёл, оставляет Failed + Direct без «отравления» истории.
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    // С подпиской → proxy-фолбэк.
    let mut orch = setup(vec![profile("alpha")], true);
    activate_alpha(&mut orch, &["youtube"]);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 50, ProbeClass::Timeout);
    for tick in [45_u64, 90] {
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Proxy {
            group: "sub-test".to_owned()
        }
    );
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
}

#[test]
fn health_unknown_target_probe_does_not_advance_streak_or_mark_bad() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut().enqueue(
            "alpha",
            "youtube",
            "web",
            [ProbeResult::Unknown, ProbeResult::Unknown],
        );
        let result = orch.health_tick(after(tick));
        assert!(matches!(result, HealthTickResult::Unhealthy { .. }));
        assert_eq!(orch.active_strategy(), Some("alpha"));
        assert_eq!(running(&orch).as_deref(), Some("alpha"));
        assert!(!orch
            .history_for("youtube")
            .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
            .unwrap_or(false));
    }
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log)
            if log.level == LogLevel::Warn
                && log.message.contains("youtube/web")
                && log.message.contains("Unknown")
    )));
}

#[test]
fn health_unknown_control_probe_does_not_increment_control_streak() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut().enqueue(
            "alpha",
            "opencode",
            "web",
            [ProbeResult::Unknown, ProbeResult::Unknown],
        );
        let _ = orch.health_tick(after(tick));
        // Стратегия не откатана и не помечена плохой.
        assert_eq!(orch.active_strategy(), Some("alpha"));
        assert_eq!(running(&orch).as_deref(), Some("alpha"));
        assert!(orch
            .history_for("youtube")
            .map(|history| history.bad_strategies.is_empty())
            .unwrap_or(true));
    }
}

#[test]
fn health_repick_cooldown_blocks_repeated_repicks_and_allows_after_expiry() {
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert_eq!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy {
                class: ProbeClass::Timeout
            }
        );
    }
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(orch.last_health_repick_at(), Some(after(90)));
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    let starts_after_repick = starts(&orch);
    assert!(starts_after_repick.contains(&"beta".to_owned()));
    // При достаточном бюджете после beta проверяется следующий кандидат gamma
    // (2-й прошедший); равенство оценок → побеждает beta по порядку.
    assert!(starts_after_repick.contains(&"gamma".to_owned()));
    let _ = orch.drain_events();
    let _ = orch.drain_netguard_actions();

    // В пределах cooldown (90 -> 180) beta проваливается 2 цикла: помечается
    // плохой, движок остановлен, но новый pick не запускается.
    for tick in [135_u64, 180] {
        orch.probe_executor_mut()
            .enqueue_fail("beta", "youtube", "web", 2, ProbeClass::Timeout);
        assert_eq!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy {
                class: ProbeClass::Timeout
            }
        );
    }
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"beta".to_owned()))
        .unwrap_or(false));
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(
        starts(&orch),
        starts_after_repick,
        "cooldown не должен запускать новый pick"
    );
    let events = orch.drain_events();
    assert!(events
        .iter()
        .all(|event| !matches!(event, CoreEvent::Toast(_))));
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.message.contains("cooldown")
    )));
    assert!(orch
        .drain_netguard_actions()
        .contains(&NetGuardAction::Restore));

    // Тики внутри cooldown: ни проб, ни логов, ни тостов.
    let probes_before = orch.probe_executor().total_calls();
    for tick in [225_u64, 270, 315] {
        assert_eq!(
            orch.health_tick(after(tick)),
            HealthTickResult::Skipped("cooldown переподбора")
        );
    }
    assert_eq!(orch.probe_executor().total_calls(), probes_before);
    let quiet = orch.drain_events();
    assert!(
        quiet.is_empty(),
        "тики в cooldown не должны плодить события: {quiet:?}"
    );
    let _ = orch.drain_netguard_actions();

    // 90 + 300 = 390: cooldown истёк — автоматический переподбор снова разрешён.
    assert_eq!(
        after(90) + Duration::from_secs(HEALTH_REPICK_COOLDOWN_SECS),
        after(390)
    );
    assert_eq!(
        orch.health_tick(after(390)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.active_strategy(), Some("gamma"));
    assert_eq!(running(&orch).as_deref(), Some("gamma"));
    assert!(starts(&orch).contains(&"gamma".to_owned()));
}

#[test]
fn health_failed_repick_retries_after_cooldown() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 50, ProbeClass::Timeout);
    for tick in [45_u64, 90] {
        assert_eq!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy {
                class: ProbeClass::Timeout
            }
        );
    }
    assert_eq!(orch.active_strategy(), None);
    assert!(matches!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Failed { .. }
    ));
    assert_eq!(orch.last_health_repick_at(), Some(after(90)));
    let _ = orch.drain_events();

    // В пределах cooldown переподбор не повторяется и не шумит.
    assert_eq!(
        orch.health_tick(after(135)),
        HealthTickResult::Skipped("cooldown переподбора")
    );
    assert!(orch.drain_events().is_empty());

    // После истечения cooldown — повторная попытка (кандидатов нет → снова Failed).
    assert_eq!(
        orch.health_tick(after(390)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.last_health_repick_at(), Some(after(390)));
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.message.contains("cooldown переподбора истёк")
    )));
}

#[test]
fn health_manual_pick_and_state_changes_reset_repick_cooldown() {
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(orch.last_health_repick_at(), Some(after(90)));

    // Ручной подбор всегда разрешён и сбрасывает cooldown.
    let manual = orch.pick_and_enable_strategy(
        &targets(&["youtube"]),
        Some(&targets(&["gamma"])),
        after(100),
    );
    assert!(matches!(manual, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "gamma"));
    assert_eq!(orch.last_health_repick_at(), None);
    // Раньше 90+300=390 (на 190) health-переподбор разрешён благодаря ручному pick.
    for tick in [145_u64, 190] {
        orch.probe_executor_mut()
            .enqueue_fail("gamma", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(orch.last_health_repick_at(), Some(after(190)));

    // Off, force_direct и смена сети сбрасывают cooldown.
    orch.set_mode(Mode::Off);
    assert_eq!(orch.last_health_repick_at(), None);
    orch.set_mode(Mode::Auto);
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert!(orch.last_health_repick_at().is_some());
    orch.force_direct();
    assert_eq!(orch.last_health_repick_at(), None);

    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert!(orch.last_health_repick_at().is_some());
    orch.on_network_change("net-new");
    assert_eq!(orch.last_health_repick_at(), None);
}

#[test]
fn safe_mode_after_health_repick_resets_cooldown() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(orch.last_health_repick_at(), Some(after(90)));

    // 1-й провал контроля beta — стратегия остаётся.
    orch.probe_executor_mut()
        .enqueue_fail("beta", "opencode", "web", 2, ProbeClass::Timeout);
    assert!(matches!(
        orch.health_tick(after(135)),
        HealthTickResult::Unhealthy { .. }
    ));
    assert_eq!(orch.active_strategy(), Some("beta"));
    // 2-й провал контроля + плохой Direct («none») → SafeMode.
    orch.probe_executor_mut()
        .enqueue_fail("beta", "opencode", "web", 2, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue("none", "opencode", "web", [timeout()]);
    assert!(matches!(
        orch.health_tick(after(180)),
        HealthTickResult::SafeMode { .. }
    ));
    assert!(matches!(orch.core_state(), CoreState::SafeMode));
    assert_eq!(orch.last_health_repick_at(), None);
}

#[test]
fn health_sleep_gap_resets_streaks_and_runs_single_immediate_cycle() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let starts_before = starts(&orch);

    // Первый провал: streak=1, стратегия ещё не «плохая».
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
    assert_eq!(
        orch.health_tick(after(45)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    let calls_before = orch.probe_executor().total_calls();

    // Сон 10 минут: после пробуждения серии сброшены, выполняется ровно один
    // немедленный цикл (с ретраем), а не «второй провал подряд».
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
    assert_eq!(
        orch.health_tick(after(45 + 600)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        starts(&orch),
        starts_before,
        "после сна/пробуждения кандидаты не перебираются"
    );
    // Один цикл: youtube/web дважды (проба + ретрай) и 5 контрольных проб.
    assert_eq!(orch.probe_executor().total_calls() - calls_before, 2 + 5);
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.message.contains("сон/пробуждение")
    )));
}

#[test]
fn health_sleep_gap_restores_lost_engine() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    assert_eq!(
        orch.health_tick(after(45)),
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    // Движок умер, пока система спала.
    orch.dpi_engine_mut().stop().expect("mock stop");
    assert_eq!(running(&orch), None);

    let result = orch.health_tick(after(45 + 600));
    assert_eq!(
        result,
        HealthTickResult::Unhealthy {
            class: ProbeClass::Engine
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
}

#[test]
fn health_unknown_warning_is_logged_once_until_recovery() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_events();
    for tick in [45_u64, 90] {
        orch.probe_executor_mut().enqueue(
            "alpha",
            "youtube",
            "web",
            [ProbeResult::Unknown, ProbeResult::Unknown],
        );
        let _ = orch.health_tick(after(tick));
    }
    let events = orch.drain_events();
    let unknown_logs = events
        .iter()
        .filter(|event| {
            matches!(event, CoreEvent::Log(log)
                if log.level == LogLevel::Warn && log.message.contains("Unknown"))
        })
        .count();
    assert_eq!(
        unknown_logs, 1,
        "повторный Unknown по той же пробе не должен спамить лог: {events:?}"
    );
    // После успешной пробы Unknown логируется снова при следующем сбое.
    assert!(matches!(
        orch.health_tick(after(135)),
        HealthTickResult::Healthy { .. }
    ));
    let _ = orch.drain_events();
    orch.probe_executor_mut().enqueue(
        "alpha",
        "youtube",
        "web",
        [ProbeResult::Unknown, ProbeResult::Unknown],
    );
    let _ = orch.health_tick(after(180));
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.level == LogLevel::Warn && log.message.contains("Unknown")
    )));
}

#[test]
fn repeated_identical_control_failure_toast_is_deduplicated() {
    let mut orch = setup(vec![profile("alpha")], false);
    orch.probe_executor_mut()
        .enqueue("alpha", "opencode", "web", [timeout(), timeout()]);
    let first =
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&targets(&["alpha"])), t0());
    assert!(matches!(first, PickOutcome::Failed { .. }));
    let first_events = orch.drain_events();
    assert_eq!(
        first_events
            .iter()
            .filter(|event| matches!(
                event,
                CoreEvent::Toast(toast) if toast.level == ToastLevel::Error
            ))
            .count(),
        1
    );
    let second =
        orch.pick_and_enable_strategy(&targets(&["youtube"]), Some(&targets(&["alpha"])), t0());
    assert!(matches!(second, PickOutcome::Failed { .. }));
    let second_events = orch.drain_events();
    assert!(
        second_events
            .iter()
            .all(|event| !matches!(event, CoreEvent::Toast(_))),
        "повторный одинаковый тост об откате должен подавляться: {second_events:?}"
    );
}

// --- Пауза --------------------------------------------------------------------------------

#[test]
fn pause_skips_health_and_blocks_pick_until_resume_or_expiry() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);

    orch.pause(30, t0());
    assert_eq!(
        orch.core_state(),
        &CoreState::Paused {
            until: "2026-12-27T10:30:00Z".to_owned(),
            reason: "user".to_owned(),
        }
    );
    assert_eq!(orch.paused_until(), Some(after(1800)));

    let before = orch.probe_executor().total_calls();
    assert_eq!(
        orch.health_tick(after(45)),
        HealthTickResult::Skipped("пауза")
    );
    assert_eq!(orch.probe_executor().total_calls(), before);
    assert_eq!(
        orch.pick_and_enable_strategy(&targets(&["youtube"]), None, after(50)),
        PickOutcome::Skipped {
            reason: "пауза".to_owned()
        }
    );
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        orch.health_tick(after(1799)),
        HealthTickResult::Skipped("пауза")
    );

    // Истечение паузы → Active + перевалидация (без ожидания интервала).
    let result = orch.health_tick(after(1800));
    assert_eq!(
        result,
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert_eq!(orch.paused_until(), None);
    assert!(orch.probe_executor().total_calls() > before);
    assert_eq!(running(&orch).as_deref(), Some("alpha"));

    // Явный resume тоже перевалидирует.
    orch.pause(60, after(2000));
    assert!(matches!(orch.core_state(), CoreState::Paused { .. }));
    let before_resume = orch.probe_executor().total_calls();
    let result = orch.resume(after(2010));
    assert_eq!(
        result,
        HealthTickResult::Healthy {
            recovered_after_retry: false
        }
    );
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert!(orch.probe_executor().total_calls() > before_resume);

    // pause(0) снимает паузу (семантика IPC).
    orch.pause(10, after(2100));
    assert!(matches!(orch.core_state(), CoreState::Paused { .. }));
    orch.pause(0, after(2110));
    assert!(matches!(orch.core_state(), CoreState::Active));
}

// --- Сеть, режимы, сервисы ----------------------------------------------------------------

#[test]
fn network_change_resets_active_and_uses_new_fingerprint_history() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: None,
            bad_strategies: vec!["beta".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        state,
    );

    // В сети net-a beta плохая → выбирается alpha.
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"));
    assert!(!starts(&orch).contains(&"beta".to_owned()));

    // Смена сети → активный обход сброшен, маршруты Direct, история очищена.
    let _ = orch.drain_events();
    let _ = orch.drain_netguard_actions();
    orch.on_network_change("net-b");
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(orch.state().network.fingerprint, "net-b");
    assert!(orch.state().network.history.is_empty());
    assert_eq!(orch.drain_netguard_actions(), vec![NetGuardAction::Restore]);
    assert!(orch
        .drain_events()
        .iter()
        .any(|event| matches!(event, CoreEvent::Toast(toast) if toast.level == ToastLevel::Info)));

    // Для нового отпечатка история снова доступна: beta плохая, выбирается alpha.
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"));

    // Переход на сеть net-c с историей, где плохая alpha.
    let mut history_c = BTreeMap::new();
    history_c.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: None,
            bad_strategies: vec!["alpha".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    orch.on_network_change_with_history("net-c", history_c);
    assert_eq!(running(&orch), None);
    assert_eq!(orch.state().network.fingerprint, "net-c");
    assert_eq!(
        orch.history_for("youtube")
            .map(|history| history.bad_strategies.clone())
            .unwrap_or_default(),
        vec!["alpha".to_owned()]
    );

    // В сети net-c alpha пропускается, выбирается beta.
    let starts_before = starts(&orch).len();
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    let new_starts = &starts(&orch)[starts_before..];
    assert!(!new_starts.contains(&"alpha".to_owned()));
    assert!(new_starts.contains(&"beta".to_owned()));
}

#[test]
fn network_change_with_best_history_does_not_auto_repick() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    let mut orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        state,
    );
    activate_alpha(&mut orch, &["youtube"]);
    let starts_before = starts(&orch);
    let calls_before = orch.probe_executor().total_calls();
    let _ = orch.drain_events();
    let _ = orch.drain_netguard_actions();

    let mut history = BTreeMap::new();
    history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("beta".to_owned()),
            bad_strategies: Vec::new(),
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    orch.on_network_change_with_history("net-b", history);
    assert_eq!(orch.state().network.history_version, 3);
    assert_eq!(
        orch.state()
            .network
            .history
            .get("youtube")
            .and_then(|history| history.best_strategy.as_deref()),
        Some("beta")
    );
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(
        starts(&orch),
        starts_before,
        "смена сети не должна сама запускать полный перебор"
    );
    assert_eq!(orch.probe_executor().total_calls(), calls_before);
    assert_eq!(orch.last_health_repick_at(), None);
    let events = orch.drain_events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, CoreEvent::Toast(_)))
            .count(),
        1
    );
    assert_eq!(orch.drain_netguard_actions(), vec![NetGuardAction::Restore]);
}

#[test]
fn startup_best_candidate_requires_auto_mode_valid_profile_and_not_bad() {
    let mut state = State::default();
    state.network.fingerprint = "net-a".to_owned();
    state.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("beta".to_owned()),
            bad_strategies: Vec::new(),
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        state.clone(),
    );
    assert_eq!(orch.startup_best_candidate().as_deref(), Some("beta"));

    // Автостарт только в режиме Auto (Dpi/Off — нет).
    let mut config_dpi = config_auto();
    config_dpi.mode = Mode::Dpi;
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_dpi,
        state.clone(),
    );
    assert_eq!(orch.startup_best_candidate(), None);
    let mut config_off = config_auto();
    config_off.mode = Mode::Off;
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_off,
        state.clone(),
    );
    assert_eq!(orch.startup_best_candidate(), None);

    // Нет best в истории.
    let orch = setup_with(
        vec![profile("alpha")],
        false,
        config_auto(),
        State::default(),
    );
    assert_eq!(orch.startup_best_candidate(), None);

    // Профиль отсутствует в seed.
    let mut missing = state.clone();
    if let Some(entry) = missing.network.history.get_mut("youtube") {
        entry.best_strategy = Some("missing".to_owned());
    }
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        missing,
    );
    assert_eq!(orch.startup_best_candidate(), None);

    // Best помечен плохим для целевого сервиса.
    let mut bad = state.clone();
    if let Some(entry) = bad.network.history.get_mut("youtube") {
        entry.bad_strategies.push("beta".to_owned());
    }
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        bad,
    );
    assert_eq!(orch.startup_best_candidate(), None);

    // Best плох для другого целевого сервиса (discord включён по умолчанию).
    let mut bad_other = state.clone();
    bad_other.network.history.insert(
        "discord".to_owned(),
        ServiceHistory {
            best_strategy: None,
            bad_strategies: vec!["beta".to_owned()],
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let orch = setup_with(
        vec![profile("alpha"), profile("beta")],
        false,
        config_auto(),
        bad_other,
    );
    assert_eq!(orch.startup_best_candidate(), None);

    // Профиль не покрывает все целевые сервисы.
    let mut yt_only = profile("yt-only");
    yt_only.for_services = vec!["youtube".to_owned()];
    let mut state_yt = State::default();
    state_yt.network.history.insert(
        "youtube".to_owned(),
        ServiceHistory {
            best_strategy: Some("yt-only".to_owned()),
            bad_strategies: Vec::new(),
            best_score_v2: None,
            ..ServiceHistory::default()
        },
    );
    let orch = setup_with(
        vec![yt_only.clone()],
        false,
        config_auto(),
        state_yt.clone(),
    );
    assert_eq!(orch.startup_best_candidate(), None);
    // Если discord выключен, та же стратегия покрывает оставшуюся цель.
    let mut config_yt = config_auto();
    config_yt.services.insert(
        "discord".to_owned(),
        perehod_common::ServiceConfig {
            enabled: false,
            route: ServiceRoute::Auto,
        },
    );
    let orch = setup_with(vec![yt_only], false, config_yt, state_yt);
    assert_eq!(orch.startup_best_candidate().as_deref(), Some("yt-only"));
}

#[test]
fn apply_candidate_with_progress_checks_only_candidate_and_keeps_failed_direct() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], true);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 1, ProbeClass::Timeout);
    let cancel = AtomicBool::new(false);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let outcome = orch.apply_candidate_with_progress(
        &targets(&["youtube"]),
        "alpha",
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    match outcome {
        PickOutcome::Failed { services, .. } => {
            assert_eq!(services, vec!["youtube".to_owned()]);
        }
        other => panic!("ожидался Failed, получено {other:?}"),
    }
    assert_eq!(starts(&orch), vec!["alpha".to_owned()]);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert!(
        matches!(runtime(&orch, "youtube"), ServiceRuntime::Failed { .. }),
        "провал best при старте должен оставлять Failed+Direct без proxy-фолбэка: {:?}",
        runtime(&orch, "youtube")
    );
    assert_eq!(orch.last_health_repick_at(), None);
    let last = updates.last().expect("финальный прогресс");
    assert_eq!(last.state, PickProgressState::Failed);
    assert_eq!(last.candidate_total, 1);
    assert_eq!(
        orch.drain_netguard_actions(),
        vec![NetGuardAction::Snapshot, NetGuardAction::Restore]
    );

    // Успешный кандидат: запускается только он.
    let mut orch = setup(vec![profile("alpha"), profile("beta")], true);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let outcome = orch.apply_candidate_with_progress(
        &targets(&["youtube"]),
        "beta",
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    assert_eq!(starts(&orch), vec!["beta".to_owned(), "beta".to_owned()]);
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "beta".to_owned()
        }
    );
    assert_eq!(
        updates.last().map(|update| update.state),
        Some(PickProgressState::Done)
    );
}

#[test]
fn off_and_force_direct_stop_engine_and_direct_routes() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();

    orch.set_mode(Mode::Off);
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert!(matches!(orch.core_state(), CoreState::Off));
    assert_eq!(orch.mode(), Mode::Off);
    assert_eq!(orch.state().last_mode, Mode::Off);
    assert_eq!(orch.drain_netguard_actions(), vec![NetGuardAction::Restore]);
    assert!(orch
        .drain_events()
        .iter()
        .any(|event| matches!(event, CoreEvent::State(state) if state.core_state == CoreState::Off && state.mode == Mode::Off)));

    // Возврат в Auto → Active, автоподбор запускается отдельно.
    orch.set_mode(Mode::Auto);
    assert!(matches!(orch.core_state(), CoreState::Active));
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { .. }));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();

    orch.force_direct();
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert!(matches!(orch.core_state(), CoreState::Off));
    assert_eq!(orch.mode(), Mode::Auto);
    assert_eq!(orch.drain_netguard_actions(), vec![NetGuardAction::Restore]);
    assert!(orch.drain_events().iter().any(
        |event| matches!(event, CoreEvent::State(state) if state.core_state == CoreState::Off)
    ));

    // stop_all — синоним force_direct.
    orch.set_mode(Mode::Auto);
    let _ = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    orch.stop_all();
    assert_eq!(running(&orch), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
}

#[test]
fn protected_service_never_enters_dpi() {
    let mut orch = setup(vec![profile("alpha")], false);
    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube", "opencode"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    assert_eq!(runtime(&orch, "opencode"), ServiceRuntime::Direct);

    // Список целей только из protected → подбор пропущен, движок не запускается.
    let mut only_protected = setup(vec![profile("alpha")], false);
    let outcome = only_protected.pick_and_enable_strategy(&targets(&["opencode"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Skipped { .. }));
    assert!(starts(&only_protected).is_empty());
    assert_eq!(runtime(&only_protected, "opencode"), ServiceRuntime::Direct);
}

#[test]
fn set_service_controls_enable_and_stops_engine_without_dpi_services() {
    let mut orch = setup(vec![profile("alpha")], false);
    let err = orch.set_service("unknown", Some(true), None);
    assert!(err.is_err());

    // Включение youtube с активной стратегией невозможно без неё → Direct, затем pick.
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_netguard_actions();

    let view = orch
        .set_service("discord", Some(true), Some(ServiceRoute::Auto))
        .expect("discord существует");
    assert_eq!(
        view.runtime,
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );

    // Отключение youtube оставляет DPI-маршрут у discord — движок продолжает работать.
    let view = orch
        .set_service("youtube", Some(false), None)
        .expect("youtube существует");
    assert_eq!(view.runtime, ServiceRuntime::Disabled);
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(orch.active_strategy(), Some("alpha"));

    // Отключение последнего DPI-сервиса останавливает движок и снимает снапшот NetGuard.
    let view = orch
        .set_service("discord", Some(false), None)
        .expect("discord существует");
    assert_eq!(view.runtime, ServiceRuntime::Disabled);
    assert_eq!(running(&orch), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(orch.drain_netguard_actions(), vec![NetGuardAction::Restore]);

    // Включение обратно даёт Direct (стратегия уже не активна).
    let view = orch
        .set_service("youtube", Some(true), None)
        .expect("youtube существует");
    assert_eq!(view.runtime, ServiceRuntime::Direct);
}

#[test]
fn events_convert_to_ipc_envelopes() {
    let state_event = CoreEvent::State(perehod_common::StateEvent {
        core_state: CoreState::Paused {
            until: "2026-12-27T10:30:00Z".to_owned(),
            reason: "user".to_owned(),
        },
        mode: Mode::Auto,
    });
    assert_eq!(state_event.method(), "state");
    assert_eq!(state_event.topic(), SubscribeTopic::State);
    let envelope = state_event.to_envelope("evt-1").expect("сериализация");
    assert_eq!(envelope.kind, perehod_common::EnvelopeKind::Evt);
    assert_eq!(envelope.method, "state");
    assert_eq!(envelope.params["core_state"]["state"], "paused");

    let service_event = CoreEvent::ServiceStatus(perehod_common::ServiceStatusEvent {
        id: "youtube".to_owned(),
        runtime: ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned(),
        },
    });
    assert_eq!(service_event.method(), "service_status");
    assert_eq!(service_event.topic(), SubscribeTopic::ServiceStatus);
    let envelope = service_event.to_envelope("evt-2").expect("сериализация");
    assert_eq!(envelope.params["runtime"], "dpi");
    assert_eq!(envelope.params["strategy_id"], "alpha");

    let probe_event = CoreEvent::ProbeResult(perehod_common::ProbeResultEvent {
        service_id: "youtube".to_owned(),
        probe: "web".to_owned(),
        result: ok(50, None),
    });
    assert_eq!(probe_event.method(), "probe_result");
    assert_eq!(probe_event.topic(), SubscribeTopic::ProbeResult);
    assert!(probe_event.to_envelope("evt-3").is_ok());

    let log_event = CoreEvent::Log(perehod_common::LogEvent {
        level: perehod_common::LogLevel::Info,
        target: "core.orchestrator".to_owned(),
        message: "тест".to_owned(),
    });
    assert_eq!(log_event.method(), "log");
    assert_eq!(log_event.topic(), SubscribeTopic::Log);
    assert!(log_event.to_envelope("evt-4").is_ok());

    let toast_event = CoreEvent::Toast(perehod_common::ToastEvent {
        level: ToastLevel::Warn,
        text: "тест".to_owned(),
    });
    assert_eq!(toast_event.method(), "toast");
    assert_eq!(toast_event.topic(), SubscribeTopic::Toast);
    assert!(toast_event.to_envelope("evt-5").is_ok());
}

// --- Health 2.0: канарейка, standby, инциденты, backoff --------------------------------

#[test]
fn canary_probe_derivation_is_light_and_uses_tcp_hosts() {
    let services = seed_services();
    let youtube = services
        .iter()
        .find(|service| service.id == "youtube")
        .expect("youtube");
    let probe = canary_probe_for_service(youtube).expect("канареечная проба youtube");
    assert_eq!(probe.kind, ProbeKind::TcpConnect);
    assert_eq!(probe.name, "canary");
    assert_eq!(probe.host.as_deref(), Some("www.youtube.com"));
    assert_eq!(probe.port, Some(443));
    assert!(probe.timeout_ms.unwrap_or(0) <= 3000);
    assert_ne!(probe.kind, ProbeKind::YoutubeVideo);

    let discord = services
        .iter()
        .find(|service| service.id == "discord")
        .expect("discord");
    let probe = canary_probe_for_service(discord).expect("канареечная проба discord");
    assert_eq!(probe.kind, ProbeKind::TcpConnect);
    assert_eq!(probe.host.as_deref(), Some("discord.com"));
    assert_eq!(probe.port, Some(443));

    let opencode = services
        .iter()
        .find(|service| service.id == "opencode")
        .expect("opencode");
    let probe = canary_probe_for_service(opencode).expect("канареечная проба opencode");
    assert_eq!(probe.host.as_deref(), Some("opencode.ai"));
    assert_eq!(probe.port, Some(443));

    assert_eq!(
        host_port_from_url("https://www.youtube.com/watch?v=1"),
        Some(("www.youtube.com".to_owned(), 443))
    );
    assert_eq!(
        host_port_from_url("http://example.com:8080/x"),
        Some(("example.com".to_owned(), 8080))
    );
    assert_eq!(
        host_port_from_url("https://user@host.example/path"),
        Some(("host.example".to_owned(), 443))
    );
    assert_eq!(host_port_from_url("not-a-url"), None);

    // Интервал канарейки: 15 с штатно, 30/60 с при стабильности, 5 с при деградации.
    assert_eq!(canary_interval_secs(0, false), CANARY_INTERVAL_SECS);
    assert_eq!(canary_interval_secs(3, false), 15);
    assert_eq!(canary_interval_secs(4, false), 30);
    assert_eq!(canary_interval_secs(7, false), 30);
    assert_eq!(canary_interval_secs(8, false), 60);
    assert_eq!(canary_interval_secs(100, false), 60);
    assert_eq!(canary_interval_secs(100, true), 5);
}

#[test]
fn canary_adapts_interval_rotates_controls_and_never_uses_video() {
    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let video_before = orch.probe_executor().count_probe_calls("youtube", "video");
    let canary_before = orch.probe_executor().count_probe_calls("youtube", "canary");

    // До 15 с канарейка не запускается.
    assert!(matches!(
        orch.canary_tick(after(14)),
        CanaryTickResult::Skipped(_)
    ));
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "canary"),
        canary_before
    );

    let mut intervals = Vec::new();
    let mut now_secs = 15u64;
    for _ in 0..10 {
        match orch.canary_tick(after(now_secs)) {
            CanaryTickResult::Healthy { interval_secs, .. } => intervals.push(interval_secs),
            other => panic!("ожидалась зелёная канарейка, получено {other:?}"),
        }
        now_secs += match intervals.last().copied().unwrap_or(15) {
            value if value >= 60 => 60,
            value if value >= 30 => 30,
            _ => 15,
        };
    }
    assert!(intervals.contains(&15));
    assert!(intervals.contains(&30));
    assert!(intervals.contains(&60));
    assert_eq!(
        orch.probe_executor().count_probe_calls("youtube", "video"),
        video_before,
        "канарейка не должна использовать тяжёлую youtube_video"
    );
    assert!(orch.probe_executor().count_probe_calls("youtube", "canary") > canary_before);
    // Ротация контрольных protected-сервисов: за 10 циклов проверено >1 сервиса.
    let controls: BTreeSet<String> = orch
        .probe_executor()
        .calls
        .iter()
        .filter(|(strategy, service, probe)| {
            strategy == "alpha"
                && probe == "web"
                && matches!(
                    service.as_str(),
                    "opencode" | "github" | "yandex" | "gosuslugi" | "steam"
                )
        })
        .map(|(_, service, _)| service.clone())
        .collect();
    assert!(
        controls.len() > 1,
        "контроль канарейки должен ротироваться по кругу: {controls:?}"
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    let health = orch.health_summary();
    assert_eq!(health.canary_interval_ms, Some(60_000));
    assert!(health.last_canary_at.is_some());
    assert!(health.healthy);
    // Все зелёные циклы: инцидентов нет.
    assert!(orch.drain_incidents().is_empty());
}

#[test]
fn canary_first_failure_retries_after_delay_without_penalty() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let starts_before = starts(&orch);
    let _ = orch.drain_events();
    orch.probe_executor_mut()
        .enqueue("alpha", "youtube", "canary", [timeout()]);

    let first = orch.canary_tick(after(15));
    assert_eq!(
        first,
        CanaryTickResult::RetryScheduled {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    // До ретрая тик пропускается.
    assert_eq!(
        orch.canary_tick(after(15 + CANARY_RETRY_DELAY_SECS - 1)),
        CanaryTickResult::Skipped("ожидание ретрая канарейки")
    );
    assert_eq!(
        starts(&orch),
        starts_before,
        "ожидание ретрая канарейки не запускает других кандидатов"
    );

    // Через 2 с ретрай проходит — штрафа нет, цикл восстановлен.
    assert_eq!(
        orch.canary_tick(after(15 + CANARY_RETRY_DELAY_SECS)),
        CanaryTickResult::Healthy {
            recovered_after_retry: true,
            interval_secs: 15
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert!(orch.health_summary().healthy);
    assert_eq!(orch.health_summary().recovery_time_ms, Some(2000));
    let incidents = orch.drain_incidents();
    assert!(incidents
        .iter()
        .any(|incident| incident.action == IncidentAction::Recovery
            && incident.outcome == IncidentOutcome::Restored));
}

#[test]
fn canary_transient_control_failure_is_ignored_when_direct_works() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    // Два провала контроля подряд в канарейке (первый цикл + ретрай).
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);

    assert_eq!(
        orch.canary_tick(after(15)),
        CanaryTickResult::RetryScheduled {
            class: ProbeClass::Timeout
        }
    );
    // Ретрай: контроль снова провалился, но после остановки движка Direct-контроль
    // (opencode/github) проходит → временный сбой, стратегия не штрафуется.
    assert_eq!(
        orch.canary_tick(after(15 + CANARY_RETRY_DELAY_SECS)),
        CanaryTickResult::Healthy {
            recovered_after_retry: true,
            interval_secs: 15
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    assert!(orch.health_summary().healthy);
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::CanaryFailure
            && incident.outcome == IncidentOutcome::Ignored
    }));
}

#[test]
fn canary_confirmed_failure_without_direct_is_no_internet_then_recovers() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let starts_before = starts(&orch);
    let _ = orch.drain_events();
    let _ = orch.drain_incidents();

    // Цель и контроль падают в двух попытках (цикл + ретрай), затем Direct-контроль
    // (opencode и github без движка) тоже недоступен → нет интернета.
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "canary", 2, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "opencode", "web", 2, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue_fail("none", "opencode", "web", 1, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue_fail("none", "github", "web", 1, ProbeClass::Timeout);

    assert!(matches!(
        orch.canary_tick(after(15)),
        CanaryTickResult::RetryScheduled { .. }
    ));
    let result = orch.canary_tick(after(15 + CANARY_RETRY_DELAY_SECS));
    assert_eq!(
        result,
        CanaryTickResult::NoInternet {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert!(orch.is_no_internet());
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    let health = orch.health_summary();
    assert!(!health.healthy);
    assert!(health.no_internet);
    assert_eq!(health.canary_interval_ms, Some(5_000));
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::CanaryFailure
            && incident.outcome == IncidentOutcome::NoInternet
    }));
    let events = orch.drain_events();
    assert!(has_toast(&events, ToastLevel::Warn));

    // Сеть вернулась (Direct-контроль проходит) → приостановленная стратегия
    // восстанавливается без полного подбора, bad не растёт.
    let recovered_at = 15 + CANARY_RETRY_DELAY_SECS + 5;
    let recovered = orch.canary_tick(after(recovered_at));
    assert_eq!(
        recovered,
        CanaryTickResult::Healthy {
            recovered_after_retry: true,
            interval_secs: 15
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    assert!(!orch.is_no_internet());
    assert!(!orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));
    let health = orch.health_summary();
    assert!(health.healthy);
    assert!(!health.no_internet);
    let recovery_ms = health.recovery_time_ms.expect("recovery_time_ms");
    assert!(
        recovery_ms <= 10_000,
        "восстановление {recovery_ms} мс > 10 с"
    );
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::Recovery && incident.outcome == IncidentOutcome::Restored
    }));
    // Полного переподбора (других кандидатов) не было: все новые запуски — только
    // восстановление активной alpha.
    let starts_now = starts(&orch);
    assert!(starts_now.starts_with(&starts_before));
    assert!(starts_now[starts_before.len()..]
        .iter()
        .all(|id| id == "alpha"));
}

#[test]
fn warm_standby_validates_in_background_without_changing_active() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    assert_eq!(
        orch.try_validate_standby(after(STANDBY_STABILITY_SECS - 1)),
        StandbyOutcome::Skipped("сеть стабильна менее 60 с")
    );
    assert_eq!(orch.standby_id(), None);
    assert!(!orch.standby_due(after(59)));
    assert!(orch.standby_due(after(STANDBY_STABILITY_SECS)));

    let outcome = orch.try_validate_standby(after(STANDBY_STABILITY_SECS));
    match outcome {
        StandbyOutcome::Validated { strategy_id, score } => {
            assert_eq!(strategy_id, "beta");
            assert!(score.is_finite() && (0.0..=1.0).contains(&score));
        }
        other => panic!("ожидался проверенный standby, получено {other:?}"),
    }
    // Активная стратегия и история не изменились.
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "alpha".to_owned()
        }
    );
    let history = orch.history_for("youtube").expect("история");
    assert_eq!(history.best_strategy.as_deref(), Some("alpha"));
    assert!(history.bad_strategies.is_empty());
    let standby = orch.standby_info().expect("standby в health");
    assert_eq!(standby.id, "beta");
    assert_eq!(standby.validated_at, "2026-12-27T10:01:00Z");
    // Повторно не проверяем, пока standby валиден.
    assert!(!orch.standby_due(after(120)));
    assert_eq!(
        orch.try_validate_standby(after(120)),
        StandbyOutcome::Skipped("standby уже проверен")
    );
    // Проверка standby запускала кандидата beta и вернула alpha.
    let starts_list = starts(&orch);
    let beta_pos = starts_list
        .iter()
        .position(|id| id == "beta")
        .expect("beta");
    assert_eq!(starts_list.last().map(String::as_str), Some("alpha"));
    assert!(beta_pos < starts_list.len() - 1);
    // Инцидентов на успешную фоновую проверку нет.
    assert!(orch.drain_incidents().is_empty());
}

#[test]
fn warm_standby_failed_candidate_keeps_active_engine_running_and_backs_off() {
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    activate_alpha(&mut orch, &["youtube"]);
    // Кандидат beta не проходит проверку standby.
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 1, ProbeClass::Timeout);
    let failed_at = after(STANDBY_STABILITY_SECS);
    match orch.try_validate_standby(failed_at) {
        StandbyOutcome::Failed { strategy_id, .. } => assert_eq!(strategy_id, "beta"),
        other => panic!("ожидался провал standby, получено {other:?}"),
    }
    // Главное: активная стратегия alpha остаётся запущенной (движок не потушен),
    // канарейка зелёная, ложных инцидентов «движок пропал» нет.
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    let tick = orch.canary_tick(failed_at + Duration::from_millis(500));
    assert!(
        matches!(tick, CanaryTickResult::Healthy { .. }),
        "канарейка после провала standby: {tick:?}"
    );
    assert!(orch.drain_incidents().is_empty());
    assert_eq!(orch.standby_id(), None);

    // Backoff: 300 → 600 с; следующий кандидат — gamma (beta уже пробовали).
    assert!(!orch.standby_due(failed_at + Duration::from_secs(599)));
    assert!(orch.standby_due(failed_at + Duration::from_secs(600)));
    orch.probe_executor_mut()
        .enqueue_fail("gamma", "youtube", "web", 1, ProbeClass::Timeout);
    let second_at = failed_at + Duration::from_secs(600);
    match orch.try_validate_standby(second_at) {
        StandbyOutcome::Failed { strategy_id, .. } => assert_eq!(strategy_id, "gamma"),
        other => panic!("ожидался провал второго standby, получено {other:?}"),
    }
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    let tick2 = orch.canary_tick(second_at + Duration::from_millis(500));
    assert!(
        matches!(tick2, CanaryTickResult::Healthy { .. }),
        "канарейка после второго провала standby: {tick2:?}"
    );
    assert!(orch.drain_incidents().is_empty());
    // Все кандидаты испробованы — больше не дёргаем движок до смены сети/стратегии.
    assert!(!orch.standby_due(second_at + Duration::from_secs(10_000)));
}

#[test]
fn warm_standby_switches_within_ten_seconds_on_degradation() {
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    activate_alpha(&mut orch, &["youtube"]);
    assert!(matches!(
        orch.try_validate_standby(after(STANDBY_STABILITY_SECS)),
        StandbyOutcome::Validated { .. }
    ));
    let _ = orch.drain_incidents();
    let _ = orch.drain_events();

    // Деградация active: два провала канарейки (цикл + ретрай через 2 с).
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "canary", 2, ProbeClass::Timeout);
    let fail_at = 75u64;
    assert!(matches!(
        orch.canary_tick(after(fail_at)),
        CanaryTickResult::RetryScheduled { .. }
    ));
    let switched_at = fail_at + CANARY_RETRY_DELAY_SECS;
    let result = orch.canary_tick(after(switched_at));
    assert_eq!(
        result,
        CanaryTickResult::Degraded {
            class: ProbeClass::Timeout
        }
    );
    // Warm standby включён транзакцией: alpha помечена плохой, beta — active/best.
    assert_eq!(orch.active_strategy(), Some("beta"));
    assert_eq!(running(&orch).as_deref(), Some("beta"));
    assert_eq!(
        runtime(&orch, "youtube"),
        ServiceRuntime::Dpi {
            strategy_id: "beta".to_owned()
        }
    );
    let history = orch.history_for("youtube").expect("история");
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert_eq!(orch.standby_id(), None);
    let health = orch.health_summary();
    assert!(health.healthy);
    let recovery_ms = health.recovery_time_ms.expect("recovery_time_ms");
    assert_eq!(recovery_ms, 2000);
    assert!(recovery_ms <= 10_000);
    let elapsed = switched_at - fail_at;
    assert!(elapsed <= 10, "переключение заняло {elapsed} с");
    // Полный перебор gamma не запускался.
    assert!(!starts(&orch).contains(&"gamma".to_owned()));
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::CanaryFailure
            && incident.outcome == IncidentOutcome::SwitchedStandby
            && incident.candidate.as_deref() == Some("beta")
    }));
    let events = orch.drain_events();
    assert!(has_toast(&events, ToastLevel::Info));
}

#[test]
fn warm_standby_failure_clears_standby_and_runs_full_pick() {
    let mut orch = setup(
        vec![profile("alpha"), profile("beta"), profile("gamma")],
        false,
    );
    activate_alpha(&mut orch, &["youtube"]);
    assert!(matches!(
        orch.try_validate_standby(after(STANDBY_STABILITY_SECS)),
        StandbyOutcome::Validated { ref strategy_id, .. } if strategy_id == "beta"
    ));
    let _ = orch.drain_incidents();

    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "canary", 2, ProbeClass::Timeout);
    // Проверка standby при переключении проваливается (canary-проба beta), а
    // полный подбор отбраковывает beta по основной пробе web и выбирает gamma.
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "canary", 1, ProbeClass::Timeout);
    orch.probe_executor_mut()
        .enqueue_fail("beta", "youtube", "web", 1, ProbeClass::Timeout);

    assert!(matches!(
        orch.canary_tick(after(75)),
        CanaryTickResult::RetryScheduled { .. }
    ));
    let result = orch.canary_tick(after(75 + CANARY_RETRY_DELAY_SECS));
    assert_eq!(
        result,
        CanaryTickResult::Degraded {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.active_strategy(), Some("gamma"));
    assert_eq!(running(&orch).as_deref(), Some("gamma"));
    assert_eq!(orch.standby_id(), None);
    let history = orch.history_for("youtube").expect("история");
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert_eq!(history.best_strategy.as_deref(), Some("gamma"));
    assert!(starts(&orch).contains(&"beta".to_owned()));
    assert!(starts(&orch).contains(&"gamma".to_owned()));
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::StandbySwitch
            && incident.outcome == IncidentOutcome::Failed
    }));
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::CanaryFailure
            && incident.outcome == IncidentOutcome::Picked
            && incident.candidate.as_deref() == Some("gamma")
    }));
    assert_eq!(orch.last_health_repick_at(), Some(after(77)));
}

#[test]
fn standby_cleared_on_sleep_and_network_change() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    assert!(matches!(
        orch.canary_tick(after(15)),
        CanaryTickResult::Healthy { .. }
    ));
    assert!(matches!(
        orch.try_validate_standby(after(STANDBY_STABILITY_SECS)),
        StandbyOutcome::Validated { .. }
    ));
    assert_eq!(orch.standby_id(), Some("beta"));

    // Сон > 90 с: standby сбрасывается, штрафов нет, канарейка снова зелёная.
    let wake = 15 + 600;
    assert!(matches!(
        orch.canary_tick(after(wake)),
        CanaryTickResult::Healthy { .. }
    ));
    assert_eq!(orch.standby_id(), None);
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.is_empty())
        .unwrap_or(true));
    // После пробуждения standby перепроверяется.
    assert_eq!(
        orch.try_validate_standby(after(wake + 1)),
        StandbyOutcome::Validated {
            strategy_id: "beta".to_owned(),
            score: orch.standby_info().map(|info| info.score).unwrap_or(0.0)
        }
    );
    assert_eq!(orch.standby_id(), Some("beta"));

    // Смена сети: активный обход и standby сброшены, история — новая.
    let _ = orch.drain_netguard_actions();
    let _ = orch.drain_events();
    orch.on_network_change_with_history("np-new00001", BTreeMap::new());
    assert_eq!(orch.standby_id(), None);
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert!(orch.state().network.history.is_empty());
    assert_eq!(orch.last_health_repick_at(), None);
    assert_eq!(orch.health_summary().recovery_time_ms, None);
    assert!(!orch.standby_due(after(wake + 100)));
    // Старый standby после смены сети не используется.
    assert!(matches!(
        orch.try_validate_standby(after(wake + 100)),
        StandbyOutcome::Skipped(_)
    ));
    let _ = STANDBY_MAX_AGE_SECS;
}

#[test]
fn canary_engine_loss_recovers_immediately_and_restart_is_limited_per_minute() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_incidents();

    // Движок умер: канарейка замечает это на ближайшем тике (1 с), не дожидаясь 15 с.
    orch.dpi_engine_mut().stop().expect("mock stop");
    assert_eq!(
        orch.canary_tick(after(1)),
        CanaryTickResult::Degraded {
            class: ProbeClass::Engine
        }
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    assert_eq!(running(&orch).as_deref(), Some("alpha"));
    let health_after_restart = orch.health_summary();
    let recovery_ms = health_after_restart
        .recovery_time_ms
        .expect("recovery_time_ms");
    assert!(recovery_ms <= 10_000);
    // Здоровье подтверждается ближайшим тиком канарейки (≤ 0.5 с в daemon),
    // а не ожиданием 15-секундного интервала.
    assert!(matches!(
        orch.canary_tick(after(2)),
        CanaryTickResult::Healthy { .. }
    ));
    let health_after_canary = orch.health_summary();
    assert!(health_after_canary.healthy);
    assert_eq!(health_after_canary.last_failure, None);
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::EngineLost
            && incident.outcome == IncidentOutcome::Restored
    }));

    // Повторная потеря в пределах 60 с: лимит 1 автоперезапуска исчерпан → Direct,
    // без бесконечного цикла рестартов.
    orch.dpi_engine_mut().stop().expect("mock stop 2");
    let starts_before = starts(&orch).len();
    let result = orch.canary_tick(after(1 + AUTO_RESTART_MIN_INTERVAL_SECS - 10));
    assert_eq!(
        result,
        CanaryTickResult::Degraded {
            class: ProbeClass::Engine
        }
    );
    assert_eq!(orch.active_strategy(), None);
    assert_eq!(running(&orch), None);
    assert_eq!(runtime(&orch, "youtube"), ServiceRuntime::Direct);
    assert_eq!(
        starts(&orch).len(),
        starts_before,
        "в пределах 60 с автоперезапуск не выполняется"
    );
    let incidents = orch.drain_incidents();
    assert!(incidents.iter().any(|incident| {
        incident.action == IncidentAction::EngineLost && incident.outcome == IncidentOutcome::Direct
    }));
}

#[test]
fn health_repick_backoff_grows_and_resets() {
    assert_eq!(repick_backoff_secs(0), HEALTH_REPICK_COOLDOWN_SECS);
    assert_eq!(repick_backoff_secs(1), 300);
    assert_eq!(repick_backoff_secs(2), 600);
    assert_eq!(repick_backoff_secs(3), 1200);
    assert_eq!(repick_backoff_secs(10), 1200);

    let mut orch = setup(vec![profile("alpha")], false);
    activate_alpha(&mut orch, &["youtube"]);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 300, ProbeClass::Timeout);
    for tick in [45_u64, 90] {
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    // 1-я неудачная автоматическая попытка в 90 → следующий интервал 300 с.
    assert_eq!(orch.last_health_repick_at(), Some(after(90)));
    assert_eq!(
        orch.health_tick(after(390)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.last_health_repick_at(), Some(after(390)));
    // 2-я неудача → backoff 600 с: в 690 (прошло 300) ещё рано.
    assert_eq!(
        orch.health_tick(after(690)),
        HealthTickResult::Skipped("cooldown переподбора")
    );
    // В 990 (прошло 600) — 3-я попытка, снова неудачна → backoff 1200 с.
    assert_eq!(
        orch.health_tick(after(990)),
        HealthTickResult::Unhealthy {
            class: ProbeClass::Timeout
        }
    );
    assert_eq!(orch.last_health_repick_at(), Some(after(990)));
    assert_eq!(
        orch.health_tick(after(990 + 600)),
        HealthTickResult::Skipped("cooldown переподбора")
    );
    // Ручной подбор сбрасывает backoff и выбирает стратегию.
    orch.probe_executor_mut().queues.clear();
    let manual = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, after(1700));
    assert!(matches!(manual, PickOutcome::Dpi { .. }));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    // После успеха/ручного pick новая деградация снова стартует с cooldown 300 с.
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 10, ProbeClass::Timeout);
    for tick in [1745_u64, 1790] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
        assert!(matches!(
            orch.health_tick(after(tick)),
            HealthTickResult::Unhealthy { .. }
        ));
    }
    assert_eq!(orch.last_health_repick_at(), Some(after(1790)));
    assert_eq!(
        orch.health_tick(after(1790 + 299)),
        HealthTickResult::Skipped("cooldown переподбора")
    );
}

#[test]
fn canary_24h_simulation_has_zero_false_bad() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    activate_alpha(&mut orch, &["youtube"]);
    let _ = orch.drain_incidents();
    let mut current = t0();
    let mut network_index = 0u32;
    let steps = 24 * 60 * 60 / 15; // 5760 шагов по 15 с
    for step in 1..=steps {
        current += Duration::from_secs(15);
        if step % 401 == 0 {
            // Сон/пробуждение (скачок > 90 с).
            current += Duration::from_secs(600);
        }
        if step % 37 == 0 {
            // Временный единичный сбой канарейки: ретрай через 2 с должен пройти.
            orch.probe_executor_mut()
                .enqueue("alpha", "youtube", "canary", [timeout()]);
        }
        let _ = orch.canary_tick(current);
        let _ = orch.health_tick(current);
        if step % 211 == 0 {
            // Пауза на минуту: health/канарейка пропускаются, после истечения — перевалидация.
            orch.pause(1, current);
            let paused_tick = current + Duration::from_secs(10);
            assert!(matches!(
                orch.canary_tick(paused_tick),
                CanaryTickResult::Skipped("пауза")
            ));
            assert!(matches!(
                orch.health_tick(paused_tick),
                HealthTickResult::Skipped("пауза")
            ));
            current += Duration::from_secs(61);
            let _ = orch.health_tick(current);
            let _ = orch.canary_tick(current);
        }
        if step % 301 == 0 {
            // Смена сети: активный обход сбрасывается, новый профиль истории пуст.
            assert!(
                orch.history_for("youtube")
                    .map(|history| history.bad_strategies.is_empty())
                    .unwrap_or(true),
                "ложный bad на шаге {step}: {:?}",
                orch.history_for("youtube")
            );
            network_index += 1;
            orch.on_network_change_with_history(
                &format!("np-sim{network_index:04}"),
                BTreeMap::new(),
            );
            let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, current);
            assert!(
                matches!(outcome, PickOutcome::Dpi { .. }),
                "ожидался подбор после смены сети, получено {outcome:?}"
            );
        }
        // Ни на одном шаге стратегия не должна быть помечена плохой без прямого сбоя DPI.
        if let Some(history) = orch.history_for("youtube") {
            assert!(
                !history.bad_strategies.contains(&"alpha".to_owned()),
                "ложный bad на шаге {step}"
            );
        }
    }
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.is_empty())
        .unwrap_or(true));
    assert_eq!(orch.active_strategy(), Some("alpha"));
    // Инциденты не спамят: только осмысленные восстановления после временных сбоев.
    let incidents = orch.drain_incidents();
    assert!(
        incidents.len() < 200,
        "слишком много инцидентов: {}",
        incidents.len()
    );
    assert!(incidents.iter().all(|incident| {
        incident.outcome != IncidentOutcome::Failed
            && !incident.message.as_deref().unwrap_or("").contains("bad")
    }));
}

// --- Конструктор стратегий: микро-подбор и история v3 (M6.2, T6.2.3) --------------------

fn expected_composed(
    target_ids: &[String],
    fragments: &[perehod_common::FragmentDef],
) -> Vec<perehod_core::strategy::ComposedCandidate> {
    let ctx = ComposeContext::new(support::seeds_ctx());
    compose_candidates(target_ids, fragments, &ctx, None)
}

#[test]
fn pick_uses_composition_competes_with_seed_and_stores_recipe() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let fragment_count = fragments.len();
    let expected = expected_composed(&target_ids, &fragments);
    assert!((1..=3).contains(&expected.len()));
    let expected_id = expected[0].profile.id.clone();

    let mut orch = setup(vec![profile("alpha")], false);
    orch.set_fragments(fragments, support::seeds_ctx());
    assert_eq!(orch.strategy_fragments().len(), fragment_count);
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    let score_v2 = match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(
                strategy_id, expected_id,
                "композиция должна конкурировать с seed"
            );
            assert!(strategy_id.starts_with("composed-"));
            score_v2.expect("score_v2 композиции")
        }
        other => panic!("ожидался Dpi-композиция, получено {other:?}"),
    };
    assert_eq!(orch.active_strategy(), Some(expected_id.as_str()));
    assert_eq!(running(&orch).as_deref(), Some(expected_id.as_str()));
    // Собранный профиль доступен движку/диагностике и покрывает цели.
    let active_profile = orch
        .strategy_profile(&expected_id)
        .expect("профиль композиции");
    assert!(perehod_core::policy::strategy_covers_all(
        active_profile,
        &target_ids
    ));
    // Seed-профиль не запускался: оба прошедших кандидата — композиции.
    assert!(!starts(&orch).iter().any(|id| id == "alpha"));

    for target in ["youtube", "discord"] {
        let history = orch.history_for(target).expect("история сервиса");
        assert_eq!(history.best_strategy.as_deref(), Some(expected_id.as_str()));
        assert_eq!(
            history.best_recipe_id.as_deref(),
            Some(expected_id.as_str())
        );
        assert_eq!(history.best_score_v2, Some(score_v2));
        let recipe = history.best_recipe.as_ref().expect("рецепт в истории");
        assert_eq!(recipe.id.as_deref(), Some(expected_id.as_str()));
        assert!(!history.best_fragments.is_empty());
        let recipe_refs = recipe.per_service.get(target).expect("сервис в рецепте");
        assert!(history
            .best_fragments
            .iter()
            .all(|fragment| recipe_refs.iter().any(|item| &item.fragment_id == fragment)));
    }

    // state.json v3 хранит рецепт и состав, читается обратно без потерь.
    let state_json = serde_json::to_value(orch.state()).expect("state json");
    assert_eq!(state_json["network"]["history_version"], 3);
    assert_eq!(
        state_json["network"]["history"]["youtube"]["best_recipe"]["id"].as_str(),
        Some(expected_id.as_str())
    );
    assert!(
        state_json["network"]["history"]["youtube"]["best_fragments"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );
    let restored: State = serde_json::from_value(state_json).expect("state roundtrip");
    assert_eq!(
        restored.network.history["youtube"]
            .best_recipe_id
            .as_deref(),
        Some(expected_id.as_str())
    );
    assert_eq!(
        restored.network.history["youtube"].best_fragments,
        orch.history_for("youtube")
            .map(|history| history.best_fragments.clone())
            .unwrap_or_default()
    );
}

#[test]
fn pick_falls_back_to_seed_when_compositions_fail_or_are_invalid() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let expected = expected_composed(&target_ids, &fragments);
    assert!(expected.len() >= 2);

    // 1) Все композиции проваливают пробу web → побеждает seed alpha.
    let mut orch = setup(vec![profile("alpha")], false);
    orch.set_fragments(fragments.clone(), support::seeds_ctx());
    for candidate in &expected {
        orch.probe_executor_mut().enqueue_fail(
            &candidate.profile.id,
            "youtube",
            "web",
            2,
            ProbeClass::Timeout,
        );
    }
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"),
        "ожидался fallback на seed alpha, получено {outcome:?}"
    );
    assert_eq!(orch.active_strategy(), Some("alpha"));
    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("alpha"));
    assert!(history.best_recipe.is_none());
    assert!(history.best_recipe_id.is_none());
    assert!(history.best_fragments.is_empty());
    let events = orch.drain_events();
    assert!(events.iter().any(|event| matches!(
        event,
        CoreEvent::Log(log) if log.message.contains("композиция: собран кандидат")
    )));

    // 2) Невалидный фрагмент (неизвестный blob) → композиции нет, seed alpha.
    let mut bad_fragment = fragments
        .iter()
        .find(|fragment| fragment.id == "youtube-tls-zero-multidisorder")
        .cloned()
        .expect("seed-фрагмент youtube");
    bad_fragment.filters[0].desync[0]
        .opts
        .insert("blob", serde_json::Value::String("not_a_blob".to_owned()));
    let mut orch = setup(vec![profile("alpha")], false);
    orch.set_fragments(vec![bad_fragment], support::seeds_ctx());
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "alpha"),
        "невалидная композиция должна откатываться на seed, получено {outcome:?}"
    );
    assert!(!starts(&orch).iter().any(|id| id.starts_with("composed-")));
}

#[test]
fn pick_with_fragments_respects_20s_budget() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let expected = expected_composed(&target_ids, &fragments);
    let expected_id = expected[0].profile.id.clone();
    let second_id = expected[1].profile.id.clone();

    // 20 проб первого кандидата (5 целей × 2 прогона + 5 контролей × 2) × 800 мс
    // = 16 с; остаток 4 с < 7 с → второй кандидат не проверяется, бюджет 20 с не нарушен.
    let (mut orch, clock) = setup_with_clock(vec![profile("alpha")], false, 800);
    orch.set_fragments(fragments, support::seeds_ctx());
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == &expected_id),
        "ожидался первый прошедший кандидат-композиция, получено {outcome:?}"
    );
    let elapsed = clock.load(Ordering::SeqCst);
    assert!(elapsed <= PICK_BUDGET_MS, "бюджет превышен: {elapsed} мс");
    assert_eq!(elapsed, 16_000);
    assert_eq!(
        orch.probe_executor()
            .count_calls(&second_id, "youtube", "web"),
        0,
        "второй кандидат не должен проверяться при остатке бюджета 4 с"
    );
    assert!(!starts(&orch).iter().any(|id| id == "alpha"));
    let history = orch.history_for("youtube").expect("история");
    assert_eq!(history.best_strategy.as_deref(), Some(expected_id.as_str()));
    assert!(history.best_recipe.is_some());
}

#[test]
fn startup_recomposes_recipe_from_history_and_falls_back_to_seed() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let expected = expected_composed(&target_ids, &fragments);
    let expected_id = expected[0].profile.id.clone();

    let mut orch = setup(vec![profile("alpha")], false);
    orch.set_fragments(fragments.clone(), support::seeds_ctx());
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == &expected_id),
        "ожидался Dpi-композиция, получено {outcome:?}"
    );
    let saved_state = orch.state().clone();

    // Новый оркестратор (перезапуск службы): профиль ещё не собран, но рецепт
    // из истории позволяет выбрать и применить его без полного перебора.
    let mut fresh = setup_with(
        vec![profile("alpha")],
        false,
        config_auto(),
        saved_state.clone(),
    );
    fresh.set_fragments(fragments.clone(), support::seeds_ctx());
    assert_eq!(
        fresh.startup_best_candidate().as_deref(),
        Some(expected_id.as_str())
    );
    assert!(fresh.strategy_profile(&expected_id).is_none());
    let cancel = AtomicBool::new(false);
    let mut updates: Vec<PickProgressUpdate> = Vec::new();
    let applied = fresh.apply_candidate_with_progress(
        &target_ids,
        &expected_id,
        t0(),
        &cancel,
        &mut |update| updates.push(update),
    );
    assert!(
        matches!(applied, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == &expected_id),
        "ожидалось применение композиции из истории, получено {applied:?}"
    );
    assert_eq!(fresh.active_strategy(), Some(expected_id.as_str()));
    assert!(fresh.strategy_profile(&expected_id).is_some());
    assert!(starts(&fresh).iter().any(|id| id == &expected_id));
    assert_eq!(
        fresh
            .history_for("youtube")
            .and_then(|history| history.best_recipe_id.as_deref()),
        Some(expected_id.as_str())
    );

    // Испорченный рецепт у целей → startup_best_candidate откатывается на seed best.
    let mut corrupted = saved_state;
    for target in ["youtube", "discord"] {
        let entry = corrupted
            .network
            .history
            .get_mut(target)
            .expect("история цели");
        entry.best_strategy = Some("alpha".to_owned());
        entry.best_recipe_id = Some("alpha".to_owned());
        let mut bad_recipe = StrategyRecipe::from_per_service(BTreeMap::from([(
            "youtube".to_owned(),
            vec![FragmentRef::new("missing-fragment")],
        )]));
        bad_recipe.id = Some(expected_id.clone());
        entry.best_recipe = Some(bad_recipe);
    }
    let mut fresh_bad = setup_with(vec![profile("alpha")], false, config_auto(), corrupted);
    fresh_bad.set_fragments(fragments, support::seeds_ctx());
    assert_eq!(fresh_bad.startup_best_candidate().as_deref(), Some("alpha"));
}

#[test]
fn strategy_preview_recompose_and_bad_fragments_history() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let expected = expected_composed(&target_ids, &fragments);
    let expected_id = expected[0].profile.id.clone();
    let baseline_recipe = expected[0].recipe.clone();

    let mut orch = setup(vec![profile("alpha")], false);
    assert!(matches!(
        orch.strategy_preview(&baseline_recipe),
        Err(ComposeError::FragmentsUnavailable)
    ));
    orch.set_fragments(fragments, support::seeds_ctx());
    let preview = orch
        .strategy_preview(&baseline_recipe)
        .expect("предпросмотр");
    assert_eq!(preview.profile.id, expected_id);
    assert_eq!(preview.profile.filters, expected[0].profile.filters);
    assert!(!preview.argv.is_empty());
    assert!(preview.argv.iter().any(|arg| arg == "--new"));
    assert!(preview
        .argv
        .iter()
        .any(|arg| arg.starts_with("--filter-tcp=")));
    assert_eq!(preview.best_score_v2, None);
    assert!(preview
        .fragment_ids
        .contains(&"youtube-tls-zero-multidisorder".to_owned()));

    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    let score_v2 = match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score_v2,
            ..
        } => {
            assert_eq!(strategy_id, expected_id);
            score_v2.expect("score_v2")
        }
        other => panic!("ожидался Dpi, получено {other:?}"),
    };
    let preview_after = orch
        .strategy_preview(&baseline_recipe)
        .expect("предпросмотр");
    assert_eq!(preview_after.best_score_v2, Some(score_v2));

    // «Пересобрать»: свежая композиция из фрагментов проходит тот же подбор.
    let recomposed = orch.strategy_recompose(&target_ids, after(1));
    assert!(
        matches!(recomposed, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == &expected_id),
        "ожидался Dpi после пересборки, получено {recomposed:?}"
    );

    // Помеченная плохой композиция очищает рецепт и помечает свои фрагменты
    // bad_fragments для сервиса; следующий подбор не выбирает её снова.
    orch.mark_strategy_bad("youtube", &expected_id);
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(history.best_strategy.is_none());
    assert!(history.best_recipe.is_none());
    assert!(history.best_recipe_id.is_none());
    assert!(history.best_fragments.is_empty());
    assert!(history.bad_strategies.contains(&expected_id));
    assert!(history
        .bad_fragments
        .contains(&"youtube-tls-zero-multidisorder".to_owned()));
    assert!(history
        .bad_fragments
        .contains(&"general-tls-fake-tls-alt3".to_owned()));

    let outcome_after = orch.pick_and_enable_strategy(&target_ids, None, after(2));
    match outcome_after {
        PickOutcome::Dpi { strategy_id, .. } => {
            assert_ne!(
                strategy_id, expected_id,
                "плохая композиция не должна выбираться"
            );
        }
        other => panic!("ожидался Dpi-фолбэк, получено {other:?}"),
    }
}

#[test]
fn standby_validates_composed_candidate_and_keeps_active() {
    let target_ids = targets(&["youtube", "discord"]);
    let fragments = seed_fragments().expect("seed-фрагменты");
    let expected = expected_composed(&target_ids, &fragments);
    assert!(expected.len() >= 2);
    let active_id = expected[0].profile.id.clone();

    let mut orch = setup(vec![profile("alpha")], false);
    orch.set_fragments(fragments, support::seeds_ctx());
    let outcome = orch.pick_and_enable_strategy(&target_ids, None, t0());
    assert!(
        matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == &active_id)
    );
    let starts_before = starts(&orch).len();
    let standby = orch.try_validate_standby(after(60));
    let standby_id = match standby {
        StandbyOutcome::Validated { strategy_id, score } => {
            assert!(score.is_finite());
            assert_ne!(strategy_id, active_id);
            strategy_id
        }
        other => panic!("ожидался Validated standby, получено {other:?}"),
    };
    assert_eq!(orch.standby_id(), Some(standby_id.as_str()));
    // Активная композиция восстановлена после фоновой проверки.
    assert_eq!(orch.active_strategy(), Some(active_id.as_str()));
    assert_eq!(running(&orch).as_deref(), Some(active_id.as_str()));
    let new_starts = &starts(&orch)[starts_before..];
    assert!(new_starts.contains(&standby_id));
    assert_eq!(
        new_starts.last().map(String::as_str),
        Some(active_id.as_str())
    );
    assert!(orch.history_for("youtube").is_some());
}
