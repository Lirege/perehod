//! Интеграционные тесты state machine оркестратора на mock-движке/пробах/proxy.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use perehod_common::{
    seed_services, Config, CoreState, Mode, ProbeClass, ProbeDef, ProbeResult, ServiceHistory,
    ServiceRoute, ServiceRuntime, State, StrategyProfile, SubscribeTopic, ToastLevel,
};
use perehod_core::orchestrator::{
    CoreEvent, DpiEngine, EngineError, HealthTickResult, NetGuardAction, PickOutcome,
    ProbeExecutor, ProxyStub,
};
use perehod_core::Orchestrator;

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
    }
}

fn ok(latency_ms: u32, mbps: Option<f32>) -> ProbeResult {
    ProbeResult::Ok { latency_ms, mbps }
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
}

impl ScriptedProbes {
    fn new(observed: Rc<RefCell<EngineObserved>>) -> Self {
        Self {
            observed,
            default: ok(50, None),
            queues: BTreeMap::new(),
            calls: Vec::new(),
        }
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
        if let Some(queue) = self.queues.get_mut(&key) {
            if let Some(result) = queue.pop_front() {
                return result;
            }
        }
        let any_key = ("*".to_owned(), service_id.to_owned(), probe.name.clone());
        if let Some(queue) = self.queues.get_mut(&any_key) {
            if let Some(result) = queue.pop_front() {
                return result;
            }
        }
        self.default.clone()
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
fn pick_selects_best_candidate_and_marks_bad_after_two_failures() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut()
        .enqueue_fail("alpha", "youtube", "web", 3, ProbeClass::Timeout);

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    match outcome {
        PickOutcome::Dpi { strategy_id, score } => {
            assert_eq!(strategy_id, "beta");
            assert!(score.is_finite());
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
    // alpha провалился, но и beta тоже оценивался (evaluate-all + rank).
    let starts_list = starts(&orch);
    assert!(starts_list.iter().any(|id| id == "alpha"));
    assert!(starts_list.iter().any(|id| id == "beta"));

    let history = orch.history_for("youtube").expect("история youtube");
    assert_eq!(history.best_strategy.as_deref(), Some("beta"));
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));
    assert!(!history.bad_strategies.contains(&"beta".to_owned()));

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
}

#[test]
fn single_failed_run_is_flaky_and_does_not_mark_bad() {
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
        "один провал не должен помечать стратегию плохой"
    );
}

#[test]
fn two_consecutive_failures_mark_bad_even_if_third_run_ok() {
    let mut orch = setup(vec![profile("alpha"), profile("beta")], false);
    orch.probe_executor_mut().enqueue(
        "alpha",
        "youtube",
        "web",
        [timeout(), timeout(), ok(40, None)],
    );

    let outcome = orch.pick_and_enable_strategy(&targets(&["youtube"]), None, t0());
    assert!(matches!(outcome, PickOutcome::Dpi { ref strategy_id, .. } if strategy_id == "beta"));
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(
        history.bad_strategies.contains(&"alpha".to_owned()),
        "2 провала подряд на цели должны пометить стратегию плохой"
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
    let history = orch.history_for("youtube").expect("история youtube");
    assert!(history.bad_strategies.contains(&"alpha".to_owned()));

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

    // Во время автоподбора youtube_video уже вызывался (3 прогона) — считаем дельту.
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
    // Контрольные пробы выполняются каждый цикл (3 раза во время health + 3 в подборе).
    assert!(
        orch.probe_executor()
            .count_calls("alpha", "opencode", "web")
            >= 6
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
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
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
    assert!(orch
        .history_for("youtube")
        .map(|history| history.bad_strategies.contains(&"alpha".to_owned()))
        .unwrap_or(false));

    // С подпиской → proxy-фолбэк.
    let mut orch = setup(vec![profile("alpha")], true);
    activate_alpha(&mut orch, &["youtube"]);
    for tick in [45_u64, 90] {
        orch.probe_executor_mut()
            .enqueue_fail("alpha", "youtube", "web", 2, ProbeClass::Timeout);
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
