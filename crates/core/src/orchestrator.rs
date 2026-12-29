//! Чистая синхронная state machine оркестратора Perehod.
//!
//! Оркестратор не знает о WinAPI, процессах, файлах и сети: движок DPI, исполнитель
//! проб и proxy-подсистема инъектируются через трейты [`DpiEngine`], [`ProbeExecutor`],
//! [`ProxyStub`]. Время передаётся явно (`now: SystemTime`), поэтому health-цикл,
//! пауза и история детерминированно тестируются с mock-зависимостями.
//!
//! Основные инварианты:
//! - fail-open: при любом сбое старта/проб сервисы возвращаются в Direct (или `Failed`
//!   с фактическим трафиком напрямую);
//! - protected-сервисы никогда не попадают под DPI и всегда проверяются как контрольные;
//! - транзакция переключения: снапшот NetGuard → остановка старого → проверка чистоты
//!   (`running_strategy() == None`) → старт → пробы (до 2 прогонов, при провале цели
//!   прогон и оценка кандидата обрываются досрочно) → коммит/откат;
//! - красная контрольная проба → немедленный откат без коммита стратегии;
//! - `Paused` не запускает пробы и не меняет маршруты; истечение/`resume` → перевалидация;
//! - `SafeMode` останавливает движок, переводит сервисы в Direct и выставляется только
//!   если Direct-проверка контрольных проб после отката провалилась.
//!
//! События для IPC/лога копятся в очереди и забираются [`Orchestrator::drain_events`];
//! запросы к NetGuard (snapshot/restore) — отдельно в [`Orchestrator::drain_netguard_actions`].
//! Демон транслирует `CoreEvent` в IPC-события через [`CoreEvent::to_envelope`] (или
//! `method`/`topic`), а действия NetGuard передаёт в `crates/win::netguard` до/после
//! соответствующих вызовов оркестратора.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use perehod_common::ipc::events;
use perehod_common::{
    Config, CoreState, Envelope, HealthSummary, LogEvent, LogLevel, Mode, PickProgressState,
    ProbeClass, ProbeDef, ProbeKind, ProbeResult, ProbeResultEvent, QuicPolicy, ServiceConfig,
    ServiceDef, ServiceHistory, ServiceRoute, ServiceRuntime, ServiceStateView, ServiceStatusEvent,
    State, StateEvent, StrategyProfile, SubscribeTopic, ToastEvent, ToastLevel,
};
use thiserror::Error;

use crate::policy::{
    should_trip_control_failure, strategy_covers_all, strategy_covers_service, strategy_is_bad,
    CONTROL_FAILURE_THRESHOLD,
};
use crate::scoring::{
    evaluate_candidate, is_bad_for_network, probe_pass, CandidateRun, CandidateVerdict, RunProbe,
    SCORING_RUNS,
};

/// Период health-цикла в секундах (45 с).
pub const HEALTH_INTERVAL_SECS: u64 = 45;

/// Каждый N-й цикл health включает тяжёлую пробу `youtube_video`.
pub const HEALTH_VIDEO_EVERY: u32 = 3;

/// Минимальный интервал между автоматическими health-переподборами на одной сети (5 мин).
pub const HEALTH_REPICK_COOLDOWN_SECS: u64 = 300;

/// Скачок времени между тиками health больше этого порога (2× периода) считается
/// сном/гибернацией: серии провалов сбрасываются, выполняется немедленная перевалидация.
pub const HEALTH_SLEEP_GAP_SECS: u64 = HEALTH_INTERVAL_SECS * 2;

/// Целевой компонент для [`LogEvent::target`].
pub const LOG_TARGET: &str = "core.orchestrator";

/// Типизированная ошибка движка DPI (запуск/остановка).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EngineError {
    /// Не удалось скомпилировать/запустить стратегию.
    #[error("не удалось запустить движок: {0}")]
    Start(String),
    /// Не удалось остановить/убрать процесс движка.
    #[error("не удалось остановить движок: {0}")]
    Stop(String),
    /// Движок недоступен/не установлен.
    #[error("движок недоступен: {0}")]
    Unavailable(String),
}

/// Ошибка вызова API оркестратора.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OrchestratorError {
    /// Запрошен неизвестный сервис.
    #[error("сервис «{id}» не найден")]
    UnknownService {
        /// Идентификатор сервиса.
        id: String,
    },
}

/// Абстракция DPI-движка (в daemon — адаптер `winws2`).
pub trait DpiEngine {
    /// Запускает стратегию; `Ok(())` означает, что процесс жив и готов.
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError>;
    /// Останавливает движок; идемпотентно.
    fn stop(&mut self) -> Result<(), EngineError>;
    /// Идентификатор запущенной стратегии (`None`, если движок остановлен).
    fn running_strategy(&self) -> Option<&str>;
}

/// Абстракция исполнения проб (в daemon — реальные зонды с таймаутами).
pub trait ProbeExecutor {
    /// Выполняет одну пробу сервиса и возвращает результат.
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult;
}

/// Абстракция proxy-подсистемы (M2: sing-box/VPN-фолбэк).
///
/// Обязательны только [`ProxyStub::available`] и [`ProxyStub::group`]; методы
/// запуска/остановки имеют реализации по умолчанию (no-op) для mock-заглушек.
pub trait ProxyStub {
    /// Настроена ли подписка и готов ли proxy-фолбэк (не в состоянии отказа).
    fn available(&self) -> bool;
    /// Имя группы/подписки для [`ServiceRuntime::Proxy`] (`None` → «subscription»).
    fn group(&self) -> Option<String>;
    /// Жив ли процесс proxy-движка (для health-мониторинга; no-op stub — `true`).
    fn is_running(&self) -> bool {
        true
    }
    /// Запустить proxy-движок для указанных сервисов (или переконфигурировать).
    /// `Err(причина)` — proxy недоступен, сервисы получают `Failed` + Direct.
    fn ensure_started(&mut self, _services: &[String]) -> Result<(), String> {
        Ok(())
    }
    /// Остановить proxy-движок (идемпотентно).
    fn stop(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// Отметить отказ proxy (процесс умер/пробы не проходят): до повторного
    /// `ensure_started` proxy считается недоступным.
    fn report_failure(&mut self, _reason: &str) {}
    /// Перечитать состояние подписки (после импорта/удаления/обновления).
    fn reload(&mut self) {}
}

/// Событие оркестратора для IPC/лога (соответствует событиям из `docs/formats.md` §11).
#[derive(Debug, Clone, PartialEq)]
pub enum CoreEvent {
    /// Изменилось runtime-состояние ядра или режим (`state`).
    State(StateEvent),
    /// Изменился runtime сервиса (`service_status`).
    ServiceStatus(ServiceStatusEvent),
    /// Результат выполненной пробы (`probe_result`).
    ProbeResult(ProbeResultEvent),
    /// Лог-сообщение без секретов (`log`).
    Log(LogEvent),
    /// Всплывающее уведомление для UI (`toast`).
    Toast(ToastEvent),
}

impl CoreEvent {
    /// Имя IPC-события (`state`, `service_status`, `probe_result`, `log`, `toast`).
    pub fn method(&self) -> &'static str {
        match self {
            Self::State(_) => events::STATE,
            Self::ServiceStatus(_) => events::SERVICE_STATUS,
            Self::ProbeResult(_) => events::PROBE_RESULT,
            Self::Log(_) => events::LOG,
            Self::Toast(_) => events::TOAST,
        }
    }

    /// Тема подписки IPC, которой соответствует событие.
    pub fn topic(&self) -> SubscribeTopic {
        match self {
            Self::State(_) => SubscribeTopic::State,
            Self::ServiceStatus(_) => SubscribeTopic::ServiceStatus,
            Self::ProbeResult(_) => SubscribeTopic::ProbeResult,
            Self::Log(_) => SubscribeTopic::Log,
            Self::Toast(_) => SubscribeTopic::Toast,
        }
    }

    /// Сериализует событие в IPC-конверт `evt` с заданным идентификатором.
    pub fn to_envelope(&self, id: impl Into<String>) -> Result<Envelope, serde_json::Error> {
        let params = match self {
            Self::State(event) => serde_json::to_value(event)?,
            Self::ServiceStatus(event) => serde_json::to_value(event)?,
            Self::ProbeResult(event) => serde_json::to_value(event)?,
            Self::Log(event) => serde_json::to_value(event)?,
            Self::Toast(event) => serde_json::to_value(event)?,
        };
        Ok(Envelope::event(id, self.method(), params))
    }
}

/// Действие, которое daemon должен выполнить через NetGuard (`crates/win`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetGuardAction {
    /// Снять снапшот состояния сети/служб перед первым запуском DPI-движка.
    Snapshot,
    /// Восстановить состояние сети/служб после окончательного ухода на Direct/proxy.
    Restore,
}

/// Итог автоподбора (`pick_and_enable_strategy` / переподбора из health).
#[derive(Debug, Clone, PartialEq)]
pub enum PickOutcome {
    /// Стратегия выбрана и закоммичена; движок запущен с ней.
    Dpi {
        /// Идентификатор выбранной стратегии.
        strategy_id: String,
        /// Итоговый score выбранного кандидата.
        score: f64,
    },
    /// DPI-кандидаты кончились, сервисы уведены в proxy-фолбэк.
    ProxyFallback {
        /// Сервисы, переведённые в [`ServiceRuntime::Proxy`].
        services: Vec<String>,
    },
    /// DPI-кандидаты кончились, proxy недоступен/запрещён: сервисы в `Failed`, трафик Direct.
    Failed {
        /// Сервисы, оставшиеся без обхода (в `Failed` + Direct).
        services: Vec<String>,
        /// Безопасная причина.
        reason: String,
    },
    /// Транзакция отменена, восстановлено предыдущее рабочее состояние.
    RolledBack {
        /// Восстановленная предыдущая стратегия (`None` — прямое состояние).
        strategy_id: Option<String>,
        /// Причина отката.
        reason: String,
    },
    /// Подбор не выполнялся (пауза, SafeMode, Off, нет целей).
    Skipped {
        /// Причина пропуска.
        reason: String,
    },
}

/// Обновление прогресса автоподбора (передаётся в колбэк
/// [`Orchestrator::pick_and_enable_strategy_with_progress`]; daemon добавляет
/// `job_id`/`started_at`/`finished_at` из своей задачи).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickProgressUpdate {
    /// Текущее состояние подбора.
    pub state: PickProgressState,
    /// Идентификатор проверяемого кандидата.
    pub candidate_id: Option<String>,
    /// Номер кандидата (с 1; 0 — до старта первого).
    pub candidate_index: usize,
    /// Всего кандидатов к перебору.
    pub candidate_total: usize,
    /// Номер прогона (с 1; 0 — до старта прогонов).
    pub run: u8,
    /// Всего прогонов у кандидата.
    pub runs_total: u8,
    /// Идентификатор сервиса текущей пробы.
    pub service_id: Option<String>,
    /// Имя текущей пробы.
    pub probe_name: Option<String>,
    /// Краткий итог/причина (без секретов).
    pub message: Option<String>,
}

impl PickProgressUpdate {
    /// Обновление `Running` с указанными номером кандидата/прогона.
    pub fn running(
        candidate_index: usize,
        candidate_total: usize,
        run: u8,
        runs_total: u8,
    ) -> Self {
        Self {
            state: PickProgressState::Running,
            candidate_id: None,
            candidate_index,
            candidate_total,
            run,
            runs_total,
            service_id: None,
            probe_name: None,
            message: None,
        }
    }
}

/// Результат одного тика health-монитора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthTickResult {
    /// Тик пропущен (пауза, SafeMode, Off, интервал не истёк, нет активной стратегии).
    Skipped(&'static str),
    /// Проверка зелёная (возможно, после успешного ретрая).
    Healthy {
        /// Был ли провал, исправленный немедленным ретраем.
        recovered_after_retry: bool,
    },
    /// Провал после ретрая; применено действие (запись в историю/ре-подбор/откат).
    Unhealthy {
        /// Класс сбоя.
        class: ProbeClass,
    },
    /// Включён аварийный режим (после 2 провалов контроля и плохого Direct).
    SafeMode {
        /// Класс сбоя, приведшего к SafeMode.
        class: ProbeClass,
    },
}

/// Оркестратор Perehod: policy, state machine, автоподбор, health, история.
pub struct Orchestrator<D, P, X>
where
    D: DpiEngine,
    P: ProbeExecutor,
    X: ProxyStub,
{
    config: Config,
    services: Vec<ServiceDef>,
    profiles: Vec<StrategyProfile>,
    state: State,
    core_state: CoreState,
    runtimes: BTreeMap<String, ServiceRuntime>,
    active_strategy: Option<String>,
    engine: D,
    probes: P,
    proxy: X,
    events: Vec<CoreEvent>,
    netguard_actions: Vec<NetGuardAction>,
    netguard_active: bool,
    health: HealthSummary,
    health_cycle: u32,
    last_health_at: Option<SystemTime>,
    last_tick_at: Option<SystemTime>,
    last_health_repick_at: Option<SystemTime>,
    control_streak: u32,
    target_streaks: BTreeMap<(String, String), u32>,
    health_unknown_logged: BTreeSet<(String, String)>,
    last_toast: Option<(ToastLevel, String)>,
    paused_until: Option<SystemTime>,
    paused_reason: String,
}

impl<D, P, X> Orchestrator<D, P, X>
where
    D: DpiEngine,
    P: ProbeExecutor,
    X: ProxyStub,
{
    /// Создаёт оркестратор.
    ///
    /// Начальные маршруты: выключенные сервисы — `Disabled`, остальные — `Direct`
    /// (fail-open до первого автоподбора). `CoreState` — `Off` при `config.mode == Off`,
    /// иначе `Active`. `engine.running_strategy()` не проверяется и не меняется: движок
    /// должен быть либо остановлен, либо передан для последующей транзакции.
    pub fn new(
        config: Config,
        services: Vec<ServiceDef>,
        profiles: Vec<StrategyProfile>,
        state: State,
        engine: D,
        probes: P,
        proxy: X,
    ) -> Self {
        let core_state = if config.mode == Mode::Off {
            CoreState::Off
        } else {
            CoreState::Active
        };
        let mut orchestrator = Self {
            config,
            services,
            profiles,
            state,
            core_state,
            runtimes: BTreeMap::new(),
            active_strategy: None,
            engine,
            probes,
            proxy,
            events: Vec::new(),
            netguard_actions: Vec::new(),
            netguard_active: false,
            health: HealthSummary {
                healthy: true,
                last_check_at: None,
                last_failure: None,
            },
            health_cycle: 0,
            last_health_at: None,
            last_tick_at: None,
            last_health_repick_at: None,
            control_streak: 0,
            target_streaks: BTreeMap::new(),
            health_unknown_logged: BTreeSet::new(),
            last_toast: None,
            paused_until: None,
            paused_reason: String::new(),
        };
        let services_snapshot = orchestrator.services.clone();
        for service in &services_snapshot {
            let cfg = orchestrator.effective_service_config(service);
            let runtime = if cfg.enabled {
                ServiceRuntime::Direct
            } else {
                ServiceRuntime::Disabled
            };
            orchestrator.runtimes.insert(service.id.clone(), runtime);
        }
        orchestrator.migrate_history_if_needed();
        orchestrator
    }

    /// Текущая конфигурация (включая изменения `set_mode`/`set_service`).
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Персистентное состояние (`last_mode`, `network.fingerprint` и история по сети).
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Текущий режим пользователя.
    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    /// Устанавливает политику QUIC в конфигурации (`config.quic_policy`).
    ///
    /// Применение к запущенному движку выполняет вызывающая сторона (daemon
    /// обновляет handle `CoreDpiEngine` и перезапускает активную стратегию).
    pub fn set_quic_policy(&mut self, policy: QuicPolicy) {
        self.config.quic_policy = policy;
    }

    /// Runtime-состояние ядра.
    pub fn core_state(&self) -> &CoreState {
        &self.core_state
    }

    /// Активная DPI-стратегия (если движок запущен с ней).
    pub fn active_strategy(&self) -> Option<&str> {
        self.active_strategy.as_deref()
    }

    /// Runtime-состояние сервиса по id.
    pub fn service_runtime(&self, service_id: &str) -> Option<&ServiceRuntime> {
        self.runtimes.get(service_id)
    }

    /// Срез сервиса для IPC `get_state`/`set_service`.
    pub fn service_view(&self, service_id: &str) -> Option<ServiceStateView> {
        let service = self.service(service_id)?;
        let cfg = self.effective_service_config(service);
        let runtime = self.runtimes.get(service_id).cloned().unwrap_or_default();
        Some(ServiceStateView {
            id: service_id.to_owned(),
            enabled: cfg.enabled,
            route: cfg.route,
            runtime,
        })
    }

    /// Срезы всех сервисов в порядке seed/конфигурации.
    pub fn service_views(&self) -> Vec<ServiceStateView> {
        self.services
            .iter()
            .filter_map(|service| self.service_view(&service.id))
            .collect()
    }

    /// Сводка здоровья для IPC `get_state`.
    pub fn health_summary(&self) -> HealthSummary {
        self.health.clone()
    }

    /// Момент последнего автоматического health-переподбора (для cooldown на
    /// текущей сети); `None`, если cooldown сброшен (нет переподбора/смена сети/
    /// Off/SafeMode/ручной подбор/принудительный Direct).
    pub fn last_health_repick_at(&self) -> Option<SystemTime> {
        self.last_health_repick_at
    }

    /// Забирает накопленные события (очищая очередь).
    pub fn drain_events(&mut self) -> Vec<CoreEvent> {
        std::mem::take(&mut self.events)
    }

    /// Забирает накопленные действия NetGuard (snapshot/restore).
    pub fn drain_netguard_actions(&mut self) -> Vec<NetGuardAction> {
        std::mem::take(&mut self.netguard_actions)
    }

    /// Время окончания паузы, если пауза активна.
    pub fn paused_until(&self) -> Option<SystemTime> {
        self.paused_until
    }

    /// Доступ к инъектированному DPI-движку (для диагностики/тестов).
    pub fn dpi_engine(&self) -> &D {
        &self.engine
    }

    /// Изменяемый доступ к DPI-движку (для тестовых сценариев).
    pub fn dpi_engine_mut(&mut self) -> &mut D {
        &mut self.engine
    }

    /// Доступ к инъектированному исполнителю проб.
    pub fn probe_executor(&self) -> &P {
        &self.probes
    }

    /// Изменяемый доступ к исполнителю проб.
    pub fn probe_executor_mut(&mut self) -> &mut P {
        &mut self.probes
    }

    /// Доступ к proxy-заготовке.
    pub fn proxy_stub(&self) -> &X {
        &self.proxy
    }

    /// История стратегий сервиса для текущей сети.
    pub fn history_for(&self, service_id: &str) -> Option<&ServiceHistory> {
        self.state.network.history.get(service_id)
    }

    /// Устанавливает режим (`auto`/`dpi`/`off`).
    ///
    /// `Off` немедленно останавливает движок, сбрасывает паузу и переводит включённые
    /// сервисы в `Direct`, `CoreState` → `Off`. `Auto`/`Dpi` выводят ядро из `Off`/
    /// `SafeMode` в `Active` (из `Paused` пауза сохраняется), но не запускают автоподбор:
    /// для него нужно вызвать [`Orchestrator::pick_and_enable_strategy`]. В режиме `Dpi`
    /// существующие proxy-маршруты переводятся в `Failed` (VPN в этом режиме отключён).
    pub fn set_mode(&mut self, mode: Mode) {
        let previous_mode = self.config.mode;
        self.config.mode = mode;
        self.state.last_mode = mode;
        match mode {
            Mode::Off => {
                let _ = self.stop_engine_clean();
                let _ = self.proxy.stop();
                self.active_strategy = None;
                self.restore_netguard_if_active();
                self.paused_until = None;
                self.paused_reason.clear();
                self.reset_health_trackers();
                self.last_health_repick_at = None;
                self.last_toast = None;
                self.health.healthy = true;
                self.health.last_failure = None;
                let was_state = self.core_state.clone();
                self.core_state = CoreState::Off;
                let service_cfgs: Vec<(String, bool)> = self
                    .services
                    .iter()
                    .map(|service| {
                        (
                            service.id.clone(),
                            self.effective_service_config(service).enabled,
                        )
                    })
                    .collect();
                for (id, enabled) in service_cfgs {
                    let runtime = if enabled {
                        ServiceRuntime::Direct
                    } else {
                        ServiceRuntime::Disabled
                    };
                    self.set_runtime(&id, runtime);
                }
                if previous_mode != mode || was_state != CoreState::Off {
                    self.emit_state_event();
                    self.log(
                        LogLevel::Info,
                        "режим выключен (Off): движок остановлен, сервисы Direct",
                    );
                }
            }
            Mode::Auto | Mode::Dpi => {
                let mut state_changed = false;
                match &self.core_state {
                    CoreState::Off | CoreState::SafeMode => {
                        self.core_state = CoreState::Active;
                        state_changed = true;
                    }
                    CoreState::Active | CoreState::Paused { .. } => {}
                }
                if mode == Mode::Dpi {
                    let proxy_ids: Vec<String> = self
                        .runtimes
                        .iter()
                        .filter(|(_, runtime)| matches!(runtime, ServiceRuntime::Proxy { .. }))
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in proxy_ids {
                        self.set_runtime(
                            &id,
                            ServiceRuntime::Failed {
                                reason: "режим «Только DPI»: VPN отключён".to_owned(),
                            },
                        );
                    }
                }
                if state_changed || previous_mode != mode {
                    self.emit_state_event();
                    let mode_name = mode.as_str();
                    self.log(LogLevel::Info, format!("режим: {mode_name}"));
                }
            }
        }
    }

    /// Меняет настройки сервиса (включение/маршрут) и пересчитывает его runtime.
    ///
    /// Protected-сервис всегда получает `Direct`. Включение сервиса с маршрутом,
    /// требующим DPI, при уже активной покрывающей стратегии сразу подключает его к ней;
    /// иначе сервис остаётся в `Direct` до вызова автоподбора. Если после изменения
    /// не осталось ни одного `Dpi`-маршрута, движок останавливается.
    pub fn set_service(
        &mut self,
        id: &str,
        enabled: Option<bool>,
        route: Option<ServiceRoute>,
    ) -> Result<ServiceStateView, OrchestratorError> {
        let service = self
            .service(id)
            .cloned()
            .ok_or_else(|| OrchestratorError::UnknownService { id: id.to_owned() })?;
        let mut cfg = self.effective_service_config(&service);
        if let Some(enabled) = enabled {
            cfg.enabled = enabled;
        }
        if let Some(route) = route {
            cfg.route = route;
        }
        self.config.services.insert(id.to_owned(), cfg.clone());
        let new_runtime = self.compute_runtime_for_service(&service, &cfg);
        if self.set_runtime(id, new_runtime.clone()) {
            let enabled_text = cfg.enabled;
            let route_name = cfg.route.as_str();
            let runtime_text = runtime_label(&new_runtime);
            self.log(
                LogLevel::Info,
                format!(
                    "сервис «{id}»: enabled={enabled_text}, route={route_name}, runtime={runtime_text}"
                ),
            );
        }
        if self.active_strategy.is_some()
            && !self
                .runtimes
                .values()
                .any(|runtime| matches!(runtime, ServiceRuntime::Dpi { .. }))
        {
            let _ = self.stop_engine_clean();
            self.active_strategy = None;
            self.restore_netguard_if_active();
            self.log(
                LogLevel::Info,
                "активных DPI-сервисов не осталось — движок остановлен",
            );
        }
        let runtime = self.runtimes.get(id).cloned().unwrap_or(new_runtime);
        Ok(ServiceStateView {
            id: id.to_owned(),
            enabled: cfg.enabled,
            route: cfg.route,
            runtime,
        })
    }

    /// Ставит паузу на `minutes` минут (`0` — снять паузу); причина «user».
    ///
    /// Во время паузы health не запускает пробы и не меняет маршруты; маршруты и движок
    /// сохраняются как есть. После истечения срока или [`Orchestrator::resume`] выполняется
    /// немедленная перевалидация (health-цикл вне интервала).
    pub fn pause(&mut self, minutes: u32, now: SystemTime) {
        if minutes == 0 {
            let _ = self.resume(now);
        } else {
            self.pause_with_reason(minutes, "user", now);
        }
    }

    /// Ставит паузу на `minutes` минут с указанной причиной (`0` — снять паузу).
    pub fn pause_with_reason(&mut self, minutes: u32, reason: &str, now: SystemTime) {
        if minutes == 0 {
            let _ = self.resume(now);
            return;
        }
        let seconds = u64::from(minutes).saturating_mul(60);
        let until = now.checked_add(Duration::from_secs(seconds)).unwrap_or(now);
        self.apply_pause(until, reason);
    }

    /// Ставит паузу до момента `until`; если `until <= now`, пауза не ставится (resume).
    pub fn pause_until(&mut self, until: SystemTime, reason: &str, now: SystemTime) {
        if until <= now {
            let _ = self.resume(now);
            return;
        }
        self.apply_pause(until, reason);
    }

    /// Снимает паузу и немедленно перевалидирует активную стратегию.
    ///
    /// Возвращает результат перевалидации; если паузы не было — `Skipped("не на паузе")`.
    pub fn resume(&mut self, now: SystemTime) -> HealthTickResult {
        if !matches!(self.core_state, CoreState::Paused { .. }) {
            return HealthTickResult::Skipped("не на паузе");
        }
        self.clear_pause();
        self.emit_state_event();
        self.log(LogLevel::Info, "пауза снята — перевалидация");
        self.run_health_cycle(now)
    }

    /// Список DPI-кандидатов, покрывающих целевые сервисы и не помеченных «плохими»
    /// для этой сети: `best_strategy` из истории целевых сервисов (если есть и не плохая)
    /// первой, остальные — в порядке seed.
    ///
    /// Пустой срез `target_services` означает все включённые не-protected сервисы с
    /// маршрутом `auto`/`dpi`.
    pub fn eligible_candidates(&self, target_services: &[String]) -> Vec<String> {
        let targets = self.resolve_targets(target_services);
        self.eligible_candidates_for(&targets)
    }

    /// Кандидат `best_strategy` из истории текущей сети для автоматического
    /// применения при старте службы (без полного перебора).
    ///
    /// Возвращает `Some(id)` только если:
    /// - режим — [`Mode::Auto`], а ядро в [`CoreState::Active`] (в `Off`/`SafeMode`/
    ///   `Paused` и режиме `Dpi` автостарт не выполняется);
    /// - есть целевые сервисы (включённые не-protected с маршрутом `auto`/`dpi`);
    /// - в истории целевых сервисов есть `best_strategy`, профиль существует в seed,
    ///   покрывает все целевые сервисы и не помечен для них плохим.
    pub fn startup_best_candidate(&self) -> Option<String> {
        if self.config.mode != Mode::Auto || !matches!(self.core_state, CoreState::Active) {
            return None;
        }
        let targets = self.resolve_targets(&[]);
        if targets.is_empty() {
            return None;
        }
        self.history_best_candidate(&targets)
    }

    /// Полный автоподбор и включение DPI-стратегии.
    ///
    /// Транзакция: снять снапшот NetGuard (если ещё не снят) → остановить старый движок →
    /// перебирать кандидатов (при `candidate_ids = None`: `best_strategy` из истории
    /// целевых сервисов первой, затем остальные в порядке seed, `bad_strategies`
    /// пропускаются; при `Some` — в заданном порядке): старт → до [`SCORING_RUNS`] (2)
    /// прогонов целевых проб и контрольных проб всех protected-сервисов → вердикт.
    /// В прогоне пробы цели идут по порядку до первого провала; при провале цели
    /// оставшиеся пробы сервиса и пробы следующих целевых сервисов не выполняются
    /// (контрольные пробы выполняются всегда), а не зелёный прогон (в т.ч. провал
    /// подтверждающего 2-го) прекращает оценку кандидата без оставшихся прогонов.
    /// Красная контрольная проба прерывает подбор немедленно (откат без коммита).
    /// Кандидаты, провалившие цель с `ProbeResult::Fail`, получают инкремент счётчика
    /// провалов подряд (не более одного за подбор); после 2 подряд помечаются «плохими
    /// для этой сети» в `state.network.history`. Провал из-за `ProbeResult::Unknown`
    /// кандидата не пропускает, но историю не штрафует (счётчик не меняется).
    /// Первый надёжно прошедший кандидат (`passed && !flaky`) сразу запускается и
    /// коммитится (маршруты `Dpi`, `best_strategy` в истории), остальные кандидаты
    /// не проверяются (ранний останов).
    ///
    /// Если кандидатов нет или все провалились: при наличии рабочей предыдущей стратегии
    /// (не помеченной плохой и не провалившейся в этом подборе) она восстанавливается;
    /// иначе сервисы с `proxy_fallback` уводятся в proxy (если подписка доступна и режим
    /// не «Только DPI»), остальные получают `Failed` + трафик Direct.
    ///
    /// `candidate_ids = None` — все подходящие профили (см. [`Orchestrator::eligible_candidates`]).
    /// Во время паузы/SafeMode/Off или при отсутствии целей возвращается `Skipped`.
    pub fn pick_and_enable_strategy(
        &mut self,
        target_services: &[String],
        candidate_ids: Option<&[String]>,
        now: SystemTime,
    ) -> PickOutcome {
        let cancel = AtomicBool::new(false);
        self.pick_and_enable_strategy_cancellable(target_services, candidate_ids, now, &cancel)
    }

    /// То же, что [`Orchestrator::pick_and_enable_strategy`], но с флагом отмены.
    ///
    /// `cancel` проверяется с `Ordering::SeqCst` перед стартом каждого кандидата, перед
    /// каждой пробой и перед запуском выбранного кандидата. При отмене движок
    /// останавливается, кандидаты не помечаются плохими, а состояние откатывается как при
    /// откате: восстанавливается предыдущая рабочая стратегия (если была), иначе
    /// возвращаются прежние runtime-маршруты целей (без `Probing`); при отсутствии обхода
    /// ставится в очередь `NetGuardAction::Restore`. Возвращается
    /// `PickOutcome::RolledBack` с причиной «подбор отменён».
    pub fn pick_and_enable_strategy_cancellable(
        &mut self,
        target_services: &[String],
        candidate_ids: Option<&[String]>,
        now: SystemTime,
        cancel: &AtomicBool,
    ) -> PickOutcome {
        let mut noop = |_update: PickProgressUpdate| {};
        self.pick_and_enable_strategy_with_progress(
            target_services,
            candidate_ids,
            now,
            cancel,
            &mut noop,
        )
    }

    /// То же, что [`Orchestrator::pick_and_enable_strategy_cancellable`], с колбэком
    /// прогресса (для IPC `get_state.pick` и событий UI).
    ///
    /// `progress` вызывается синхронно: старт подбора (всего кандидатов), перед стартом
    /// каждого кандидата, перед каждой пробой (обновление с пробой — ДО её выполнения),
    /// после каждого прогона и в конце (итоговое состояние `Done`/`Cancelled`/`Failed`
    /// и краткое сообщение).
    pub fn pick_and_enable_strategy_with_progress(
        &mut self,
        target_services: &[String],
        candidate_ids: Option<&[String]>,
        now: SystemTime,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        // Ручной подбор (кнопка/API) всегда разрешён и сбрасывает cooldown
        // автоматического health-переподбора.
        self.last_health_repick_at = None;
        self.run_pick_transaction(target_services, candidate_ids, now, cancel, true, progress)
    }

    /// Применяет один заранее выбранный кандидат (например, `best_strategy` из
    /// истории при старте службы) с тем же прогрессом/отменой, что и автоподбор.
    ///
    /// Полный перебор не запускается: проверяется только `candidate_id`. При
    /// провале кандидата (цель/контроль) сервисы остаются в `Failed` + Direct
    /// (proxy-фолбэк не включается), чтобы пользователь сам нажал «Подобрать».
    /// Сбрасывает cooldown health-переподбора как ручное действие.
    pub fn apply_candidate_with_progress(
        &mut self,
        target_services: &[String],
        candidate_id: &str,
        now: SystemTime,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        self.last_health_repick_at = None;
        let candidates = [candidate_id.to_owned()];
        self.run_pick_transaction(
            target_services,
            Some(&candidates),
            now,
            cancel,
            false,
            progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_pick_transaction(
        &mut self,
        target_services: &[String],
        candidate_ids: Option<&[String]>,
        now: SystemTime,
        cancel: &AtomicBool,
        allow_proxy_fallback: bool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        let mut last = PickProgressUpdate::running(0, 0, 0, SCORING_RUNS as u8);
        let outcome = {
            let mut forward = |update: PickProgressUpdate| {
                last = update.clone();
                progress(update);
            };
            self.pick_and_enable_strategy_inner(
                target_services,
                candidate_ids,
                now,
                cancel,
                allow_proxy_fallback,
                &mut forward,
            )
        };
        let mut final_update = last;
        final_update.state = pick_outcome_state(&outcome);
        final_update.service_id = None;
        final_update.probe_name = None;
        final_update.message = Some(pick_outcome_message(&outcome));
        progress(final_update);
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn pick_and_enable_strategy_inner(
        &mut self,
        target_services: &[String],
        candidate_ids: Option<&[String]>,
        now: SystemTime,
        cancel: &AtomicBool,
        allow_proxy_fallback: bool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        if matches!(self.core_state, CoreState::Paused { .. }) {
            return PickOutcome::Skipped {
                reason: "пауза".to_owned(),
            };
        }
        if matches!(self.core_state, CoreState::SafeMode) {
            return PickOutcome::Skipped {
                reason: "SafeMode".to_owned(),
            };
        }
        if matches!(self.core_state, CoreState::Off) || self.config.mode == Mode::Off {
            return PickOutcome::Skipped {
                reason: "режим выключен".to_owned(),
            };
        }
        // Новый подбор — шанс перезапустить proxy-фолбэк после прошлого отказа.
        self.proxy.reload();
        let targets = self.resolve_targets(target_services);
        if targets.is_empty() {
            return PickOutcome::Skipped {
                reason: "нет активных сервисов для DPI".to_owned(),
            };
        }
        let candidates = match candidate_ids {
            None => {
                let mut fresh = self.eligible_candidates_for(&targets);
                if fresh.is_empty() && self.reset_target_bad_strategies_if_all_blocked(&targets) {
                    fresh = self.eligible_candidates_for(&targets);
                }
                fresh
            }
            Some(list) => {
                let mut result = Vec::new();
                for id in list {
                    if result.contains(id) {
                        continue;
                    }
                    let Some(profile) = self.profile(id) else {
                        let entry = id.clone();
                        self.log(
                            LogLevel::Warn,
                            format!("автоподбор: неизвестный профиль «{entry}» пропущен"),
                        );
                        continue;
                    };
                    let covers = strategy_covers_all(profile, &targets);
                    if !covers {
                        let entry = id.clone();
                        self.log(
                            LogLevel::Info,
                            format!("автоподбор: профиль «{entry}» не покрывает целевые сервисы — пропущен"),
                        );
                        continue;
                    }
                    if strategy_is_bad(&self.state.network.history, id, &targets) {
                        let entry = id.clone();
                        self.log(
                            LogLevel::Info,
                            format!(
                                "автоподбор: профиль «{entry}» помечен плохим для сети — пропущен"
                            ),
                        );
                        continue;
                    }
                    result.push(id.clone());
                }
                result
            }
        };
        self.run_pick(
            &targets,
            &candidates,
            now,
            "автоподбор",
            cancel,
            allow_proxy_fallback,
            progress,
        )
    }

    /// Сбрасывает `bad_strategies` целевых сервисов, если все покрывающие их профили
    /// оказались помечены плохими (например, после серии сбоев сети). Возвращает
    /// `true`, если история была изменена.
    fn reset_target_bad_strategies_if_all_blocked(&mut self, targets: &[String]) -> bool {
        let any_covering = self
            .profiles
            .iter()
            .any(|profile| strategy_covers_all(profile, targets));
        if !any_covering {
            return false;
        }
        let mut cleared = false;
        for target in targets {
            if let Some(entry) = self.state.network.history.get_mut(target) {
                if !entry.bad_strategies.is_empty() {
                    entry.bad_strategies.clear();
                    cleared = true;
                }
            }
        }
        if cleared {
            self.target_streaks.clear();
            self.log(
                LogLevel::Warn,
                "автоподбор: не осталось доступных кандидатов — bad_strategies целей сброшены",
            );
        }
        cleared
    }

    /// Есть ли в seed профили, покрывающие целевые сервисы (без учёта истории bad).
    pub fn has_covering_candidates(&self, target_services: &[String]) -> bool {
        let targets = self.resolve_targets(target_services);
        if targets.is_empty() {
            return false;
        }
        self.profiles
            .iter()
            .any(|profile| strategy_covers_all(profile, &targets))
    }

    /// Помечает стратегию «плохой для этой сети» для сервиса (обновляет историю).
    ///
    /// Повторная пометка идемпотентна; `best_strategy` очищается, если совпадала.
    pub fn mark_strategy_bad(&mut self, service_id: &str, strategy_id: &str) {
        let newly_bad = {
            let entry = self
                .state
                .network
                .history
                .entry(service_id.to_owned())
                .or_default();
            let already = entry.bad_strategies.iter().any(|bad| bad == strategy_id);
            if !already {
                entry.bad_strategies.push(strategy_id.to_owned());
            }
            if entry.best_strategy.as_deref() == Some(strategy_id) {
                entry.best_strategy = None;
            }
            !already
        };
        if newly_bad {
            self.log(
                LogLevel::Warn,
                format!(
                    "стратегия «{strategy_id}» помечена плохой для сервиса «{service_id}» на этой сети"
                ),
            );
        }
    }

    /// Идентификаторы сервисов, текущий runtime которых — `Proxy` (VPN-фолбэк).
    pub fn proxy_services(&self) -> Vec<String> {
        self.runtimes
            .iter()
            .filter(|(_, runtime)| matches!(runtime, ServiceRuntime::Proxy { .. }))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Согласует proxy-движок с текущими runtime-маршрутами: если есть сервисы
    /// в `Proxy` — запускает/переконфигурирует proxy, иначе останавливает.
    ///
    /// При ошибке запуска proxy сервисы переводятся в `Failed` + Direct
    /// (fail-open), возвращается ошибка для лога/UI.
    pub fn ensure_proxy(&mut self) -> Result<(), String> {
        let services = self.proxy_services();
        if services.is_empty() {
            if let Err(error) = self.proxy.stop() {
                self.log(
                    LogLevel::Warn,
                    format!("не удалось остановить proxy-движок: {error}"),
                );
            }
            return Ok(());
        }
        match self.proxy.ensure_started(&services) {
            Ok(()) => Ok(()),
            Err(error) => {
                let reason = format!("proxy недоступен: {error}");
                self.proxy.report_failure(&reason);
                for id in &services {
                    self.set_runtime(
                        id,
                        ServiceRuntime::Failed {
                            reason: reason.clone(),
                        },
                    );
                }
                self.health.healthy = false;
                self.health.last_failure = Some(ProbeClass::Engine);
                self.log(
                    LogLevel::Error,
                    format!(
                        "сервисы {} переведены в Failed + Direct: {reason}",
                        services.join(", ")
                    ),
                );
                self.toast(
                    ToastLevel::Error,
                    "VPN-фолбэк недоступен — трафик идёт напрямую (Direct)",
                );
                Err(reason)
            }
        }
    }

    /// Уведомляет о падении/отказе proxy-движка (процесс умер, пробы через VPN
    /// не проходят): `Proxy`-сервисы переводятся в `Failed` + Direct, proxy
    /// помечается недоступным до повторного запуска/обновления подписки.
    pub fn notify_proxy_failed(&mut self, reason: &str) {
        let services = self.proxy_services();
        self.proxy.report_failure(reason);
        if services.is_empty() {
            return;
        }
        let text = format!("VPN-процесс недоступен: {reason}");
        for id in &services {
            self.set_runtime(
                id,
                ServiceRuntime::Failed {
                    reason: text.clone(),
                },
            );
        }
        self.health.healthy = false;
        self.health.last_failure = Some(ProbeClass::Engine);
        self.log(
            LogLevel::Error,
            format!(
                "proxy-фолбэк остановлен ({reason}); сервисы {} переведены в Direct",
                services.join(", ")
            ),
        );
        self.toast(
            ToastLevel::Warn,
            "VPN-процесс остановлен — затронутые сервисы работают напрямую (Direct)",
        );
    }

    /// Перечитывает состояние подписки в proxy-адаптере (после импорта,
    /// обновления или удаления подписки).
    pub fn reload_proxy(&mut self) {
        self.proxy.reload();
        self.log(LogLevel::Info, "состояние proxy-подписки обновлено");
    }

    /// Проверяет, что proxy-процесс жив при наличии `Proxy`-маршрутов; при
    /// падении уведомляет и переводит такие сервисы в `Failed` + Direct.
    /// Возвращает `false`, если зафиксирована потеря proxy.
    pub fn check_proxy_health(&mut self) -> bool {
        if self.proxy_services().is_empty() {
            return true;
        }
        if self.proxy.is_running() {
            return true;
        }
        self.notify_proxy_failed("процесс sing-box остановлен");
        false
    }

    /// Обновляет метаданные Telegram-моста (`config.telegram`/`state.telegram`).
    /// `enabled = None` — не менять флаг включённости.
    pub fn update_telegram_meta(
        &mut self,
        enabled: Option<bool>,
        port: u16,
        secret_configured: bool,
    ) {
        if let Some(enabled) = enabled {
            self.config.telegram.enabled = enabled;
        }
        self.config.telegram.port = port;
        self.state.telegram.port = port;
        self.state.telegram.secret_configured = secret_configured;
    }

    /// Обновляет метаданные подписки в `config.json`/`state.json` (без секретов).
    pub fn update_subscription_meta(
        &mut self,
        configured: bool,
        display_name: Option<String>,
        masked_source: Option<String>,
        updated_at: Option<String>,
        servers_count: usize,
    ) {
        self.config.subscription.configured = configured;
        self.config.subscription.display_name = display_name;
        self.config.subscription.masked_source = masked_source;
        self.state.subscription.updated_at = updated_at;
        self.state.subscription.servers_count = servers_count;
    }

    /// Health-тик (вызывать периодически; период — [`HEALTH_INTERVAL_SECS`]).
    ///
    /// - В `Paused`: до истечения `until` ничего не делает; после — снимает паузу и
    ///   перевалидирует активную стратегию.
    /// - В `SafeMode`: раз в 45 с проверяет Direct контрольными пробами и выходит из
    ///   SafeMode при успехе.
    /// - В `Active`: не чаще раза в 45 с выполняет лёгкие пробы активных DPI-целей и
    ///   всех protected-сервисов; каждый 3-й цикл включает `youtube_video`. Провал пробы
    ///   → один немедленный ретрай. 2 провала контроля подряд → откат стратегии
    ///   (движок стоп, сервисы Direct) + проверка Direct (провал → SafeMode). 2 провала
    ///   цели подряд на стратегии → стратегия помечается плохой + переподбор/фолбэк
    ///   (автоматический health-переподбор — не чаще раза в [`HEALTH_REPICK_COOLDOWN_SECS`]).
    /// - Скачок времени между тиками больше [`HEALTH_SLEEP_GAP_SECS`] (сон/гибернация)
    ///   сбрасывает серии провалов и запускает немедленную перевалидацию одним циклом.
    pub fn health_tick(&mut self, now: SystemTime) -> HealthTickResult {
        let sleep_gap_secs = self.last_tick_at.and_then(|last| {
            now.duration_since(last)
                .ok()
                .filter(|elapsed| *elapsed > Duration::from_secs(HEALTH_SLEEP_GAP_SECS))
                .map(|elapsed| elapsed.as_secs())
        });
        self.last_tick_at = Some(now);
        if sleep_gap_secs.is_some() {
            // Сон/гибернация не должны превращаться в серию провалов.
            self.control_streak = 0;
            self.target_streaks.clear();
        }
        if matches!(self.core_state, CoreState::Paused { .. }) {
            let expired = match self.paused_until {
                Some(until) => now >= until,
                None => true,
            };
            if !expired {
                return HealthTickResult::Skipped("пауза");
            }
            self.clear_pause();
            self.emit_state_event();
            self.log(LogLevel::Info, "пауза истекла — перевалидация");
            return self.run_health_cycle(now);
        }
        if matches!(self.core_state, CoreState::SafeMode) {
            if sleep_gap_secs.is_some() {
                self.last_health_at = None;
            }
            return self.safe_mode_tick(now);
        }
        if matches!(self.core_state, CoreState::Off) {
            return HealthTickResult::Skipped("режим выключен");
        }
        if let Some(gap_secs) = sleep_gap_secs {
            if self.active_strategy.is_some() {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "health: после паузы {gap_secs} с (сон/пробуждение) — сброс серий провалов и немедленная перевалидация"
                    ),
                );
            }
            return self.run_health_cycle(now);
        }
        if let Some(last) = self.last_health_at {
            if !interval_elapsed(last, now, HEALTH_INTERVAL_SECS) {
                return HealthTickResult::Skipped("интервал health не истёк");
            }
        }
        self.run_health_cycle(now)
    }

    /// Принудительно останавливает обход: движок стоп, включённые сервисы `Direct`,
    /// `CoreState` → `Off`, пауза сбрасывается. `config.mode` не меняется.
    pub fn force_direct(&mut self) {
        let _ = self.stop_engine_clean();
        let _ = self.proxy.stop();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.paused_until = None;
        self.paused_reason.clear();
        self.reset_health_trackers();
        self.last_health_repick_at = None;
        self.last_toast = None;
        self.health.healthy = true;
        self.health.last_failure = None;
        self.core_state = CoreState::Off;
        let service_cfgs: Vec<(String, bool)> = self
            .services
            .iter()
            .map(|service| {
                (
                    service.id.clone(),
                    self.effective_service_config(service).enabled,
                )
            })
            .collect();
        for (id, enabled) in service_cfgs {
            let runtime = if enabled {
                ServiceRuntime::Direct
            } else {
                ServiceRuntime::Disabled
            };
            self.set_runtime(&id, runtime);
        }
        self.emit_state_event();
        self.log(
            LogLevel::Info,
            "принудительный переход в Direct: движок остановлен",
        );
    }

    /// Синоним [`Orchestrator::force_direct`] для явной остановки всего обхода.
    pub fn stop_all(&mut self) {
        self.force_direct();
    }

    /// Реакция на смену сети: сбрасывает активную стратегию/движок в Direct, обновляет
    /// отпечаток сети и очищает историю (для нового отпечатка истории нет).
    ///
    /// `CoreState` (Active/Paused/Off/SafeMode) не меняется; для нового отпечатка
    /// вызывающий может подложить сохранённую историю через
    /// [`Orchestrator::on_network_change_with_history`] и запустить автоподбор.
    pub fn on_network_change(&mut self, new_fingerprint: &str) {
        if self.state.network.fingerprint == new_fingerprint {
            return;
        }
        self.reset_for_network_switch(new_fingerprint, BTreeMap::new());
    }

    /// То же, что [`Orchestrator::on_network_change`], но с готовой историей стратегий
    /// нового отпечатка сети (её ведёт/подкладывает вызывающий).
    ///
    /// Если отпечаток совпадает с текущим, активный обход не сбрасывается — только
    /// заменяется история.
    pub fn on_network_change_with_history(
        &mut self,
        new_fingerprint: &str,
        history: BTreeMap<String, ServiceHistory>,
    ) {
        if self.state.network.fingerprint == new_fingerprint {
            self.state.network.history = history;
            self.log(
                LogLevel::Info,
                "история стратегий для текущей сети обновлена",
            );
            return;
        }
        self.reset_for_network_switch(new_fingerprint, history);
    }

    /// Применяет миграцию истории стратегий (старая схема без `history_version`)
    /// при инициализации/загрузке состояния; возвращает `true`, если история сброшена.
    pub fn migrate_history_if_needed(&mut self) -> bool {
        if !self.state.network.migrate_history() {
            return false;
        }
        self.log(
            LogLevel::Warn,
            "история стратегий сброшена после обновления проб (bad_strategies очищены)",
        );
        true
    }
}

// --- Внутренняя реализация ---------------------------------------------------------------

impl<D, P, X> Orchestrator<D, P, X>
where
    D: DpiEngine,
    P: ProbeExecutor,
    X: ProxyStub,
{
    fn service(&self, id: &str) -> Option<&ServiceDef> {
        self.services.iter().find(|service| service.id == id)
    }

    fn profile(&self, id: &str) -> Option<&StrategyProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    fn effective_service_config(&self, service: &ServiceDef) -> ServiceConfig {
        self.config
            .services
            .get(&service.id)
            .cloned()
            .unwrap_or(ServiceConfig {
                enabled: service.enabled_default,
                route: ServiceRoute::Auto,
            })
    }

    fn compute_runtime_for_service(
        &self,
        service: &ServiceDef,
        cfg: &ServiceConfig,
    ) -> ServiceRuntime {
        if !cfg.enabled {
            return ServiceRuntime::Disabled;
        }
        if service.policy.protected {
            return ServiceRuntime::Direct;
        }
        if matches!(self.core_state, CoreState::Off | CoreState::SafeMode)
            || self.config.mode == Mode::Off
        {
            return ServiceRuntime::Direct;
        }
        match cfg.route {
            ServiceRoute::Direct => ServiceRuntime::Direct,
            ServiceRoute::Telegram => ServiceRuntime::Failed {
                reason: "Telegram-мост недоступен".to_owned(),
            },
            ServiceRoute::Vpn => {
                if self.config.mode != Mode::Dpi
                    && self.proxy.available()
                    && !matches!(self.core_state, CoreState::Paused { .. })
                {
                    let group = self
                        .proxy
                        .group()
                        .unwrap_or_else(|| "subscription".to_owned());
                    ServiceRuntime::Proxy { group }
                } else {
                    ServiceRuntime::Failed {
                        reason: "VPN-подписка недоступна".to_owned(),
                    }
                }
            }
            ServiceRoute::Auto | ServiceRoute::Dpi => {
                if matches!(self.core_state, CoreState::Paused { .. }) {
                    return ServiceRuntime::Direct;
                }
                if let Some(strategy_id) = &self.active_strategy {
                    if self.engine.running_strategy() == Some(strategy_id.as_str()) {
                        if let Some(profile) = self.profile(strategy_id) {
                            if strategy_covers_service(profile, &service.id) {
                                return ServiceRuntime::Dpi {
                                    strategy_id: strategy_id.clone(),
                                };
                            }
                        }
                    }
                }
                ServiceRuntime::Direct
            }
        }
    }

    fn emit_state_event(&mut self) {
        self.events.push(CoreEvent::State(StateEvent {
            core_state: self.core_state.clone(),
            mode: self.config.mode,
        }));
    }

    fn set_runtime(&mut self, service_id: &str, runtime: ServiceRuntime) -> bool {
        let changed = self
            .runtimes
            .get(service_id)
            .map(|current| current != &runtime)
            .unwrap_or(true);
        if changed {
            self.runtimes.insert(service_id.to_owned(), runtime.clone());
            self.events
                .push(CoreEvent::ServiceStatus(ServiceStatusEvent {
                    id: service_id.to_owned(),
                    runtime,
                }));
        }
        changed
    }

    fn log(&mut self, level: LogLevel, message: impl Into<String>) {
        self.events.push(CoreEvent::Log(LogEvent {
            level,
            target: LOG_TARGET.to_owned(),
            message: message.into(),
        }));
    }

    fn toast(&mut self, level: ToastLevel, text: impl Into<String>) {
        let text = text.into();
        // Не спамим одинаковыми тостами подряд: уведомление о проблеме/откате
        // показывается при смене состояния/причины; успешный health-цикл или
        // коммит новой стратегии сбрасывают «последний тост».
        if self
            .last_toast
            .as_ref()
            .is_some_and(|(last_level, last_text)| *last_level == level && *last_text == text)
        {
            return;
        }
        self.last_toast = Some((level, text.clone()));
        self.events
            .push(CoreEvent::Toast(ToastEvent { level, text }));
    }

    fn ensure_netguard_snapshot(&mut self) {
        if !self.netguard_active {
            self.netguard_actions.push(NetGuardAction::Snapshot);
            self.netguard_active = true;
        }
    }

    fn restore_netguard_if_active(&mut self) {
        if self.netguard_active {
            self.netguard_actions.push(NetGuardAction::Restore);
            self.netguard_active = false;
        }
    }

    fn reset_health_trackers(&mut self) {
        self.health_cycle = 0;
        self.control_streak = 0;
        self.target_streaks.clear();
        self.health_unknown_logged.clear();
        self.last_health_at = None;
    }

    fn apply_pause(&mut self, until: SystemTime, reason: &str) {
        if !matches!(
            self.core_state,
            CoreState::Active | CoreState::Paused { .. }
        ) {
            self.log(LogLevel::Info, "пауза проигнорирована: обход не активен");
            return;
        }
        let until_text = format_rfc3339(until);
        self.paused_until = Some(until);
        self.paused_reason = reason.to_owned();
        self.core_state = CoreState::Paused {
            until: until_text.clone(),
            reason: reason.to_owned(),
        };
        self.emit_state_event();
        self.log(LogLevel::Info, format!("пауза до {until_text} ({reason})"));
    }

    fn clear_pause(&mut self) {
        self.paused_until = None;
        self.paused_reason.clear();
        self.core_state = CoreState::Active;
    }

    fn resolve_targets(&self, requested: &[String]) -> Vec<String> {
        let mut resolved = Vec::new();
        if requested.is_empty() {
            for service in &self.services {
                let cfg = self.effective_service_config(service);
                if !cfg.enabled || service.policy.protected {
                    continue;
                }
                if matches!(cfg.route, ServiceRoute::Auto | ServiceRoute::Dpi) {
                    resolved.push(service.id.clone());
                }
            }
        } else {
            for id in requested {
                if resolved.contains(id) {
                    continue;
                }
                if let Some(service) = self.service(id) {
                    let cfg = self.effective_service_config(service);
                    if !cfg.enabled || service.policy.protected {
                        continue;
                    }
                    if matches!(cfg.route, ServiceRoute::Auto | ServiceRoute::Dpi) {
                        resolved.push(id.clone());
                    }
                }
            }
        }
        resolved
    }

    fn eligible_candidates_for(&self, targets: &[String]) -> Vec<String> {
        if targets.is_empty() {
            return Vec::new();
        }
        let mut ids = Vec::new();
        for profile in &self.profiles {
            if ids.contains(&profile.id) {
                continue;
            }
            if !strategy_covers_all(profile, targets) {
                continue;
            }
            if strategy_is_bad(&self.state.network.history, &profile.id, targets) {
                continue;
            }
            ids.push(profile.id.clone());
        }
        // Приоритет: стратегия, уже работавшая (best_strategy) для целевых сервисов
        // на этой сети.
        if let Some(best_id) = self.history_best_candidate(targets) {
            if let Some(position) = ids.iter().position(|id| id == &best_id) {
                let id = ids.remove(position);
                ids.insert(0, id);
            }
        }
        ids
    }

    /// `best_strategy` из истории целевых сервисов: профиль существует в seed,
    /// покрывает все цели и не помечен для них плохим. Если best различаются по
    /// сервисам — выбирается встречающаяся чаще; при равенстве — первая по целям.
    fn history_best_candidate(&self, targets: &[String]) -> Option<String> {
        let mut best_counts: Vec<(String, usize)> = Vec::new();
        for target in targets {
            let Some(best) = self
                .state
                .network
                .history
                .get(target)
                .and_then(|history| history.best_strategy.as_deref())
            else {
                continue;
            };
            let Some(profile) = self.profile(best) else {
                continue;
            };
            if !strategy_covers_all(profile, targets) {
                continue;
            }
            if strategy_is_bad(&self.state.network.history, best, targets) {
                continue;
            }
            match best_counts.iter_mut().find(|(id, _)| id == best) {
                Some((_, count)) => *count += 1,
                None => best_counts.push((best.to_owned(), 1)),
            }
        }
        let mut chosen: Option<&str> = None;
        let mut chosen_count = 0usize;
        for (id, count) in &best_counts {
            if *count > chosen_count {
                chosen_count = *count;
                chosen = Some(id.as_str());
            }
        }
        chosen.map(str::to_owned)
    }

    fn active_dpi_targets(&self) -> Vec<String> {
        self.services
            .iter()
            .filter(|service| {
                !service.policy.protected
                    && matches!(
                        self.runtimes.get(&service.id),
                        Some(ServiceRuntime::Dpi { .. })
                    )
            })
            .map(|service| service.id.clone())
            .collect()
    }

    fn execute_probe(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        let result = self.probes.run(service_id, probe);
        self.events.push(CoreEvent::ProbeResult(ProbeResultEvent {
            service_id: service_id.to_owned(),
            probe: probe.name.clone(),
            result: result.clone(),
        }));
        result
    }

    fn stop_engine_clean(&mut self) -> Result<(), EngineError> {
        let first = self.engine.stop();
        if self.engine.running_strategy().is_none() {
            if let Err(error) = first {
                self.log(
                    LogLevel::Warn,
                    format!("остановка движка вернула ошибку, но движок не запущен: {error}"),
                );
            }
            return Ok(());
        }
        let second = self.engine.stop();
        if self.engine.running_strategy().is_none() {
            return Ok(());
        }
        let detail = match second.err().or_else(|| first.err()) {
            Some(error) => error.to_string(),
            None => "движок всё ещё запущен после stop()".to_owned(),
        };
        Err(EngineError::Stop(detail))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_pick(
        &mut self,
        targets: &[String],
        candidates: &[String],
        now: SystemTime,
        action_label: &str,
        cancel: &AtomicBool,
        allow_proxy_fallback: bool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        let streaks_before = self.target_streaks.clone();
        let outcome = self.run_pick_inner(
            targets,
            candidates,
            now,
            action_label,
            cancel,
            allow_proxy_fallback,
            progress,
        );
        if !matches!(outcome, PickOutcome::Dpi { .. }) {
            // Неудачный подбор (сбой сети, контрольная проба, отмена) не должен
            // отравлять историю: пометки «плохая» применяются только при успешном
            // выборе стратегии, а серии провалов откатываются.
            self.target_streaks = streaks_before;
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn run_pick_inner(
        &mut self,
        targets: &[String],
        candidates: &[String],
        now: SystemTime,
        action_label: &str,
        cancel: &AtomicBool,
        allow_proxy_fallback: bool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        let runs_total = SCORING_RUNS as u8;
        let candidate_total = candidates.len();
        progress(PickProgressUpdate::running(
            0,
            candidate_total,
            0,
            runs_total,
        ));

        let previous_strategy = self.active_strategy.clone();
        let previous_working = previous_strategy
            .as_deref()
            .map(|id| self.engine.running_strategy() == Some(id))
            .unwrap_or(false);
        let previous_runtimes: BTreeMap<String, ServiceRuntime> = targets
            .iter()
            .filter_map(|id| self.runtimes.get(id).map(|rt| (id.clone(), rt.clone())))
            .collect();

        if cancel.load(Ordering::SeqCst) {
            self.log(LogLevel::Info, format!("{action_label}: подбор отменён"));
            return PickOutcome::RolledBack {
                strategy_id: if previous_working {
                    previous_strategy.clone()
                } else {
                    None
                },
                reason: "подбор отменён".to_owned(),
            };
        }

        if candidates.is_empty() {
            let reason = "нет доступных DPI-кандидатов".to_owned();
            self.log(LogLevel::Warn, format!("{action_label}: {reason}"));
            return self.finish_without_candidate(
                targets,
                &previous_strategy,
                previous_working,
                &previous_runtimes,
                false,
                allow_proxy_fallback,
                reason,
            );
        }

        self.ensure_netguard_snapshot();
        for target in targets {
            self.set_runtime(target, ServiceRuntime::Probing);
        }
        if let Err(error) = self.stop_engine_clean() {
            let reason = format!("не удалось остановить предыдущий движок: {error}");
            self.log(LogLevel::Error, format!("{action_label}: {reason}"));
            return self.finish_without_candidate(
                targets,
                &previous_strategy,
                previous_working,
                &previous_runtimes,
                false,
                allow_proxy_fallback,
                reason,
            );
        }
        self.active_strategy = None;

        let target_plans: Vec<(String, Vec<ProbeDef>)> = targets
            .iter()
            .filter_map(|id| {
                self.service(id)
                    .map(|service| (id.clone(), service.probes.clone()))
            })
            .collect();
        let control_plans: Vec<(String, Vec<ProbeDef>)> = self
            .services
            .iter()
            .filter(|service| service.policy.protected && !service.probes.is_empty())
            .map(|service| (service.id.clone(), service.probes.clone()))
            .collect();

        let mut evaluated: Vec<(String, CandidateVerdict)> = Vec::new();
        // Кандидаты, набравшие порог провалов в этом подборе. В историю они попадут
        // только если подбор найдёт рабочую стратегию (см. commit ниже).
        let mut pending_bad: Vec<(String, String)> = Vec::new();
        for (candidate_offset, candidate_id) in candidates.iter().enumerate() {
            let candidate_index = candidate_offset + 1;
            if cancel.load(Ordering::SeqCst) {
                return self.finish_cancelled(
                    targets,
                    &previous_strategy,
                    previous_working,
                    &previous_runtimes,
                    action_label,
                );
            }
            self.log(
                LogLevel::Info,
                format!("{action_label}: пробуем стратегию «{candidate_id}»"),
            );
            let mut candidate_update =
                PickProgressUpdate::running(candidate_index, candidate_total, 0, runs_total);
            candidate_update.candidate_id = Some(candidate_id.clone());
            progress(candidate_update);
            if let Err(error) = self.engine.start(candidate_id) {
                self.log(
                    LogLevel::Warn,
                    format!("{action_label}: стратегия «{candidate_id}» не запустилась: {error}"),
                );
                if let Err(stop_error) = self.stop_engine_clean() {
                    self.log(
                        LogLevel::Error,
                        format!(
                            "{action_label}: не удалось очистить движок после ошибки старта: {stop_error}"
                        ),
                    );
                    break;
                }
                continue;
            }
            if self.engine.running_strategy() != Some(candidate_id.as_str()) {
                self.log(
                    LogLevel::Error,
                    format!("{action_label}: после старта «{candidate_id}» движок не запущен"),
                );
                let _ = self.stop_engine_clean();
                continue;
            }

            let mut runs: Vec<CandidateRun> = Vec::with_capacity(SCORING_RUNS);
            let mut control_red: Option<(String, String, ProbeClass, String)> = None;
            for run_offset in 0..SCORING_RUNS {
                let run_number = (run_offset + 1) as u8;
                let mut run = CandidateRun::default();
                let mut target_failed = false;
                let mut control_unknown = false;
                for (service_id, probes) in &target_plans {
                    for probe in probes {
                        if cancel.load(Ordering::SeqCst) {
                            return self.finish_cancelled(
                                targets,
                                &previous_strategy,
                                previous_working,
                                &previous_runtimes,
                                action_label,
                            );
                        }
                        progress(pick_probe_update(
                            candidate_id,
                            candidate_index,
                            candidate_total,
                            run_number,
                            runs_total,
                            service_id,
                            &probe.name,
                        ));
                        let result = self.execute_probe(service_id, probe);
                        let run_probe = RunProbe::from_result(service_id, probe, &result);
                        let passed = run_probe.passed;
                        run.targets.push(run_probe);
                        if !passed {
                            target_failed = true;
                            break;
                        }
                    }
                    if target_failed {
                        break;
                    }
                }
                for (service_id, probes) in &control_plans {
                    for probe in probes {
                        if cancel.load(Ordering::SeqCst) {
                            return self.finish_cancelled(
                                targets,
                                &previous_strategy,
                                previous_working,
                                &previous_runtimes,
                                action_label,
                            );
                        }
                        progress(pick_probe_update(
                            candidate_id,
                            candidate_index,
                            candidate_total,
                            run_number,
                            runs_total,
                            service_id,
                            &probe.name,
                        ));
                        let result = self.execute_probe(service_id, probe);
                        let passed = probe_pass(probe, &result);
                        run.controls
                            .push(RunProbe::from_result(service_id, probe, &result));
                        if !passed {
                            if matches!(&result, ProbeResult::Unknown) {
                                self.log(
                                    LogLevel::Warn,
                                    format!(
                                        "{action_label}: проба {service_id}/{} недоступна (Unknown)",
                                        probe.name
                                    ),
                                );
                                control_unknown = true;
                                break;
                            }
                            let class = result_failure_class(&result);
                            control_red = Some((
                                service_id.clone(),
                                probe.name.clone(),
                                class,
                                candidate_id.clone(),
                            ));
                            break;
                        }
                    }
                    if control_red.is_some() || control_unknown {
                        break;
                    }
                }
                if control_red.is_some() {
                    break;
                }
                if !control_unknown {
                    for (service_id, _) in &target_plans {
                        let probed = run
                            .targets
                            .iter()
                            .any(|probe| probe.service_id == *service_id);
                        if !probed {
                            continue;
                        }
                        let failed_probes: Vec<&RunProbe> = run
                            .targets
                            .iter()
                            .filter(|probe| probe.service_id == *service_id && !probe.passed)
                            .collect();
                        let key = (service_id.clone(), candidate_id.clone());
                        if failed_probes.is_empty() {
                            self.target_streaks.remove(&key);
                            continue;
                        }
                        let has_real_failure = failed_probes.iter().any(|probe| !probe.unknown);
                        for probe in &failed_probes {
                            if probe.unknown {
                                self.log(
                                    LogLevel::Warn,
                                    format!(
                                        "{action_label}: проба {service_id}/{} недоступна (Unknown)",
                                        probe.probe
                                    ),
                                );
                            }
                        }
                        if !has_real_failure {
                            // Unknown не штрафует историю и не сбрасывает накопленный streak.
                            continue;
                        }
                        let streak = self.target_streaks.entry(key).or_insert(0);
                        *streak = streak.saturating_add(1);
                        let streak_value = *streak;
                        if is_bad_for_network(streak_value)
                            && !pending_bad.iter().any(|(service, strategy)| {
                                service == service_id && strategy == candidate_id
                            })
                        {
                            pending_bad.push((service_id.clone(), candidate_id.clone()));
                        }
                    }
                }
                runs.push(run);
                let mut run_update = PickProgressUpdate::running(
                    candidate_index,
                    candidate_total,
                    run_number,
                    runs_total,
                );
                run_update.candidate_id = Some(candidate_id.clone());
                progress(run_update);
                if target_failed || control_unknown {
                    break;
                }
            }

            if let Some((service_id, probe_name, class, failed_candidate)) = control_red {
                self.log(
                    LogLevel::Error,
                    format!(
                        "{action_label}: контрольная проба {service_id}/{probe_name} не прошла ({class}) под стратегией «{failed_candidate}» — немедленный откат"
                    ),
                );
                self.toast(
                    ToastLevel::Error,
                    format!(
                        "Контрольная проба {service_id}/{probe_name} не прошла — стратегия «{failed_candidate}» отклонена"
                    ),
                );
                if let Err(error) = self.stop_engine_clean() {
                    self.log(
                        LogLevel::Error,
                        format!("{action_label}: ошибка остановки движка при откате: {error}"),
                    );
                }
                let reason =
                    format!("контрольная проба {service_id}/{probe_name} не прошла ({class})");
                return self.finish_abort(
                    targets,
                    &previous_strategy,
                    previous_working,
                    &previous_runtimes,
                    &failed_candidate,
                    reason,
                );
            }

            if let Err(error) = self.stop_engine_clean() {
                self.log(
                    LogLevel::Error,
                    format!(
                        "{action_label}: ошибка остановки движка после «{candidate_id}»: {error}"
                    ),
                );
            }
            let verdict = evaluate_candidate(&runs);
            let candidate_passed = verdict.passed && !verdict.flaky;
            if candidate_passed {
                self.log(
                    LogLevel::Info,
                    format!(
                        "{action_label}: стратегия «{candidate_id}» прошла все прогоны (score {:.3})",
                        verdict.score
                    ),
                );
            } else if verdict.flaky {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "{action_label}: стратегия «{candidate_id}» нестабильна (score {:.3})",
                        verdict.score
                    ),
                );
            } else {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "{action_label}: стратегия «{candidate_id}» не прошла проверку (score {:.3})",
                        verdict.score
                    ),
                );
            }
            evaluated.push((candidate_id.clone(), verdict.clone()));
            if !candidate_passed {
                continue;
            }
            // Ранний останов: первый надёжно прошедший кандидат сразу запускается и
            // коммитится, остальные кандидаты не перебираются.
            if cancel.load(Ordering::SeqCst) {
                return self.finish_cancelled(
                    targets,
                    &previous_strategy,
                    previous_working,
                    &previous_runtimes,
                    action_label,
                );
            }
            if let Err(error) = self.stop_engine_clean() {
                self.log(
                    LogLevel::Error,
                    format!(
                        "{action_label}: не удалось подготовить движок к запуску «{candidate_id}»: {error}"
                    ),
                );
                break;
            }
            if let Err(error) = self.engine.start(candidate_id) {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "{action_label}: не удалось запустить выбранную стратегию «{candidate_id}»: {error}"
                    ),
                );
                let _ = self.stop_engine_clean();
                continue;
            }
            if self.engine.running_strategy() != Some(candidate_id.as_str()) {
                self.log(
                    LogLevel::Error,
                    format!("{action_label}: движок не подтвердил запуск «{candidate_id}»"),
                );
                let _ = self.stop_engine_clean();
                continue;
            }
            let committed_id = candidate_id.clone();
            // Подбор нашёл рабочую стратегию — фиксируем накопленные пометки «плохая»
            // для остальных кандидатов (при неудачном подборе они отбрасываются).
            for (service_id, strategy_id) in &pending_bad {
                self.mark_strategy_bad(service_id, strategy_id);
            }
            self.active_strategy = Some(committed_id.clone());
            for target in targets {
                self.set_runtime(
                    target,
                    ServiceRuntime::Dpi {
                        strategy_id: committed_id.clone(),
                    },
                );
                let entry = self
                    .state
                    .network
                    .history
                    .entry(target.clone())
                    .or_default();
                entry.best_strategy = Some(committed_id.clone());
                entry.bad_strategies.retain(|bad| bad != &committed_id);
            }
            self.health_cycle = 0;
            self.control_streak = 0;
            self.last_health_at = Some(now);
            self.health_unknown_logged.clear();
            self.last_toast = None;
            for target in targets {
                self.target_streaks
                    .remove(&(target.clone(), committed_id.clone()));
            }
            self.health = HealthSummary {
                healthy: true,
                last_check_at: Some(format_rfc3339(now)),
                last_failure: None,
            };
            self.log(
                LogLevel::Info,
                format!(
                    "{action_label}: стратегия «{committed_id}» выбрана и включена (score {:.3})",
                    verdict.score
                ),
            );
            return PickOutcome::Dpi {
                strategy_id: committed_id,
                score: verdict.score,
            };
        }

        if cancel.load(Ordering::SeqCst) {
            return self.finish_cancelled(
                targets,
                &previous_strategy,
                previous_working,
                &previous_runtimes,
                action_label,
            );
        }

        let any_passed = evaluated
            .iter()
            .any(|(_, verdict)| verdict.passed && !verdict.flaky);
        if !any_passed {
            self.log(
                LogLevel::Warn,
                format!("{action_label}: ни один кандидат не прошёл все прогоны"),
            );
            let previous_failed = previous_strategy
                .as_ref()
                .map(|prev| {
                    evaluated
                        .iter()
                        .any(|(id, verdict)| id == prev && !verdict.passed)
                })
                .unwrap_or(false);
            return self.finish_without_candidate(
                targets,
                &previous_strategy,
                previous_working,
                &previous_runtimes,
                previous_failed,
                allow_proxy_fallback,
                "ни один DPI-кандидат не прошёл проверку".to_owned(),
            );
        }

        self.finish_without_candidate(
            targets,
            &previous_strategy,
            previous_working,
            &previous_runtimes,
            false,
            allow_proxy_fallback,
            "не удалось запустить выбранную стратегию".to_owned(),
        )
    }

    fn finish_abort(
        &mut self,
        targets: &[String],
        previous_strategy: &Option<String>,
        previous_working: bool,
        previous_runtimes: &BTreeMap<String, ServiceRuntime>,
        failed_candidate: &str,
        reason: String,
    ) -> PickOutcome {
        if let Some(prev) = previous_strategy.as_deref() {
            if previous_working
                && prev != failed_candidate
                && !strategy_is_bad(&self.state.network.history, prev, targets)
            {
                if let Some(outcome) =
                    self.try_restore_previous(prev, targets, previous_runtimes, &reason)
                {
                    return outcome;
                }
            }
        }
        self.apply_direct_failure(targets, reason)
    }

    fn finish_cancelled(
        &mut self,
        targets: &[String],
        previous_strategy: &Option<String>,
        previous_working: bool,
        previous_runtimes: &BTreeMap<String, ServiceRuntime>,
        action_label: &str,
    ) -> PickOutcome {
        let reason = "подбор отменён".to_owned();
        self.log(LogLevel::Info, format!("{action_label}: {reason}"));
        if let Some(prev) = previous_strategy.as_deref() {
            if previous_working && !strategy_is_bad(&self.state.network.history, prev, targets) {
                if let Some(outcome) =
                    self.try_restore_previous(prev, targets, previous_runtimes, &reason)
                {
                    return outcome;
                }
            }
        }
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        for target in targets {
            let restored = match previous_runtimes
                .get(target)
                .cloned()
                .unwrap_or(ServiceRuntime::Direct)
            {
                ServiceRuntime::Probing => ServiceRuntime::Direct,
                ServiceRuntime::Dpi { strategy_id }
                    if self.engine.running_strategy() != Some(strategy_id.as_str()) =>
                {
                    ServiceRuntime::Direct
                }
                other => other,
            };
            self.set_runtime(target, restored);
        }
        PickOutcome::RolledBack {
            strategy_id: None,
            reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_without_candidate(
        &mut self,
        targets: &[String],
        previous_strategy: &Option<String>,
        previous_working: bool,
        previous_runtimes: &BTreeMap<String, ServiceRuntime>,
        previous_failed: bool,
        allow_proxy_fallback: bool,
        reason: String,
    ) -> PickOutcome {
        if let Some(prev) = previous_strategy.as_deref() {
            if previous_working
                && !previous_failed
                && !strategy_is_bad(&self.state.network.history, prev, targets)
            {
                if let Some(outcome) =
                    self.try_restore_previous(prev, targets, previous_runtimes, &reason)
                {
                    return outcome;
                }
            }
        }
        if allow_proxy_fallback {
            self.apply_dpi_fallback(targets, reason)
        } else {
            self.apply_direct_failure(targets, reason)
        }
    }

    fn try_restore_previous(
        &mut self,
        previous_id: &str,
        targets: &[String],
        previous_runtimes: &BTreeMap<String, ServiceRuntime>,
        reason: &str,
    ) -> Option<PickOutcome> {
        let _ = self.stop_engine_clean();
        if self.engine.start(previous_id).is_err()
            || self.engine.running_strategy() != Some(previous_id)
        {
            let _ = self.stop_engine_clean();
            return None;
        }
        self.active_strategy = Some(previous_id.to_owned());
        for target in targets {
            let runtime = previous_runtimes
                .get(target)
                .cloned()
                .unwrap_or(ServiceRuntime::Direct);
            self.set_runtime(target, runtime);
        }
        self.log(
            LogLevel::Info,
            format!("восстановлена предыдущая стратегия «{previous_id}»: {reason}"),
        );
        Some(PickOutcome::RolledBack {
            strategy_id: Some(previous_id.to_owned()),
            reason: reason.to_owned(),
        })
    }

    fn apply_direct_failure(&mut self, targets: &[String], reason: String) -> PickOutcome {
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.health_cycle = 0;
        self.control_streak = 0;
        for target in targets {
            self.set_runtime(
                target,
                ServiceRuntime::Failed {
                    reason: reason.clone(),
                },
            );
        }
        self.health.healthy = false;
        self.log(
            LogLevel::Warn,
            format!(
                "DPI недоступно — сервисы {} в Failed + Direct: {reason}",
                targets.join(", ")
            ),
        );
        PickOutcome::Failed {
            services: targets.to_vec(),
            reason,
        }
    }

    fn apply_dpi_fallback(&mut self, targets: &[String], reason: String) -> PickOutcome {
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.health_cycle = 0;
        self.control_streak = 0;
        let proxy_available = self.proxy.available();
        let proxy_group = self
            .proxy
            .group()
            .unwrap_or_else(|| "subscription".to_owned());
        let target_services: Vec<ServiceDef> = targets
            .iter()
            .filter_map(|id| self.service(id).cloned())
            .collect();
        let mut wanted_proxy: Vec<String> = target_services
            .iter()
            .filter(|service| {
                !service.policy.protected
                    && service.policy.proxy_fallback
                    && self.config.mode == Mode::Auto
                    && proxy_available
            })
            .map(|service| service.id.clone())
            .collect();
        let mut proxy_failure: Option<String> = None;
        if !wanted_proxy.is_empty() {
            if let Err(error) = self.proxy.ensure_started(&wanted_proxy) {
                proxy_failure = Some(error);
                wanted_proxy.clear();
            }
        }
        let mut proxy_services: Vec<String> = Vec::new();
        let mut failed_services: Vec<String> = Vec::new();
        for service in &target_services {
            if wanted_proxy.iter().any(|id| id == &service.id) {
                self.set_runtime(
                    &service.id,
                    ServiceRuntime::Proxy {
                        group: proxy_group.clone(),
                    },
                );
                proxy_services.push(service.id.clone());
            } else {
                let failure_reason = match &proxy_failure {
                    Some(error) => format!("{reason}; proxy: {error}"),
                    None => reason.clone(),
                };
                self.set_runtime(
                    &service.id,
                    ServiceRuntime::Failed {
                        reason: failure_reason,
                    },
                );
                failed_services.push(service.id.clone());
            }
        }
        self.health.healthy = false;
        if failed_services.is_empty() {
            self.log(
                LogLevel::Info,
                format!(
                    "сервисы переведены на proxy-фолбэк: {}",
                    proxy_services.join(", ")
                ),
            );
            PickOutcome::ProxyFallback {
                services: proxy_services,
            }
        } else {
            let reason = match &proxy_failure {
                Some(error) => format!("{reason}; proxy: {error}"),
                None => reason,
            };
            self.log(
                LogLevel::Warn,
                format!(
                    "DPI-фолбэк недоступен — сервисы {} в Failed + Direct: {reason}",
                    failed_services.join(", ")
                ),
            );
            PickOutcome::Failed {
                services: failed_services,
                reason,
            }
        }
    }

    fn collect_health_probes(
        &self,
        active_targets: &[String],
        include_video: bool,
    ) -> Vec<HealthProbe> {
        let mut probes = Vec::new();
        for target_id in active_targets {
            if let Some(service) = self.service(target_id) {
                for probe in &service.probes {
                    if probe.kind == ProbeKind::YoutubeVideo && !include_video {
                        continue;
                    }
                    probes.push(HealthProbe {
                        service_id: service.id.clone(),
                        probe: probe.clone(),
                        control: false,
                    });
                }
            }
        }
        for service in &self.services {
            if service.policy.protected {
                for probe in &service.probes {
                    if probe.kind == ProbeKind::YoutubeVideo && !include_video {
                        continue;
                    }
                    probes.push(HealthProbe {
                        service_id: service.id.clone(),
                        probe: probe.clone(),
                        control: true,
                    });
                }
            }
        }
        probes
    }

    fn check_direct_controls(&mut self) -> (bool, Option<ProbeClass>) {
        let mut controls: Vec<(String, ProbeDef)> = Vec::new();
        for service in &self.services {
            if service.policy.protected {
                for probe in &service.probes {
                    controls.push((service.id.clone(), probe.clone()));
                }
            }
        }
        let mut first_failure = None;
        for (service_id, probe) in controls {
            let result = self.execute_probe(&service_id, &probe);
            if !probe_pass(&probe, &result) && first_failure.is_none() {
                first_failure = Some(result_failure_class(&result));
            }
        }
        (first_failure.is_none(), first_failure)
    }

    fn enter_safe_mode(&mut self, class: ProbeClass, now: SystemTime) {
        self.core_state = CoreState::SafeMode;
        self.paused_until = None;
        self.paused_reason.clear();
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.reset_health_trackers();
        self.last_health_repick_at = None;
        self.last_toast = None;
        self.last_health_at = Some(now);
        let service_cfgs: Vec<(String, bool)> = self
            .services
            .iter()
            .map(|service| {
                (
                    service.id.clone(),
                    self.effective_service_config(service).enabled,
                )
            })
            .collect();
        for (id, enabled) in service_cfgs {
            let runtime = if enabled {
                ServiceRuntime::Direct
            } else {
                ServiceRuntime::Disabled
            };
            self.set_runtime(&id, runtime);
        }
        self.health = HealthSummary {
            healthy: false,
            last_check_at: Some(format_rfc3339(now)),
            last_failure: Some(class),
        };
        self.emit_state_event();
        self.log(
            LogLevel::Error,
            format!("SafeMode: прямое подключение не работает ({class}); обход отключён"),
        );
        self.toast(
            ToastLevel::Error,
            "Аварийный режим: прямое подключение не работает. Проверьте сеть/DNS.",
        );
    }

    fn safe_mode_tick(&mut self, now: SystemTime) -> HealthTickResult {
        if let Some(last) = self.last_health_at {
            if !interval_elapsed(last, now, HEALTH_INTERVAL_SECS) {
                return HealthTickResult::Skipped("интервал health не истёк");
            }
        }
        let (direct_ok, direct_class) = self.check_direct_controls();
        self.last_health_at = Some(now);
        self.health.last_check_at = Some(format_rfc3339(now));
        if direct_ok {
            self.core_state = if self.config.mode == Mode::Off {
                CoreState::Off
            } else {
                CoreState::Active
            };
            self.health.healthy = true;
            self.health.last_failure = None;
            self.emit_state_event();
            self.log(
                LogLevel::Info,
                "прямое подключение восстановлено — выход из SafeMode",
            );
            self.toast(
                ToastLevel::Info,
                "Прямое подключение восстановлено — аварийный режим снят",
            );
            HealthTickResult::Healthy {
                recovered_after_retry: false,
            }
        } else {
            let class = direct_class.unwrap_or(ProbeClass::Timeout);
            self.health.healthy = false;
            self.health.last_failure = Some(class);
            HealthTickResult::SafeMode { class }
        }
    }

    fn handle_engine_lost(&mut self, now: SystemTime, expected: &str) -> HealthTickResult {
        let targets = self.active_dpi_targets();
        let allowed = self.health_repick_allowed(now);
        self.log(
            LogLevel::Error,
            format!(
                "health: DPI-движок не запущен (ожидалась стратегия «{expected}»){}",
                if allowed {
                    " — переподбор"
                } else {
                    " — переподбор отложен (cooldown)"
                }
            ),
        );
        if let Err(error) = self.stop_engine_clean() {
            self.log(
                LogLevel::Error,
                format!("не удалось очистить движок после потери: {error}"),
            );
        }
        self.active_strategy = None;
        self.health_cycle = 0;
        self.control_streak = 0;
        self.target_streaks.clear();
        self.last_health_at = Some(now);
        self.health.healthy = false;
        self.health.last_check_at = Some(format_rfc3339(now));
        self.health.last_failure = Some(ProbeClass::Engine);
        if !targets.is_empty() {
            if allowed {
                let _ = self.pick_for_health(&targets, now);
                self.last_health_at = Some(now);
                self.health.healthy = false;
                self.health.last_check_at = Some(format_rfc3339(now));
                self.health.last_failure = Some(ProbeClass::Engine);
            } else {
                self.restore_netguard_if_active();
                for target in &targets {
                    self.set_runtime(target, ServiceRuntime::Direct);
                }
            }
        }
        HealthTickResult::Unhealthy {
            class: ProbeClass::Engine,
        }
    }

    fn run_health_cycle(&mut self, now: SystemTime) -> HealthTickResult {
        let Some(active_id) = self.active_strategy.clone() else {
            return self.handle_no_active_strategy(now);
        };
        if self.engine.running_strategy() != Some(active_id.as_str()) {
            return self.handle_engine_lost(now, &active_id);
        }
        let targets = self.active_dpi_targets();
        if targets.is_empty() {
            return HealthTickResult::Skipped("нет активных DPI-маршрутов");
        }
        self.health_cycle = self.health_cycle.wrapping_add(1);
        let include_video = self.health_cycle.is_multiple_of(HEALTH_VIDEO_EVERY);
        let probes = self.collect_health_probes(&targets, include_video);

        let mut target_failures: BTreeMap<String, ProbeClass> = BTreeMap::new();
        let mut target_unknowns: BTreeMap<String, ProbeClass> = BTreeMap::new();
        let mut control_failures: Vec<(String, String, ProbeClass)> = Vec::new();
        let mut control_unknowns: Vec<(String, String, ProbeClass)> = Vec::new();
        let mut recovered = false;
        for health_probe in probes {
            let first = self.execute_probe(&health_probe.service_id, &health_probe.probe);
            let mut passed = probe_pass(&health_probe.probe, &first);
            let mut final_result = first;
            if !passed {
                let retry = self.execute_probe(&health_probe.service_id, &health_probe.probe);
                if probe_pass(&health_probe.probe, &retry) {
                    passed = true;
                    recovered = true;
                }
                final_result = retry;
            }
            let unknown_key = (
                health_probe.service_id.clone(),
                health_probe.probe.name.clone(),
            );
            if passed {
                self.health_unknown_logged.remove(&unknown_key);
            }
            if !passed {
                let class = result_failure_class(&final_result);
                if matches!(&final_result, ProbeResult::Unknown) {
                    if self.health_unknown_logged.insert(unknown_key) {
                        self.log(
                            LogLevel::Warn,
                            format!(
                                "health: проба {}/{} недоступна (Unknown)",
                                health_probe.service_id, health_probe.probe.name
                            ),
                        );
                    }
                    if health_probe.control {
                        control_unknowns.push((
                            health_probe.service_id.clone(),
                            health_probe.probe.name.clone(),
                            class,
                        ));
                    } else {
                        target_unknowns
                            .entry(health_probe.service_id.clone())
                            .or_insert(class);
                    }
                } else if health_probe.control {
                    control_failures.push((
                        health_probe.service_id.clone(),
                        health_probe.probe.name.clone(),
                        class,
                    ));
                } else {
                    target_failures
                        .entry(health_probe.service_id.clone())
                        .or_insert(class);
                }
            }
        }

        let first_failure = target_failures
            .values()
            .next()
            .copied()
            .or_else(|| control_failures.first().map(|(_, _, class)| *class))
            .or_else(|| target_unknowns.values().next().copied())
            .or_else(|| control_unknowns.first().map(|(_, _, class)| *class));
        self.last_health_at = Some(now);
        self.health.last_check_at = Some(format_rfc3339(now));
        self.health.healthy = first_failure.is_none();
        self.health.last_failure = first_failure;

        if !control_failures.is_empty() {
            self.control_streak = self.control_streak.saturating_add(1);
            let class = control_failures[0].2;
            let first_service = control_failures[0].0.clone();
            let first_probe = control_failures[0].1.clone();
            let streak = self.control_streak;
            self.log(
                LogLevel::Warn,
                format!(
                    "health: контрольная проба {first_service}/{first_probe} не прошла ({class}); провалов контроля подряд: {streak}"
                ),
            );
            if !should_trip_control_failure(streak) {
                return HealthTickResult::Unhealthy { class };
            }
            self.control_streak = 0;
            self.health_cycle = 0;
            self.log(
                LogLevel::Error,
                format!(
                    "health: {CONTROL_FAILURE_THRESHOLD} провала контроля подряд — откат стратегии «{active_id}» и проверка Direct"
                ),
            );
            if let Err(error) = self.stop_engine_clean() {
                self.log(
                    LogLevel::Error,
                    format!("не удалось остановить движок при откате: {error}"),
                );
            }
            self.active_strategy = None;
            self.target_streaks.clear();
            for target in &targets {
                self.set_runtime(target, ServiceRuntime::Direct);
            }
            self.toast(
                ToastLevel::Warn,
                "Стратегия откатана: проверяем прямое подключение",
            );
            let (direct_ok, direct_class) = self.check_direct_controls();
            if direct_ok {
                // Напрямую интернет работает — значит проблема в стратегии: помечаем
                // её плохой для переподбора. Если же недоступен и Direct, это сбой
                // сети, и стратегию штрафовать нельзя.
                for target in &targets {
                    self.mark_strategy_bad(target, &active_id);
                }
                self.restore_netguard_if_active();
                self.health.healthy = false;
                self.health.last_failure = Some(class);
                self.log(
                    LogLevel::Warn,
                    "откат к Direct: контрольные пробы напрямую проходят",
                );
                return HealthTickResult::Unhealthy { class };
            }
            let safe_class = direct_class.unwrap_or(class);
            self.enter_safe_mode(safe_class, now);
            return HealthTickResult::SafeMode { class };
        }
        if control_unknowns.is_empty() {
            self.control_streak = 0;
        }

        let mut bad_services: Vec<String> = Vec::new();
        for target in &targets {
            let key = (target.clone(), active_id.clone());
            if let Some(class) = target_failures.get(target).copied() {
                let streak = self.target_streaks.entry(key).or_insert(0);
                *streak = streak.saturating_add(1);
                let streak_value = *streak;
                self.log(
                    LogLevel::Warn,
                    format!(
                        "health: цель {target} не прошла ({class}); провалов подряд: {streak_value}"
                    ),
                );
                if is_bad_for_network(streak_value) {
                    self.mark_strategy_bad(target, &active_id);
                    bad_services.push(target.clone());
                }
            } else if target_unknowns.contains_key(target) {
                // Unknown не штрафует и не сбрасывает накопленный streak.
            } else {
                self.target_streaks.remove(&key);
            }
        }
        if !bad_services.is_empty() {
            let class = target_failures
                .values()
                .next()
                .copied()
                .unwrap_or(ProbeClass::Timeout);
            if let Err(error) = self.stop_engine_clean() {
                self.log(
                    LogLevel::Error,
                    format!("не удалось остановить движок перед переподбором: {error}"),
                );
            }
            self.active_strategy = None;
            self.health_cycle = 0;
            self.control_streak = 0;
            self.target_streaks.clear();
            self.last_health_at = Some(now);
            self.health.healthy = false;
            self.health.last_failure = Some(class);
            self.health.last_check_at = Some(format_rfc3339(now));
            if self.health_repick_allowed(now) {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "health: стратегия «{active_id}» помечена плохой для {} — переподбор",
                        bad_services.join(", ")
                    ),
                );
                let pick_targets = targets.clone();
                let _ = self.pick_for_health(&pick_targets, now);
                self.last_health_at = Some(now);
                self.health.healthy = false;
                self.health.last_failure = Some(class);
                self.health.last_check_at = Some(format_rfc3339(now));
                return HealthTickResult::Unhealthy { class };
            }
            // Cooldown health-переподбора: не запускаем новый автоматический pick,
            // не спамим bad-отметками/логами/тостами; сервисы остаются в Direct.
            self.log(
                LogLevel::Warn,
                format!(
                    "health: стратегия «{active_id}» помечена плохой для {}; переподбор отложен (cooldown {HEALTH_REPICK_COOLDOWN_SECS} с), сервисы Direct",
                    bad_services.join(", ")
                ),
            );
            self.restore_netguard_if_active();
            for target in &targets {
                self.set_runtime(target, ServiceRuntime::Direct);
            }
            return HealthTickResult::Unhealthy { class };
        }
        if let Some(class) = first_failure {
            return HealthTickResult::Unhealthy { class };
        }
        self.last_toast = None;
        HealthTickResult::Healthy {
            recovered_after_retry: recovered,
        }
    }

    /// Проверяет, можно ли запускать автоматический health-переподбор на этой сети
    /// (не чаще раза в [`HEALTH_REPICK_COOLDOWN_SECS`]).
    fn health_repick_allowed(&self, now: SystemTime) -> bool {
        match self.last_health_repick_at {
            None => true,
            Some(last) => interval_elapsed(last, now, HEALTH_REPICK_COOLDOWN_SECS),
        }
    }

    /// Автоматический health-переподбор: помечает момент попытки (для cooldown) и
    /// запускает обычную транзакцию подбора без сброса cooldown (в отличие от
    /// ручного [`Orchestrator::pick_and_enable_strategy`]).
    fn pick_for_health(&mut self, targets: &[String], now: SystemTime) -> PickOutcome {
        self.last_health_repick_at = Some(now);
        let cancel = AtomicBool::new(false);
        let mut noop = |_update: PickProgressUpdate| {};
        self.pick_and_enable_strategy_inner(targets, None, now, &cancel, true, &mut noop)
    }

    /// Health-цикл без активной стратегии: если health-переподбор уже пытался
    /// восстановить обход и cooldown истёк — пробуем ещё раз (без спама в логах/тостах).
    fn handle_no_active_strategy(&mut self, now: SystemTime) -> HealthTickResult {
        let Some(last_repick) = self.last_health_repick_at else {
            return HealthTickResult::Skipped("нет активной стратегии");
        };
        if !interval_elapsed(last_repick, now, HEALTH_REPICK_COOLDOWN_SECS) {
            // Сдвигаем отметку проверки, чтобы не крутить цикл каждые 500 мс.
            self.last_health_at = Some(now);
            self.health.last_check_at = Some(format_rfc3339(now));
            return HealthTickResult::Skipped("cooldown переподбора");
        }
        let targets = self.resolve_targets(&[]);
        if targets.is_empty() {
            self.last_health_at = Some(now);
            return HealthTickResult::Skipped("нет активных сервисов для DPI");
        }
        let class = self.health.last_failure.unwrap_or(ProbeClass::Timeout);
        self.log(
            LogLevel::Info,
            "health: cooldown переподбора истёк — повтор автоматического переподбора",
        );
        self.health_cycle = 0;
        self.control_streak = 0;
        self.target_streaks.clear();
        let _ = self.pick_for_health(&targets, now);
        self.last_health_at = Some(now);
        self.health.healthy = false;
        self.health.last_failure = Some(class);
        self.health.last_check_at = Some(format_rfc3339(now));
        HealthTickResult::Unhealthy { class }
    }

    fn reset_for_network_switch(
        &mut self,
        new_fingerprint: &str,
        history: BTreeMap<String, ServiceHistory>,
    ) {
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.reset_health_trackers();
        self.last_health_repick_at = None;
        self.last_toast = None;
        self.last_tick_at = None;
        self.health = HealthSummary {
            healthy: true,
            last_check_at: None,
            last_failure: None,
        };
        let service_cfgs: Vec<(String, bool)> = self
            .services
            .iter()
            .map(|service| {
                (
                    service.id.clone(),
                    self.effective_service_config(service).enabled,
                )
            })
            .collect();
        for (id, enabled) in service_cfgs {
            let runtime = if enabled {
                ServiceRuntime::Direct
            } else {
                ServiceRuntime::Disabled
            };
            self.set_runtime(&id, runtime);
        }
        self.state.network.fingerprint = new_fingerprint.to_owned();
        self.state.network.history = history;
        self.state.network.history_version = perehod_common::HISTORY_VERSION;
        self.log(
            LogLevel::Warn,
            "смена сети: отпечаток обновлён, активный обход сброшен, сервисы Direct",
        );
        self.toast(
            ToastLevel::Info,
            "Сеть изменилась — обход сброшен, требуется перевалидация",
        );
    }
}

fn pick_probe_update(
    candidate_id: &str,
    candidate_index: usize,
    candidate_total: usize,
    run: u8,
    runs_total: u8,
    service_id: &str,
    probe_name: &str,
) -> PickProgressUpdate {
    PickProgressUpdate {
        state: PickProgressState::Running,
        candidate_id: Some(candidate_id.to_owned()),
        candidate_index,
        candidate_total,
        run,
        runs_total,
        service_id: Some(service_id.to_owned()),
        probe_name: Some(probe_name.to_owned()),
        message: None,
    }
}

fn pick_outcome_state(outcome: &PickOutcome) -> PickProgressState {
    match outcome {
        PickOutcome::Dpi { .. } => PickProgressState::Done,
        PickOutcome::RolledBack { reason, .. } if reason == "подбор отменён" => {
            PickProgressState::Cancelled
        }
        _ => PickProgressState::Failed,
    }
}

fn pick_outcome_message(outcome: &PickOutcome) -> String {
    match outcome {
        PickOutcome::Dpi { strategy_id, score } => {
            format!("выбрана стратегия «{strategy_id}» (score {score:.3})")
        }
        PickOutcome::ProxyFallback { services } => {
            format!("proxy-фолбэк: {}", services.join(", "))
        }
        PickOutcome::Failed { services, reason } => {
            format!("DPI недоступно ({}): {reason}", services.join(", "))
        }
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => match strategy_id {
            Some(id) => format!("откат к стратегии «{id}»: {reason}"),
            None => format!("откат: {reason}"),
        },
        PickOutcome::Skipped { reason } => format!("пропущено: {reason}"),
    }
}

struct HealthProbe {
    service_id: String,
    probe: ProbeDef,
    control: bool,
}

fn result_failure_class(result: &ProbeResult) -> ProbeClass {
    result.class().unwrap_or(ProbeClass::Timeout)
}

fn runtime_label(runtime: &ServiceRuntime) -> String {
    match runtime {
        ServiceRuntime::Disabled => "Disabled".to_owned(),
        ServiceRuntime::Direct => "Direct".to_owned(),
        ServiceRuntime::Probing => "Probing".to_owned(),
        ServiceRuntime::Dpi { strategy_id } => format!("Dpi({strategy_id})"),
        ServiceRuntime::Proxy { group } => format!("Proxy({group})"),
        ServiceRuntime::TelegramBridge => "TelegramBridge".to_owned(),
        ServiceRuntime::Degraded => "Degraded".to_owned(),
        ServiceRuntime::Failed { reason } => format!("Failed({reason})"),
    }
}

fn interval_elapsed(last: SystemTime, now: SystemTime, seconds: u64) -> bool {
    match now.duration_since(last) {
        Ok(elapsed) => elapsed.as_secs() >= seconds,
        Err(_) => false,
    }
}

/// Форматирует момент времени в UTC RFC3339 (`YYYY-MM-DDTHH:MM:SSZ`) без внешних крейтов.
fn format_rfc3339(time: SystemTime) -> String {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    };
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Перевод числа дней от 1970-01-01 в григорианскую дату (алгоритм Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_timestamps() {
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(1_798_365_600)),
            "2026-12-27T10:00:00Z"
        );
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn interval_elapsed_handles_clock_backwards() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1000);
        assert!(!interval_elapsed(t0, t0 + Duration::from_secs(44), 45));
        assert!(interval_elapsed(t0, t0 + Duration::from_secs(45), 45));
        assert!(!interval_elapsed(t0, t0 - Duration::from_secs(1), 45));
    }
}
