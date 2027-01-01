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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::ipc::events;
use perehod_common::{
    Config, CoreState, Envelope, FragmentDef, HealthSummary, IncidentAction, IncidentDraft,
    IncidentOutcome, IncidentProbe, LogEvent, LogLevel, Mode, PickProgressState, ProbeClass,
    ProbeDef, ProbeKind, ProbeResult, ProbeResultEvent, QuicPolicy, ServiceConfig, ServiceDef,
    ServiceHistory, ServiceRoute, ServiceRuntime, ServiceStateView, ServiceStatusEvent,
    StandbyInfo, StandbyKind, State, StateEvent, StrategyCompositionView, StrategyProfile,
    StrategyRecipe, SubscribeTopic, ToastEvent, ToastLevel,
};
use thiserror::Error;

use crate::dpi::ValidationContext;
use crate::policy::{
    should_trip_control_failure, strategy_covers_all, strategy_covers_service, strategy_is_bad,
    CONTROL_FAILURE_THRESHOLD,
};
use crate::scoring::{
    evaluate_candidate, is_bad_for_network, probe_pass, ranked_candidates, CandidateRun,
    CandidateVerdict, RunProbe, SCORING_RUNS,
};
use crate::strategy::{
    compose_candidates, compose_recipe, preview_argv, ComposeContext, ComposeError,
    ComposedCandidate, ComposedStrategy,
};

/// Период health-цикла в секундах (45 с).
pub const HEALTH_INTERVAL_SECS: u64 = 45;

/// Каждый N-й цикл health включает тяжёлую пробу `youtube_video`.
pub const HEALTH_VIDEO_EVERY: u32 = 3;

/// Жёсткий бюджет полного автоподбора (M6.1, T6.1.6), мс (20 с).
pub const PICK_BUDGET_MS: u64 = 20_000;
/// Жёсткий бюджет полного автоподбора, с (20 с).
pub const PICK_BUDGET_SECS: u64 = PICK_BUDGET_MS / 1000;
/// Сколько прошедших pass-гейт кандидатов максимум сравниваем за полный подбор
/// (первый прошедший + один следующий при достаточном бюджете).
pub const PICK_MAX_PASSED_CANDIDATES: usize = 2;
/// Минимальный остаток бюджета для запуска следующего кандидата после первого
/// прошедшего (консервативно: typical кандидат ~5–8 с, бюджет 20 с).
pub const PICK_SECOND_CANDIDATE_MIN_REMAINING_MS: u64 = 7_000;
/// Минимальный остаток бюджета для запуска очередной пробы/прогона, мс.
pub const PICK_PROBE_MIN_REMAINING_MS: u64 = 500;
/// Резерв бюджета на остановку/запуск движка и коммит выбранной стратегии, мс.
pub const PICK_COMMIT_RESERVE_MS: u64 = 500;
/// Таймаут пробы по умолчанию (если `timeout_ms` не задан) для оценки бюджета, мс.
pub const PICK_DEFAULT_PROBE_TIMEOUT_MS: u64 = 8_000;

/// Минимальный интервал между автоматическими health-переподборами на одной сети (5 мин).
pub const HEALTH_REPICK_COOLDOWN_SECS: u64 = 300;

/// Максимальная задержка антифлап-backoff автопереподбора (20 мин).
pub const REPICK_BACKOFF_MAX_SECS: u64 = 1200;

/// Скачок времени между тиками health больше этого порога (2× периода) считается
/// сном/гибернацией: серии провалов сбрасываются, выполняется немедленная перевалидация.
pub const HEALTH_SLEEP_GAP_SECS: u64 = HEALTH_INTERVAL_SECS * 2;

/// Штатный интервал дешёвой канарейки (15 с).
pub const CANARY_INTERVAL_SECS: u64 = 15;
/// Интервал канарейки при накопленной стабильности (30 с).
pub const CANARY_STABLE_INTERVAL_SECS: u64 = 30;
/// Интервал канарейки при длительной стабильности (60 с).
pub const CANARY_IDLE_INTERVAL_SECS: u64 = 60;
/// Интервал канарейки при деградации/ожидании (5 с).
pub const CANARY_DEGRADED_INTERVAL_SECS: u64 = 5;
/// Задержка немедленного ретрая канарейки после первого провала (2 с).
pub const CANARY_RETRY_DELAY_SECS: u64 = 2;
/// После скольких зелёных циклов канарейка переходит на 30 с.
pub const CANARY_STABLE_MEDIUM_CYCLES: u32 = 4;
/// После скольких зелёных циклов канарейка переходит на 60 с.
pub const CANARY_STABLE_SLOW_CYCLES: u32 = 8;
/// Таймаут лёгкой канареечной пробы, мс.
pub const CANARY_PROBE_TIMEOUT_MS: u32 = 3000;
/// Сколько последних результатов проб класть в инцидент.
pub const INCIDENT_PROBE_LIMIT: usize = 12;

/// Сколько секунд сеть должна быть стабильна после применения стратегии перед
/// фоновой проверкой warm standby.
pub const STANDBY_STABILITY_SECS: u64 = 60;
/// Максимальный возраст проверенного warm standby (24 ч).
pub const STANDBY_MAX_AGE_SECS: u64 = 24 * 60 * 60;
/// Cooldown повторной попытки подобрать standby после неудачи/отсутствия кандидатов.
pub const STANDBY_RETRY_COOLDOWN_SECS: u64 = 300;
/// Максимальный cooldown повторной попытки warm standby (экспоненциальный backoff
/// после неудачных проверок: 300 → 600 → 1200 → 2400 → 3600 с).
pub const STANDBY_RETRY_COOLDOWN_MAX_SECS: u64 = 3600;
/// Сколько разных кандидатов максимум пробуем как warm standby с последнего
/// применения стратегии/смены сети (каждая попытка кратко останавливает движок).
pub const STANDBY_MAX_ATTEMPTS_PER_COMMIT: usize = 3;
/// Минимальный интервал между автоматическими перезапусками движка (60 с).
pub const AUTO_RESTART_MIN_INTERVAL_SECS: u64 = 60;

/// Интервал канарейки по накопленной стабильности и признаку деградации.
///
/// Чистая функция: `degraded` (был провал/ожидание) → 5 с; иначе 15 с → 30 с
/// после [`CANARY_STABLE_MEDIUM_CYCLES`] зелёных циклов → 60 с после
/// [`CANARY_STABLE_SLOW_CYCLES`].
pub fn canary_interval_secs(stable_cycles: u32, degraded: bool) -> u64 {
    if degraded {
        CANARY_DEGRADED_INTERVAL_SECS
    } else if stable_cycles >= CANARY_STABLE_SLOW_CYCLES {
        CANARY_IDLE_INTERVAL_SECS
    } else if stable_cycles >= CANARY_STABLE_MEDIUM_CYCLES {
        CANARY_STABLE_INTERVAL_SECS
    } else {
        CANARY_INTERVAL_SECS
    }
}

/// Экспоненциальный backoff автопереподбора 300 → 600 → 1200 с.
///
/// `consecutive_failures` — число подряд неудачных автоматических попыток
/// (0/1 → 300 с, 2 → 600 с, ≥3 → 1200 с).
pub fn repick_backoff_secs(consecutive_failures: u32) -> u64 {
    match consecutive_failures {
        0 | 1 => HEALTH_REPICK_COOLDOWN_SECS,
        2 => HEALTH_REPICK_COOLDOWN_SECS.saturating_mul(2),
        _ => REPICK_BACKOFF_MAX_SECS,
    }
}

/// Минимальная канареечная проба для сервиса: `tcp_connect` до хоста:443,
/// выведенный из http/discord_gateway-пробы (или первого домена), либо
/// существующая `tcp_connect`-проба. Тяжёлые пробы (`youtube_video`) и
/// UDP-only сервисы без домена пропускаются (`None`). Чистая функция.
pub fn canary_probe_for_service(service: &ServiceDef) -> Option<ProbeDef> {
    if let Some(probe) = service.probes.iter().find(|probe| {
        probe.kind == ProbeKind::TcpConnect && probe.host.is_some() && probe.port.is_some()
    }) {
        let mut canary = probe.clone();
        canary.name = "canary".to_owned();
        canary.timeout_ms = Some(
            probe
                .timeout_ms
                .unwrap_or(CANARY_PROBE_TIMEOUT_MS)
                .min(CANARY_PROBE_TIMEOUT_MS),
        );
        return Some(canary);
    }
    for probe in &service.probes {
        if !matches!(probe.kind, ProbeKind::Http | ProbeKind::DiscordGateway) {
            continue;
        }
        let Some(url) = probe.url.as_deref() else {
            continue;
        };
        let Some((host, port)) = host_port_from_url(url) else {
            continue;
        };
        return Some(ProbeDef {
            kind: ProbeKind::TcpConnect,
            name: "canary".to_owned(),
            url: None,
            timeout_ms: Some(
                probe
                    .timeout_ms
                    .unwrap_or(CANARY_PROBE_TIMEOUT_MS)
                    .min(CANARY_PROBE_TIMEOUT_MS),
            ),
            min_mbps: None,
            host: Some(host),
            port: Some(port),
            family: probe.family,
        });
    }
    if let Some(domain) = service.domains.first() {
        return Some(ProbeDef {
            kind: ProbeKind::TcpConnect,
            name: "canary".to_owned(),
            url: None,
            timeout_ms: Some(CANARY_PROBE_TIMEOUT_MS),
            min_mbps: None,
            host: Some(domain.clone()),
            port: Some(443),
            family: perehod_common::ProbeFamily::Any,
        });
    }
    None
}

/// Извлекает `host` и порт (по умолчанию 443 для https, 80 для http) из URL.
pub fn host_port_from_url(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() {
        return None;
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, remainder) = stripped.split_once(']')?;
        let port = remainder
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (!host.is_empty()).then(|| (host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port.parse::<u16>().ok()?;
            (!host.is_empty()).then(|| (host.to_owned(), port))
        }
        _ => Some((authority.to_owned(), default_port)),
    }
}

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
    ///
    /// Для составных стратегий (`composed-…`) перед вызовом оркестратор передаёт
    /// профиль через [`DpiEngine::register_profile`].
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError>;
    /// Останавливает движок; идемпотентно.
    fn stop(&mut self) -> Result<(), EngineError>;
    /// Идентификатор запущенной стратегии (`None`, если движок остановлен).
    fn running_strategy(&self) -> Option<&str>;
    /// Регистрирует/обновляет профиль стратегии, собранный композитором, чтобы
    /// [`DpiEngine::start`] мог его скомпилировать/запустить по `id`. Реализации,
    /// работающие только с seed-профилями, могут не переопределять метод.
    fn register_profile(&mut self, _profile: &StrategyProfile) {}
}

/// Абстракция исполнения проб (в daemon — реальные зонды с таймаутами).
pub trait ProbeExecutor {
    /// Выполняет одну пробу сервиса и возвращает результат.
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult;

    /// Выполняет пробу с ограничением сверху `max_ms` (мс) — для бюджета подбора.
    ///
    /// Реализация по умолчанию сужает `probe.timeout_ms` до `max_ms` и вызывает
    /// [`Self::run`]; реальный исполнитель (`ProbeEngine`) соблюдает суженный
    /// таймаут во всех видах проб. `max_ms == 0` трактуется как 1 мс.
    fn run_with_timeout(&mut self, service_id: &str, probe: &ProbeDef, max_ms: u32) -> ProbeResult {
        let limit = max_ms.max(1);
        let mut bounded = probe.clone();
        bounded.timeout_ms = Some(match probe.timeout_ms {
            Some(existing) if existing > 0 => existing.min(limit),
            _ => limit,
        });
        self.run(service_id, &bounded)
    }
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
        /// Оценка качества v2 (0..1) выбранного кандидата (M6.1, аддитивно).
        score_v2: Option<f64>,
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
#[derive(Debug, Clone, PartialEq)]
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
    /// Старый score оценённого кандидата (0..1), если уже посчитан (M6.1).
    pub score: Option<f64>,
    /// Оценка качества v2 (`score_v2`, 0..1) кандидата/победителя (M6.1).
    pub score_v2: Option<f64>,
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
            score: None,
            score_v2: None,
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

/// Результат одного тика дешёвой канарейки (Health 2.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryTickResult {
    /// Тик пропущен (интервал не истёк, пауза, Off, SafeMode, нет активной стратегии).
    Skipped(&'static str),
    /// Канарейка зелёная.
    Healthy {
        /// Был ли провал, исправленный немедленным ретраем.
        recovered_after_retry: bool,
        /// Текущий адаптивный интервал канарейки, с.
        interval_secs: u64,
    },
    /// Первый провал: запланирован ретрай через [`CANARY_RETRY_DELAY_SECS`].
    RetryScheduled {
        /// Класс сбоя.
        class: ProbeClass,
    },
    /// Подтверждённая деградация: выполнено действие (standby/полный подбор/Direct).
    Degraded {
        /// Класс сбоя.
        class: ProbeClass,
    },
    /// Direct-контроль тоже недоступен: нет интернета, стратегия не штрафуется.
    NoInternet {
        /// Класс сбоя.
        class: ProbeClass,
    },
}

/// Итог фоновой проверки warm standby.
#[derive(Debug, Clone, PartialEq)]
pub enum StandbyOutcome {
    /// Проверка не требовалась (рано/cooldown/нет активной стратегии).
    Skipped(&'static str),
    /// Кандидат проверен и сохранён как standby (активная стратегия не менялась).
    Validated {
        /// Идентификатор кандидата.
        strategy_id: String,
        /// Оценка кандидата.
        score: f64,
    },
    /// Кандидат не прошёл проверку; standby очищен, активная стратегия восстановлена.
    Failed {
        /// Идентификатор кандидата.
        strategy_id: String,
        /// Безопасная причина.
        reason: String,
    },
    /// Подходящих кандидатов нет (все bad/только активная); standby пуст.
    NoCandidate,
}

/// Проверенный warm standby (внутреннее представление с точным временем).
#[derive(Debug, Clone, PartialEq)]
struct StandbyState {
    id: String,
    validated_at: SystemTime,
    score: f64,
    score_v2: Option<f64>,
}

/// Собранный композитором профиль и его провенанс (кэш на время работы
/// оркестратора; рецепт сохраняется в истории сети для пересборки при старте).
#[derive(Debug, Clone)]
struct ComposedEntry {
    recipe: StrategyRecipe,
    profile: StrategyProfile,
    fragment_ids: Vec<String>,
    warnings: Vec<String>,
}

/// Результат предпросмотра рецепта для IPC `strategy.preview`.
#[derive(Debug, Clone, PartialEq)]
pub struct StrategyPreview {
    /// Собранный и провалидированный профиль.
    pub profile: StrategyProfile,
    /// Использованные фрагменты (provenance).
    pub fragment_ids: Vec<String>,
    /// Предупреждения композиции (конфликты/неприменимость).
    pub warnings: Vec<String>,
    /// Аргументы `winws2` для предпросмотра (с представительным корнем движка).
    pub argv: Vec<String>,
    /// Оценка `score_v2` из истории для этого профиля (если уже проверялся).
    pub best_score_v2: Option<f64>,
}

/// Последний результат пробы (кольцевой буфер для инцидентов).
#[derive(Debug, Clone)]
struct LastProbeResult {
    service: String,
    probe: String,
    result: ProbeResult,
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
    // --- Health 2.0: канарейка, standby, антифлап, инциденты ---
    last_canary_at: Option<SystemTime>,
    last_canary_call_at: Option<SystemTime>,
    canary_rotation: u32,
    canary_stable_cycles: u32,
    canary_failure_streak: u32,
    canary_retry_at: Option<SystemTime>,
    canary_retry_control_index: Option<usize>,
    canary_failure_first_at: Option<SystemTime>,
    degraded_since: Option<SystemTime>,
    last_probe_results: VecDeque<LastProbeResult>,
    standby: Option<StandbyState>,
    last_standby_attempt_at: Option<SystemTime>,
    /// Число подряд неудачных проверок warm standby (для экспоненциального backoff).
    standby_failures: u32,
    /// Кандидаты, уже проверенные и не прошедшие с последнего применения стратегии/смены сети.
    standby_tried: Vec<String>,
    active_committed_at: Option<SystemTime>,
    no_internet_suspended: Option<String>,
    no_internet_since: Option<SystemTime>,
    recovery_time_ms: Option<u64>,
    consecutive_repick_failures: u32,
    last_auto_restart_at: Option<SystemTime>,
    incident_drafts: Vec<IncidentDraft>,
    incident_emit_times: VecDeque<SystemTime>,
    incident_count_override: Option<u32>,
    /// Монотонный источник времени для бюджета автоподбора (реальный `Instant`,
    /// в тестах подменяется [`Orchestrator::set_pick_clock`]).
    pick_clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Бюджет полного автоподбора, мс (по умолчанию [`PICK_BUDGET_MS`]).
    pick_budget_ms: u64,
    /// Максимум прошедших кандидатов для сравнения (по умолчанию
    /// [`PICK_MAX_PASSED_CANDIDATES`]).
    pick_max_passed_candidates: usize,
    // --- Конструктор стратегий (M6.2) ---
    /// Библиотека фрагментов для микро-подбора (пусто — композиция выключена).
    fragments: Vec<FragmentDef>,
    /// Контекст композиции (валидация списков/protected + допустимые сервисы).
    compose_context: Option<ComposeContext>,
    /// Кэш собранных композиций текущего запуска (`profile.id` → профиль/рецепт).
    composed: BTreeMap<String, ComposedEntry>,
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
                ..HealthSummary::default()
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
            last_canary_at: None,
            last_canary_call_at: None,
            canary_rotation: 0,
            canary_stable_cycles: 0,
            canary_failure_streak: 0,
            canary_retry_at: None,
            canary_retry_control_index: None,
            canary_failure_first_at: None,
            degraded_since: None,
            last_probe_results: VecDeque::new(),
            standby: None,
            last_standby_attempt_at: None,
            standby_failures: 0,
            standby_tried: Vec::new(),
            active_committed_at: None,
            no_internet_suspended: None,
            no_internet_since: None,
            recovery_time_ms: None,
            consecutive_repick_failures: 0,
            last_auto_restart_at: None,
            incident_drafts: Vec::new(),
            incident_emit_times: VecDeque::new(),
            incident_count_override: None,
            pick_clock: {
                let base = Instant::now();
                Box::new(move || base.elapsed())
            },
            pick_budget_ms: PICK_BUDGET_MS,
            pick_max_passed_candidates: PICK_MAX_PASSED_CANDIDATES,
            fragments: Vec::new(),
            compose_context: None,
            composed: BTreeMap::new(),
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

    /// Задаёт бюджет полного автоподбора в миллисекундах (по умолчанию
    /// [`PICK_BUDGET_MS`] = 20 000 мс).
    pub fn set_pick_budget_ms(&mut self, budget_ms: u64) {
        self.pick_budget_ms = budget_ms;
    }

    /// Текущий бюджет полного автоподбора, мс.
    pub fn pick_budget_ms(&self) -> u64 {
        self.pick_budget_ms
    }

    /// Заменяет монотонный источник времени для бюджета подбора (для тестов с
    /// управляемым временем; в проде — `Instant::elapsed`).
    pub fn set_pick_clock(&mut self, clock: Box<dyn Fn() -> Duration + Send + Sync>) {
        self.pick_clock = clock;
    }

    /// Задаёт максимум прошедших pass-гейт кандидатов, сравниваемых за полный
    /// подбор (по умолчанию [`PICK_MAX_PASSED_CANDIDATES`] = 2; минимум 1).
    pub fn set_pick_max_passed_candidates(&mut self, max_passed: usize) {
        self.pick_max_passed_candidates = max_passed.max(1);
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

    /// Устанавливает настройки DNS-щита в конфигурации (`config.dns_guard`,
    /// M6.2).
    pub fn set_dns_guard(&mut self, dns_guard: perehod_common::DnsGuardConfig) {
        self.config.dns_guard = dns_guard;
    }

    /// Устанавливает IPv6-политику в конфигурации (`config.ipv6_policy`, M6.2).
    pub fn set_ipv6_policy(&mut self, policy: perehod_common::Ipv6PolicyConfig) {
        self.config.ipv6_policy = policy;
    }

    /// Устанавливает per-app фильтр DPI в конфигурации (`config.app_filter`,
    /// M6.2). Применение к движку выполняет daemon (handle `CoreDpiEngine`).
    pub fn set_app_filter(&mut self, app_filter: perehod_common::AppFilterConfig) {
        self.config.app_filter = app_filter;
    }

    /// Устанавливает активный и предыдущий сценарий в конфигурации
    /// (`config.scenario`/`config.previous_scenario`).
    pub fn set_scenario(&mut self, scenario: String, previous_scenario: Option<String>) {
        self.config.scenario = scenario;
        self.config.previous_scenario = previous_scenario;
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

    /// Сводка здоровья для IPC `get_state` (с аддитивными полями Health 2.0).
    pub fn health_summary(&self) -> HealthSummary {
        let mut summary = self.health.clone();
        summary.canary_interval_ms = Some(self.canary_interval_secs().saturating_mul(1000));
        summary.last_canary_at = self.last_canary_at.map(format_rfc3339);
        summary.standby = self.standby.clone().map(|state| StandbyInfo {
            kind: StandbyKind::Strategy,
            id: state.id,
            validated_at: format_rfc3339(state.validated_at),
            score: state.score,
        });
        summary.incident_count_24h = self.incident_count_recent();
        summary.recovery_time_ms = self.recovery_time_ms;
        summary.no_internet = self.no_internet_suspended.is_some();
        summary
    }

    /// Проверенный запасной кандидат (warm standby), если есть.
    pub fn standby_info(&self) -> Option<StandbyInfo> {
        self.health_summary().standby
    }

    /// Забирает накопленные черновики инцидентов «чёрного ящика».
    pub fn drain_incidents(&mut self) -> Vec<IncidentDraft> {
        std::mem::take(&mut self.incident_drafts)
    }

    /// Устанавливает фактическое число инцидентов за 24 ч (по файлам на диске).
    pub fn set_incident_count_24h(&mut self, count: u32) {
        self.incident_count_override = Some(count);
    }

    /// Идентификатор проверенного warm standby (для тестов/диагностики).
    pub fn standby_id(&self) -> Option<&str> {
        self.standby.as_ref().map(|state| state.id.as_str())
    }

    /// Идёт ли ожидание возврата сети после `NoInternet`.
    pub fn is_no_internet(&self) -> bool {
        self.no_internet_suspended.is_some()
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

    /// Подключает библиотеку фрагментов и контекст валидации для конструктора
    /// стратегий (микро-подбор и пересборка из истории). Пока метод не вызван,
    /// композиция выключена и автоподбор работает только с seed-профилями.
    pub fn set_fragments(
        &mut self,
        fragments: Vec<FragmentDef>,
        validation: ValidationContext<'static>,
    ) {
        self.compose_context = Some(ComposeContext::new(validation));
        self.fragments = fragments;
        self.composed.clear();
    }

    /// Разрешает/запрещает экспериментальные IPv6-фрагменты в микроподборе по
    /// результату определения IPv6 в сети (`ipv6_working`). Возвращает `true`,
    /// если флаг контекста композиции изменился.
    pub fn set_ipv6_working(&mut self, working: Option<bool>) -> bool {
        let allow = working == Some(true);
        match &mut self.compose_context {
            Some(ctx) => {
                let changed = ctx.allow_experimental_ipv6 != allow;
                ctx.allow_experimental_ipv6 = allow;
                changed
            }
            None => false,
        }
    }

    /// Библиотека фрагментов (для IPC `strategy.fragments`).
    pub fn fragments(&self) -> &[FragmentDef] {
        &self.fragments
    }

    /// То же, что [`Orchestrator::fragments`], для IPC `strategy.fragments`.
    pub fn strategy_fragments(&self) -> &[FragmentDef] {
        &self.fragments
    }

    /// Профиль стратегии по `id`: seed-профиль или собранная композиция.
    pub fn strategy_profile(&self, strategy_id: &str) -> Option<&StrategyProfile> {
        self.profile(strategy_id)
    }

    /// Предпросмотр рецепта композиции (IPC `strategy.preview`): собранный
    /// профиль, provenance, предупреждения, argv для отображения и лучший
    /// известный `score_v2` из истории.
    pub fn strategy_preview(
        &self,
        recipe: &StrategyRecipe,
    ) -> Result<StrategyPreview, ComposeError> {
        let Some(ctx) = self.compose_context.as_ref() else {
            return Err(ComposeError::FragmentsUnavailable);
        };
        let composed = compose_recipe(recipe, &self.fragments, ctx)?;
        let argv = preview_argv(&composed.profile, &ctx.validation)?;
        let best_score_v2 = self
            .state
            .network
            .history
            .values()
            .find(|history| {
                history.best_recipe_id.as_deref() == Some(composed.profile.id.as_str())
                    || history.best_strategy.as_deref() == Some(composed.profile.id.as_str())
            })
            .and_then(|history| history.best_score_v2);
        Ok(StrategyPreview {
            profile: composed.profile,
            fragment_ids: composed.fragment_ids,
            warnings: composed.warnings,
            argv,
            best_score_v2,
        })
    }

    /// Пересобирает стратегию из текущей библиотеки фрагментов (IPC
    /// `strategy.recompose`): свежие кандидаты-композиции + seed-профили,
    /// обычная транзакция с пробами/бюджетом/фолбэком на монолит.
    pub fn strategy_recompose(
        &mut self,
        target_services: &[String],
        now: SystemTime,
    ) -> PickOutcome {
        let cancel = AtomicBool::new(false);
        let mut noop = |_update: PickProgressUpdate| {};
        self.strategy_recompose_with_progress(target_services, now, &cancel, &mut noop)
    }

    /// То же, что [`Orchestrator::strategy_recompose`], но с флагом отмены и
    /// колбэком прогресса (для фоновой задачи daemon `strategy.recompose`).
    pub fn strategy_recompose_with_progress(
        &mut self,
        target_services: &[String],
        now: SystemTime,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(PickProgressUpdate),
    ) -> PickOutcome {
        self.last_health_repick_at = None;
        self.consecutive_repick_failures = 0;
        let targets = self.resolve_targets(target_services);
        let mut candidates: Vec<String> = Vec::new();
        if !targets.is_empty() {
            for id in self.cache_composed_candidates(&targets) {
                if !candidates.contains(&id) {
                    candidates.push(id);
                }
            }
            for id in self.eligible_candidates_for(&targets) {
                if !candidates.contains(&id) {
                    candidates.push(id);
                }
            }
        }
        if candidates.is_empty() {
            let candidates_ref: Option<&[String]> = None;
            self.pick_and_enable_strategy_inner(
                target_services,
                candidates_ref,
                now,
                cancel,
                true,
                progress,
            )
        } else {
            self.pick_and_enable_strategy_inner(
                target_services,
                Some(&candidates),
                now,
                cancel,
                true,
                progress,
            )
        }
    }

    /// Состав активной составной стратегии для `get_state.strategy_composition`
    /// (`None` — активна seed-стратегия или обход не активен).
    pub fn strategy_composition(&self) -> Option<StrategyCompositionView> {
        let active = self.active_strategy()?;
        if let Some(entry) = self.composed.get(active) {
            let recipe_id = entry.recipe.id.clone().or_else(|| Some(active.to_owned()));
            return Some(StrategyCompositionView {
                strategy_id: Some(active.to_owned()),
                fragments: entry.fragment_ids.clone(),
                recipe_id,
                warnings: entry.warnings.clone(),
            });
        }
        let mut fragments: Vec<String> = Vec::new();
        let mut recipe_id: Option<String> = None;
        for history in self.state.network.history.values() {
            let matches_active = history.best_strategy.as_deref() == Some(active)
                || history.best_recipe_id.as_deref() == Some(active);
            if !matches_active {
                continue;
            }
            if recipe_id.is_none() {
                recipe_id = history.best_recipe_id.clone();
            }
            for fragment in &history.best_fragments {
                if !fragments.contains(fragment) {
                    fragments.push(fragment.clone());
                }
            }
            if let Some(recipe) = &history.best_recipe {
                for refs in recipe.per_service.values() {
                    for item in refs {
                        if !fragments.contains(&item.fragment_id) {
                            fragments.push(item.fragment_id.clone());
                        }
                    }
                }
            }
        }
        if fragments.is_empty() && recipe_id.is_none() {
            return None;
        }
        Some(StrategyCompositionView {
            strategy_id: Some(active.to_owned()),
            fragments,
            recipe_id,
            warnings: Vec::new(),
        })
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
                self.reset_health2_state();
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
    /// - в истории целевых сервисов есть валидный `best_recipe` (собирается
    ///   заново из фрагментов и покрывает все цели) — возвращается id композиции;
    ///   иначе fallback на `best_strategy` seed-профиля, который существует,
    ///   покрывает все цели и не помечен плохим.
    pub fn startup_best_candidate(&self) -> Option<String> {
        if self.config.mode != Mode::Auto || !matches!(self.core_state, CoreState::Active) {
            return None;
        }
        let targets = self.resolve_targets(&[]);
        if targets.is_empty() {
            return None;
        }
        if let Some(recipe_id) = self.history_recipe_candidate_id(&targets) {
            return Some(recipe_id);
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
    /// Кандидат, надёжно прошедший pass-гейт (`passed && !flaky`), получает
    /// `score_v2` (0..1) по RTT/джиттеру/throughput/стабильности его целевых проб
    /// (см. `scoring::candidate_quality_input`). После первого прошедшего при
    /// достаточном остатке бюджета проверяется следующий доступный кандидат (не более
    /// [`PICK_MAX_PASSED_CANDIDATES`] прошедших за подбор: первый + один следующий);
    /// победитель среди прошедших выбирается по максимальному `score_v2`, затем по
    /// старому `score`, затем по меньшей средней задержке, затем по порядку seed.
    /// Бюджет подбора — [`PICK_BUDGET_MS`] (20 с) от старта подбора: перед следующим
    /// кандидатом после первого прошедшего требуется остаток не меньше
    /// [`PICK_SECOND_CANDIDATE_MIN_REMAINING_MS`], перед каждым прогоном/пробой —
    /// минимум [`PICK_PROBE_MIN_REMAINING_MS`] + [`PICK_COMMIT_RESERVE_MS`] (таймаут
    /// пробы при нехватке времени сужается; таймаут из-за сужения — не провал).
    /// Если бюджет исчерпан и прошедший уже есть — коммитится лучший из прошедших;
    /// если прошедших нет — подбор завершается `Failed`/фолбэком без пометки
    /// кандидатов плохими (история не отравляется).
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
        // Ручной подбор (кнопка/API) всегда разрешён и сбрасывает cooldown/backoff
        // автоматического health-переподбора.
        self.last_health_repick_at = None;
        self.consecutive_repick_failures = 0;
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
        self.consecutive_repick_failures = 0;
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
        if let PickOutcome::Dpi { strategy_id, .. } = &outcome {
            final_update.candidate_id = Some(strategy_id.clone());
        }
        final_update.service_id = None;
        final_update.probe_name = None;
        final_update.message = Some(pick_outcome_message(&outcome));
        let (score, score_v2) = pick_outcome_scores(&outcome);
        final_update.score = score;
        final_update.score_v2 = score_v2;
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
            None => self.collect_pick_candidate_ids(&targets),
            Some(list) => {
                let mut result = Vec::new();
                for id in list {
                    if result.contains(id) {
                        continue;
                    }
                    if self.profile(id).is_none() {
                        self.prepare_composed_for_id(id);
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
                if !entry.bad_strategies.is_empty() || !entry.bad_fragments.is_empty() {
                    entry.bad_strategies.clear();
                    entry.bad_fragments.clear();
                    cleared = true;
                }
            }
        }
        if cleared {
            self.target_streaks.clear();
            self.log(
                LogLevel::Warn,
                "автоподбор: не осталось доступных кандидатов — bad_strategies/bad_fragments целей сброшены",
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
    /// Повторная пометка идемпотентна; `best_strategy`/`best_recipe`/
    /// `best_fragments` очищаются, если совпадали. Для составной стратегии её
    /// фрагменты для этого сервиса также добавляются в `bad_fragments`
    /// (микро-подбор перестаёт их выбирать для цели).
    pub fn mark_strategy_bad(&mut self, service_id: &str, strategy_id: &str) {
        let fragments_bad: Vec<String> = self
            .composed
            .get(strategy_id)
            .map(|entry| {
                recipe_fragments_for_service(&entry.recipe, service_id, &entry.fragment_ids)
            })
            .unwrap_or_default();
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
                entry.best_score_v2 = None;
                entry.best_fragments.clear();
                entry.best_recipe = None;
                entry.best_recipe_id = None;
            }
            for fragment in fragments_bad {
                if !entry.bad_fragments.contains(&fragment) {
                    entry.bad_fragments.push(fragment);
                }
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

    /// Тик дешёвой канарейки (Health 2.0).
    ///
    /// Вызывается из фонового цикла демона часто (каждые ~0.5 с), но пробы
    /// выполняет адаптивно: 15 с штатно → 30/60 с при стабильности → 5 с при
    /// деградации. Проверка живости движка выполняется на каждом вызове (без
    /// ожидания интервала). 1 провал → ретрай через [`CANARY_RETRY_DELAY_SECS`];
    /// 2 подряд → классификация: при недоступном Direct — `NoInternet` без штрафа
    /// стратегии, при рабочем Direct — пометка плохой + standby/полный подбор/Direct.
    /// Канарейка использует только лёгкие `tcp_connect`-пробы и одну контрольную
    /// пробу protected-сервиса (ротация по кругу), без `youtube_video`.
    pub fn canary_tick(&mut self, now: SystemTime) -> CanaryTickResult {
        let sleep_gap = self.last_canary_call_at.and_then(|last| {
            now.duration_since(last)
                .ok()
                .filter(|elapsed| *elapsed > Duration::from_secs(HEALTH_SLEEP_GAP_SECS))
                .map(|elapsed| elapsed.as_secs())
        });
        self.last_canary_call_at = Some(now);
        if let Some(gap) = sleep_gap {
            self.reset_canary_streaks();
            self.canary_failure_first_at = None;
            self.degraded_since = None;
            self.standby = None;
            self.last_standby_attempt_at = None;
            self.last_canary_at = None;
            if self.active_strategy.is_some() || self.no_internet_suspended.is_some() {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "канарейка: после паузы {gap} с (сон/пробуждение) — серии и standby сброшены, без штрафа"
                    ),
                );
            }
        }
        if matches!(self.core_state, CoreState::Paused { .. }) {
            return CanaryTickResult::Skipped("пауза");
        }
        if matches!(self.core_state, CoreState::SafeMode) {
            return CanaryTickResult::Skipped("SafeMode");
        }
        if matches!(self.core_state, CoreState::Off) || self.config.mode == Mode::Off {
            return CanaryTickResult::Skipped("режим выключен");
        }
        let Some(active_id) = self.active_strategy.clone() else {
            if self.no_internet_suspended.is_some() {
                return self.canary_tick_suspended(now);
            }
            return CanaryTickResult::Skipped("нет активной стратегии");
        };
        // Живость движка проверяем на каждом вызове, не дожидаясь интервала.
        if self.engine.running_strategy() != Some(active_id.as_str()) {
            let result = self.recover_engine_lost(now, &active_id);
            return match result {
                HealthTickResult::Unhealthy { .. } if self.no_internet_suspended.is_some() => {
                    CanaryTickResult::NoInternet {
                        class: ProbeClass::Engine,
                    }
                }
                _ => CanaryTickResult::Degraded {
                    class: ProbeClass::Engine,
                },
            };
        }
        let is_retry = self.canary_retry_at.is_some();
        let due = if let Some(retry_at) = self.canary_retry_at {
            now >= retry_at
        } else if let Some(last) = self.last_canary_at {
            interval_elapsed(last, now, self.canary_interval_secs())
        } else {
            true
        };
        if !due {
            return CanaryTickResult::Skipped(if is_retry {
                "ожидание ретрая канарейки"
            } else {
                "интервал канарейки не истёк"
            });
        }
        let targets = self.active_dpi_targets();
        if targets.is_empty() {
            return CanaryTickResult::Skipped("нет активных DPI-маршрутов");
        }
        let control_index = if is_retry {
            self.canary_retry_control_index.unwrap_or(0)
        } else {
            let index = self.next_control_index();
            self.canary_retry_control_index = Some(index);
            index
        };
        let light = self.run_light_probes(&targets, control_index);
        if light.ok {
            let recovered_after_retry = is_retry || self.canary_failure_streak > 0;
            self.canary_failure_streak = 0;
            self.canary_retry_at = None;
            self.canary_retry_control_index = None;
            self.canary_stable_cycles = self.canary_stable_cycles.saturating_add(1);
            self.last_canary_at = Some(now);
            self.set_health_healthy(now);
            if recovered_after_retry {
                self.update_recovery_metric(now);
                self.log(
                    LogLevel::Info,
                    "канарейка: проба восстановилась после ретрая — стратегия не штрафуется",
                );
                self.push_incident(
                    now,
                    IncidentAction::Recovery,
                    IncidentOutcome::Restored,
                    Some(active_id),
                    None,
                    Some("канарейка восстановилась после ретрая".to_owned()),
                );
            }
            self.last_toast = None;
            return CanaryTickResult::Healthy {
                recovered_after_retry,
                interval_secs: self.canary_interval_secs(),
            };
        }
        let class = light.first_class.unwrap_or(ProbeClass::Timeout);
        self.canary_stable_cycles = 0;
        self.last_canary_at = Some(now);
        if self.canary_failure_first_at.is_none() {
            self.canary_failure_first_at = Some(now);
        }
        if !is_retry {
            self.canary_failure_streak = 1;
            self.canary_retry_at = Some(now + Duration::from_secs(CANARY_RETRY_DELAY_SECS));
            self.canary_retry_control_index = Some(control_index);
            self.set_health_unhealthy(now, class);
            let failed_desc = describe_light_failures(&light);
            self.log(
                LogLevel::Warn,
                format!(
                    "канарейка: провал ({class}: {failed_desc}) — немедленный ретрай через {CANARY_RETRY_DELAY_SECS} с"
                ),
            );
            return CanaryTickResult::RetryScheduled { class };
        }
        self.canary_failure_streak = self.canary_failure_streak.saturating_add(1);
        self.canary_retry_at = None;
        self.canary_retry_control_index = None;
        let failed_desc = describe_light_failures(&light);
        self.log(
            LogLevel::Error,
            format!(
                "канарейка: подтверждённый провал ({class}: {failed_desc}, подряд: {})",
                self.canary_failure_streak
            ),
        );
        self.canary_handle_confirmed(now, &active_id, &targets, &light, class, control_index)
    }

    /// Пора ли фоново проверять warm standby (активная стратегия стабильна ≥ 60 с,
    /// standby ещё нет/устарел, cooldown попытки истёк, есть следующий кандидат).
    pub fn standby_due(&self, now: SystemTime) -> bool {
        if !matches!(self.core_state, CoreState::Active)
            || self.config.mode == Mode::Off
            || !self.health.healthy
        {
            return false;
        }
        let Some(active_id) = self.active_strategy.as_deref() else {
            return false;
        };
        if self.engine.running_strategy() != Some(active_id) {
            return false;
        }
        let targets = self.resolve_targets(&[]);
        if targets.is_empty() {
            return false;
        }
        if let Some(standby) = &self.standby {
            if standby.id != active_id && self.standby_valid_at(now, &targets, active_id) {
                return false;
            }
        }
        let Some(committed) = self.active_committed_at else {
            return false;
        };
        if !interval_elapsed(committed, now, STANDBY_STABILITY_SECS) {
            return false;
        }
        if let Some(last_attempt) = self.last_standby_attempt_at {
            if !interval_elapsed(last_attempt, now, self.standby_retry_cooldown_secs()) {
                return false;
            }
        }
        self.next_standby_candidate(&targets).is_some()
    }

    /// Фоновая проверка следующего кандидата (warm standby).
    ///
    /// Аккуратно останавливает текущий движок, запускает кандидата, прогоняет
    /// лёгкие целевые пробы и одну контрольную, затем останавливает кандидата и
    /// **восстанавливает активную стратегию**. Историю `best/bad` при успешной
    /// проверке не меняет — только сохраняет `standby`. При неудаче standby
    /// очищается, а активная стратегия остаётся запущенной; повторная попытка —
    /// не раньше экспоненциального cooldown (300 → 600 → … до
    /// [`STANDBY_RETRY_COOLDOWN_MAX_SECS`]) следующим кандидатом, не более
    /// [`STANDBY_MAX_ATTEMPTS_PER_COMMIT`] попыток с последнего применения
    /// стратегии/смены сети. При простое/сне/смене сети standby сбрасывается
    /// (перепроверяется после новой стабилизации).
    pub fn try_validate_standby(&mut self, now: SystemTime) -> StandbyOutcome {
        if !matches!(self.core_state, CoreState::Active) || self.config.mode == Mode::Off {
            return StandbyOutcome::Skipped("обход не активен");
        }
        let Some(active_id) = self.active_strategy.clone() else {
            return StandbyOutcome::Skipped("нет активной стратегии");
        };
        if self.engine.running_strategy() != Some(active_id.as_str()) {
            return StandbyOutcome::Skipped("движок не запущен");
        }
        let targets = self.resolve_targets(&[]);
        if targets.is_empty() {
            return StandbyOutcome::Skipped("нет активных сервисов для DPI");
        }
        if let Some(standby) = &self.standby {
            if self.standby_valid_at(now, &targets, &active_id) && standby.id != active_id {
                return StandbyOutcome::Skipped("standby уже проверен");
            }
        }
        if let Some(last_attempt) = self.last_standby_attempt_at {
            if !interval_elapsed(last_attempt, now, self.standby_retry_cooldown_secs()) {
                return StandbyOutcome::Skipped("cooldown standby");
            }
        }
        let Some(committed) = self.active_committed_at else {
            return StandbyOutcome::Skipped("стратегия ещё не применена");
        };
        if !interval_elapsed(committed, now, STANDBY_STABILITY_SECS) {
            return StandbyOutcome::Skipped("сеть стабильна менее 60 с");
        }
        self.standby = None;
        self.last_standby_attempt_at = Some(now);
        // Подготавливаем композиции (из истории и свежие из фрагментов), чтобы
        // standby мог конкурировать с seed-профилями.
        let _ = self.cache_history_recipe_candidate(&targets);
        let _ = self.cache_composed_candidates(&targets);
        let Some(candidate) = self.next_standby_candidate(&targets) else {
            self.log(
                LogLevel::Debug,
                "standby: подходящих кандидатов нет — повторим позже",
            );
            return StandbyOutcome::NoCandidate;
        };
        self.standby_tried.push(candidate.clone());
        let control_index = self.canary_rotation as usize;
        self.log(
            LogLevel::Info,
            format!("standby: фоновая проверка кандидата «{candidate}»"),
        );
        if let Err(error) = self.stop_engine_clean() {
            self.log(
                LogLevel::Warn,
                format!("standby: ошибка остановки движка перед проверкой: {error}"),
            );
        }
        let mut score = 0.0;
        let mut score_v2: Option<f64> = None;
        let mut passed = true;
        let mut reason = String::new();
        if let Err(error) = self.start_strategy_engine(&candidate) {
            passed = false;
            reason = format!("не запустилась: {error}");
        } else if self.engine.running_strategy() != Some(candidate.as_str()) {
            passed = false;
            reason = "движок не подтвердил запуск".to_owned();
        } else {
            let probes = self.collect_validation_probes(&targets, control_index);
            let mut run = CandidateRun::default();
            for health_probe in probes {
                let result = self.execute_probe(&health_probe.service_id, &health_probe.probe);
                if health_probe.control {
                    let probe_ok = probe_pass(&health_probe.probe, &result);
                    run.controls.push(RunProbe::from_result(
                        &health_probe.service_id,
                        &health_probe.probe,
                        &result,
                    ));
                    if !probe_ok {
                        passed = false;
                        reason = format!(
                            "контроль {}/{}: {}",
                            health_probe.service_id,
                            health_probe.probe.name,
                            result_failure_class(&result)
                        );
                        break;
                    }
                } else {
                    let probe_ok = probe_pass(&health_probe.probe, &result);
                    run.targets.push(RunProbe::from_result(
                        &health_probe.service_id,
                        &health_probe.probe,
                        &result,
                    ));
                    if !probe_ok {
                        passed = false;
                        reason = format!(
                            "цель {}/{}: {}",
                            health_probe.service_id,
                            health_probe.probe.name,
                            result_failure_class(&result)
                        );
                        break;
                    }
                }
            }
            if passed {
                let verdict = evaluate_candidate(&[run]);
                if verdict.passed && !verdict.flaky {
                    score = verdict.score;
                    score_v2 = verdict.score_v2;
                } else {
                    passed = false;
                    reason = "пробы кандидата не зелёные".to_owned();
                }
            }
        }
        let _ = self.stop_engine_clean();
        // Восстанавливаем активную стратегию в любом случае (fail-open: не
        // оставляем систему без обхода из-за фоновой проверки).
        let restored = self.start_strategy_engine(&active_id).is_ok()
            && self.engine.running_strategy() == Some(active_id.as_str());
        if passed && restored {
            self.standby = Some(StandbyState {
                id: candidate.clone(),
                validated_at: now,
                score,
                score_v2,
            });
            self.standby_failures = 0;
            self.standby_tried.clear();
            self.log(
                LogLevel::Info,
                format!("standby: кандидат «{candidate}» проверен (score {score:.3}), активная «{active_id}» сохранена"),
            );
            return StandbyOutcome::Validated {
                strategy_id: candidate,
                score,
            };
        }
        if passed && !restored {
            // Активная не поднялась, а кандидат проверен — аварийно переключаемся
            // на кандидата, чтобы не остаться без обхода.
            let _ = self.stop_engine_clean();
            if self.start_strategy_engine(&candidate).is_ok()
                && self.engine.running_strategy() == Some(candidate.as_str())
            {
                self.active_strategy = Some(candidate.clone());
                for target in &targets {
                    self.set_runtime(
                        target,
                        ServiceRuntime::Dpi {
                            strategy_id: candidate.clone(),
                        },
                    );
                }
                self.record_history_best(&targets, &candidate, score_v2);
                self.note_strategy_committed(now);
                self.set_health_healthy(now);
                self.push_incident(
                    now,
                    IncidentAction::StandbySwitch,
                    IncidentOutcome::SwitchedStandby,
                    Some(active_id),
                    Some(candidate.clone()),
                    Some("активная стратегия не поднялась — включён standby".to_owned()),
                );
                return StandbyOutcome::Validated {
                    strategy_id: candidate,
                    score,
                };
            }
            self.active_strategy = None;
            let _ = self.stop_engine_clean();
            self.set_health_unhealthy(now, ProbeClass::Engine);
            return StandbyOutcome::Failed {
                strategy_id: candidate,
                reason: "не удалось восстановить активную стратегию".to_owned(),
            };
        }
        self.standby = None;
        self.standby_failures = self.standby_failures.saturating_add(1);
        if !restored {
            self.active_strategy = None;
            let _ = self.stop_engine_clean();
            self.set_health_unhealthy(now, ProbeClass::Engine);
        }
        self.log(
            LogLevel::Warn,
            format!(
                "standby: кандидат «{candidate}» не прошёл проверку ({reason}) — standby очищен"
            ),
        );
        StandbyOutcome::Failed {
            strategy_id: candidate,
            reason,
        }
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
            // Сон/гибернация не должны превращаться в серию провалов; standby
            // сбрасывается и будет перепроверен после новой стабилизации.
            self.control_streak = 0;
            self.target_streaks.clear();
            self.reset_canary_streaks();
            self.canary_failure_first_at = None;
            self.degraded_since = None;
            self.standby = None;
            self.last_standby_attempt_at = None;
            self.last_canary_at = None;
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
        self.reset_health2_state();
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

    /// Применяет миграцию истории стратегий к актуальной `HISTORY_VERSION`
    /// при инициализации/загрузке состояния; возвращает `true`, если история изменена.
    ///
    /// Для очень старых состояний (`< 2`) очищаются `bad_strategies`/`bad_fragments`
    /// (могли быть накоплены из-за прежней пробы `youtube_video`); миграция
    /// `2 → 3` аддитивна и сохраняет `best`/`bad`/`best_score_v2`/рецепт.
    pub fn migrate_history_if_needed(&mut self) -> bool {
        let old_version = self.state.network.history_version;
        if !self.state.network.migrate_history() {
            return false;
        }
        if old_version < 2 {
            self.log(
                LogLevel::Warn,
                "история стратегий сброшена после обновления проб (bad_strategies очищены)",
            );
        } else {
            self.log(
                LogLevel::Info,
                format!(
                    "история стратегий обновлена до версии {} (композитор)",
                    perehod_common::HISTORY_VERSION
                ),
            );
        }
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
        self.profiles
            .iter()
            .find(|profile| profile.id == id)
            .or_else(|| self.composed.get(id).map(|entry| &entry.profile))
    }

    /// Запускает движок, предварительно зарегистрировав собранный профиль
    /// композиции (если `strategy_id` — композиция; при необходимости сначала
    /// поднимает её из `best_recipe` истории).
    fn start_strategy_engine(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        if !self.composed.contains_key(strategy_id) && self.profile(strategy_id).is_none() {
            self.prepare_composed_for_id(strategy_id);
        }
        if let Some(profile) = self
            .composed
            .get(strategy_id)
            .map(|entry| entry.profile.clone())
        {
            self.engine.register_profile(&profile);
        }
        self.engine.start(strategy_id)
    }

    /// Собирает композицию из рецепта текущим контекстом (без кэширования).
    fn compose_from_recipe(
        &self,
        recipe: &StrategyRecipe,
    ) -> Result<ComposedStrategy, ComposeError> {
        let Some(ctx) = self.compose_context.as_ref() else {
            return Err(ComposeError::FragmentsUnavailable);
        };
        compose_recipe(recipe, &self.fragments, ctx)
    }

    /// Генерирует кандидатов-композиции для целей (с учётом `bad_fragments`).
    fn generated_composed_candidates(&self, targets: &[String]) -> Vec<ComposedCandidate> {
        let Some(ctx) = self.compose_context.as_ref() else {
            return Vec::new();
        };
        if self.fragments.is_empty() {
            return Vec::new();
        }
        let mut bad: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (service, history) in &self.state.network.history {
            if !history.bad_fragments.is_empty() {
                bad.insert(
                    service.clone(),
                    history.bad_fragments.iter().cloned().collect(),
                );
            }
        }
        compose_candidates(targets, &self.fragments, ctx, Some(&bad))
    }

    /// Проверяет и кэширует собранный кандидат; пропускает коллизии с seed и
    /// помеченные плохими композиции. Возвращает `id`, если профиль в кэше.
    fn cache_composed_candidate(
        &mut self,
        candidate: ComposedCandidate,
        targets: &[String],
    ) -> Option<String> {
        let id = candidate.profile.id.clone();
        if self.profiles.iter().any(|profile| profile.id == id) {
            return None;
        }
        if strategy_is_bad(&self.state.network.history, &id, targets) {
            return None;
        }
        if !self.composed.contains_key(&id) {
            let fragments_text = candidate.fragment_ids.join(", ");
            self.log(
                LogLevel::Info,
                format!("композиция: собран кандидат «{id}» из фрагментов: {fragments_text}"),
            );
            for warning in &candidate.warnings {
                self.log(LogLevel::Warn, format!("композиция «{id}»: {warning}"));
            }
            self.composed.insert(
                id.clone(),
                ComposedEntry {
                    recipe: candidate.recipe,
                    profile: candidate.profile,
                    fragment_ids: candidate.fragment_ids,
                    warnings: candidate.warnings,
                },
            );
        }
        Some(id)
    }

    /// Генерирует и кэширует свежих кандидатов-композиций для целей.
    fn cache_composed_candidates(&mut self, targets: &[String]) -> Vec<String> {
        let candidates = self.generated_composed_candidates(targets);
        if candidates.is_empty() {
            return Vec::new();
        }
        let mut ids = Vec::new();
        for candidate in candidates {
            if let Some(id) = self.cache_composed_candidate(candidate, targets) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }

    /// Варианты `best_recipe` из истории целевых сервисов, прошедшие сборку,
    /// покрытие всех целей и проверку «не плохая».
    fn history_composed_options(
        &self,
        targets: &[String],
    ) -> Vec<(String, StrategyRecipe, ComposedStrategy)> {
        if self.compose_context.is_none() || self.fragments.is_empty() {
            return Vec::new();
        }
        let mut options: Vec<(String, StrategyRecipe, ComposedStrategy)> = Vec::new();
        for target in targets {
            let Some(history) = self.state.network.history.get(target) else {
                continue;
            };
            let Some(recipe) = history.best_recipe.as_ref() else {
                continue;
            };
            let Ok(composed) = self.compose_from_recipe(recipe) else {
                continue;
            };
            let id = composed.profile.id.clone();
            if let Some(best) = history.best_strategy.as_deref() {
                if best != id {
                    continue;
                }
            }
            if !strategy_covers_all(&composed.profile, targets) {
                continue;
            }
            if strategy_is_bad(&self.state.network.history, &id, targets) {
                continue;
            }
            let mut normalized = recipe.clone();
            normalized.id = Some(id.clone());
            options.push((id, normalized, composed));
        }
        options
    }

    /// `id` лучшего рецепта из истории по числу целевых сервисов (при равенстве —
    /// первый по порядку целей).
    fn history_recipe_candidate_id(&self, targets: &[String]) -> Option<String> {
        let options = self.history_composed_options(targets);
        if options.is_empty() {
            return None;
        }
        let mut counts: Vec<(String, usize)> = Vec::new();
        for (id, _, _) in &options {
            match counts.iter_mut().find(|(existing, _)| existing == id) {
                Some((_, count)) => *count += 1,
                None => counts.push((id.clone(), 1)),
            }
        }
        let mut chosen: Option<&str> = None;
        let mut chosen_count = 0usize;
        for (id, count) in &counts {
            if *count > chosen_count {
                chosen_count = *count;
                chosen = Some(id.as_str());
            }
        }
        chosen.map(str::to_owned)
    }

    /// Собирает и кэширует лучший рецепт из истории (для быстрого пути подбора
    /// и warm standby). Возвращает `id` профиля композиции.
    fn cache_history_recipe_candidate(&mut self, targets: &[String]) -> Option<String> {
        let options = self.history_composed_options(targets);
        if options.is_empty() {
            return None;
        }
        let best_id = self.history_recipe_candidate_id(targets)?;
        let (_, recipe, composed) = options.into_iter().find(|(id, _, _)| id == &best_id)?;
        if self.profiles.iter().any(|profile| profile.id == best_id) {
            return None;
        }
        if !self.composed.contains_key(&best_id) {
            let fragments_text = composed.fragment_ids.join(", ");
            self.log(
                LogLevel::Info,
                format!("композиция: восстановлена из истории «{best_id}»: {fragments_text}"),
            );
            self.composed.insert(
                best_id.clone(),
                ComposedEntry {
                    recipe,
                    profile: composed.profile,
                    fragment_ids: composed.fragment_ids,
                    warnings: composed.warnings,
                },
            );
        }
        Some(best_id)
    }

    /// Поднимает композицию по `id` из `best_recipe` истории (для
    /// `apply_candidate_with_progress` после `startup_best_candidate`).
    fn prepare_composed_for_id(&mut self, id: &str) -> bool {
        if self.composed.contains_key(id) {
            return true;
        }
        let recipes: Vec<StrategyRecipe> = self
            .state
            .network
            .history
            .values()
            .filter_map(|history| history.best_recipe.clone())
            .collect();
        if recipes.is_empty() || self.compose_context.is_none() || self.fragments.is_empty() {
            return false;
        }
        for recipe in recipes {
            let Ok(composed) = self.compose_from_recipe(&recipe) else {
                continue;
            };
            if composed.profile.id != id {
                continue;
            }
            if self.profiles.iter().any(|profile| profile.id == id) {
                return false;
            }
            let mut normalized = recipe;
            normalized.id = Some(id.to_owned());
            self.composed.insert(
                id.to_owned(),
                ComposedEntry {
                    recipe: normalized,
                    profile: composed.profile,
                    fragment_ids: composed.fragment_ids,
                    warnings: composed.warnings,
                },
            );
            return true;
        }
        false
    }

    /// Полный список кандидатов автоподбора: лучший рецепт из истории →
    /// кандидаты-композиции → seed-профили (best seed первым). При отсутствии
    /// кандидатов пробует вылечить историю и повторить.
    fn collect_pick_candidate_ids(&mut self, targets: &[String]) -> Vec<String> {
        let mut result = Vec::new();
        let push = |result: &mut Vec<String>, id: String| {
            if !result.contains(&id) {
                result.push(id);
            }
        };
        if let Some(id) = self.cache_history_recipe_candidate(targets) {
            push(&mut result, id);
        }
        for id in self.cache_composed_candidates(targets) {
            push(&mut result, id);
        }
        for id in self.eligible_candidates_for(targets) {
            push(&mut result, id);
        }
        if result.is_empty() && self.reset_target_bad_strategies_if_all_blocked(targets) {
            if let Some(id) = self.cache_history_recipe_candidate(targets) {
                push(&mut result, id);
            }
            for id in self.cache_composed_candidates(targets) {
                push(&mut result, id);
            }
            for id in self.eligible_candidates_for(targets) {
                push(&mut result, id);
            }
        }
        result
    }

    /// Записывает победителя в историю целевых сервисов (включая провенанс
    /// композиции: `best_fragments`/`best_recipe`/`best_recipe_id`).
    fn record_history_best(
        &mut self,
        targets: &[String],
        strategy_id: &str,
        score_v2: Option<f64>,
    ) {
        let composed = self
            .composed
            .get(strategy_id)
            .map(|entry| (entry.recipe.clone(), entry.fragment_ids.clone()));
        for target in targets {
            let best_fragments = match &composed {
                Some((recipe, used)) => recipe_fragments_for_service(recipe, target, used),
                None => Vec::new(),
            };
            let entry = self
                .state
                .network
                .history
                .entry(target.clone())
                .or_default();
            entry.best_strategy = Some(strategy_id.to_owned());
            entry.best_score_v2 = score_v2;
            entry.bad_strategies.retain(|bad| bad != strategy_id);
            entry.best_fragments = best_fragments;
            match &composed {
                Some((recipe, _)) => {
                    let mut normalized = recipe.clone();
                    normalized.id = Some(strategy_id.to_owned());
                    entry.best_recipe = Some(normalized);
                    entry.best_recipe_id = Some(strategy_id.to_owned());
                }
                None => {
                    entry.best_recipe = None;
                    entry.best_recipe_id = None;
                }
            }
        }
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
        self.last_probe_results.clear();
    }

    /// Сбрасывает состояние Health 2.0 (канарейка, standby, NoInternet, backoff).
    fn reset_health2_state(&mut self) {
        self.last_canary_at = None;
        self.last_canary_call_at = None;
        self.canary_stable_cycles = 0;
        self.canary_failure_streak = 0;
        self.canary_retry_at = None;
        self.canary_retry_control_index = None;
        self.canary_failure_first_at = None;
        self.standby = None;
        self.last_standby_attempt_at = None;
        self.standby_failures = 0;
        self.standby_tried.clear();
        self.active_committed_at = None;
        self.no_internet_suspended = None;
        self.no_internet_since = None;
        self.recovery_time_ms = None;
        self.consecutive_repick_failures = 0;
        self.last_auto_restart_at = None;
    }

    /// Сбрасывает только серии/ретраи канарейки (например, после сна).
    fn reset_canary_streaks(&mut self) {
        self.canary_failure_streak = 0;
        self.canary_retry_at = None;
        self.canary_retry_control_index = None;
        self.canary_stable_cycles = 0;
    }

    fn canary_interval_secs(&self) -> u64 {
        let degraded = self.canary_failure_streak > 0 || self.no_internet_suspended.is_some();
        canary_interval_secs(self.canary_stable_cycles, degraded)
    }

    fn incident_count_recent(&self) -> u32 {
        if let Some(count) = self.incident_count_override {
            return count;
        }
        let reference = self.last_canary_call_at.or(self.last_tick_at);
        let Some(reference) = reference else {
            return self.incident_emit_times.len() as u32;
        };
        let cutoff = reference
            .checked_sub(Duration::from_secs(24 * 60 * 60))
            .unwrap_or(UNIX_EPOCH);
        self.incident_emit_times
            .iter()
            .filter(|time| **time >= cutoff && **time <= reference)
            .count() as u32
    }

    fn push_incident(
        &mut self,
        now: SystemTime,
        action: IncidentAction,
        outcome: IncidentOutcome,
        active_strategy: Option<String>,
        candidate: Option<String>,
        message: Option<String>,
    ) {
        // В инцидент в первую очередь попадают последние неуспешные/неизвестные
        // пробы (доказательство сбоя), затем свежие успешные — всего до лимита.
        let mut selected_indices: Vec<usize> = Vec::new();
        for (index, probe) in self.last_probe_results.iter().enumerate().rev() {
            if !probe.result.is_ok() && selected_indices.len() < INCIDENT_PROBE_LIMIT {
                selected_indices.push(index);
            }
        }
        for (index, probe) in self.last_probe_results.iter().enumerate().rev() {
            if probe.result.is_ok() && selected_indices.len() < INCIDENT_PROBE_LIMIT {
                selected_indices.push(index);
            }
        }
        selected_indices.sort_unstable();
        let probes: Vec<IncidentProbe> = selected_indices
            .into_iter()
            .filter_map(|index| self.last_probe_results.get(index))
            .map(|probe| {
                IncidentProbe::from_result(
                    probe.service.clone(),
                    probe.probe.clone(),
                    &probe.result,
                )
            })
            .collect();
        let network_id = {
            let id = self.state.network.fingerprint.trim();
            (!id.is_empty()).then(|| id.to_owned())
        };
        let draft = IncidentDraft {
            timestamp: now,
            at: format_rfc3339(now),
            network_id,
            active_strategy,
            candidate,
            probes,
            action,
            outcome,
            message,
        };
        self.incident_drafts.push(draft);
        self.incident_emit_times.push_back(now);
        while self.incident_emit_times.len() > 64 {
            self.incident_emit_times.pop_front();
        }
    }

    fn record_last_probe(&mut self, service_id: &str, probe: &ProbeDef, result: &ProbeResult) {
        if self.last_probe_results.len() >= 32 {
            self.last_probe_results.pop_front();
        }
        self.last_probe_results.push_back(LastProbeResult {
            service: service_id.to_owned(),
            probe: probe.name.clone(),
            result: result.clone(),
        });
    }

    fn update_recovery_metric(&mut self, now: SystemTime) {
        if let Some(start) = self
            .canary_failure_first_at
            .or(self.no_internet_since)
            .or(self.degraded_since)
        {
            let elapsed = now
                .duration_since(start)
                .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
                .unwrap_or(0);
            self.recovery_time_ms = Some(elapsed);
        }
        self.canary_failure_first_at = None;
        self.no_internet_since = None;
        self.degraded_since = None;
    }

    /// Момент, когда стратегия была успешно применена (для 60-секундной
    /// стабильности перед проверкой standby).
    fn note_strategy_committed(&mut self, now: SystemTime) {
        self.active_committed_at = Some(now);
        self.last_canary_at = Some(now);
        self.canary_stable_cycles = 0;
        self.canary_failure_streak = 0;
        self.canary_retry_at = None;
        self.canary_retry_control_index = None;
        self.standby = None;
        self.last_standby_attempt_at = None;
        self.standby_failures = 0;
        self.standby_tried.clear();
        self.no_internet_suspended = None;
        self.consecutive_repick_failures = 0;
        self.update_recovery_metric(now);
    }

    fn standby_valid_at(&self, now: SystemTime, targets: &[String], active_id: &str) -> bool {
        let Some(standby) = &self.standby else {
            return false;
        };
        if standby.id == active_id {
            return false;
        }
        let fresh = now
            .duration_since(standby.validated_at)
            .map(|elapsed| elapsed.as_secs() <= STANDBY_MAX_AGE_SECS)
            .unwrap_or(false);
        if !fresh {
            return false;
        }
        let Some(profile) = self.profile(&standby.id) else {
            return false;
        };
        if !strategy_covers_all(profile, targets) {
            return false;
        }
        !strategy_is_bad(&self.state.network.history, &standby.id, targets)
    }

    /// Следующий кандидат для warm standby: лучший рецепт/`best` → свежие
    /// композиции → seed-профили, исключая текущую активную стратегию и
    /// помеченные плохими/уже проверенные.
    fn next_standby_candidate(&self, targets: &[String]) -> Option<String> {
        if self.standby_tried.len() >= STANDBY_MAX_ATTEMPTS_PER_COMMIT {
            return None;
        }
        let active = self.active_strategy.as_deref();
        let mut order: Vec<String> = Vec::new();
        let push = |order: &mut Vec<String>, id: String| {
            if !order.contains(&id) {
                order.push(id);
            }
        };
        if let Some(best) = self.history_recipe_candidate_id(targets) {
            push(&mut order, best);
        }
        for (id, entry) in &self.composed {
            if !strategy_covers_all(&entry.profile, targets) {
                continue;
            }
            if strategy_is_bad(&self.state.network.history, id, targets) {
                continue;
            }
            push(&mut order, id.clone());
        }
        let mut seed = self.eligible_candidates_for(targets);
        // Явный приоритет: лучшая seed-стратегия из истории (если не активна).
        if let Some(best) = self.history_best_candidate(targets) {
            if let Some(position) = seed.iter().position(|id| id == &best) {
                let id = seed.remove(position);
                seed.insert(0, id);
            }
        }
        for id in seed {
            push(&mut order, id);
        }
        order.into_iter().find(|id| {
            Some(id.as_str()) != active && !self.standby_tried.iter().any(|tried| tried == id)
        })
    }

    /// Текущий cooldown повторной проверки standby с экспоненциальным backoff.
    fn standby_retry_cooldown_secs(&self) -> u64 {
        let shift = self.standby_failures.min(4);
        STANDBY_RETRY_COOLDOWN_SECS
            .saturating_mul(1u64 << shift)
            .min(STANDBY_RETRY_COOLDOWN_MAX_SECS)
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
        // Пауза — не провал: серии/ретраи канарейки и health сбрасываются, чтобы
        // после возобновления не накопить ложный «второй подряд» сбой.
        self.control_streak = 0;
        self.target_streaks.clear();
        self.reset_canary_streaks();
        self.canary_failure_first_at = None;
        self.degraded_since = None;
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
            let Some(profile) = self.profiles.iter().find(|profile| profile.id == best) else {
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
        self.finish_probe_result(service_id, probe, result)
    }

    /// Проба с ограничением времени `max_ms` (для бюджета подбора).
    fn execute_probe_bounded(
        &mut self,
        service_id: &str,
        probe: &ProbeDef,
        max_ms: u32,
    ) -> ProbeResult {
        let result = self.probes.run_with_timeout(service_id, probe, max_ms);
        self.finish_probe_result(service_id, probe, result)
    }

    fn finish_probe_result(
        &mut self,
        service_id: &str,
        probe: &ProbeDef,
        result: ProbeResult,
    ) -> ProbeResult {
        self.record_last_probe(service_id, probe, &result);
        self.events.push(CoreEvent::ProbeResult(ProbeResultEvent {
            service_id: service_id.to_owned(),
            probe: probe.name.clone(),
            result: result.clone(),
        }));
        result
    }

    /// Остаток бюджета подбора, мс (0, если бюджет исчерпан).
    fn pick_remaining_ms(&self, started: Duration, budget_ms: u64) -> u64 {
        let elapsed = (self.pick_clock)().saturating_sub(started);
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        budget_ms.saturating_sub(elapsed_ms)
    }

    /// Выполняет пробу в рамках бюджета подбора: не стартует пробу, если остаток
    /// меньше [`PICK_PROBE_MIN_REMAINING_MS`] + [`PICK_COMMIT_RESERVE_MS`]; при
    /// нехватке времени сужает таймаут пробы. Возвращает `None`, если проба была
    /// прервана бюджетом (таймаут из-за суженного лимита — не реальный провал).
    #[allow(clippy::too_many_arguments)]
    fn run_budgeted_probe(
        &mut self,
        service_id: &str,
        probe: &ProbeDef,
        pick_started: Duration,
        budget_ms: u64,
    ) -> Option<ProbeResult> {
        let remaining = self.pick_remaining_ms(pick_started, budget_ms);
        let max_ms = remaining.saturating_sub(PICK_COMMIT_RESERVE_MS);
        if max_ms < PICK_PROBE_MIN_REMAINING_MS {
            return None;
        }
        let declared_ms = probe
            .timeout_ms
            .filter(|value| *value > 0)
            .map(u64::from)
            .unwrap_or(PICK_DEFAULT_PROBE_TIMEOUT_MS);
        let clamped = declared_ms > max_ms;
        let result = if clamped {
            let limit = u32::try_from(max_ms).unwrap_or(u32::MAX);
            self.execute_probe_bounded(service_id, probe, limit)
        } else {
            self.execute_probe(service_id, probe)
        };
        if clamped && result.class() == Some(ProbeClass::Timeout) {
            // Таймаут из-за суженного бюджетом лимита — не провал кандидата.
            return None;
        }
        Some(result)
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
        let pick_started = (self.pick_clock)();
        let budget_ms = self.pick_budget_ms;
        let max_passed = self.pick_max_passed_candidates;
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
        // Кандидаты, прошедшие pass-гейт (сравниваются по score_v2, не более
        // pick_max_passed_candidates).
        let mut passed_candidates: Vec<(String, CandidateVerdict)> = Vec::new();
        // Кандидаты, набравшие порог провалов в этом подборе. В историю они попадут
        // только если подбор найдёт рабочую стратегию (см. commit ниже).
        let mut pending_bad: Vec<(String, String)> = Vec::new();
        let mut budget_stop_reason: Option<String> = None;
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
            if passed_candidates.len() >= max_passed {
                break;
            }
            let remaining = self.pick_remaining_ms(pick_started, budget_ms);
            if !passed_candidates.is_empty() && remaining < PICK_SECOND_CANDIDATE_MIN_REMAINING_MS {
                self.log(
                    LogLevel::Info,
                    format!(
                        "{action_label}: бюджет подбора — осталось {remaining} мс (< {PICK_SECOND_CANDIDATE_MIN_REMAINING_MS} мс), следующий кандидат не проверяется; выбран лучший из прошедших"
                    ),
                );
                break;
            }
            if remaining < PICK_COMMIT_RESERVE_MS + PICK_PROBE_MIN_REMAINING_MS {
                let reason = format!(
                    "бюджет подбора исчерпан ({budget_ms} мс, осталось {remaining} мс) — прошедших кандидатов нет"
                );
                self.log(LogLevel::Warn, format!("{action_label}: {reason}"));
                budget_stop_reason = Some(reason);
                break;
            }
            self.log(
                LogLevel::Info,
                format!("{action_label}: пробуем стратегию «{candidate_id}»"),
            );
            let mut candidate_update =
                PickProgressUpdate::running(candidate_index, candidate_total, 0, runs_total);
            candidate_update.candidate_id = Some(candidate_id.clone());
            progress(candidate_update);
            if let Err(error) = self.start_strategy_engine(candidate_id) {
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
            let mut budget_aborted = false;
            'runs: for run_offset in 0..SCORING_RUNS {
                let run_number = (run_offset + 1) as u8;
                let remaining = self.pick_remaining_ms(pick_started, budget_ms);
                if remaining < PICK_COMMIT_RESERVE_MS + PICK_PROBE_MIN_REMAINING_MS {
                    budget_aborted = true;
                    break 'runs;
                }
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
                        let Some(result) =
                            self.run_budgeted_probe(service_id, probe, pick_started, budget_ms)
                        else {
                            budget_aborted = true;
                            break 'runs;
                        };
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
                        let Some(result) =
                            self.run_budgeted_probe(service_id, probe, pick_started, budget_ms)
                        else {
                            budget_aborted = true;
                            break 'runs;
                        };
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
                if control_red.is_some() || budget_aborted {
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

            if budget_aborted {
                if let Err(error) = self.stop_engine_clean() {
                    self.log(
                        LogLevel::Error,
                        format!(
                            "{action_label}: ошибка остановки движка после «{candidate_id}»: {error}"
                        ),
                    );
                }
                let reason = format!(
                    "бюджет подбора ({budget_ms} мс) исчерпан во время проверки «{candidate_id}» — кандидат не оценён"
                );
                self.log(LogLevel::Info, format!("{action_label}: {reason}"));
                if passed_candidates.is_empty() {
                    budget_stop_reason = Some(format!(
                        "бюджет подбора исчерпан ({budget_ms} мс) — прошедших кандидатов нет"
                    ));
                }
                break;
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
                        "{action_label}: стратегия «{candidate_id}» прошла все прогоны (score {:.3}, score_v2 {:.3})",
                        verdict.score,
                        verdict.score_v2.unwrap_or(0.0)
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
            let mut eval_update = PickProgressUpdate::running(
                candidate_index,
                candidate_total,
                runs_total,
                runs_total,
            );
            eval_update.candidate_id = Some(candidate_id.clone());
            eval_update.score = Some(verdict.score);
            eval_update.score_v2 = verdict.score_v2;
            progress(eval_update);
            evaluated.push((candidate_id.clone(), verdict.clone()));
            if !candidate_passed {
                continue;
            }
            passed_candidates.push((candidate_id.clone(), verdict));
            if cancel.load(Ordering::SeqCst) {
                return self.finish_cancelled(
                    targets,
                    &previous_strategy,
                    previous_working,
                    &previous_runtimes,
                    action_label,
                );
            }
            if passed_candidates.len() >= max_passed {
                self.log(
                    LogLevel::Info,
                    format!(
                        "{action_label}: достигнут лимит прошедших кандидатов ({max_passed}) — сравнение завершено"
                    ),
                );
                break;
            }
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

        if !passed_candidates.is_empty() {
            // Выбор победителя среди прошедших: score_v2 → старый score → меньшая
            // средняя задержка → порядок seed (см. scoring::ranked_candidates).
            let verdicts: Vec<CandidateVerdict> = passed_candidates
                .iter()
                .map(|(_, verdict)| verdict.clone())
                .collect();
            let order = ranked_candidates(&verdicts);
            let mut committed: Option<(String, CandidateVerdict)> = None;
            for index in order {
                let (candidate_id, verdict) = &passed_candidates[index];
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
                    continue;
                }
                if let Err(error) = self.start_strategy_engine(candidate_id) {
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
                committed = Some((candidate_id.clone(), verdict.clone()));
                break;
            }
            if let Some((committed_id, verdict)) = committed {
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
                }
                self.record_history_best(targets, &committed_id, verdict.score_v2);
                if self.composed.contains_key(&committed_id) {
                    self.log(
                        LogLevel::Info,
                        format!("{action_label}: стратегия «{committed_id}» собрана композитором"),
                    );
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
                self.note_strategy_committed(now);
                self.health = HealthSummary {
                    healthy: true,
                    last_check_at: Some(format_rfc3339(now)),
                    last_failure: None,
                    ..HealthSummary::default()
                };
                let score_text = match verdict.score_v2 {
                    Some(score_v2) => {
                        format!("score {:.3}, score_v2 {score_v2:.3}", verdict.score)
                    }
                    None => format!("score {:.3}", verdict.score),
                };
                self.log(
                    LogLevel::Info,
                    format!(
                        "{action_label}: стратегия «{committed_id}» выбрана и включена ({score_text})"
                    ),
                );
                return PickOutcome::Dpi {
                    strategy_id: committed_id,
                    score: verdict.score,
                    score_v2: verdict.score_v2,
                };
            }
            return self.finish_without_candidate(
                targets,
                &previous_strategy,
                previous_working,
                &previous_runtimes,
                false,
                allow_proxy_fallback,
                "не удалось запустить выбранную стратегию".to_owned(),
            );
        }

        let had_budget_reason = budget_stop_reason.is_some();
        let reason = budget_stop_reason
            .unwrap_or_else(|| "ни один DPI-кандидат не прошёл проверку".to_owned());
        if !had_budget_reason {
            self.log(
                LogLevel::Warn,
                format!("{action_label}: ни один кандидат не прошёл все прогоны"),
            );
        }
        let previous_failed = previous_strategy
            .as_ref()
            .map(|prev| {
                evaluated
                    .iter()
                    .any(|(id, verdict)| id == prev && !verdict.passed)
            })
            .unwrap_or(false);
        self.finish_without_candidate(
            targets,
            &previous_strategy,
            previous_working,
            &previous_runtimes,
            previous_failed,
            allow_proxy_fallback,
            reason,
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
        if self.start_strategy_engine(previous_id).is_err()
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
        self.active_committed_at = None;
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
        self.active_committed_at = None;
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

    fn protected_controls(&self) -> Vec<(String, ProbeDef)> {
        self.services
            .iter()
            .filter(|service| service.policy.protected)
            .filter_map(|service| {
                let probe = service
                    .probes
                    .iter()
                    .find(|probe| probe.kind != ProbeKind::YoutubeVideo)?;
                let mut control = probe.clone();
                control.timeout_ms = Some(
                    probe
                        .timeout_ms
                        .unwrap_or(CANARY_PROBE_TIMEOUT_MS)
                        .min(CANARY_PROBE_TIMEOUT_MS),
                );
                Some((service.id.clone(), control))
            })
            .collect()
    }

    fn collect_canary_probes(&self, targets: &[String], control_index: usize) -> Vec<HealthProbe> {
        let mut probes = Vec::new();
        for target_id in targets {
            let Some(service) = self.service(target_id) else {
                continue;
            };
            if let Some(probe) = canary_probe_for_service(service) {
                probes.push(HealthProbe {
                    service_id: service.id.clone(),
                    probe,
                    control: false,
                });
            }
        }
        let controls = self.protected_controls();
        if !controls.is_empty() {
            let (service_id, probe) = controls[control_index % controls.len()].clone();
            probes.push(HealthProbe {
                service_id,
                probe,
                control: true,
            });
        }
        probes
    }

    fn run_light_probes(&mut self, targets: &[String], control_index: usize) -> LightProbeOutcome {
        let probes = self.collect_canary_probes(targets, control_index);
        let mut outcome = LightProbeOutcome::default();
        for health_probe in probes {
            let result = self.execute_probe(&health_probe.service_id, &health_probe.probe);
            if probe_pass(&health_probe.probe, &result) {
                self.health_unknown_logged.remove(&(
                    health_probe.service_id.clone(),
                    health_probe.probe.name.clone(),
                ));
                continue;
            }
            let class = result_failure_class(&result);
            if matches!(&result, ProbeResult::Unknown) {
                let key = (
                    health_probe.service_id.clone(),
                    health_probe.probe.name.clone(),
                );
                if self.health_unknown_logged.insert(key) {
                    self.log(
                        LogLevel::Warn,
                        format!(
                            "канарейка: проба {}/{} недоступна (Unknown)",
                            health_probe.service_id, health_probe.probe.name
                        ),
                    );
                }
                continue;
            }
            outcome.ok = false;
            if outcome.first_class.is_none() {
                outcome.first_class = Some(class);
            }
            if health_probe.control {
                outcome.control_failed = true;
            } else {
                outcome.failed_targets.push(health_probe.service_id);
            }
        }
        outcome
    }

    fn collect_validation_probes(
        &self,
        targets: &[String],
        control_index: usize,
    ) -> Vec<HealthProbe> {
        let mut probes = Vec::new();
        for target_id in targets {
            let Some(service) = self.service(target_id) else {
                continue;
            };
            let probe = service
                .probes
                .iter()
                .find(|probe| !matches!(probe.kind, ProbeKind::YoutubeVideo | ProbeKind::UdpStun))
                .cloned()
                .or_else(|| canary_probe_for_service(service));
            if let Some(mut probe) = probe {
                probe.timeout_ms = Some(
                    probe
                        .timeout_ms
                        .unwrap_or(CANARY_PROBE_TIMEOUT_MS)
                        .min(5000),
                );
                probes.push(HealthProbe {
                    service_id: service.id.clone(),
                    probe,
                    control: false,
                });
            }
        }
        let controls = self.protected_controls();
        if !controls.is_empty() {
            let (service_id, probe) = controls[control_index % controls.len()].clone();
            probes.push(HealthProbe {
                service_id,
                probe,
                control: true,
            });
        }
        probes
    }

    /// Проверяет Direct-контроль (защищённые пробы вне DPI) после остановки движка.
    /// Возвращает `(доступен ли Direct, класс сбоя)`. Пробует до двух контрольных
    /// сервисов, чтобы не принять единичный сбой контроля за отсутствие интернета.
    fn check_direct_canary(&mut self, control_index: usize) -> (bool, Option<ProbeClass>) {
        let controls = self.protected_controls();
        if controls.is_empty() {
            return (true, None);
        }
        let mut last_class = None;
        for attempt in 0..controls.len().min(2) {
            let (service_id, probe) = controls[(control_index + attempt) % controls.len()].clone();
            let result = self.execute_probe(&service_id, &probe);
            if probe_pass(&probe, &result) {
                return (true, None);
            }
            last_class = Some(result_failure_class(&result));
        }
        (false, last_class)
    }

    /// Ожидание возврата сети (после `NoInternet`): лёгкая проверка Direct и
    /// восстановление приостановленной стратегии либо failover без штрафа до возврата.
    fn canary_tick_suspended(&mut self, now: SystemTime) -> CanaryTickResult {
        let Some(suspended) = self.no_internet_suspended.clone() else {
            return CanaryTickResult::Skipped("нет активной стратегии");
        };
        if let Some(last) = self.last_canary_at {
            if !interval_elapsed(last, now, CANARY_DEGRADED_INTERVAL_SECS) {
                return CanaryTickResult::Skipped("интервал канарейки не истёк");
            }
        }
        let control_index = self.canary_rotation as usize;
        let (direct_ok, direct_class) = self.check_direct_canary(control_index);
        self.last_canary_at = Some(now);
        if !direct_ok {
            let class = direct_class.unwrap_or(ProbeClass::Timeout);
            self.set_health_unhealthy(now, class);
            return CanaryTickResult::NoInternet { class };
        }
        let targets = self.resolve_targets(&[]);
        let _ = self.stop_engine_clean();
        let started = self.start_strategy_engine(&suspended).is_ok()
            && self.engine.running_strategy() == Some(suspended.as_str());
        let mut failed_class = ProbeClass::Engine;
        if started {
            let light = self.run_light_probes(&targets, control_index);
            if light.ok {
                self.active_strategy = Some(suspended.clone());
                for target in &targets {
                    self.set_runtime(
                        target,
                        ServiceRuntime::Dpi {
                            strategy_id: suspended.clone(),
                        },
                    );
                }
                self.note_strategy_committed(now);
                self.set_health_healthy(now);
                self.log(
                    LogLevel::Info,
                    format!("сеть вернулась — стратегия «{suspended}» восстановлена"),
                );
                self.toast(ToastLevel::Info, "Интернет вернулся — обход восстановлен");
                self.push_incident(
                    now,
                    IncidentAction::Recovery,
                    IncidentOutcome::Restored,
                    Some(suspended.clone()),
                    None,
                    Some("сеть вернулась, приостановленная стратегия восстановлена".to_owned()),
                );
                return CanaryTickResult::Healthy {
                    recovered_after_retry: true,
                    interval_secs: self.canary_interval_secs(),
                };
            }
            failed_class = light.first_class.unwrap_or(ProbeClass::Engine);
            let failed_targets = if light.failed_targets.is_empty() {
                targets.clone()
            } else {
                light.failed_targets.clone()
            };
            let _ = self.stop_engine_clean();
            self.no_internet_suspended = None;
            let estimate = self.failover_after_direct_ok(
                now,
                &targets,
                &suspended,
                &failed_targets,
                failed_class,
                control_index,
                IncidentAction::Recovery,
            );
            if matches!(estimate, FailoverEstimate::Fallback) {
                self.set_health_unhealthy(now, failed_class);
            }
            return CanaryTickResult::Degraded {
                class: failed_class,
            };
        }
        let _ = self.stop_engine_clean();
        self.no_internet_suspended = None;
        let estimate = self.failover_after_direct_ok(
            now,
            &targets,
            &suspended,
            &targets,
            failed_class,
            control_index,
            IncidentAction::Recovery,
        );
        if matches!(estimate, FailoverEstimate::Fallback) {
            self.set_health_unhealthy(now, failed_class);
        }
        CanaryTickResult::Degraded {
            class: failed_class,
        }
    }

    /// Обработка подтверждённого (2 подряд) провала канарейки.
    fn canary_handle_confirmed(
        &mut self,
        now: SystemTime,
        active_id: &str,
        targets: &[String],
        light: &LightProbeOutcome,
        class: ProbeClass,
        control_index: usize,
    ) -> CanaryTickResult {
        if let Err(error) = self.stop_engine_clean() {
            self.log(
                LogLevel::Error,
                format!("канарейка: не удалось остановить движок: {error}"),
            );
        }
        if self.degraded_since.is_none() {
            self.degraded_since = self.canary_failure_first_at.or(Some(now));
        }
        let (direct_ok, direct_class) = self.check_direct_canary(control_index);
        if !direct_ok {
            let direct_class = direct_class.unwrap_or(class);
            self.suspend_no_internet(
                now,
                active_id.to_owned(),
                targets,
                direct_class,
                IncidentAction::CanaryFailure,
            );
            return CanaryTickResult::NoInternet {
                class: direct_class,
            };
        }
        if light.failed_targets.is_empty() {
            // Провалился только контроль канарейки, но Direct сейчас работает:
            // считаем сбой временным и не штрафуем стратегию.
            if self.start_strategy_engine(active_id).is_ok()
                && self.engine.running_strategy() == Some(active_id)
            {
                self.canary_failure_streak = 0;
                self.canary_retry_at = None;
                self.canary_retry_control_index = None;
                self.canary_stable_cycles = 0;
                self.health_unknown_logged.clear();
                self.set_health_healthy(now);
                self.update_recovery_metric(now);
                self.log(
                    LogLevel::Warn,
                    "канарейка: контрольная проба восстановилась при рабочем Direct — стратегия не штрафуется",
                );
                self.push_incident(
                    now,
                    IncidentAction::CanaryFailure,
                    IncidentOutcome::Ignored,
                    Some(active_id.to_owned()),
                    None,
                    Some("временный сбой контроля при рабочем Direct".to_owned()),
                );
                return CanaryTickResult::Healthy {
                    recovered_after_retry: true,
                    interval_secs: self.canary_interval_secs(),
                };
            }
            let result = self.recover_engine_lost(now, active_id);
            return match result {
                HealthTickResult::SafeMode { .. } => CanaryTickResult::Skipped("SafeMode"),
                _ if self.no_internet_suspended.is_some() => CanaryTickResult::NoInternet {
                    class: ProbeClass::Engine,
                },
                _ => CanaryTickResult::Degraded {
                    class: ProbeClass::Engine,
                },
            };
        }
        let failed_targets = light.failed_targets.clone();
        let estimate = self.failover_after_direct_ok(
            now,
            targets,
            active_id,
            &failed_targets,
            class,
            control_index,
            IncidentAction::CanaryFailure,
        );
        if matches!(estimate, FailoverEstimate::Fallback) {
            self.set_health_unhealthy(now, class);
        }
        CanaryTickResult::Degraded { class }
    }

    /// Восстановление после потери процесса DPI-движка (лимит 1 автоперезапуска
    /// за 60 с, затем standby/классификация Direct/полный подбор с backoff).
    fn recover_engine_lost(&mut self, now: SystemTime, expected: &str) -> HealthTickResult {
        if self.degraded_since.is_none() {
            self.degraded_since = self.canary_failure_first_at.or(Some(now));
        }
        let active_targets = self.active_dpi_targets();
        let targets = if active_targets.is_empty() {
            self.resolve_targets(&[])
        } else {
            active_targets
        };
        let limit_blocked = self
            .last_auto_restart_at
            .map(|last| !interval_elapsed(last, now, AUTO_RESTART_MIN_INTERVAL_SECS))
            .unwrap_or(false);
        self.log(
            LogLevel::Error,
            format!(
                "health: DPI-движок не запущен (ожидалась стратегия «{expected}»){}",
                if limit_blocked {
                    " — лимит автоперезапуска (60 с) исчерпан, классификация/Direct"
                } else {
                    " — восстановление/переподбор"
                }
            ),
        );
        if limit_blocked {
            let _ = self.stop_engine_clean();
            self.active_strategy = None;
            self.health_cycle = 0;
            self.control_streak = 0;
            self.target_streaks.clear();
            self.last_health_at = Some(now);
            self.last_health_repick_at = Some(now);
            self.consecutive_repick_failures = self.consecutive_repick_failures.saturating_add(1);
            self.set_health_unhealthy(now, ProbeClass::Engine);
            self.restore_netguard_if_active();
            for target in &targets {
                self.set_runtime(target, ServiceRuntime::Direct);
            }
            self.push_incident(
                now,
                IncidentAction::EngineLost,
                IncidentOutcome::Direct,
                Some(expected.to_owned()),
                None,
                Some("лимит 1 автоперезапуска движка за 60 с — Direct".to_owned()),
            );
            return HealthTickResult::Unhealthy {
                class: ProbeClass::Engine,
            };
        }
        self.last_auto_restart_at = Some(now);
        let control_index = self.next_control_index();
        if self.standby_valid_at(now, &targets, expected) {
            if let Some((id, _)) = self.try_switch_standby(now, &targets, expected, control_index) {
                self.last_health_at = Some(now);
                self.set_health_unhealthy(now, ProbeClass::Engine);
                self.push_incident(
                    now,
                    IncidentAction::EngineLost,
                    IncidentOutcome::SwitchedStandby,
                    Some(expected.to_owned()),
                    Some(id),
                    Some("движок перезапущен на warm standby".to_owned()),
                );
                return HealthTickResult::Unhealthy {
                    class: ProbeClass::Engine,
                };
            }
            self.push_incident(
                now,
                IncidentAction::StandbySwitch,
                IncidentOutcome::Failed,
                Some(expected.to_owned()),
                None,
                Some("standby не прошёл проверку при потере движка".to_owned()),
            );
        }
        let _ = self.stop_engine_clean();
        let restarted = self.start_strategy_engine(expected).is_ok()
            && self.engine.running_strategy() == Some(expected);
        if restarted {
            let light = self.run_light_probes(&targets, control_index);
            if light.ok {
                self.active_strategy = Some(expected.to_owned());
                for target in &targets {
                    self.set_runtime(
                        target,
                        ServiceRuntime::Dpi {
                            strategy_id: expected.to_owned(),
                        },
                    );
                }
                self.canary_failure_streak = 0;
                self.canary_retry_at = None;
                self.canary_retry_control_index = None;
                self.canary_stable_cycles = 0;
                // Следующий тик канарейки (≤ 0.5 с) сразу перепроверит здоровье
                // и вернёт «в норме», не дожидаясь 15-секундного интервала.
                self.last_canary_at = None;
                self.last_health_at = Some(now);
                self.update_recovery_metric(now);
                self.set_health_unhealthy(now, ProbeClass::Engine);
                self.log(
                    LogLevel::Info,
                    format!("движок перезапущен со стратегией «{expected}»"),
                );
                self.push_incident(
                    now,
                    IncidentAction::EngineLost,
                    IncidentOutcome::Restored,
                    Some(expected.to_owned()),
                    None,
                    Some("движок перезапущен с активной стратегией".to_owned()),
                );
                return HealthTickResult::Unhealthy {
                    class: ProbeClass::Engine,
                };
            }
        }
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.health_cycle = 0;
        self.control_streak = 0;
        self.target_streaks.clear();
        let (direct_ok, direct_class) = self.check_direct_canary(control_index);
        if !direct_ok {
            let class = direct_class.unwrap_or(ProbeClass::Engine);
            self.suspend_no_internet(
                now,
                expected.to_owned(),
                &targets,
                class,
                IncidentAction::EngineLost,
            );
            return HealthTickResult::Unhealthy {
                class: ProbeClass::Engine,
            };
        }
        for target in &targets {
            self.mark_strategy_bad(target, expected);
        }
        let estimate = self.failover_after_direct_ok(
            now,
            &targets,
            expected,
            &targets,
            ProbeClass::Engine,
            control_index,
            IncidentAction::EngineLost,
        );
        let _ = estimate;
        self.last_health_at = Some(now);
        self.set_health_unhealthy(now, ProbeClass::Engine);
        HealthTickResult::Unhealthy {
            class: ProbeClass::Engine,
        }
    }

    fn next_control_index(&mut self) -> usize {
        let count = self.protected_controls().len();
        if count == 0 {
            return 0;
        }
        let index = self.canary_rotation as usize % count;
        self.canary_rotation = self.canary_rotation.wrapping_add(1);
        index
    }

    /// Сбрасывает свободный обход в Direct и запоминает стратегию как
    /// приостановленную до возврата сети (без штрафа истории).
    fn suspend_no_internet(
        &mut self,
        now: SystemTime,
        active_id: String,
        targets: &[String],
        class: ProbeClass,
        action: IncidentAction,
    ) {
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.no_internet_suspended = Some(active_id.clone());
        self.no_internet_since = Some(now);
        if self.canary_failure_first_at.is_none() && self.degraded_since.is_none() {
            self.degraded_since = Some(now);
        }
        self.canary_failure_streak = 0;
        self.canary_retry_at = None;
        self.canary_retry_control_index = None;
        self.canary_stable_cycles = 0;
        self.last_canary_at = Some(now);
        self.restore_netguard_if_active();
        for target in targets {
            self.set_runtime(target, ServiceRuntime::Direct);
        }
        self.health.healthy = false;
        self.health.last_check_at = Some(format_rfc3339(now));
        self.health.last_failure = Some(class);
        self.log(
            LogLevel::Warn,
            format!(
                "нет интернета ({class}): стратегия «{active_id}» не помечена плохой, ожидаем возврат сети"
            ),
        );
        self.toast(
            ToastLevel::Warn,
            "Нет интернета — обход приостановлен, ждём возврата сети",
        );
        self.push_incident(
            now,
            action,
            IncidentOutcome::NoInternet,
            Some(active_id),
            None,
            Some(format!("Direct-контроль недоступен ({class})")),
        );
    }

    /// Пытается переключиться на проверенный warm standby (транзакция:
    /// стоп → старт → лёгкая проверка → коммит; при провале standby очищается,
    /// активная стратегия не меняется — вызывающий делает полный подбор).
    fn try_switch_standby(
        &mut self,
        now: SystemTime,
        targets: &[String],
        active_id: &str,
        control_index: usize,
    ) -> Option<(String, f64)> {
        if !self.standby_valid_at(now, targets, active_id) {
            self.standby = None;
            return None;
        }
        let standby = self.standby.clone()?;
        self.log(
            LogLevel::Info,
            format!(
                "standby: переключение на «{}» (score {:.3})",
                standby.id, standby.score
            ),
        );
        if let Err(error) = self.stop_engine_clean() {
            self.log(
                LogLevel::Error,
                format!("standby: не удалось остановить движок: {error}"),
            );
        }
        if let Err(error) = self.start_strategy_engine(&standby.id) {
            self.log(
                LogLevel::Warn,
                format!("standby: «{}» не запустилась: {error}", standby.id),
            );
            let _ = self.stop_engine_clean();
            self.standby = None;
            return None;
        }
        if self.engine.running_strategy() != Some(standby.id.as_str()) {
            self.log(
                LogLevel::Error,
                format!("standby: движок не подтвердил запуск «{}»", standby.id),
            );
            let _ = self.stop_engine_clean();
            self.standby = None;
            return None;
        }
        let light = self.run_light_probes(targets, control_index);
        if !light.ok {
            self.log(
                LogLevel::Warn,
                format!(
                    "standby: «{}» не прошёл проверку ({}) — очищен, нужен полный подбор",
                    standby.id,
                    light
                        .first_class
                        .map(|class| class.to_string())
                        .unwrap_or_else(|| "fail".to_owned())
                ),
            );
            let _ = self.stop_engine_clean();
            self.standby = None;
            return None;
        }
        let id = standby.id.clone();
        let score = standby.score;
        let score_v2 = standby.score_v2;
        self.active_strategy = Some(id.clone());
        for target in targets {
            self.set_runtime(
                target,
                ServiceRuntime::Dpi {
                    strategy_id: id.clone(),
                },
            );
        }
        self.record_history_best(targets, &id, score_v2);
        self.note_strategy_committed(now);
        self.health = HealthSummary {
            healthy: true,
            last_check_at: Some(format_rfc3339(now)),
            last_failure: None,
            ..HealthSummary::default()
        };
        self.log(
            LogLevel::Info,
            format!("standby: стратегия «{id}» включена после проверки (score {score:.3})"),
        );
        self.toast(
            ToastLevel::Info,
            format!("Переключение на резервную стратегию «{id}»"),
        );
        Some((id, score))
    }

    /// Деградация подтверждена и Direct работает: пометить плохие цели, попробовать
    /// standby, иначе полный подбор с антифлап-backoff (или Direct при cooldown).
    #[allow(clippy::too_many_arguments)]
    fn failover_after_direct_ok(
        &mut self,
        now: SystemTime,
        targets: &[String],
        active_id: &str,
        failed_targets: &[String],
        class: ProbeClass,
        control_index: usize,
        action: IncidentAction,
    ) -> FailoverEstimate {
        for target in failed_targets {
            if targets.contains(target) {
                self.mark_strategy_bad(target, active_id);
            }
        }
        let standby_before = self.standby.clone();
        if self.standby_valid_at(now, targets, active_id) {
            if let Some((id, _)) = self.try_switch_standby(now, targets, active_id, control_index) {
                self.push_incident(
                    now,
                    action,
                    IncidentOutcome::SwitchedStandby,
                    Some(active_id.to_owned()),
                    Some(id.clone()),
                    Some(format!("переключение на warm standby «{id}»")),
                );
                return FailoverEstimate::Standby(id);
            }
            if let Some(failed) = standby_before {
                self.push_incident(
                    now,
                    IncidentAction::StandbySwitch,
                    IncidentOutcome::Failed,
                    Some(active_id.to_owned()),
                    Some(failed.id),
                    Some("warm standby не прошёл проверку при переключении".to_owned()),
                );
            }
        }
        if self.health_repick_allowed(now) {
            let outcome = self.pick_for_health(targets, now);
            match &outcome {
                PickOutcome::Dpi {
                    strategy_id,
                    score,
                    score_v2,
                } => {
                    let score_text = match score_v2 {
                        Some(value) => format!("score {score:.3}, score_v2 {value:.3}"),
                        None => format!("score {score:.3}"),
                    };
                    self.push_incident(
                        now,
                        action,
                        IncidentOutcome::Picked,
                        Some(active_id.to_owned()),
                        Some(strategy_id.clone()),
                        Some(format!(
                            "полный подбор выбрал «{strategy_id}» ({score_text})"
                        )),
                    );
                    FailoverEstimate::Picked(strategy_id.clone())
                }
                _ => {
                    self.health.healthy = false;
                    self.health.last_check_at = Some(format_rfc3339(now));
                    self.health.last_failure = Some(class);
                    let outcome_text = match &outcome {
                        PickOutcome::ProxyFallback { services } => {
                            format!("proxy-фолбэк: {}", services.join(", "))
                        }
                        PickOutcome::Failed { services, reason } => {
                            format!("DPI недоступно ({}): {reason}", services.join(", "))
                        }
                        PickOutcome::RolledBack { reason, .. } => {
                            format!("откат: {reason}")
                        }
                        PickOutcome::Skipped { reason } => format!("пропущено: {reason}"),
                        PickOutcome::Dpi { .. } => String::new(),
                    };
                    self.push_incident(
                        now,
                        action,
                        IncidentOutcome::Failed,
                        Some(active_id.to_owned()),
                        None,
                        Some(outcome_text),
                    );
                    FailoverEstimate::Fallback
                }
            }
        } else {
            self.restore_netguard_if_active();
            for target in targets {
                self.set_runtime(target, ServiceRuntime::Direct);
            }
            self.active_strategy = None;
            self.health.healthy = false;
            self.health.last_check_at = Some(format_rfc3339(now));
            self.health.last_failure = Some(class);
            let wait = repick_backoff_secs(self.consecutive_repick_failures);
            self.log(
                LogLevel::Warn,
                format!(
                    "переподбор отложен (cooldown/backoff {wait} с), сервисы Direct: {}",
                    targets.join(", ")
                ),
            );
            self.push_incident(
                now,
                action,
                IncidentOutcome::Direct,
                Some(active_id.to_owned()),
                None,
                Some(format!("backoff {wait} с: сервисы Direct")),
            );
            FailoverEstimate::Fallback
        }
    }

    fn set_health_unhealthy(&mut self, now: SystemTime, class: ProbeClass) {
        self.health.healthy = false;
        self.health.last_check_at = Some(format_rfc3339(now));
        self.health.last_failure = Some(class);
    }

    fn set_health_healthy(&mut self, now: SystemTime) {
        self.health.healthy = true;
        self.health.last_check_at = Some(format_rfc3339(now));
        self.health.last_failure = None;
    }

    fn enter_safe_mode(&mut self, class: ProbeClass, now: SystemTime) {
        self.core_state = CoreState::SafeMode;
        self.paused_until = None;
        self.paused_reason.clear();
        let _ = self.stop_engine_clean();
        self.active_strategy = None;
        self.restore_netguard_if_active();
        self.reset_health_trackers();
        self.reset_health2_state();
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
            ..HealthSummary::default()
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
        self.recover_engine_lost(now, expected)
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
        if first_failure.is_some() && self.degraded_since.is_none() {
            self.degraded_since = Some(now);
        }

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
                self.push_incident(
                    now,
                    IncidentAction::Rollback,
                    IncidentOutcome::RolledBack,
                    Some(active_id.clone()),
                    None,
                    Some(format!(
                        "контроль {first_service}/{first_probe} не прошёл ({class}); Direct работает"
                    )),
                );
                return HealthTickResult::Unhealthy { class };
            }
            let safe_class = direct_class.unwrap_or(class);
            self.push_incident(
                now,
                IncidentAction::Rollback,
                IncidentOutcome::Direct,
                Some(active_id.clone()),
                None,
                Some(format!(
                    "контроль не прошёл, Direct недоступен ({safe_class}) — SafeMode"
                )),
            );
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
                if !control_unknowns.is_empty() {
                    // Контроль не подтвердил рабочий Direct в этом цикле — не штрафуем
                    // стратегию (0 ложных bad).
                    continue;
                }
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
            let control_index = self.next_control_index();
            // Warm standby пробуем даже в cooldown полного подбора.
            if self.standby_valid_at(now, &targets, &active_id) {
                let standby_before = self.standby.clone();
                if let Some((id, _)) =
                    self.try_switch_standby(now, &targets, &active_id, control_index)
                {
                    self.push_incident(
                        now,
                        IncidentAction::HealthFailure,
                        IncidentOutcome::SwitchedStandby,
                        Some(active_id.clone()),
                        Some(id),
                        Some(format!(
                            "health: цель {} не прошла; standby включён",
                            bad_services.join(", ")
                        )),
                    );
                    self.last_health_at = Some(now);
                    self.set_health_unhealthy(now, class);
                    return HealthTickResult::Unhealthy { class };
                }
                if let Some(failed) = standby_before {
                    self.push_incident(
                        now,
                        IncidentAction::StandbySwitch,
                        IncidentOutcome::Failed,
                        Some(active_id.clone()),
                        Some(failed.id),
                        Some("standby не прошёл проверку при деградации".to_owned()),
                    );
                }
            }
            if self.health_repick_allowed(now) {
                self.log(
                    LogLevel::Warn,
                    format!(
                        "health: стратегия «{active_id}» помечена плохой для {} — переподбор",
                        bad_services.join(", ")
                    ),
                );
                let pick_targets = targets.clone();
                let outcome = self.pick_for_health(&pick_targets, now);
                let (incident_outcome, candidate) = match &outcome {
                    PickOutcome::Dpi { strategy_id, .. } => {
                        (IncidentOutcome::Picked, Some(strategy_id.clone()))
                    }
                    _ => (IncidentOutcome::Failed, None),
                };
                self.push_incident(
                    now,
                    IncidentAction::HealthFailure,
                    incident_outcome,
                    Some(active_id.clone()),
                    candidate,
                    Some(format!(
                        "health: плохая цель {}; полный подбор",
                        bad_services.join(", ")
                    )),
                );
                self.last_health_at = Some(now);
                self.health.healthy = false;
                self.health.last_failure = Some(class);
                self.health.last_check_at = Some(format_rfc3339(now));
                return HealthTickResult::Unhealthy { class };
            }
            // Cooldown health-переподбора: не запускаем новый автоматический pick,
            // не спамим bad-отметками/логами/тостами; сервисы остаются в Direct.
            let cooldown = repick_backoff_secs(self.consecutive_repick_failures);
            self.log(
                LogLevel::Warn,
                format!(
                    "health: стратегия «{active_id}» помечена плохой для {}; переподбор отложен (cooldown/backoff {cooldown} с), сервисы Direct",
                    bad_services.join(", ")
                ),
            );
            self.restore_netguard_if_active();
            for target in &targets {
                self.set_runtime(target, ServiceRuntime::Direct);
            }
            self.push_incident(
                now,
                IncidentAction::HealthFailure,
                IncidentOutcome::Direct,
                Some(active_id.clone()),
                None,
                Some(format!(
                    "переподбор отложен (cooldown/backoff {cooldown} с), сервисы Direct"
                )),
            );
            return HealthTickResult::Unhealthy { class };
        }
        if let Some(class) = first_failure {
            return HealthTickResult::Unhealthy { class };
        }
        self.update_recovery_metric(now);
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
            Some(last) => interval_elapsed(
                last,
                now,
                repick_backoff_secs(self.consecutive_repick_failures),
            ),
        }
    }

    /// Автоматический health-переподбор: помечает момент попытки (для cooldown/
    /// backoff), запускает обычную транзакцию подбора и учитывает исход для
    /// экспоненциального backoff 300 → 600 → 1200 с (успех сбрасывает счётчик).
    fn pick_for_health(&mut self, targets: &[String], now: SystemTime) -> PickOutcome {
        self.last_health_repick_at = Some(now);
        let cancel = AtomicBool::new(false);
        let mut noop = |_update: PickProgressUpdate| {};
        let outcome =
            self.pick_and_enable_strategy_inner(targets, None, now, &cancel, true, &mut noop);
        if matches!(outcome, PickOutcome::Dpi { .. }) {
            self.consecutive_repick_failures = 0;
        } else {
            self.consecutive_repick_failures = self.consecutive_repick_failures.saturating_add(1);
        }
        outcome
    }

    /// Health-цикл без активной стратегии: если health-переподбор уже пытался
    /// восстановить обход и cooldown истёк — пробуем ещё раз (без спама в логах/тостах).
    fn handle_no_active_strategy(&mut self, now: SystemTime) -> HealthTickResult {
        if self.no_internet_suspended.is_some() {
            self.last_health_at = Some(now);
            return HealthTickResult::Skipped("нет интернета");
        }
        let Some(last_repick) = self.last_health_repick_at else {
            return HealthTickResult::Skipped("нет активной стратегии");
        };
        let backoff = repick_backoff_secs(self.consecutive_repick_failures);
        if !interval_elapsed(last_repick, now, backoff) {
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
        let outcome = self.pick_for_health(&targets, now);
        let (incident_outcome, candidate) = match &outcome {
            PickOutcome::Dpi { strategy_id, .. } => {
                (IncidentOutcome::Picked, Some(strategy_id.clone()))
            }
            _ => (IncidentOutcome::Failed, None),
        };
        self.push_incident(
            now,
            IncidentAction::FullPick,
            incident_outcome,
            None,
            candidate,
            Some("повтор автоматического переподбора после backoff".to_owned()),
        );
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
        self.reset_health2_state();
        self.last_health_repick_at = None;
        self.last_toast = None;
        self.last_tick_at = None;
        self.last_canary_call_at = None;
        self.health = HealthSummary {
            healthy: true,
            last_check_at: None,
            last_failure: None,
            ..HealthSummary::default()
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
        self.composed.clear();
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

/// Фрагменты рецепта, реально вошедшие в композицию для сервиса (в порядке
/// ссылок рецепта, без дубликатов). Если `used_ids` пуст — возвращаются все
/// ссылки сервиса.
fn recipe_fragments_for_service(
    recipe: &StrategyRecipe,
    service: &str,
    used_ids: &[String],
) -> Vec<String> {
    let Some(refs) = recipe.per_service.get(service) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in refs {
        if (used_ids.is_empty() || used_ids.contains(&item.fragment_id))
            && !out.contains(&item.fragment_id)
        {
            out.push(item.fragment_id.clone());
        }
    }
    out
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
        score: None,
        score_v2: None,
    }
}

fn pick_outcome_scores(outcome: &PickOutcome) -> (Option<f64>, Option<f64>) {
    match outcome {
        PickOutcome::Dpi {
            score, score_v2, ..
        } => (Some(*score), *score_v2),
        _ => (None, None),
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
        PickOutcome::Dpi {
            strategy_id,
            score,
            score_v2,
        } => match score_v2 {
            Some(value) => {
                format!("выбрана стратегия «{strategy_id}» (score {score:.3}, score_v2 {value:.3})")
            }
            None => format!("выбрана стратегия «{strategy_id}» (score {score:.3})"),
        },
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

#[derive(Debug)]
struct LightProbeOutcome {
    ok: bool,
    failed_targets: Vec<String>,
    control_failed: bool,
    first_class: Option<ProbeClass>,
}

impl Default for LightProbeOutcome {
    fn default() -> Self {
        Self {
            ok: true,
            failed_targets: Vec::new(),
            control_failed: false,
            first_class: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FailoverEstimate {
    Standby(String),
    Picked(String),
    Fallback,
}

fn describe_light_failures(light: &LightProbeOutcome) -> String {
    let mut parts = Vec::new();
    if !light.failed_targets.is_empty() {
        parts.push(format!("цели: {}", light.failed_targets.join(", ")));
    }
    if light.control_failed {
        parts.push("контроль".to_owned());
    }
    if parts.is_empty() {
        "unknown".to_owned()
    } else {
        parts.join("; ")
    }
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
