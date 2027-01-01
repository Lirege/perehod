//! Состояние UI (`UiModel`), обновляемое из IPC-событий и ответов службы.
//!
//! Модель не содержит секретов: `telegram.get_link` в неё не сохраняется
//! (ссылка с секретом передаётся только в отдельный колбэк IPC-клиента).
//! Новые записи журнала и проб хранятся в начале списка, размеры ограничены.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use perehod_common::{
    AppFilterStatusResult, BlockerClass, CompareResult, CoreState, CustomSiteExportResult,
    CustomSiteImportSkip, CustomSiteKind, CustomSitePreset, CustomSiteView, DiagnosisReport,
    DiagnosticsResult, DnsStatusView, EngineStatus, ExportReportResult, FragmentRef, FragmentView,
    GetStateDnsGuard, GetStateOptimization, GetStateResult, HealthSummary, HelloResult,
    IncidentSummaryView, Ipv6StatusView, LogEvent, LogLevel, MeasurementRunSummary,
    MetricsErrorEvent, MetricsGetStateResult, MetricsHistoryResult, MetricsJobState,
    MetricsJobView, MetricsProgressEvent, MetricsSuite, Mode, NetworkKind, NetworkProfilesResult,
    OptimizeApplyResult, OptimizePlanResult, OptimizeProposal, OptimizeRecord, OptimizeState,
    OptimizeStatusResult, PassportErrorEvent, PassportExportFormat, PassportExportResult,
    PassportGetResult, PassportHistoryEntry, PassportJobState, PassportJobView,
    PassportProgressEvent, PassportReport, PassportScanResult, PickCancelResult, PickProgress,
    PickProgressState, PoisonCheckResult, ProbeRecord, ProbeResult, ProbeResultEvent, QualityScore,
    QuicPolicy, RiskLevel, ScenarioApplyResult, ScenarioPreview, ScenariosListResult, ServiceRoute,
    ServiceRuntime, ServiceStateView, ServiceStatusEvent, StateEvent, StrategyFragmentsResult,
    StrategyPreviewResult, StrategyRecipe, StrategyRecomposeResult, TelegramBridgeState,
    TelegramSmartStatus, TelegramStatusView, ToastEvent, ToastLevel, DEFAULT_TELEGRAM_PORT,
};

pub use crate::home_model::{
    CheckStatus, HomeEvent, HomeUi, MobileExportInfo, MobileExportUi, OnboardingCommand,
    OnboardingProbeResult, OnboardingRunStage, OnboardingStep, OnboardingUi, ServiceDiagnosis,
    SiteCheckEntry, SiteCheckState, SiteCheckTarget, SiteCheckUi,
};

/// Максимальное число записей журнала, хранимых в модели.
pub const MAX_LOG_ENTRIES: usize = 200;
/// Максимальное число последних проб, хранимых в модели.
pub const MAX_PROBES: usize = 50;
/// Максимальное число одновременно показываемых уведомлений.
pub const MAX_TOASTS: usize = 3;
/// Время жизни информационного/предупреждающего уведомления.
pub const TOAST_TTL_SHORT: Duration = Duration::from_secs(6);
/// Время жизни уведомления об ошибке.
pub const TOAST_TTL_ERROR: Duration = Duration::from_secs(10);
/// Имя пробы для результата ручной проверки `probe_service` (без имени пробы).
pub const MANUAL_PROBE_NAME: &str = "вручную";

/// Состояние подключения UI к службе через named pipe.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ConnectionState {
    /// Идёт первичное подключение/рукопожатие.
    #[default]
    Connecting,
    /// Подключение установлено, `hello` и `subscribe` подтверждены.
    Connected,
    /// Служба недоступна или соединение потеряно.
    Disconnected {
        /// Безопасная причина (без секретов).
        reason: String,
    },
}

impl ConnectionState {
    /// Подключён ли UI к службе.
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }
}

/// Запись журнала для экрана «Диагностика» (сообщение уже прошло redaction в службе).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Уровень сообщения.
    pub level: LogLevel,
    /// Компонент/модуль.
    pub target: String,
    /// Текст сообщения (без секретов).
    pub message: String,
}

/// Всплывающее уведомление (из события `toast` или ошибки команды).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastEntry {
    /// Локальный идентификатор для закрытия уведомления.
    pub id: u64,
    /// Уровень уведомления.
    pub level: ToastLevel,
    /// Текст (после redaction).
    pub text: String,
    /// Момент создания (для автоскрытия по таймеру).
    pub created_at: Instant,
}

/// Время жизни уведомления до автоматического скрытия.
pub fn toast_ttl(level: ToastLevel) -> Duration {
    match level {
        ToastLevel::Info | ToastLevel::Warn => TOAST_TTL_SHORT,
        ToastLevel::Error => TOAST_TTL_ERROR,
    }
}

/// Подтверждённое добавление своего сайта/приложения (для закрытия формы и toast).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomSiteAdded {
    /// Название добавленной записи.
    pub name: String,
    /// Тип записи (сайт/приложение).
    pub kind: CustomSiteKind,
}

/// Подтверждённое изменение своей записи (для закрытия формы редактирования и toast).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomSiteUpdated {
    /// Идентификатор записи.
    pub id: String,
    /// Новое название.
    pub name: String,
    /// Тип записи (сайт/приложение).
    pub kind: CustomSiteKind,
}

/// Отчёт последнего импорта «Моих сайтов и приложений» (для панели).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomSiteImportReport {
    /// Сколько записей добавлено.
    pub added: u32,
    /// Сколько записей пропущено.
    pub skipped: u32,
    /// Причины пропуска (в порядке исходных записей).
    pub reasons: Vec<CustomSiteImportSkip>,
}

// ---------------------------------------------------------------------------
// Вкладка «Оптимизация» (M6.1): состояние замеров, монитора, рекомендаций,
// записей оптимизатора, истории и подтверждений. Только данные без секретов.
// ---------------------------------------------------------------------------

/// Сколько последних замеров запрашивается/хранится во вкладке «Оптимизация».
pub const OPTIMIZE_HISTORY_LIMIT: u32 = 30;
/// Длительность монитора пинга, секунд.
pub const MONITOR_DURATION_SECS: u64 = 60;
/// Минимальный интервал между тиками монитора, мс.
pub const MONITOR_TICK_INTERVAL_MS: u64 = 1_300;
/// Сколько точек живого графика монитора хранится в модели.
pub const MONITOR_MAX_POINTS: usize = 40;
/// Если тик монитора не ответил дольше этого времени, он мягко пропускается.
pub const MONITOR_TICK_STALE_MS: u64 = 6_000;

/// Запрос на запуск замера (`metrics.run`) — сохраняется для кнопки «Повторить».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsRunRequest {
    /// Набор замера.
    pub suite: MetricsSuite,
    /// Пользовательские цели (для `ping`/`route`).
    pub targets: Option<Vec<String>>,
    /// Число замеров пинга (только для `ping`).
    pub samples: Option<u32>,
}

/// Состояние живого монитора пинга (60 секунд, серия одиночных замеров).
#[derive(Debug, Clone, Default)]
pub struct OptimizeMonitor {
    /// Идёт ли мониторинг.
    pub active: bool,
    /// Хост/адрес цели для `metrics.run targets`.
    pub host: String,
    /// Человеческое имя цели для подписи.
    pub label: String,
    /// Момент старта монитора.
    pub started_at: Option<Instant>,
    /// Момент последнего отправленного тика.
    pub last_tick_at: Option<Instant>,
    /// Ожидается ли результат текущего тика.
    pub tick_in_flight: bool,
    /// Последние точки RTT (мс), не больше [`MONITOR_MAX_POINTS`].
    pub points: VecDeque<f32>,
    /// Последний полученный RTT, мс.
    pub last_rtt_ms: Option<f32>,
    /// Мягкая заметка (пропуск тика/нет ответа).
    pub note: Option<String>,
    /// Причина остановки монитора.
    pub stop_reason: Option<String>,
    /// Идентификатор последней задачи монитора (чтобы не путать её с ручным замером).
    pub job_id: Option<String>,
}

impl OptimizeMonitor {
    /// Сколько секунд мониторинга осталось (0, если не активен или истекло).
    pub fn remaining_secs(&self, now: Instant) -> u64 {
        if !self.active {
            return 0;
        }
        let Some(started) = self.started_at else {
            return MONITOR_DURATION_SECS;
        };
        MONITOR_DURATION_SECS.saturating_sub(now.saturating_duration_since(started).as_secs())
    }
}

/// Решение тика монитора (принимает `app.rs` в `logic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorTick {
    /// Ничего не делаем.
    Idle,
    /// Пора отправить `metrics.run { suite: "ping", targets: [host], samples: 1 }`.
    Send(String),
    /// Монитор завершён по таймеру 60 с.
    Finished,
}

/// Запрос «Оптимизировать автоматически».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOptimizeRequest {
    /// Замеров нет — сначала запустить быструю проверку (потом план).
    StartQuick,
    /// Запрос плана поставлен в очередь (`plan_request_pending`).
    PlanQueued,
    /// Уже идёт измерение/монитор — подождать.
    Busy,
}

/// Выбор Low-risk предложения в модальном окне автооптимизации.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoOptimizeChoice {
    /// Идентификаторы low-risk предложений (в порядке плана).
    pub proposal_ids: Vec<String>,
    /// Выбранное предложение.
    pub selected: Option<String>,
}

/// Слот выбора замера для сравнения (A — «до», B — «после»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareSlot {
    /// Первый замер (обычно «до»).
    A,
    /// Второй замер (обычно «после»).
    B,
}

/// Состояние конструктора стратегии (модалка «Собрать стратегию»).
#[derive(Debug, Clone, Default)]
pub struct StrategyBuilderState {
    /// Открыта ли модалка конструктора.
    pub open: bool,
    /// Выбранные целевые сервисы (в порядке выбора).
    pub services: Vec<String>,
    /// Выбранные фрагменты по сервисам (`сервис → [fragment_id]`).
    pub selected: BTreeMap<String, Vec<String>>,
    /// Результат `strategy.preview` (если запрошен).
    pub preview: Option<StrategyPreviewResult>,
    /// Идёт запрос `strategy.preview`.
    pub preview_loading: bool,
    /// Ошибка предпросмотра/валидации рецепта (по-русски).
    pub preview_error: Option<String>,
    /// Идёт отправка `strategy.recompose` (ждём `{job_id}`).
    pub apply_pending: bool,
    /// Ошибка запуска пересборки.
    pub apply_error: Option<String>,
}

/// Состояние вкладки «Оптимизация» в модели UI.
#[derive(Debug, Clone, Default)]
pub struct OptimizeUi {
    /// Последний замер (`metrics.get_state`/`metrics.result`).
    pub latest: Option<MeasurementRunSummary>,
    /// Оценка качества последнего замера.
    pub quality: Option<QualityScore>,
    /// Оценка из `get_state.optimization.last_quality` (запасной источник).
    pub last_quality_hint: Option<QualityScore>,
    /// Загружено ли состояние метрик (`metrics.get_state`).
    pub metrics_loaded: bool,
    /// Идёт запрос `metrics.get_state`.
    pub metrics_loading: bool,
    /// Ошибка загрузки состояния метрик (карточка с «Повторить»).
    pub metrics_error: Option<String>,
    /// История замеров (свежие первыми, ≤ [`OPTIMIZE_HISTORY_LIMIT`]).
    pub history: Vec<MeasurementRunSummary>,
    /// Загружена ли история.
    pub history_loaded: bool,
    /// Идёт запрос `metrics.history`.
    pub history_loading: bool,
    /// Ошибка загрузки истории.
    pub history_error: Option<String>,
    /// Выбранный замер A (до).
    pub compare_a: Option<String>,
    /// Выбранный замер B (после).
    pub compare_b: Option<String>,
    /// Результат `metrics.compare`.
    pub compare: Option<CompareResult>,
    /// Пара id, для которой получен `compare`.
    pub compare_pair: Option<(String, String)>,
    /// Идёт сравнение.
    pub compare_loading: bool,
    /// Ошибка сравнения.
    pub compare_error: Option<String>,
    /// Открыта ли секция сравнения (кнопка «Сравнить с прошлым»).
    pub compare_open: bool,
    /// Предложения `optimize.plan`.
    pub proposals: Vec<OptimizeProposal>,
    /// Локально отклонённые id предложений.
    pub dismissed: Vec<String>,
    /// План хотя бы раз успешно загружен.
    pub plan_loaded: bool,
    /// Идёт запрос `optimize.plan`.
    pub plan_loading: bool,
    /// Ошибка плана (карточка с «Повторить»).
    pub plan_error: Option<String>,
    /// Текущий план запрошен кнопкой «Оптимизировать автоматически».
    pub auto_plan: bool,
    /// После завершения быстрого замера нужно запросить план (автооптимизация).
    pub auto_plan_after_run: bool,
    /// Сообщение автооптимизации (например, «безопасных улучшений не найдено»).
    pub auto_note: Option<String>,
    /// Модальное окно выбора Low-risk предложения.
    pub auto_modal: Option<AutoOptimizeChoice>,
    /// Запрос плана в очереди (отправляет `app.rs`).
    pub plan_request_pending: bool,
    /// Последняя задача замеров из `get_state.metrics_job`/`metrics.run`.
    pub metrics_job: Option<MetricsJobView>,
    /// Отправлен `metrics.run`, ждём `{job_id}`.
    pub run_pending: bool,
    /// Набор запущенного пользователем замера.
    pub run_suite: Option<MetricsSuite>,
    /// Идентификатор запущенной пользователем задачи.
    pub run_job_id: Option<String>,
    /// Последний прогресс (`metrics.progress`).
    pub progress: Option<MetricsProgressEvent>,
    /// Ошибка последнего замера (`metrics.error`/IPC).
    pub run_error: Option<String>,
    /// Последний запрос замера (для «Повторить»).
    pub last_request: Option<MetricsRunRequest>,
    /// Открыто модальное подтверждение трафика для замера скорости.
    pub speed_confirm: bool,
    /// Ошибка валидации/добавления своей цели.
    pub target_error: Option<String>,
    /// Свои цели пинга (до 10).
    pub custom_targets: Vec<String>,
    /// Показана ли секция трассировки.
    pub trace_open: bool,
    /// Выбранная цель монитора (id серии).
    pub monitor_target: Option<String>,
    /// Состояние монитора.
    pub monitor: OptimizeMonitor,
    /// Последняя/текущая запись оптимизации.
    pub record: Option<OptimizeRecord>,
    /// Ожидающая запись (`Applying`/`PendingKeep`).
    pub pending: Option<OptimizeRecord>,
    /// Id записи, скрытой пользователем (терминальная плашка).
    pub record_dismissed: Option<String>,
    /// Идёт `optimize.apply` для предложения.
    pub apply_pending: Option<String>,
    /// Идёт `optimize.keep`.
    pub keep_pending: bool,
    /// Идёт `optimize.rollback`.
    pub rollback_pending: bool,
    /// Предложение, для которого открыта модалка подтверждения риска.
    pub confirm_apply: Option<String>,
    /// Чекбокс «Понимаю риск» в модалке подтверждения.
    pub confirm_risk_ack: bool,
    /// Ошибка действия оптимизатора (apply/keep/rollback/plan).
    pub optimize_error: Option<String>,
    /// Идёт запрос `optimize.status`.
    pub optimize_loading: bool,
    /// Открыто ли окно сравнения кандидатов последнего подбора.
    pub candidates_open: bool,
    /// Библиотека фрагментов (`strategy.fragments`), кэш для подписей/конструктора.
    pub strategy_fragments: Vec<FragmentView>,
    /// Загружена ли библиотека фрагментов.
    pub strategy_fragments_loaded: bool,
    /// Идёт загрузка `strategy.fragments`.
    pub strategy_fragments_loading: bool,
    /// Ошибка загрузки библиотеки фрагментов.
    pub strategy_fragments_error: Option<String>,
    /// Состояние конструктора стратегии (модалка блока 5).
    pub strategy_builder: StrategyBuilderState,
    /// Идентификатор фоновой задачи `strategy.recompose` (для подсказки/итога).
    pub strategy_recompose_job_id: Option<String>,
    /// Статус DNS-щита (`dns.status`/события `dns.state`/`get_state.dns_guard`).
    pub dns_status: Option<DnsStatusView>,
    /// Идёт запрос `dns.status`.
    pub dns_loading: bool,
    /// Идёт команда управления DNS-щитом (`enable`/`disable`/`flush`/`poison_check`).
    pub dns_pending: bool,
    /// Ошибка DNS-щита для inline-показа в блоке DNS.
    pub dns_error: Option<String>,
    /// Открыта ли модалка подтверждения включения DNS-щита.
    pub dns_confirm_open: bool,
    /// Статус per-app фильтра DPI (`app_filter.status`/`app_filter.set`).
    pub app_filter: Option<AppFilterStatusResult>,
    /// Идёт запрос `app_filter.status`.
    pub app_filter_loading: bool,
    /// Идёт команда `app_filter.set`.
    pub app_filter_pending: bool,
    /// Ошибка фильтра приложений для inline-показа в блоке «Игровой режим».
    pub app_filter_error: Option<String>,
}

impl OptimizeUi {
    /// Актуальная оценка качества для hero-блока.
    pub fn effective_quality(&self) -> Option<&QualityScore> {
        self.quality.as_ref().or(self.last_quality_hint.as_ref())
    }

    /// Идёт ли пользовательский (не мониторный) замер.
    pub fn run_active(&self) -> bool {
        if self.run_pending {
            return true;
        }
        if self.monitor.active {
            return false;
        }
        self.metrics_job.as_ref().is_some_and(|job| {
            job.state == MetricsJobState::Running
                && self.monitor.job_id.as_deref() != Some(job.job_id.as_str())
        })
    }

    /// Видимые предложения (без локально отклонённых).
    pub fn visible_proposals(&self) -> Vec<&OptimizeProposal> {
        self.proposals
            .iter()
            .filter(|proposal| !self.dismissed.contains(&proposal.id))
            .collect()
    }

    /// Число видимых предложений.
    pub fn visible_proposal_count(&self) -> usize {
        self.proposals
            .iter()
            .filter(|proposal| !self.dismissed.contains(&proposal.id))
            .count()
    }

    /// Находит предложение по id.
    pub fn proposal_by_id(&self, id: &str) -> Option<&OptimizeProposal> {
        self.proposals.iter().find(|proposal| proposal.id == id)
    }

    /// Запись для плашки состояния: pending важнее record.
    pub fn display_record(&self) -> Option<&OptimizeRecord> {
        self.pending
            .as_ref()
            .or(self.record.as_ref())
            .filter(|record| self.record_dismissed.as_deref() != Some(record.id.as_str()))
    }

    /// Пилюля статуса в шапке вкладки.
    pub fn header_pill(&self) -> (String, crate::view_model::StatusColor) {
        let running = self.run_active() || self.monitor.active;
        let failure = self
            .record
            .as_ref()
            .is_some_and(|record| record.state == OptimizeState::RollbackFailed)
            || self.optimize_error.is_some()
            || self.plan_error.is_some()
            || self.run_error.is_some();
        let pending = self.pending.is_some() || self.apply_pending.is_some();
        crate::view_model::optimize_header_pill(
            self.visible_proposal_count(),
            running,
            pending,
            failure,
        )
    }

    // --- отметки команд в пути -------------------------------------------

    /// Команда `metrics.get_state` отправлена.
    pub fn mark_metrics_get_state_sent(&mut self) {
        self.metrics_loading = true;
        self.metrics_error = None;
    }

    /// Команда `metrics.history` отправлена.
    pub fn mark_metrics_history_sent(&mut self) {
        self.history_loading = true;
        self.history_error = None;
    }

    /// Команда `metrics.compare` отправлена.
    pub fn mark_metrics_compare_sent(&mut self) {
        self.compare_loading = true;
        self.compare_error = None;
        self.compare = None;
    }

    /// Команда `metrics.run` отправлена (пользовательский замер).
    pub fn mark_run_sent(
        &mut self,
        suite: MetricsSuite,
        targets: Option<Vec<String>>,
        samples: Option<u32>,
    ) {
        self.run_pending = true;
        self.run_error = None;
        self.run_suite = Some(suite);
        self.last_request = Some(MetricsRunRequest {
            suite,
            targets,
            samples,
        });
        if suite == MetricsSuite::Route {
            self.trace_open = true;
        }
        if suite == MetricsSuite::Speed {
            self.speed_confirm = false;
        }
    }

    /// Команда `optimize.plan` отправлена.
    pub fn mark_plan_sent(&mut self) {
        self.plan_loading = true;
        self.plan_error = None;
    }

    /// Команда `optimize.apply` отправлена.
    pub fn mark_apply_sent(&mut self, proposal_id: &str) {
        self.apply_pending = Some(proposal_id.to_owned());
        self.optimize_error = None;
        self.confirm_apply = None;
        self.confirm_risk_ack = false;
    }

    /// Команда `optimize.keep` отправлена.
    pub fn mark_keep_sent(&mut self) {
        self.keep_pending = true;
        self.optimize_error = None;
    }

    /// Команда `optimize.rollback` отправлена.
    pub fn mark_rollback_sent(&mut self) {
        self.rollback_pending = true;
        self.optimize_error = None;
    }

    /// Команда `optimize.status` отправлена.
    pub fn mark_status_sent(&mut self) {
        self.optimize_loading = true;
    }

    /// Сбрасывает признаки команд в пути (таймаут/обрыв/ошибка).
    pub fn clear_pending_commands(&mut self) {
        self.metrics_loading = false;
        self.history_loading = false;
        self.compare_loading = false;
        self.plan_loading = false;
        self.run_pending = false;
        self.apply_pending = None;
        self.keep_pending = false;
        self.rollback_pending = false;
        self.optimize_loading = false;
        self.strategy_fragments_loading = false;
        self.strategy_builder.preview_loading = false;
        self.strategy_builder.apply_pending = false;
        self.dns_loading = false;
        self.dns_pending = false;
        self.app_filter_loading = false;
        self.app_filter_pending = false;
    }

    /// Сбрасывает незавершённые команды/монитор при потере связи.
    pub fn reset_transient(&mut self) {
        self.clear_pending_commands();
        self.auto_plan = false;
        self.auto_plan_after_run = false;
        self.dns_confirm_open = false;
        if self.monitor.active {
            self.monitor.active = false;
            self.monitor.tick_in_flight = false;
            self.monitor.stop_reason = Some("Связь со службой потеряна".to_owned());
        }
    }

    /// Сбрасывает состояние загрузки при разрыве связи (данные обновятся заново).
    pub fn on_disconnected(&mut self) {
        self.reset_transient();
        self.metrics_loaded = false;
        self.history_loaded = false;
        self.metrics_error = None;
        self.history_error = None;
        self.plan_loaded = false;
        self.plan_error = None;
        self.plan_request_pending = false;
        self.compare_loading = false;
        self.compare_error = None;
        self.strategy_fragments_loaded = false;
        self.strategy_fragments_error = None;
        self.strategy_builder = StrategyBuilderState::default();
        self.strategy_recompose_job_id = None;
        self.dns_status = None;
        self.dns_error = None;
        self.dns_confirm_open = false;
        self.app_filter = None;
        self.app_filter_error = None;
    }

    // --- Per-app фильтр / игровой режим (M6.2) --------------------------

    /// Команда `app_filter.status` отправлена.
    pub fn mark_app_filter_status_sent(&mut self) {
        self.app_filter_loading = true;
        self.app_filter_error = None;
    }

    /// Команда `app_filter.set` отправлена.
    pub fn mark_app_filter_action_sent(&mut self) {
        self.app_filter_pending = true;
        self.app_filter_error = None;
    }

    /// Ответ `app_filter.status`/`app_filter.set` со статусом фильтра.
    pub fn apply_app_filter_status(&mut self, status: AppFilterStatusResult) {
        self.app_filter = Some(status);
        self.app_filter_loading = false;
        self.app_filter_pending = false;
        self.app_filter_error = None;
    }

    /// Ошибка фильтра приложений (inline + тост на уровне IPC-клиента).
    pub fn apply_app_filter_error(&mut self, message: String) {
        self.app_filter_loading = false;
        self.app_filter_pending = false;
        self.app_filter_error = Some(message);
    }

    // --- DNS-щит (M6.2) -------------------------------------------------

    /// Команда `dns.status` отправлена.
    pub fn mark_dns_status_sent(&mut self) {
        self.dns_loading = true;
    }

    /// Команда управления DNS-щитом (`dns.enable`/`disable`/`flush`/
    /// `poison_check`) отправлена.
    pub fn mark_dns_action_sent(&mut self) {
        self.dns_pending = true;
        self.dns_error = None;
        self.dns_confirm_open = false;
    }

    /// Ответ/событие со статусом DNS-щита.
    pub fn apply_dns_status(&mut self, status: DnsStatusView) {
        self.dns_status = Some(status);
        self.dns_loading = false;
        self.dns_pending = false;
        self.dns_error = None;
        self.dns_confirm_open = false;
    }

    /// Ошибка команды DNS-щита (inline + вызывающий код показывает тост).
    pub fn apply_dns_error(&mut self, message: String) {
        self.dns_loading = false;
        self.dns_pending = false;
        self.dns_error = Some(message);
        self.dns_confirm_open = false;
    }

    /// Ответ `dns.flush`.
    pub fn apply_dns_flush(&mut self, cleared: bool) {
        self.dns_pending = false;
        self.dns_error = None;
        if cleared {
            if let Some(status) = &mut self.dns_status {
                status.cache_entries = 0;
            }
        }
    }

    /// Ответ `dns.poison_check`.
    pub fn apply_dns_poison_check(&mut self, result: PoisonCheckResult) {
        self.dns_pending = false;
        self.dns_error = None;
        match &mut self.dns_status {
            Some(status) => status.poison = Some(result),
            None => {
                self.dns_status = Some(DnsStatusView {
                    poison: Some(result),
                    ..DnsStatusView::default()
                });
            }
        }
    }

    /// Синхронизирует краткую сводку `get_state.dns_guard` с полным статусом.
    pub fn sync_dns_guard(&mut self, guard: Option<GetStateDnsGuard>) {
        let Some(guard) = guard else {
            return;
        };
        match &mut self.dns_status {
            Some(status) => {
                status.enabled = guard.enabled;
                status.state = guard.state;
                if !guard.upstreams.is_empty() {
                    status.upstreams = guard.upstreams;
                }
                if let Some(spoofed) = guard.poison_spoofed {
                    if let Some(poison) = &mut status.poison {
                        poison.spoofed = spoofed;
                    }
                }
            }
            None => {
                self.dns_status = Some(DnsStatusView {
                    enabled: guard.enabled,
                    state: guard.state,
                    upstreams: guard.upstreams,
                    ..DnsStatusView::default()
                });
            }
        }
    }

    /// Открыть модалку подтверждения включения DNS-щита.
    pub fn open_dns_confirm(&mut self) {
        self.dns_confirm_open = true;
    }

    /// Закрыть модалку подтверждения без изменений.
    pub fn cancel_dns_confirm(&mut self) {
        self.dns_confirm_open = false;
    }

    // --- применение ответов и событий ------------------------------------

    /// Ответ `metrics.get_state`.
    pub fn apply_metrics_get_state(&mut self, result: MetricsGetStateResult) {
        self.metrics_loading = false;
        self.metrics_loaded = true;
        self.metrics_error = None;
        match result.latest {
            Some(latest) => {
                let replace = match &self.latest {
                    Some(current) if !current.id.is_empty() && !latest.id.is_empty() => {
                        latest.at >= current.at
                    }
                    _ => true,
                };
                if replace {
                    if let Some(quality) = result.quality.or_else(|| latest.quality.clone()) {
                        self.quality = Some(quality);
                    }
                    self.latest = Some(latest);
                } else if self.quality.is_none() {
                    self.quality = result
                        .quality
                        .or_else(|| self.latest.as_ref().and_then(|run| run.quality.clone()));
                }
                if !self.plan_loaded && !self.plan_loading && self.plan_error.is_none() {
                    self.plan_request_pending = true;
                }
            }
            None => {
                if self.latest.is_none() {
                    self.quality = None;
                }
            }
        }
    }

    /// Ответ `metrics.history`.
    pub fn apply_metrics_history(&mut self, result: MetricsHistoryResult) {
        self.history = result.runs;
        self.history.truncate(OPTIMIZE_HISTORY_LIMIT as usize);
        self.history_loaded = true;
        self.history_loading = false;
        self.history_error = None;
        let keep_a = self
            .compare_a
            .as_ref()
            .is_some_and(|id| self.history.iter().any(|run| &run.id == id));
        let keep_b = self
            .compare_b
            .as_ref()
            .is_some_and(|id| self.history.iter().any(|run| &run.id == id));
        if !keep_a {
            self.compare_a = None;
        }
        if !keep_b {
            self.compare_b = None;
        }
    }

    /// Ответ `metrics.compare`.
    pub fn apply_metrics_compare(&mut self, result: CompareResult, pair: (String, String)) {
        self.compare = Some(result);
        self.compare_pair = Some(pair);
        self.compare_loading = false;
        self.compare_error = None;
        self.compare_open = true;
    }

    /// Ответ `metrics.run` (`{job_id}`) для пользовательского замера.
    pub fn apply_metrics_run_accepted(&mut self, job_id: String, suite: MetricsSuite) {
        if self.monitor.active && self.monitor.tick_in_flight {
            // Тик монитора не занимает hero-прогресс, но запоминаем job_id.
            self.monitor.job_id = Some(job_id);
            return;
        }
        self.run_pending = false;
        self.run_job_id = Some(job_id.clone());
        self.run_suite = Some(suite);
        self.metrics_job = Some(MetricsJobView {
            job_id: job_id.clone(),
            state: MetricsJobState::Running,
            suite,
            stage: None,
            percent: 0,
            started_at: String::new(),
            finished_at: None,
            message: None,
        });
        self.progress = Some(MetricsProgressEvent {
            job_id,
            stage: String::new(),
            percent: 0,
        });
    }

    /// Событие `metrics.progress`.
    pub fn apply_metrics_progress(&mut self, event: MetricsProgressEvent) {
        if self.monitor.active && self.run_job_id.is_none() && !self.run_pending {
            // Прогресс тика монитора не показываем в hero-блоке.
            return;
        }
        let percent = event.percent.min(100);
        match &mut self.metrics_job {
            Some(job) if job.job_id == event.job_id => {
                job.state = MetricsJobState::Running;
                job.stage = Some(event.stage.clone());
                job.percent = percent;
            }
            Some(job) if job.state != MetricsJobState::Running => {
                let suite = self.run_suite.unwrap_or(MetricsSuite::Quick);
                *job = MetricsJobView {
                    job_id: event.job_id.clone(),
                    state: MetricsJobState::Running,
                    suite,
                    stage: Some(event.stage.clone()),
                    percent,
                    started_at: String::new(),
                    finished_at: None,
                    message: None,
                };
            }
            Some(job) if job.job_id != event.job_id => {
                // Идёт другая задача — не перетираем её прогресс.
                return;
            }
            Some(_) => {}
            None => {
                let suite = self.run_suite.unwrap_or(MetricsSuite::Quick);
                self.metrics_job = Some(MetricsJobView {
                    job_id: event.job_id.clone(),
                    state: MetricsJobState::Running,
                    suite,
                    stage: Some(event.stage.clone()),
                    percent,
                    started_at: String::new(),
                    finished_at: None,
                    message: None,
                });
            }
        }
        if self.run_job_id.is_none() && self.run_pending {
            self.run_job_id = Some(event.job_id.clone());
        }
        self.progress = Some(MetricsProgressEvent {
            job_id: event.job_id,
            stage: event.stage,
            percent,
        });
    }

    /// Событие `metrics.result` (и сохранённый замер).
    pub fn apply_metrics_result(&mut self, run: MeasurementRunSummary) {
        let monitor_tick = self.monitor.active && self.monitor.tick_in_flight;
        if let Some(job) = &mut self.metrics_job {
            if job.state == MetricsJobState::Running || job.job_id.is_empty() {
                job.state = MetricsJobState::Done;
                job.stage = Some("done".to_owned());
                job.percent = 100;
                job.finished_at = Some(run.at.clone());
            }
        }
        self.progress = None;
        self.run_pending = false;
        self.run_job_id = None;
        self.run_error = None;
        self.last_request = None;
        if !monitor_tick {
            if self.auto_plan_after_run {
                self.auto_plan_after_run = false;
                self.auto_plan = true;
            }
            self.plan_request_pending = true;
        }
        self.latest = Some(run.clone());
        if let Some(quality) = run.quality.clone() {
            self.quality = Some(quality);
        } else if self.quality.is_none() {
            self.quality = self.last_quality_hint.clone();
        }
        self.history.retain(|existing| existing.id != run.id);
        self.history.insert(0, run.clone());
        self.history.truncate(OPTIMIZE_HISTORY_LIMIT as usize);
        self.history_loaded = true;
        self.history_loading = false;
        self.history_error = None;
        if monitor_tick {
            if let Some(rtt) = crate::view_model::monitor_rtt_from_run(&run) {
                let value = (rtt as f32).clamp(0.0, f32::MAX);
                self.monitor.points.push_back(value);
                while self.monitor.points.len() > MONITOR_MAX_POINTS {
                    self.monitor.points.pop_front();
                }
                self.monitor.last_rtt_ms = Some(value);
                self.monitor.note = None;
            } else {
                self.monitor.note = Some("Цель не ответила — точка пропущена".to_owned());
            }
            self.monitor.tick_in_flight = false;
        }
    }

    /// Событие `metrics.error`.
    pub fn apply_metrics_error(&mut self, event: &MetricsErrorEvent) {
        if self.monitor.active && self.monitor.tick_in_flight {
            self.monitor.tick_in_flight = false;
            self.monitor.note = Some(format!("Пропуск: {}", event.message));
            if let Some(job) = &mut self.metrics_job {
                if job.job_id == event.job_id {
                    job.state = MetricsJobState::Failed;
                    job.stage = Some("error".to_owned());
                    job.message = Some(event.message.clone());
                }
            }
            return;
        }
        if let Some(job) = &mut self.metrics_job {
            if job.job_id == event.job_id || job.job_id.is_empty() {
                job.state = MetricsJobState::Failed;
                job.stage = Some("error".to_owned());
                job.message = Some(event.message.clone());
            }
        }
        self.run_pending = false;
        self.run_job_id = None;
        self.progress = None;
        self.run_error = Some(event.message.clone());
        self.auto_plan_after_run = false;
        if self.last_request.is_none() {
            if let Some(suite) = self.metrics_job.as_ref().map(|job| job.suite) {
                self.last_request = Some(MetricsRunRequest {
                    suite,
                    targets: None,
                    samples: None,
                });
            }
        }
    }

    /// Ошибка IPC-команды `metrics.run` (Conflict/BadRequest/таймаут/обрыв).
    pub fn apply_metrics_run_failure(&mut self, message: &str) {
        if self.monitor.active && self.monitor.tick_in_flight {
            self.monitor.tick_in_flight = false;
            self.monitor.note = Some(format!("Пропуск: {message}"));
            return;
        }
        self.run_pending = false;
        self.progress = None;
        self.run_error = Some(message.to_owned());
        self.auto_plan_after_run = false;
    }

    /// Ответ `optimize.plan`.
    pub fn apply_optimize_plan(&mut self, result: OptimizePlanResult) {
        self.plan_loading = false;
        self.plan_loaded = true;
        self.plan_error = None;
        self.proposals = result.proposals;
        let proposals = self.proposals.clone();
        self.dismissed
            .retain(|id| proposals.iter().any(|proposal| &proposal.id == id));
        self.auto_note = None;
        if self.auto_plan {
            self.auto_plan = false;
            let low: Vec<String> = proposals
                .iter()
                .filter(|proposal| {
                    !self.dismissed.contains(&proposal.id)
                        && proposal.risk == RiskLevel::Low
                        && crate::view_model::proposal_supported(proposal)
                })
                .map(|proposal| proposal.id.clone())
                .collect();
            if low.is_empty() {
                self.auto_note =
                    Some("Всё в порядке — безопасных улучшений не найдено.".to_owned());
            } else {
                self.auto_modal = Some(AutoOptimizeChoice {
                    selected: low.first().cloned(),
                    proposal_ids: low,
                });
            }
        }
        if let Some(choice) = &mut self.auto_modal {
            choice
                .proposal_ids
                .retain(|id| proposals.iter().any(|proposal| &proposal.id == id));
            if choice.proposal_ids.is_empty() {
                self.auto_modal = None;
            } else if !choice
                .selected
                .as_ref()
                .is_some_and(|selected| choice.proposal_ids.contains(selected))
            {
                choice.selected = choice.proposal_ids.first().cloned();
            }
        }
    }

    /// Ответ `optimize.apply`.
    pub fn apply_optimize_apply(&mut self, result: OptimizeApplyResult) {
        self.apply_pending = None;
        self.optimize_error = None;
        self.confirm_apply = None;
        self.confirm_risk_ack = false;
        self.auto_modal = None;
        let record = result.record;
        self.apply_record(record);
    }

    /// Применяет запись (ответ `optimize.apply/keep/rollback` или событие).
    pub fn apply_record(&mut self, record: OptimizeRecord) {
        if !self.dismissed.contains(&record.proposal.id) {
            self.dismissed.push(record.proposal.id.clone());
        }
        if self.record_dismissed.as_deref() == Some(record.id.as_str()) {
            self.record_dismissed = None;
        }
        if record.state.is_pending() {
            self.pending = Some(record.clone());
        } else if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == record.id)
        {
            self.pending = None;
        }
        self.record = Some(record);
    }

    /// Ответ `optimize.keep` / `optimize.rollback`.
    pub fn apply_optimize_record(&mut self, record: OptimizeRecord) {
        self.keep_pending = false;
        self.rollback_pending = false;
        self.optimize_error = None;
        self.apply_record(record);
    }

    /// Событие `optimize.state`.
    pub fn apply_optimize_state_event(&mut self, record: OptimizeRecord) {
        self.apply_record(record);
    }

    /// Ответ `optimize.status`.
    pub fn apply_optimize_status(&mut self, result: OptimizeStatusResult) {
        self.optimize_loading = false;
        self.pending = result.pending.clone();
        self.record = result.record.or(result.pending);
        if let Some(record) = &self.record {
            if !self.dismissed.contains(&record.proposal.id) {
                self.dismissed.push(record.proposal.id.clone());
            }
        }
    }

    /// Синхронизирует задачу замеров из `get_state.metrics_job`.
    pub fn sync_metrics_job(&mut self, job: MetricsJobView) {
        self.metrics_job = Some(job.clone());
        if job.state == MetricsJobState::Running {
            let need_progress = self
                .progress
                .as_ref()
                .map(|progress| progress.job_id != job.job_id)
                .unwrap_or(true);
            if need_progress {
                self.progress = Some(MetricsProgressEvent {
                    job_id: job.job_id.clone(),
                    stage: job.stage.clone().unwrap_or_default(),
                    percent: job.percent.min(100),
                });
            }
        } else {
            if self
                .progress
                .as_ref()
                .is_some_and(|progress| progress.job_id == job.job_id)
            {
                self.progress = None;
            }
            if self.run_job_id.as_deref() == Some(job.job_id.as_str()) {
                self.run_job_id = None;
                self.run_pending = false;
            }
            if job.state == MetricsJobState::Failed
                && job.message.is_some()
                && !self.monitor.active
                && self.run_error.is_none()
            {
                self.run_error = job.message.clone();
                self.auto_plan_after_run = false;
                if self.last_request.is_none() {
                    self.last_request = Some(MetricsRunRequest {
                        suite: job.suite,
                        targets: None,
                        samples: None,
                    });
                }
            }
        }
    }

    /// Синхронизирует сводку оптимизатора из `get_state.optimization`.
    pub fn sync_optimization(&mut self, optimization: GetStateOptimization) {
        if let Some(quality) = optimization.last_quality {
            self.last_quality_hint = Some(quality);
        }
        self.pending = optimization.pending.clone();
        self.record = optimization.active_record.or(optimization.pending);
        if let Some(record) = &self.record {
            if !self.dismissed.contains(&record.proposal.id) {
                self.dismissed.push(record.proposal.id.clone());
            }
        }
    }

    /// Забирает запрос `optimize.plan` в очередь для `app.rs`.
    pub fn take_plan_request(&mut self) -> Option<Option<String>> {
        if !self.plan_request_pending || self.plan_loading {
            return None;
        }
        if !self.metrics_loaded && self.latest.is_none() {
            return None;
        }
        self.plan_request_pending = false;
        Some(
            self.latest
                .as_ref()
                .map(|run| run.id.clone())
                .filter(|id| !id.is_empty()),
        )
    }

    // --- действия пользователя -------------------------------------------

    /// «Оптимизировать автоматически».
    pub fn auto_optimize_request(&mut self) -> AutoOptimizeRequest {
        if self.run_active() || self.monitor.active || self.run_pending {
            return AutoOptimizeRequest::Busy;
        }
        if self.latest.is_none() {
            self.auto_plan_after_run = true;
            self.auto_plan = false;
            return AutoOptimizeRequest::StartQuick;
        }
        self.auto_plan = true;
        self.plan_request_pending = true;
        AutoOptimizeRequest::PlanQueued
    }

    /// Закрывает модалку автооптимизации.
    pub fn cancel_auto_modal(&mut self) {
        self.auto_modal = None;
        self.auto_plan = false;
    }

    /// Выбирает предложение в модалке автооптимизации.
    pub fn auto_modal_select(&mut self, proposal_id: &str) {
        if let Some(choice) = &mut self.auto_modal {
            if choice.proposal_ids.iter().any(|id| id == proposal_id) {
                choice.selected = Some(proposal_id.to_owned());
            }
        }
    }

    /// Забирает выбранное предложение автооптимизации для `optimize.apply`.
    pub fn take_auto_modal_selection(&mut self) -> Option<String> {
        let choice = self.auto_modal.take()?;
        let selected = choice.selected?;
        if self.proposal_by_id(&selected).is_some() {
            Some(selected)
        } else {
            None
        }
    }

    /// «Применить» в карточке: Low — сразу, Medium/High — модалка.
    pub fn open_risk_confirm(&mut self, proposal_id: &str) {
        if self.proposal_by_id(proposal_id).is_some() {
            self.confirm_apply = Some(proposal_id.to_owned());
            self.confirm_risk_ack = false;
            self.speed_confirm = false;
        }
    }

    /// Чекбокс «Понимаю риск» в модалке подтверждения.
    pub fn set_risk_ack(&mut self, acknowledged: bool) {
        self.confirm_risk_ack = acknowledged;
    }

    /// Отмена модалки подтверждения риска.
    pub fn cancel_risk_confirm(&mut self) {
        self.confirm_apply = None;
        self.confirm_risk_ack = false;
    }

    /// Модальное окно замера скорости.
    pub fn set_speed_confirm(&mut self, open: bool) {
        self.speed_confirm = open;
        if open {
            self.confirm_apply = None;
            self.confirm_risk_ack = false;
        }
    }

    /// Локально отклоняет предложение.
    pub fn dismiss_proposal(&mut self, proposal_id: &str) {
        if self.proposals.iter().any(|p| p.id == proposal_id)
            && !self.dismissed.iter().any(|id| id == proposal_id)
        {
            self.dismissed.push(proposal_id.to_owned());
        }
        if self.confirm_apply.as_deref() == Some(proposal_id) {
            self.cancel_risk_confirm();
        }
    }

    /// Скрывает терминальную запись/ошибку.
    pub fn dismiss_record(&mut self) {
        if let Some(record) = &self.record {
            self.record_dismissed = Some(record.id.clone());
        }
        self.optimize_error = None;
    }

    /// Добавляет свою цель пинга с валидацией и лимитом 10.
    pub fn add_custom_target(&mut self, raw: &str) -> Result<(), String> {
        let result = (|| {
            let normalized = crate::view_model::validate_custom_target(raw)?;
            if self.custom_targets.len() >= crate::view_model::OPTIMIZE_MAX_CUSTOM_TARGETS {
                return Err(format!(
                    "Можно добавить не больше {} своих целей",
                    crate::view_model::OPTIMIZE_MAX_CUSTOM_TARGETS
                ));
            }
            if self
                .custom_targets
                .iter()
                .any(|target| target.eq_ignore_ascii_case(&normalized))
            {
                return Err("Такая цель уже добавлена".to_owned());
            }
            self.custom_targets.push(normalized);
            Ok(())
        })();
        match &result {
            Ok(()) => self.target_error = None,
            Err(error) => self.target_error = Some(error.clone()),
        }
        result
    }

    /// Удаляет свою цель по индексу.
    pub fn remove_custom_target(&mut self, index: usize) {
        if index < self.custom_targets.len() {
            self.custom_targets.remove(index);
            self.target_error = None;
        }
    }

    /// Выбирает/снимает выбор замера для сравнения.
    pub fn select_compare(&mut self, slot: CompareSlot, run_id: &str) {
        match slot {
            CompareSlot::A => {
                if self.compare_a.as_deref() == Some(run_id) {
                    self.compare_a = None;
                } else {
                    if self.compare_b.as_deref() == Some(run_id) {
                        self.compare_b = None;
                    }
                    self.compare_a = Some(run_id.to_owned());
                }
            }
            CompareSlot::B => {
                if self.compare_b.as_deref() == Some(run_id) {
                    self.compare_b = None;
                } else {
                    if self.compare_a.as_deref() == Some(run_id) {
                        self.compare_a = None;
                    }
                    self.compare_b = Some(run_id.to_owned());
                }
            }
        }
        self.compare = None;
        self.compare_pair = None;
        self.compare_error = None;
    }

    /// «Сравнить с прошлым»: открывает секцию и выбирает два последних замера.
    ///
    /// Возвращает `false`, если в истории меньше двух замеров.
    pub fn compare_with_past(&mut self) -> bool {
        self.compare_open = true;
        if self.history.len() < 2 {
            return false;
        }
        let needs_defaults = self.compare_a.is_none() || self.compare_b.is_none();
        if needs_defaults {
            let a = self.history[1].id.clone();
            let b = self.history[0].id.clone();
            if !a.is_empty() && !b.is_empty() && a != b {
                self.compare_a = Some(a);
                self.compare_b = Some(b);
            }
        }
        if self.compare_a == self.compare_b {
            self.compare_b = None;
        }
        self.compare_a.is_some() && self.compare_b.is_some()
    }

    /// Закрывает diff-карточку/секцию сравнения.
    pub fn close_compare(&mut self) {
        self.compare = None;
        self.compare_pair = None;
        self.compare_error = None;
        self.compare_open = false;
    }

    /// Запрос «Повторить» для последнего неудачного замера.
    pub fn retry_request(&self) -> Option<MetricsRunRequest> {
        self.last_request.clone()
    }

    // --- монитор ---------------------------------------------------------

    /// Запускает монитор 60 с для цели `host`.
    pub fn start_monitor(&mut self, host: &str, label: &str, now: Instant) -> bool {
        let host = host.trim();
        if self.monitor.active || self.run_active() || self.run_pending || host.is_empty() {
            return false;
        }
        self.monitor = OptimizeMonitor {
            active: true,
            host: host.to_owned(),
            label: label.trim().to_owned(),
            started_at: Some(now),
            last_tick_at: None,
            tick_in_flight: false,
            points: VecDeque::new(),
            last_rtt_ms: None,
            note: None,
            stop_reason: None,
            job_id: None,
        };
        true
    }

    /// Останавливает монитор (вручную/при уходе с вкладки/ошибке).
    pub fn stop_monitor(&mut self, reason: &str) {
        if self.monitor.active {
            self.monitor.active = false;
            self.monitor.tick_in_flight = false;
            self.monitor.stop_reason = Some(reason.to_owned());
        }
    }

    /// Тик монитора: возвращает `Send(host)`, если пора отправлять замер.
    pub fn monitor_tick(&mut self, now: Instant) -> MonitorTick {
        if !self.monitor.active {
            return MonitorTick::Idle;
        }
        let started = self.monitor.started_at.unwrap_or(now);
        if now.saturating_duration_since(started) >= Duration::from_secs(MONITOR_DURATION_SECS) {
            self.monitor.active = false;
            self.monitor.tick_in_flight = false;
            self.monitor.stop_reason = Some("Монитор остановлен: 60 секунд истекли".to_owned());
            return MonitorTick::Finished;
        }
        if self.monitor.tick_in_flight {
            if self.monitor.last_tick_at.is_some_and(|at| {
                now.saturating_duration_since(at) >= Duration::from_millis(MONITOR_TICK_STALE_MS)
            }) {
                self.monitor.tick_in_flight = false;
                self.monitor.note = Some("Нет ответа на тик — пропускаем".to_owned());
            } else {
                return MonitorTick::Idle;
            }
        }
        if self.run_pending {
            return MonitorTick::Idle;
        }
        let due = match self.monitor.last_tick_at {
            None => true,
            Some(at) => {
                now.saturating_duration_since(at) >= Duration::from_millis(MONITOR_TICK_INTERVAL_MS)
            }
        };
        if !due {
            return MonitorTick::Idle;
        }
        self.monitor.tick_in_flight = true;
        self.monitor.last_tick_at = Some(now);
        MonitorTick::Send(self.monitor.host.clone())
    }

    // --- конструктор стратегий (M6.2) ------------------------------------

    /// Команда `strategy.fragments` отправлена.
    pub fn mark_strategy_fragments_sent(&mut self) {
        self.strategy_fragments_loading = true;
        self.strategy_fragments_error = None;
    }

    /// Ответ `strategy.fragments`: кэш библиотеки фрагментов.
    pub fn apply_strategy_fragments(&mut self, result: StrategyFragmentsResult) {
        self.strategy_fragments = result.fragments;
        self.strategy_fragments_loaded = true;
        self.strategy_fragments_loading = false;
        self.strategy_fragments_error = None;
    }

    /// Ошибка загрузки `strategy.fragments`.
    pub fn apply_strategy_fragments_error(&mut self, message: String) {
        self.strategy_fragments_loaded = true;
        self.strategy_fragments_loading = false;
        self.strategy_fragments_error = Some(message);
    }

    /// Ищет фрагмент в кэше по id.
    pub fn fragment(&self, id: &str) -> Option<&FragmentView> {
        self.strategy_fragments
            .iter()
            .find(|fragment| fragment.id == id)
    }

    /// Открывает конструктор стратегии с набором сервисов по умолчанию.
    pub fn open_strategy_builder(&mut self, default_services: Vec<String>) {
        if self.strategy_builder.open {
            return;
        }
        self.strategy_builder.open = true;
        self.strategy_builder.services = default_services;
        self.strategy_builder.selected.clear();
        self.strategy_builder.preview = None;
        self.strategy_builder.preview_error = None;
        self.strategy_builder.preview_loading = false;
        self.strategy_builder.apply_pending = false;
        self.strategy_builder.apply_error = None;
    }

    /// Закрывает конструктор стратегии (незавершённые запросы безопасны).
    pub fn close_strategy_builder(&mut self) {
        self.strategy_builder.open = false;
        self.strategy_builder.preview = None;
        self.strategy_builder.preview_error = None;
        self.strategy_builder.preview_loading = false;
        self.strategy_builder.apply_pending = false;
        self.strategy_builder.apply_error = None;
    }

    /// Переключает целевой сервис в конструкторе.
    pub fn toggle_builder_service(&mut self, service: &str) {
        if let Some(position) = self
            .strategy_builder
            .services
            .iter()
            .position(|existing| existing == service)
        {
            self.strategy_builder.services.remove(position);
            self.strategy_builder.selected.remove(service);
        } else {
            self.strategy_builder.services.push(service.to_owned());
        }
        self.builder_invalidate_preview();
    }

    /// Переключает фрагмент для сервиса в конструкторе.
    pub fn toggle_builder_fragment(&mut self, service: &str, fragment_id: &str) {
        let list = self
            .strategy_builder
            .selected
            .entry(service.to_owned())
            .or_default();
        if let Some(position) = list.iter().position(|existing| existing == fragment_id) {
            list.remove(position);
        } else {
            list.push(fragment_id.to_owned());
        }
        if list.is_empty() {
            self.strategy_builder.selected.remove(service);
        }
        self.builder_invalidate_preview();
    }

    /// Выбранные фрагменты сервиса (для UI-чекбоксов).
    pub fn builder_selected_for(&self, service: &str) -> &[String] {
        self.strategy_builder
            .selected
            .get(service)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn builder_invalidate_preview(&mut self) {
        self.strategy_builder.preview = None;
        self.strategy_builder.preview_error = None;
        self.strategy_builder.apply_error = None;
    }

    /// Задаёт локальную ошибку конструктора (валидация рецепта до IPC).
    pub fn set_builder_preview_error(&mut self, message: String) {
        self.strategy_builder.preview = None;
        self.strategy_builder.preview_error = Some(message);
    }

    /// Строит рецепт композиции из выбранных сервисов и фрагментов.
    pub fn builder_recipe(&self) -> Result<StrategyRecipe, String> {
        if self.strategy_builder.services.is_empty() {
            return Err("Выберите хотя бы один сервис для стратегии".to_owned());
        }
        let mut per_service: BTreeMap<String, Vec<FragmentRef>> = BTreeMap::new();
        for service in &self.strategy_builder.services {
            let selected = self.builder_selected_for(service);
            if selected.is_empty() {
                return Err(format!(
                    "Для сервиса «{}» не выбран ни один фрагмент",
                    crate::view_model::service_title(service)
                ));
            }
            per_service.insert(
                service.clone(),
                selected
                    .iter()
                    .map(|id| FragmentRef::new(id.clone()))
                    .collect(),
            );
        }
        let recipe = StrategyRecipe::from_per_service(per_service);
        if recipe.ref_count() == 0 {
            return Err(
                "Рецепт пуст: выберите хотя бы один фрагмент для выбранных сервисов".to_owned(),
            );
        }
        Ok(recipe)
    }

    /// Команда `strategy.preview` отправлена.
    pub fn mark_strategy_preview_sent(&mut self) {
        self.strategy_builder.preview_loading = true;
        self.strategy_builder.preview_error = None;
        self.strategy_builder.preview = None;
    }

    /// Ответ `strategy.preview`.
    pub fn apply_strategy_preview(&mut self, result: StrategyPreviewResult) {
        self.strategy_builder.preview_loading = false;
        self.strategy_builder.preview_error = None;
        self.strategy_builder.preview = Some(result);
    }

    /// Ошибка `strategy.preview` (невалидный рецепт/композиция).
    pub fn apply_strategy_preview_error(&mut self, message: String) {
        self.strategy_builder.preview_loading = false;
        self.strategy_builder.preview = None;
        self.strategy_builder.preview_error = Some(message);
    }

    /// Команда `strategy.recompose` отправлена.
    pub fn mark_strategy_recompose_sent(&mut self) {
        self.strategy_builder.apply_pending = true;
        self.strategy_builder.apply_error = None;
    }

    /// Ответ `strategy.recompose`: запоминает job_id (прогресс в `pick`).
    pub fn apply_strategy_recompose_accepted(&mut self, job_id: String) {
        self.strategy_builder.apply_pending = false;
        self.strategy_builder.apply_error = None;
        self.strategy_recompose_job_id = Some(job_id);
    }

    /// Ошибка запуска `strategy.recompose`.
    pub fn apply_strategy_recompose_error(&mut self, message: String) {
        self.strategy_builder.apply_pending = false;
        self.strategy_builder.apply_error = Some(message);
    }

    /// Подпись фрагмента по id (человеческое название или сам id).
    pub fn strategy_fragment_title(&self, id: &str) -> String {
        self.fragment(id)
            .map(|fragment| fragment.title.clone())
            .unwrap_or_else(|| id.to_owned())
    }
}

// ---------------------------------------------------------------------------
// Вкладка «Диагностика» → «Паспорт сети» (M6.2, T6.2.6).
// ---------------------------------------------------------------------------

/// Состояние секции «Паспорт сети» в модели UI (без секретов).
#[derive(Debug, Clone, Default)]
pub struct PassportUi {
    /// Текущая сеть из `network_profiles` (id, название, тип).
    pub network_id: Option<String>,
    /// Человеческое название текущей сети.
    pub network_label: Option<String>,
    /// Тип текущей сети.
    pub network_kind: Option<NetworkKind>,
    /// Последний паспорт текущей сети (из `passport.get`/`passport.result`).
    pub report: Option<PassportReport>,
    /// История паспортов текущей сети (сводки, свежие первыми).
    pub history: Vec<PassportHistoryEntry>,
    /// Загружен ли паспорт в текущей сессии (для `passport.get`).
    pub loaded: bool,
    /// Идёт запрос `passport.get`.
    pub loading: bool,
    /// Ошибка загрузки/сканирования (без секретов).
    pub error: Option<String>,
    /// Текущая/последняя задача `passport.scan` (из `get_state.passport_job`).
    pub job: Option<PassportJobView>,
    /// Отправлен `passport.scan`, ждём `{job_id}`.
    pub scan_pending: bool,
    /// Последний прогресс (`passport.progress`).
    pub progress: Option<PassportProgressEvent>,
    /// Последний запрос сканирования `(fast, include_custom)`.
    pub last_request: Option<(bool, bool)>,
    /// Идёт экспорт (`passport.export`).
    pub export_pending: Option<PassportExportFormat>,
    /// Ошибка экспорта.
    pub export_error: Option<String>,
    /// Готовый экспорт, ожидающий сохранения в файл/тост (`app.rs`).
    pub pending_export: Option<PassportExportResult>,
}

impl PassportUi {
    /// Идёт ли построение паспорта.
    pub fn is_scanning(&self) -> bool {
        self.scan_pending
            || self
                .job
                .as_ref()
                .is_some_and(|job| job.state == PassportJobState::Running)
    }

    /// Текущий прогресс 0..=100 (из job/прогресса).
    pub fn percent(&self) -> u8 {
        if let Some(job) = &self.job {
            match job.state {
                PassportJobState::Running => return job.percent.min(100),
                PassportJobState::Done => return 100,
                PassportJobState::Failed => {}
            }
        }
        self.progress
            .as_ref()
            .map(|progress| progress.percent.min(100))
            .unwrap_or(0)
    }

    /// Отметка отправки `passport.get`.
    pub fn mark_get_sent(&mut self) {
        self.loading = true;
        self.error = None;
    }

    /// Ответ `passport.get`: последний отчёт и история текущей сети.
    pub fn apply_get(&mut self, result: PassportGetResult) {
        self.loading = false;
        self.loaded = true;
        self.error = None;
        self.report = result.report;
        self.history = result.history;
        if self.history.len() > perehod_common::MAX_PASSPORT_HISTORY {
            self.history.truncate(perehod_common::MAX_PASSPORT_HISTORY);
        }
    }

    /// Ошибка `passport.get` (карточка с «Повторить»).
    pub fn apply_get_error(&mut self, message: String) {
        self.loading = false;
        self.loaded = true;
        self.error = Some(message);
    }

    /// Отметка отправки `passport.scan`.
    pub fn mark_scan_sent(&mut self, fast: bool, include_custom: bool) {
        self.scan_pending = true;
        self.error = None;
        self.last_request = Some((fast, include_custom));
        self.progress = None;
    }

    /// Ответ `passport.scan` (`{job_id}`) — задача запущена в фоне.
    pub fn apply_scan_accepted(
        &mut self,
        result: PassportScanResult,
        fast: bool,
        include_custom: bool,
    ) {
        self.scan_pending = false;
        self.error = None;
        self.progress = None;
        self.job = Some(PassportJobView {
            job_id: result.job_id,
            state: PassportJobState::Running,
            fast,
            include_custom,
            stage: Some("classify".to_owned()),
            done: 0,
            total: 0,
            percent: 0,
            started_at: String::new(),
            finished_at: None,
            message: None,
        });
    }

    /// Ошибка запуска/сканирования (`passport.error`/IPC).
    pub fn apply_scan_error(&mut self, message: &str) {
        self.scan_pending = false;
        self.error = Some(message.to_owned());
        if let Some(job) = &mut self.job {
            if job.state == PassportJobState::Running {
                job.state = PassportJobState::Failed;
                job.message = Some(message.to_owned());
            }
        }
    }

    /// Событие `passport.progress`.
    pub fn apply_progress(&mut self, event: PassportProgressEvent) {
        match &mut self.job {
            Some(job) => {
                if !job.job_id.is_empty() && job.job_id != event.job_id {
                    return;
                }
                job.job_id = event.job_id.clone();
                job.state = PassportJobState::Running;
                job.stage = Some(event.stage.clone());
                job.done = event.done;
                job.total = event.total;
                job.percent = event.percent.min(100);
            }
            None => {
                self.job = Some(PassportJobView {
                    job_id: event.job_id.clone(),
                    state: PassportJobState::Running,
                    fast: self.last_request.map(|(fast, _)| fast).unwrap_or(false),
                    include_custom: self.last_request.map(|(_, custom)| custom).unwrap_or(false),
                    stage: Some(event.stage.clone()),
                    done: event.done,
                    total: event.total,
                    percent: event.percent.min(100),
                    started_at: String::new(),
                    finished_at: None,
                    message: None,
                });
            }
        }
        self.progress = Some(event);
    }

    /// Событие `passport.result` (и сохранение в кэш модели).
    pub fn apply_result(&mut self, report: PassportReport) {
        self.scan_pending = false;
        self.progress = None;
        self.error = None;
        self.loaded = true;
        let total = u32::try_from(report.targets.len()).unwrap_or(u32::MAX);
        if let Some(job) = &mut self.job {
            job.state = PassportJobState::Done;
            job.stage = Some("done".to_owned());
            job.done = total;
            job.total = total;
            job.percent = 100;
            job.finished_at = Some(report.generated_at.clone());
            job.message = Some(format!("паспорт готов: {}", report.id));
        }
        let entry = report.history_entry();
        self.history.retain(|existing| existing.id != entry.id);
        self.history.insert(0, entry);
        self.history.truncate(perehod_common::MAX_PASSPORT_HISTORY);
        self.report = Some(report);
    }

    /// Событие `passport.error`.
    pub fn apply_error(&mut self, event: &PassportErrorEvent) {
        let matches_job = self
            .job
            .as_ref()
            .is_none_or(|job| job.job_id.is_empty() || job.job_id == event.job_id);
        if !matches_job {
            return;
        }
        if let Some(job) = &mut self.job {
            job.state = PassportJobState::Failed;
            job.stage = Some("error".to_owned());
            job.message = Some(event.message.clone());
        }
        self.scan_pending = false;
        self.error = Some(event.message.clone());
    }

    /// Синхронизирует задачу из `get_state.passport_job`.
    pub fn sync_job(&mut self, job: PassportJobView) {
        if job.state == PassportJobState::Running {
            self.scan_pending = false;
        }
        if job.state == PassportJobState::Done && self.scan_pending {
            self.scan_pending = false;
        }
        if job.state == PassportJobState::Failed && self.error.is_none() {
            self.error = job.message.clone();
        }
        if job.state == PassportJobState::Done
            && self.job.as_ref().is_some_and(|previous| {
                previous.job_id == job.job_id && previous.state == PassportJobState::Running
            })
        {
            // Результат мог прийти раньше/позже; отчёт дозагрузится по входу/событию.
            self.progress = None;
        }
        self.job = Some(job);
    }

    /// Отметка отправки `passport.export`.
    pub fn mark_export_sent(&mut self, format: PassportExportFormat) {
        self.export_pending = Some(format);
        self.export_error = None;
    }

    /// Ответ `passport.export` — сохраняется в очередь записи файла `app.rs`.
    pub fn apply_export(&mut self, result: PassportExportResult) {
        self.export_pending = None;
        self.export_error = None;
        self.pending_export = Some(result);
    }

    /// Ошибка `passport.export`.
    pub fn apply_export_error(&mut self, message: &str) {
        self.export_pending = None;
        self.export_error = Some(message.to_owned());
    }

    /// Забирает готовый экспорт для записи файла (однократно).
    pub fn take_pending_export(&mut self) -> Option<PassportExportResult> {
        self.pending_export.take()
    }

    /// Сброс текущих ожиданий при обрыве/переподключении (кэш отчёта не трогаем).
    pub fn reset_transient(&mut self) {
        self.loading = false;
        self.scan_pending = false;
        self.export_pending = None;
        self.pending_export = None;
        self.error = None;
        self.export_error = None;
    }

    /// Сброс при отключении от службы.
    pub fn on_disconnected(&mut self) {
        self.reset_transient();
        self.loaded = false;
        self.job = None;
        self.progress = None;
        self.report = None;
        self.history.clear();
    }

    /// Сброс при смене сети (у каждой сети свой кэш).
    pub fn reset_for_network_change(&mut self) {
        self.reset_transient();
        self.loaded = false;
        self.job = None;
        self.progress = None;
        self.report = None;
        self.history.clear();
    }
}

// ---------------------------------------------------------------------------
// Центр диагностики (M6.2, T6.2.9): состояние «Почему не работает?»,
// инциденты и сводки технических блоков.
// ---------------------------------------------------------------------------

/// Вид цели в «Почему не работает?».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiagnosticsTargetKind {
    /// Сервис из каталога.
    #[default]
    Service,
    /// Свой сайт из «Моих сайтов».
    CustomSite,
    /// Произвольный URL.
    Url,
    /// Telegram (сервис каталога `telegram`).
    Telegram,
}

impl DiagnosticsTargetKind {
    /// Короткая русская подпись вкладки/сегмента.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::Service => "Сервис",
            Self::CustomSite => "Свой сайт",
            Self::Url => "Ссылка",
            Self::Telegram => "Telegram",
        }
    }
}

/// Запрос `diagnose` для повтора («Повторить»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnoseRequest {
    /// Сервис из каталога (`service`).
    Service(String),
    /// Произвольный URL (`url`).
    Url(String),
}

impl DiagnoseRequest {
    /// Короткая подпись цели для сообщений (без секретов).
    pub fn label_ru(&self) -> String {
        match self {
            Self::Service(service) => crate::view_model::service_title(service),
            Self::Url(url) => perehod_common::mask_url(url),
        }
    }
}

/// Состояние Центра диагностики («Почему не работает?», инциденты, ошибки).
#[derive(Debug, Clone, Default)]
pub struct DiagnosticsUi {
    /// Идёт запрос `diagnose`.
    pub running: bool,
    /// Последний отчёт диагностики.
    pub report: Option<DiagnosisReport>,
    /// Ошибка последнего `diagnose` (показывается с «Повторить»).
    pub error: Option<String>,
    /// Последний запрос для «Повторить».
    pub last_request: Option<DiagnoseRequest>,
    /// Развёрнут блок «Подробности» (шаги L0–L8).
    pub details_open: bool,
    /// Ошибка загрузки `get_diagnostics` (показывается с «Повторить»).
    pub diagnostics_error: Option<String>,
    /// Предупреждения preflight-проверки из `get_diagnostics`.
    pub preflight_warnings: Vec<String>,
    /// Последние 5 инцидентов из `get_diagnostics.incidents_recent`.
    pub incidents_recent: Vec<IncidentSummaryView>,
}

impl DiagnosticsUi {
    /// Отметка отправки `diagnose`.
    pub fn mark_diagnose_sent(&mut self, request: DiagnoseRequest) {
        self.running = true;
        self.error = None;
        self.last_request = Some(request);
    }

    /// Применяет ответ `diagnose`.
    pub fn apply_report(&mut self, report: DiagnosisReport) {
        self.running = false;
        self.error = None;
        self.details_open = false;
        self.report = Some(report);
    }

    /// Ошибка `diagnose` (сохраняет прошлый отчёт для контекста).
    pub fn apply_error(&mut self, message: &str) {
        self.running = false;
        self.error = Some(message.to_owned());
    }

    /// Применяет `get_diagnostics` (пробы/движки/сеть/инциденты/preflight).
    pub fn apply_diagnostics(&mut self, mut diagnostics: DiagnosticsResult) {
        self.diagnostics_error = None;
        self.preflight_warnings = std::mem::take(&mut diagnostics.preflight_warnings);
        diagnostics.incidents_recent.truncate(5);
        self.incidents_recent = diagnostics.incidents_recent;
    }

    /// Ошибка `get_diagnostics`.
    pub fn apply_diagnostics_error(&mut self, message: &str) {
        self.diagnostics_error = Some(message.to_owned());
    }

    /// Сброс незавершённых команд при обрыве/переподключении.
    pub fn reset_transient(&mut self) {
        self.running = false;
        self.error = None;
        self.diagnostics_error = None;
    }

    /// Сброс при отключении от службы.
    pub fn on_disconnected(&mut self) {
        self.reset_transient();
        self.preflight_warnings.clear();
        self.incidents_recent.clear();
    }
}

/// Состояние Telegram Smart Mode (health CF-фронтов, свой домен, ошибки).
#[derive(Debug, Clone, Default)]
pub struct TelegramSmartUi {
    /// Последний `telegram.smart_status`/`telegram.health_check`.
    pub status: Option<TelegramSmartStatus>,
    /// Идёт запрос `telegram.smart_status`.
    pub loading: bool,
    /// Ошибка запроса статуса/health.
    pub error: Option<String>,
    /// Идёт `telegram.health_check` («Проверить домены»).
    pub health_pending: bool,
    /// Идёт `telegram.set_cf_domain` (сохранение домена).
    pub cf_pending: bool,
    /// Ошибка валидации/сохранения домена (inline у поля).
    pub cf_error: Option<String>,
}

impl TelegramSmartUi {
    /// Отметка отправки `telegram.smart_status`.
    pub fn mark_status_sent(&mut self) {
        self.loading = true;
        self.error = None;
    }

    /// Применяет статус (ответ smart_status/health_check/set_cf_domain).
    pub fn apply_status(&mut self, status: TelegramSmartStatus) {
        self.status = Some(status);
        self.loading = false;
        self.health_pending = false;
        self.cf_pending = false;
        self.error = None;
        self.cf_error = None;
    }

    /// Ошибка запроса статуса.
    pub fn apply_status_error(&mut self, message: &str) {
        self.loading = false;
        self.error = Some(message.to_owned());
    }

    /// Отметка отправки `telegram.health_check`.
    pub fn mark_health_sent(&mut self) {
        self.health_pending = true;
        self.error = None;
    }

    /// Ошибка `telegram.health_check`.
    pub fn apply_health_error(&mut self, message: &str) {
        self.health_pending = false;
        self.error = Some(message.to_owned());
    }

    /// Отметка отправки `telegram.set_cf_domain`.
    pub fn mark_cf_sent(&mut self) {
        self.cf_pending = true;
        self.cf_error = None;
    }

    /// Ошибка `telegram.set_cf_domain` (валидация сервера/запись/перезапуск).
    pub fn apply_cf_error(&mut self, message: &str) {
        self.cf_pending = false;
        self.cf_error = Some(message.to_owned());
    }

    /// Сброс незавершённых команд.
    pub fn reset_transient(&mut self) {
        self.loading = false;
        self.health_pending = false;
        self.cf_pending = false;
    }

    /// Сброс при отключении от службы.
    pub fn on_disconnected(&mut self) {
        self.reset_transient();
        self.status = None;
        self.error = None;
        self.cf_error = None;
    }
}

/// Модель состояния приложения для отрисовки экранов и трея.
#[derive(Debug, Clone)]
pub struct UiModel {
    /// Текущее состояние подключения к службе.
    pub connection: ConnectionState,
    /// Версия демона из ответа `hello`.
    pub daemon_version: Option<String>,
    /// Признак работы службы из ответа `hello` (`Some(true)` — служба).
    pub service_available: Option<bool>,
    /// Последний снимок `get_state` (или минимальный снимок из события `state`).
    pub snapshot: Option<GetStateResult>,
    /// Последние пробы (новые в начале): из `get_diagnostics` и событий `probe_result`.
    pub last_probes: Vec<ProbeRecord>,
    /// Журнал (новые записи в начале), не более [`MAX_LOG_ENTRIES`].
    pub logs: VecDeque<LogEntry>,
    /// Уведомления (новые в начале), не более [`MAX_TOASTS`].
    pub toasts: VecDeque<ToastEntry>,
    /// Статусы движков из `get_diagnostics`.
    pub engine_status: EngineStatus,
    /// Краткая сводка NetGuard из `get_diagnostics`.
    pub netguard_summary: Option<String>,
    /// Путь к последнему собранному zip-отчёту.
    pub report_path: Option<String>,
    /// Идентификатор задачи подбора стратегии (`pick_strategy`).
    pub job_id: Option<String>,
    /// Идёт ли подбор стратегии (прогресс `Running` или ожидание первого прогресса).
    pub picking: bool,
    /// Последний известный прогресс автоподбора из `GetStateResult.pick`.
    pub pick: Option<PickProgress>,
    /// Запрошена ли отмена активного подбора (ждём завершения задачи).
    pub pick_cancel_requested: bool,
    /// Номер последнего применённого снимка `get_state` (для планирования опроса).
    pub(crate) state_revision: u64,
    /// Последняя полученная ссылка `tg://proxy?...` (только в памяти UI, по
    /// кнопке «Показать ссылку»; очищается при отключении моста).
    pub telegram_link: Option<String>,
    /// Свои сайты и приложения из `custom_sites.list`.
    pub custom_sites: Vec<CustomSiteView>,
    /// Был ли получен список своих сайтов в текущей сессии подключения.
    pub custom_sites_loaded: bool,
    /// Ошибка загрузки списка своих сайтов (показывается inline).
    pub custom_sites_error: Option<String>,
    /// Идёт запрос `custom_sites.list`.
    pub custom_sites_loading: bool,
    /// Идёт сохранение нового своего сайта (`custom_sites.add`).
    pub custom_site_add_pending: bool,
    /// Ошибка валидации/сохранения нового сайта (показывается под полями формы).
    pub custom_site_add_error: Option<String>,
    /// Успешно добавленная запись, ожидающая обработки UI (закрыть форму + toast).
    pub custom_site_added: Option<CustomSiteAdded>,
    /// Идёт сохранение изменения своей записи (`custom_sites.update`).
    pub custom_site_update_pending: Option<String>,
    /// Ошибка валидации/сохранения изменения (показывается в форме редактирования).
    pub custom_site_update_error: Option<String>,
    /// Успешно изменённая запись, ожидающая обработки UI (закрыть форму + toast).
    pub custom_site_updated: Option<CustomSiteUpdated>,
    /// Идёт импорт записей (`custom_sites.import`).
    pub custom_site_import_pending: bool,
    /// Ошибка импорта (показывается в секции импорта).
    pub custom_site_import_error: Option<String>,
    /// Отчёт последнего успешного импорта (added/skipped + причины).
    pub custom_site_import_report: Option<CustomSiteImportReport>,
    /// Идёт экспорт записей (`custom_sites.export`).
    pub custom_site_export_pending: bool,
    /// Ошибка экспорта.
    pub custom_site_export_error: Option<String>,
    /// Последний результат экспорта (JSON и текст).
    pub custom_site_export: Option<CustomSiteExportResult>,
    /// Статические пресеты из `custom_sites.presets`.
    pub custom_site_presets: Vec<CustomSitePreset>,
    /// Запрашивались ли пресеты в текущей сессии подключения.
    pub custom_site_presets_loaded: bool,
    /// Идёт запрос `custom_sites.presets`.
    pub custom_site_presets_loading: bool,
    /// Ошибка загрузки пресетов (показывается с кнопкой «Повторить»).
    pub custom_site_presets_error: Option<String>,
    /// Идентификатор своего сайта, для которого сейчас идёт `custom_sites.probe`.
    pub custom_site_probing: Option<String>,
    /// Идентификатор своего сайта, для которого идёт уточняющая диагностика
    /// (`diagnose` после провала пробы).
    pub custom_site_diagnosing: Option<String>,
    /// Вердикты диагностики проблемных своих сайтов (ip_blocked/sni_reset/…).
    pub custom_site_verdicts: HashMap<String, BlockerClass>,
    /// Идентификатор своего сайта, который сейчас удаляется.
    pub custom_site_removing: Option<String>,
    /// Идентификатор своего сайта, для которого меняется флажок включения.
    pub custom_site_toggling: Option<String>,
    /// Последние результаты ручных проб своих сайтов (отдельно от сервисов).
    pub custom_site_probes: HashMap<String, ProbeRecord>,
    /// Идентификатор сервиса, для которого сейчас идёт `probe_service`.
    pub service_probing: Option<String>,
    /// Идёт запрос `get_diagnostics`.
    pub diagnostics_loading: bool,
    /// Идёт запрос `export_report`.
    pub report_loading: bool,
    /// Идёт команда Telegram-моста (`connect`/`disconnect`/`get_link`).
    pub telegram_pending: bool,
    /// Идёт команда подписки (`import`/`refresh`/`remove`).
    pub subscription_pending: bool,
    /// Идёт запрос `set_quic_policy`.
    pub quic_pending: bool,
    /// Выполняется фоновая команда управления службой (UAC/ShellExecuteW).
    pub service_action_pending: bool,
    /// Состояние вкладки «Оптимизация» (замеры, рекомендации, история, монитор).
    pub optimize: OptimizeUi,
    /// Состояние Главной (сценарии, чипы сервисов, события, сеть, проверка сайтов).
    pub home: HomeUi,
    /// Мастер первого запуска (онбординг).
    pub onboarding: OnboardingUi,
    /// Экспорт профиля для телефона (без секретов: только путь/метаданные).
    pub mobile_export: MobileExportUi,
    /// Секция «Паспорт сети» вкладки «Диагностика» (M6.2).
    pub passport: PassportUi,
    /// Статус IPv6 и политики AAAA (`get_state.ipv6`/`ipv6.status`/`ipv6.state`).
    pub ipv6_status: Option<Ipv6StatusView>,
    /// Идёт запрос `ipv6.status`.
    pub ipv6_loading: bool,
    /// Идёт команда `ipv6.set_policy`.
    pub ipv6_pending: bool,
    /// Ошибка IPv6-политики (inline в Диагностике).
    pub ipv6_error: Option<String>,
    /// Центр диагностики: «Почему не работает?», инциденты, ошибки.
    pub diagnostics: DiagnosticsUi,
    /// Telegram Smart Mode: статус, health CF-фронтов, свой домен.
    pub telegram_smart: TelegramSmartUi,
    next_toast_id: u64,
}

impl Default for UiModel {
    fn default() -> Self {
        Self {
            connection: ConnectionState::Connecting,
            daemon_version: None,
            service_available: None,
            snapshot: None,
            last_probes: Vec::new(),
            logs: VecDeque::new(),
            toasts: VecDeque::new(),
            engine_status: EngineStatus::default(),
            netguard_summary: None,
            report_path: None,
            job_id: None,
            picking: false,
            pick: None,
            pick_cancel_requested: false,
            state_revision: 0,
            telegram_link: None,
            custom_sites: Vec::new(),
            custom_sites_loaded: false,
            custom_sites_error: None,
            custom_sites_loading: false,
            custom_site_add_pending: false,
            custom_site_add_error: None,
            custom_site_added: None,
            custom_site_update_pending: None,
            custom_site_update_error: None,
            custom_site_updated: None,
            custom_site_import_pending: false,
            custom_site_import_error: None,
            custom_site_import_report: None,
            custom_site_export_pending: false,
            custom_site_export_error: None,
            custom_site_export: None,
            custom_site_presets: Vec::new(),
            custom_site_presets_loaded: false,
            custom_site_presets_loading: false,
            custom_site_presets_error: None,
            custom_site_probing: None,
            custom_site_diagnosing: None,
            custom_site_verdicts: HashMap::new(),
            custom_site_removing: None,
            custom_site_toggling: None,
            custom_site_probes: HashMap::new(),
            service_probing: None,
            diagnostics_loading: false,
            report_loading: false,
            telegram_pending: false,
            subscription_pending: false,
            quic_pending: false,
            service_action_pending: false,
            optimize: OptimizeUi::default(),
            home: HomeUi::default(),
            onboarding: OnboardingUi::default(),
            mobile_export: MobileExportUi::default(),
            passport: PassportUi::default(),
            ipv6_status: None,
            ipv6_loading: false,
            ipv6_pending: false,
            ipv6_error: None,
            diagnostics: DiagnosticsUi::default(),
            telegram_smart: TelegramSmartUi::default(),
            next_toast_id: 1,
        }
    }
}

impl UiModel {
    /// Создаёт пустую модель в состоянии [`ConnectionState::Connecting`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Подключён ли UI к службе.
    pub fn is_connected(&self) -> bool {
        self.connection.is_connected()
    }

    /// Обновляет состояние подключения; при отключении сбрасывает признаки подбора
    /// и незавершённые команды (после переподключения список своих сайтов
    /// запрашивается заново).
    pub fn set_connection(&mut self, connection: ConnectionState) {
        if !connection.is_connected() {
            if matches!(connection, ConnectionState::Disconnected { .. }) {
                self.daemon_version = None;
            }
            self.picking = false;
            self.job_id = None;
            self.pick = None;
            self.pick_cancel_requested = false;
            self.reset_pending_commands();
            self.custom_sites_loaded = false;
            self.custom_sites_error = None;
            self.custom_site_presets_loaded = false;
            self.custom_site_presets_error = None;
            self.home.scenarios_loaded = false;
            self.home.scenarios_loading = false;
            self.home.scenarios_error = None;
            self.home.preview_loading_id = None;
            self.home.apply_pending = None;
            self.home.service_diagnose_pending = None;
            self.home.network_profiles_loaded = false;
            self.home.network_profiles_loading = false;
            self.home.site_check.running = false;
            self.home.site_check.queue.clear();
            self.home.site_check.pending = None;
            self.mobile_export.pending = false;
            self.mobile_export.confirm_open = false;
            self.passport.on_disconnected();
            self.onboarding.on_disconnected();
            self.optimize.on_disconnected();
            self.diagnostics.on_disconnected();
            self.telegram_smart.on_disconnected();
            self.ipv6_status = None;
            self.ipv6_loading = false;
            self.ipv6_pending = false;
            self.ipv6_error = None;
            if let Some(snapshot) = &mut self.snapshot {
                snapshot.pick = None;
                // Статистика клиента Telegram живёт только при связи со службой.
                snapshot.telegram.client_stats = None;
                snapshot.telegram.client_seen = false;
            }
        }
        self.connection = connection;
    }

    /// Переводит модель в состояние «Подключение…» по кнопке «Повторить подключение».
    pub fn begin_reconnect(&mut self) {
        self.connection = ConnectionState::Connecting;
        self.reset_pending_commands();
        self.custom_sites_loaded = false;
        self.custom_sites_error = None;
        self.custom_site_presets_loaded = false;
        self.custom_site_presets_error = None;
        self.home.scenarios_loaded = false;
        self.home.scenarios_loading = false;
        self.home.network_profiles_loaded = false;
        self.home.network_profiles_loading = false;
    }

    /// Сбрасывает признаки выполняющихся команд (таймаут/обрыв/ошибка).
    pub fn reset_pending_commands(&mut self) {
        self.service_probing = None;
        self.diagnostics_loading = false;
        self.report_loading = false;
        self.telegram_pending = false;
        self.subscription_pending = false;
        self.custom_sites_loading = false;
        self.custom_site_add_pending = false;
        self.custom_site_update_pending = None;
        self.custom_site_import_pending = false;
        self.custom_site_export_pending = false;
        self.custom_site_presets_loading = false;
        self.custom_site_probing = None;
        self.custom_site_diagnosing = None;
        self.custom_site_removing = None;
        self.custom_site_toggling = None;
        self.quic_pending = false;
        self.home.scenarios_loading = false;
        self.home.preview_loading_id = None;
        self.home.apply_pending = None;
        self.home.service_diagnose_pending = None;
        self.home.network_profiles_loading = false;
        self.home.site_check.running = false;
        self.home.site_check.queue.clear();
        self.home.site_check.pending = None;
        self.mobile_export.pending = false;
        self.passport.reset_transient();
        self.onboarding.apply_in_flight = false;
        self.optimize.reset_transient();
        self.diagnostics.reset_transient();
        self.telegram_smart.reset_transient();
        self.ipv6_loading = false;
        self.ipv6_pending = false;
    }

    /// Применяет результат `hello`.
    pub fn apply_hello(&mut self, hello: HelloResult) {
        self.daemon_version = Some(hello.daemon_version);
        self.service_available = Some(hello.service);
    }

    /// Применяет полный снимок `get_state`.
    ///
    /// Прогресс подбора (`pick`) сохраняется в модели; переход `Running` →
    /// `Done`/`Cancelled`/`Failed` один раз порождает итоговое уведомление.
    pub fn apply_state(&mut self, mut state: GetStateResult) {
        self.state_revision = self.state_revision.wrapping_add(1);
        let previous_state = self
            .snapshot
            .as_ref()
            .map(|snapshot| (snapshot.core_state.clone(), snapshot.mode));
        let progress = state.pick.clone();
        self.apply_pick(progress);
        if let Some(job) = state.metrics_job.clone() {
            self.optimize.sync_metrics_job(job);
        }
        if let Some(job) = state.passport_job.clone() {
            self.passport.sync_job(job);
        }
        if let Some(optimization) = state.optimization.clone() {
            self.optimize.sync_optimization(optimization);
        }
        self.optimize.sync_dns_guard(state.dns_guard.clone());
        self.sync_ipv6(state.ipv6.clone());
        // Актуальный прогресс всегда синхронизирован с полем `pick`.
        state.pick = self.pick.clone();
        self.home
            .sync_scenario_from_state(&state.scenario, state.previous_scenario.as_deref());
        if let Some((old_core, old_mode)) = previous_state {
            if old_core != state.core_state || old_mode != state.mode {
                self.home.push_event(
                    ToastLevel::Info,
                    crate::view_model::state_change_event(
                        &old_core,
                        old_mode,
                        &state.core_state,
                        state.mode,
                    ),
                );
            }
        }
        self.snapshot = Some(state);
        self.normalize_telegram_client_stats();
        self.sync_telegram_link_with_state();
    }

    /// Применяет ответ `scenarios.list`.
    pub fn apply_scenarios_list(&mut self, result: ScenariosListResult) {
        self.home.apply_scenarios_list(result);
    }

    /// Ошибка загрузки `scenarios.list` (мягко, inline).
    pub fn apply_scenarios_error(&mut self, message: String) {
        self.home.apply_scenarios_error(message);
    }

    /// Применяет ответ `scenarios.preview`.
    pub fn apply_scenario_preview(&mut self, preview: ScenarioPreview) {
        self.home.apply_scenario_preview(preview);
    }

    /// Ошибка предпросмотра сценария (inline + мягкий тост).
    pub fn apply_scenario_preview_error(&mut self, message: &str) {
        self.home.apply_scenario_preview_error(message.to_owned());
        self.push_notice(
            ToastLevel::Error,
            format!("Не удалось подготовить сценарий: {message}"),
        );
    }

    /// Применяет ответ `scenarios.apply`: закрывает модалку, обновляет снимок,
    /// показывает тост и продвигает мастер настройки (если он ждёт сценарий).
    pub fn apply_scenario_apply(&mut self, result: ScenarioApplyResult) {
        let (level, text) = self.home.apply_scenario_apply(result.clone());
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.scenario = result.current.clone();
            snapshot.previous_scenario = result.previous.clone();
        }
        self.push_notice(level, text.clone());
        self.home.push_event(ToastLevel::Info, text);
        if self.onboarding.open
            && self.onboarding.step == OnboardingStep::FirstRun
            && self.onboarding.run_stage == OnboardingRunStage::ApplyingScenario
        {
            self.onboarding.scenario_step_done();
        }
    }

    /// Ошибка `scenarios.apply` (inline + тост; мастер мягко продолжает включение).
    pub fn apply_scenario_apply_error(&mut self, message: &str) {
        self.home.apply_scenario_apply_error(message.to_owned());
        self.push_notice(
            ToastLevel::Error,
            format!("Не удалось применить сценарий: {message}"),
        );
        if self.onboarding.open
            && self.onboarding.step == OnboardingStep::FirstRun
            && self.onboarding.run_stage == OnboardingRunStage::ApplyingScenario
        {
            self.onboarding.run_error = Some(format!("Сценарий не применён: {message}"));
            self.onboarding.scenario_step_done();
        }
    }

    /// Применяет ответ `strategy.fragments`.
    pub fn apply_strategy_fragments(&mut self, result: StrategyFragmentsResult) {
        self.optimize.apply_strategy_fragments(result);
    }

    /// Ошибка загрузки `strategy.fragments` (inline в блоке/модалке).
    pub fn apply_strategy_fragments_error(&mut self, message: String) {
        self.optimize.apply_strategy_fragments_error(message);
    }

    /// Применяет ответ `strategy.preview`.
    pub fn apply_strategy_preview(&mut self, result: StrategyPreviewResult) {
        self.optimize.apply_strategy_preview(result);
    }

    /// Ошибка `strategy.preview` (inline под кнопкой в модалке).
    pub fn apply_strategy_preview_error(&mut self, message: &str) {
        self.optimize
            .apply_strategy_preview_error(message.to_owned());
    }

    /// Применяет ответ `strategy.recompose`: закрывает конструктор, включает
    /// признак фоновой задачи и показывает тост.
    pub fn apply_strategy_recompose_accepted(&mut self, result: StrategyRecomposeResult) {
        self.optimize
            .apply_strategy_recompose_accepted(result.job_id.clone());
        self.set_job(result.job_id);
        self.optimize.close_strategy_builder();
        self.push_notice(
            ToastLevel::Info,
            "Пересборка стратегии запущена — прогресс виден в блоке «Стратегия обхода»",
        );
    }

    /// Ошибка `strategy.recompose` (конфликт с идущим подбором — мягко).
    pub fn apply_strategy_recompose_error(&mut self, message: &str, conflict: bool) {
        self.optimize
            .apply_strategy_recompose_error(message.to_owned());
        if conflict {
            self.push_notice(
                ToastLevel::Info,
                format!("Подбор уже идёт — пересборка не запущена: {message}"),
            );
        } else {
            self.push_command_error("пересборка стратегии", message);
        }
    }

    /// Применяет `network_profiles` (название текущей сети для Главной и
    /// карточки «Паспорт сети»; при смене сети кэш паспорта сбрасывается).
    pub fn apply_network_profiles(&mut self, result: NetworkProfilesResult) {
        let previous_id = self.passport.network_id.clone();
        let current = result
            .current_id
            .as_deref()
            .and_then(|id| result.profiles.iter().find(|profile| profile.id == id));
        self.passport.network_id = result.current_id.clone();
        self.passport.network_label = current.map(|profile| profile.label.clone());
        self.passport.network_kind = current.map(|profile| profile.kind);
        let changed = previous_id.is_some()
            && previous_id != result.current_id
            && result.current_id.is_some();
        if changed {
            self.passport.reset_for_network_change();
        }
        self.home.apply_network_profiles(result.current_label);
    }

    /// Применяет ответ `passport.get`.
    pub fn apply_passport_get(&mut self, result: PassportGetResult) {
        self.passport.apply_get(result);
    }

    /// Ошибка `passport.get`.
    pub fn apply_passport_get_error(&mut self, message: &str) {
        self.passport.apply_get_error(message.to_owned());
    }

    /// Ответ `passport.scan`.
    pub fn apply_passport_scan_accepted(
        &mut self,
        result: PassportScanResult,
        fast: bool,
        include_custom: bool,
    ) {
        self.passport
            .apply_scan_accepted(result, fast, include_custom);
    }

    /// Ошибка запуска `passport.scan` (Conflict/BadRequest/таймаут/обрыв).
    pub fn apply_passport_scan_error(&mut self, message: &str) {
        self.passport.apply_scan_error(message);
    }

    /// Событие `passport.progress`.
    pub fn apply_passport_progress(&mut self, event: PassportProgressEvent) {
        self.passport.apply_progress(event);
    }

    /// Событие `passport.result`.
    pub fn apply_passport_result(&mut self, report: PassportReport) {
        self.passport.apply_result(report);
    }

    /// Событие `passport.error`.
    pub fn apply_passport_error(&mut self, event: &PassportErrorEvent) {
        self.passport.apply_error(event);
    }

    /// Ответ `passport.export`.
    pub fn apply_passport_export(&mut self, result: PassportExportResult) {
        self.passport.apply_export(result);
    }

    /// Ошибка `passport.export`.
    pub fn apply_passport_export_error(&mut self, message: &str) {
        self.passport.apply_export_error(message);
    }

    /// Ошибка загрузки `network_profiles` (мягко).
    pub fn apply_network_profiles_error(&mut self) {
        self.home.apply_network_profiles_error();
    }

    /// Применяет ответ `diagnose` для сервиса (карточка чипа или мастер).
    pub fn apply_service_diagnose(&mut self, service: &str, report: DiagnosisReport) {
        if self.home.service_diagnose_pending.as_deref() == Some(service) {
            self.home.service_diagnose_pending = None;
        }
        self.home.service_diagnoses.insert(
            service.to_owned(),
            ServiceDiagnosis {
                verdict: report.verdict,
                verdict_text_ru: report.verdict_text_ru.clone(),
            },
        );
        if self.onboarding.open && self.onboarding.check_running.as_deref() == Some(service) {
            self.onboarding.apply_check_report(service, report);
        }
    }

    /// Ошибка `diagnose` для сервиса.
    pub fn apply_service_diagnose_error(&mut self, service: &str, onboarding: bool, message: &str) {
        if self.home.service_diagnose_pending.as_deref() == Some(service) {
            self.home.service_diagnose_pending = None;
        }
        if onboarding && self.onboarding.check_running.as_deref() == Some(service) {
            self.onboarding.fail_check(service, message);
        } else if !onboarding {
            self.push_notice(
                ToastLevel::Error,
                format!("Не удалось выполнить диагностику: {message}"),
            );
        }
    }

    /// Применяет результат `probe_service` (ручная проверка из чипа/трея/мастера/«Проверки сайтов»).
    pub fn apply_service_probe_result(&mut self, service_id: &str, result: ProbeResult) {
        self.service_probing = None;
        let record = ProbeRecord {
            service_id: service_id.to_owned(),
            probe: MANUAL_PROBE_NAME.to_owned(),
            result: result.clone(),
            at: None,
        };
        self.apply_probe_record(record);
        self.home.site_check.on_service_probe(service_id, &result);
        let onboarding_was_probing = self.onboarding.probe_running.as_deref() == Some(service_id);
        let was_stage = self.onboarding.run_stage;
        self.onboarding.on_probe_result(service_id, result.clone());
        if onboarding_was_probing
            && was_stage != OnboardingRunStage::Done
            && self.onboarding.run_stage == OnboardingRunStage::Done
        {
            self.home
                .push_event(ToastLevel::Info, "Мастер настройки: защита включена");
        }
        if !onboarding_was_probing {
            self.push_notice(
                ToastLevel::Info,
                format!(
                    "Проверка {}: {}",
                    crate::view_model::service_title(service_id),
                    crate::view_model::probe_result_label(&result)
                ),
            );
        }
        if let Some(text) = crate::view_model::probe_event_text(service_id, &result) {
            self.home.push_event(ToastLevel::Warn, text);
        }
    }

    /// Ошибка команды `probe_service`.
    pub fn apply_service_probe_error(&mut self, service_id: &str, message: &str) {
        self.service_probing = None;
        let site_target = SiteCheckTarget::Service(service_id.to_owned());
        if self.home.site_check.pending.as_ref() == Some(&site_target) {
            self.home.site_check.fail_pending(message);
        }
        let onboarding_probe = self.onboarding.probe_running.as_deref() == Some(service_id);
        if onboarding_probe {
            let was_stage = self.onboarding.run_stage;
            self.onboarding.on_probe_error(service_id, message);
            if was_stage != OnboardingRunStage::Done
                && self.onboarding.run_stage == OnboardingRunStage::Done
            {
                self.home
                    .push_event(ToastLevel::Info, "Мастер настройки: защита включена");
            }
        }
    }

    /// Успешный экспорт профиля для телефона (в модели только путь/метаданные).
    pub fn apply_mobile_export_success(&mut self, info: MobileExportInfo) {
        let text = self.mobile_export.apply_success(info);
        self.push_notice(ToastLevel::Info, text);
    }

    /// Ошибка экспорта профиля для телефона (`Forbidden`/`BadRequest`/запись).
    pub fn apply_mobile_export_error(&mut self, message: &str) {
        let text = self.mobile_export.apply_error(message.to_owned());
        self.push_notice(ToastLevel::Error, text);
    }

    /// Ошибка команды `set_mode` во время мастера настройки.
    pub fn onboarding_on_mode_error(&mut self, message: &str) {
        if self.onboarding.open
            && self.onboarding.step == OnboardingStep::FirstRun
            && matches!(
                self.onboarding.run_stage,
                OnboardingRunStage::EnablingMode | OnboardingRunStage::WaitingPick
            )
        {
            self.onboarding
                .fail_run(format!("Не удалось включить защиту: {message}"));
        }
    }

    /// Переход мастера: «Начать» (шаг 1 → проверка сети).
    pub fn onboarding_begin(&mut self) {
        self.onboarding.start_checks();
    }

    /// Переход мастера: «Повторить» проверку сети.
    pub fn onboarding_retry_checks(&mut self) {
        self.onboarding.start_checks();
    }

    /// Переход мастера: шаг проверки → рекомендация (если проверки завершены).
    pub fn onboarding_checks_next(&mut self) {
        if self.onboarding.step == OnboardingStep::Checking && self.onboarding.checks_finished() {
            self.onboarding.step = OnboardingStep::Recommendation;
        }
    }

    /// Переход мастера: рекомендация → «что будет включено».
    pub fn onboarding_confirm_scenario(&mut self) {
        self.onboarding.confirm_recommendation();
    }

    /// Переход мастера: назад к выбору сценария.
    pub fn onboarding_back(&mut self) {
        self.onboarding.back_to_recommendation();
    }

    /// Нужно ли применять выбранный в мастере сценарий (отличается от текущего).
    pub fn onboarding_scenario_needs_apply(&self) -> bool {
        self.home.current_scenario.as_deref() != Some(self.onboarding.selected_scenario.as_str())
    }

    /// Шаг 4 → шаг 5: начать первый запуск (сценарий → set_mode auto → пробы).
    pub fn onboarding_start_first_run(&mut self) {
        let needs_apply = self.onboarding_scenario_needs_apply();
        let baseline = self.pick.as_ref().map(|pick| pick.job_id.clone());
        self.onboarding.begin_first_run(needs_apply, baseline);
    }

    /// «Повторить» первый запуск после ошибки.
    pub fn onboarding_retry_first_run(&mut self) {
        self.onboarding_start_first_run();
    }

    /// Включён ли Telegram в выбранном сценарии мастера.
    pub fn onboarding_scenario_telegram_enabled(&self) -> bool {
        match self
            .home
            .scenarios
            .iter()
            .find(|scenario| scenario.id == self.onboarding.selected_scenario)
        {
            Some(scenario) => scenario.telegram_enabled,
            None => matches!(
                self.onboarding.selected_scenario.as_str(),
                "auto" | "telegram"
            ),
        }
    }

    /// Сервисы для итоговой проверки шага 5: включённые в выбранном сценарии
    /// (не более 3) + Telegram, если сценарий включает мост.
    pub fn onboarding_probe_services(&self) -> Vec<String> {
        let mut services: Vec<String> = Vec::new();
        if let Some(scenario) = self
            .home
            .scenarios
            .iter()
            .find(|scenario| scenario.id == self.onboarding.selected_scenario)
        {
            for id in &scenario.enabled_services {
                if services.len() >= 3 {
                    break;
                }
                if !services.contains(id)
                    && crate::view_model::service_group(id)
                        != crate::view_model::ServiceGroup::Control
                {
                    services.push(id.clone());
                }
            }
        } else if self.onboarding.selected_scenario == "auto" {
            services.push("youtube".to_owned());
            services.push("discord".to_owned());
        }
        if self.onboarding_scenario_telegram_enabled()
            && !services.iter().any(|id| id == "telegram")
            && services.len() < 4
        {
            services.push("telegram".to_owned());
        }
        services
    }

    /// Переход мастера: итог первого запуска → шаг Telegram.
    pub fn onboarding_go_telegram(&mut self) {
        if self.onboarding.open && self.onboarding.step == OnboardingStep::FirstRun {
            self.onboarding.step = OnboardingStep::Telegram;
        }
    }

    /// Завершает мастер: закрывает окно (признак `onboarding_done` сохраняет `app.rs`).
    pub fn onboarding_finish(&mut self) {
        self.onboarding.open = false;
        self.onboarding.apply_in_flight = false;
    }

    /// Опрашивает мастер и возвращает следующую команду для отправки (`app.rs`).
    pub fn onboarding_poll(&mut self, now: Instant) -> Option<OnboardingCommand> {
        if !self.onboarding.open {
            return None;
        }
        match self.onboarding.step {
            OnboardingStep::Checking => {
                if let Some(service) = self.onboarding.take_next_check() {
                    return Some(OnboardingCommand::SendDiagnose(service));
                }
            }
            OnboardingStep::FirstRun => match self.onboarding.run_stage {
                OnboardingRunStage::ApplyingScenario => {
                    if !self.onboarding.apply_in_flight {
                        self.onboarding.apply_in_flight = true;
                        return Some(OnboardingCommand::SendApplyScenario(
                            self.onboarding.selected_scenario.clone(),
                        ));
                    }
                }
                OnboardingRunStage::EnablingMode => {
                    let already_active = self.snapshot.as_ref().is_some_and(|snapshot| {
                        matches!(snapshot.core_state, CoreState::Active)
                            && snapshot.mode != Mode::Off
                    });
                    self.onboarding.mode_step_started(now);
                    if !already_active {
                        return Some(OnboardingCommand::SendSetModeAuto);
                    }
                }
                OnboardingRunStage::WaitingPick => {
                    if self.pick_is_running() {
                        return None;
                    }
                    let baseline = self.onboarding.pick_baseline.clone();
                    let new_pick = self
                        .pick
                        .as_ref()
                        .filter(|pick| Some(&pick.job_id) != baseline.as_ref());
                    if let Some(pick) = new_pick {
                        match pick.state {
                            PickProgressState::Failed => {
                                let line = crate::view_model::pick_progress_line(pick);
                                self.onboarding.fail_run(line);
                                self.home.push_event(
                                    ToastLevel::Error,
                                    "Не удалось подобрать правило для обхода",
                                );
                                return None;
                            }
                            PickProgressState::Cancelled => {
                                self.onboarding.fail_run("Подбор отменён");
                                return None;
                            }
                            _ => {}
                        }
                    }
                    let waited = self
                        .onboarding
                        .mode_sent_at
                        .map(|sent| now.saturating_duration_since(sent))
                        .unwrap_or_default();
                    let active = self
                        .snapshot
                        .as_ref()
                        .is_some_and(|snapshot| matches!(snapshot.core_state, CoreState::Active));
                    let pick_done =
                        new_pick.is_some_and(|pick| pick.state == PickProgressState::Done);
                    if active && (waited >= Duration::from_millis(1_500) || pick_done) {
                        let services = self.onboarding_probe_services();
                        self.onboarding.begin_probes(services);
                    } else if !active && waited >= Duration::from_secs(6) {
                        self.onboarding
                            .fail_run("Обход не запустился — проверьте сеть и нажмите «Повторить»");
                        self.home.push_event(
                            ToastLevel::Error,
                            "Мастер настройки: защита не включилась",
                        );
                    }
                }
                OnboardingRunStage::Probing => {
                    if let Some(service) = self.onboarding.take_next_probe() {
                        return Some(OnboardingCommand::SendProbe(service));
                    }
                }
                OnboardingRunStage::Idle
                | OnboardingRunStage::Done
                | OnboardingRunStage::Failed => {}
            },
            OnboardingStep::Intro
            | OnboardingStep::Recommendation
            | OnboardingStep::Summary
            | OnboardingStep::Telegram => {}
        }
        None
    }

    /// Применяет ответ `metrics.get_state`.
    pub fn apply_metrics_get_state(&mut self, result: MetricsGetStateResult) {
        self.optimize.apply_metrics_get_state(result);
    }

    /// Применяет ответ `metrics.history`.
    pub fn apply_metrics_history(&mut self, result: MetricsHistoryResult) {
        self.optimize.apply_metrics_history(result);
    }

    /// Применяет ответ `metrics.compare`.
    pub fn apply_metrics_compare(&mut self, result: CompareResult, pair: (String, String)) {
        self.optimize.apply_metrics_compare(result, pair);
    }

    /// Применяет ответ `metrics.run` (`{job_id}`).
    pub fn apply_metrics_run_accepted(&mut self, job_id: String, suite: MetricsSuite) {
        self.optimize.apply_metrics_run_accepted(job_id, suite);
    }

    /// Применяет событие `metrics.progress`.
    pub fn apply_metrics_progress(&mut self, event: MetricsProgressEvent) {
        self.optimize.apply_metrics_progress(event);
    }

    /// Применяет событие `metrics.result`.
    pub fn apply_metrics_result(&mut self, run: MeasurementRunSummary) {
        let monitor_tick = self.optimize.monitor.active && self.optimize.monitor.tick_in_flight;
        let notice = crate::view_model::metrics_result_notice(&run);
        self.optimize.apply_metrics_result(run);
        if !monitor_tick {
            self.push_notice(ToastLevel::Info, notice.clone());
            self.home.push_event(ToastLevel::Info, notice);
        }
    }

    /// Применяет событие `metrics.error`.
    pub fn apply_metrics_error(&mut self, event: &MetricsErrorEvent) {
        let monitor_tick = self.optimize.monitor.active && self.optimize.monitor.tick_in_flight;
        self.optimize.apply_metrics_error(event);
        if !monitor_tick {
            self.push_notice(
                ToastLevel::Error,
                format!("Замер не удался: {}", event.message),
            );
        }
    }

    /// Применяет ошибку IPC-команды `metrics.run`.
    pub fn apply_metrics_run_failure(&mut self, message: &str) {
        self.optimize.apply_metrics_run_failure(message);
    }

    /// Применяет статус DNS-щита (`dns.status`, `dns.enable`/`disable`,
    /// событие `dns.state`, `get_state.dns_guard`).
    pub fn apply_dns_status(&mut self, status: DnsStatusView) {
        self.optimize.apply_dns_status(status);
    }

    /// Применяет статус per-app фильтра (`app_filter.status`/`app_filter.set`).
    pub fn apply_app_filter_status(&mut self, status: AppFilterStatusResult) {
        self.optimize.apply_app_filter_status(status);
    }

    /// Ошибка команды DNS-щита.
    pub fn apply_dns_error(&mut self, message: String) {
        self.optimize.apply_dns_error(message);
    }

    /// Применяет ответ `dns.flush`.
    pub fn apply_dns_flush(&mut self, cleared: bool) {
        self.optimize.apply_dns_flush(cleared);
    }

    /// Применяет ответ `dns.poison_check`.
    pub fn apply_dns_poison_check(&mut self, result: PoisonCheckResult) {
        self.optimize.apply_dns_poison_check(result);
    }

    /// Применяет ответ `optimize.plan`.
    pub fn apply_optimize_plan(&mut self, result: OptimizePlanResult) {
        self.optimize.apply_optimize_plan(result);
    }

    /// Применяет ответ `optimize.apply`.
    pub fn apply_optimize_apply(&mut self, result: OptimizeApplyResult) {
        let before = self.optimize.record.clone().map(|r| (r.id, r.state));
        self.optimize.apply_optimize_apply(result);
        self.track_optimize_event(before);
    }

    /// Применяет ответ `optimize.keep` / `optimize.rollback`.
    pub fn apply_optimize_record(&mut self, record: OptimizeRecord) {
        let before = self.optimize.record.clone().map(|r| (r.id, r.state));
        self.optimize.apply_optimize_record(record);
        self.track_optimize_event(before);
    }

    /// Применяет событие `optimize.state`.
    pub fn apply_optimize_state_event(&mut self, record: OptimizeRecord) {
        let before = self.optimize.record.clone().map(|r| (r.id, r.state));
        self.optimize.apply_optimize_state_event(record);
        self.track_optimize_event(before);
    }

    fn track_optimize_event(&mut self, before: Option<(String, OptimizeState)>) {
        let Some(record) = self.optimize.record.as_ref() else {
            return;
        };
        let after = (record.id.clone(), record.state);
        if before.as_ref() == Some(&after) {
            return;
        }
        if let Some((level, text)) = crate::view_model::optimize_event_text(record) {
            self.home.push_event(level, text);
        }
    }

    /// Применяет ответ `optimize.status`.
    pub fn apply_optimize_status(&mut self, result: OptimizeStatusResult) {
        self.optimize.apply_optimize_status(result);
    }

    /// Статистика клиента Telegram имеет смысл только при запущенном мосте;
    /// для остальных состояний сбрасываем её, чтобы не показывать устаревшие числа.
    fn normalize_telegram_client_stats(&mut self) {
        if let Some(snapshot) = &mut self.snapshot {
            if !matches!(snapshot.telegram.state, TelegramBridgeState::Running { .. }) {
                snapshot.telegram.client_stats = None;
                snapshot.telegram.client_seen = false;
            }
        }
    }

    /// Ссылка `tg://` хранится только пока мост запущен (Running); при уходе
    /// из Running она очищается, чтобы не показывать устаревший секрет.
    fn sync_telegram_link_with_state(&mut self) {
        let running = self.snapshot.as_ref().is_some_and(|snapshot| {
            matches!(snapshot.telegram.state, TelegramBridgeState::Running { .. })
        });
        if !running {
            self.telegram_link = None;
        }
    }

    fn apply_pick(&mut self, pick: Option<PickProgress>) {
        let previous = self.pick.as_ref();
        let previous_running =
            previous.filter(|progress| progress.state == PickProgressState::Running);
        let was_active = self.picking || previous_running.is_some();
        let active_job = previous_running
            .map(|progress| progress.job_id.clone())
            .or_else(|| self.job_id.clone());

        match pick {
            Some(progress) if progress.state == PickProgressState::Running => {
                if self.job_id.as_deref() != Some(progress.job_id.as_str()) {
                    // Новая задача подбора — старая отмена больше не относится к ней.
                    self.pick_cancel_requested = false;
                }
                if !was_active {
                    self.home
                        .push_event(ToastLevel::Info, "Подбор правила запущен");
                }
                self.picking = true;
                self.job_id = Some(progress.job_id.clone());
                self.pick = Some(progress);
            }
            Some(progress) => {
                let belongs_to_active = was_active
                    && active_job
                        .as_deref()
                        .is_none_or(|job_id| job_id == progress.job_id);
                if belongs_to_active {
                    let (level, text) = crate::view_model::pick_completion_notice(&progress);
                    self.home.push_event(level, text.clone());
                    self.push_notice(level, text);
                    self.picking = false;
                    self.job_id = None;
                    self.pick_cancel_requested = false;
                    if self.optimize.strategy_recompose_job_id.as_deref()
                        == Some(progress.job_id.as_str())
                    {
                        self.optimize.strategy_recompose_job_id = None;
                    }
                }
                self.pick = Some(progress);
            }
            None => {
                if self.picking || previous_running.is_some() {
                    // Служба не сообщает прогресс (старая версия/перезапуск) — снимаем ожидание.
                    self.picking = false;
                    self.job_id = None;
                    self.pick_cancel_requested = false;
                    self.optimize.strategy_recompose_job_id = None;
                }
                self.pick = None;
            }
        }
    }

    /// Применяет результат `cancel_pick`.
    pub fn apply_pick_cancel_result(&mut self, result: PickCancelResult) {
        if result.cancelled {
            self.pick_cancel_requested = true;
        } else {
            self.pick_cancel_requested = false;
            self.push_notice(
                ToastLevel::Info,
                "Активный подбор уже завершён — отменять нечего",
            );
        }
    }

    /// Идёт ли подбор стратегии прямо сейчас (включая запуск до первого прогресса).
    pub fn pick_is_running(&self) -> bool {
        self.picking
            || matches!(
                self.pick.as_ref().map(|progress| progress.state),
                Some(PickProgressState::Running)
            )
    }

    /// Применяет новое runtime-состояние ядра (ответ `set_mode`/`pause`).
    ///
    /// Прогресс подбора не сбрасывается: задача завершится по `pick.state`
    /// (или по следующему `get_state`).
    pub fn apply_core_state(&mut self, state: CoreState) {
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.core_state = state;
        }
    }

    /// Применяет событие `state` (обновляет ядро и режим; при отсутствии снимка
    /// создаёт минимальный снимок, который позже заменит `get_state`).
    ///
    /// Прогресс подбора не сбрасывается: если он уже известен, задача
    /// завершится по `pick.state`, а не по событию `state`.
    pub fn apply_state_event(&mut self, event: StateEvent) {
        let pick = self.pick.clone();
        let mut transition = None;
        match &mut self.snapshot {
            Some(snapshot) => {
                if snapshot.core_state != event.core_state || snapshot.mode != event.mode {
                    transition = Some((
                        snapshot.core_state.clone(),
                        snapshot.mode,
                        event.core_state.clone(),
                        event.mode,
                    ));
                }
                snapshot.core_state = event.core_state;
                snapshot.mode = event.mode;
                if snapshot.pick.is_none() {
                    snapshot.pick = pick;
                }
            }
            None => {
                self.snapshot = Some(GetStateResult {
                    core_state: event.core_state,
                    mode: event.mode,
                    services: Vec::new(),
                    health: HealthSummary::default(),
                    telegram: TelegramStatusView {
                        state: TelegramBridgeState::default(),
                        port: DEFAULT_TELEGRAM_PORT,
                        secret_configured: false,
                        client_stats: None,
                        client_seen: false,
                    },
                    subscription: Default::default(),
                    quic_policy: Default::default(),
                    pick,
                    metrics_job: None,
                    optimization: None,
                    scenario: "auto".to_owned(),
                    previous_scenario: None,
                    strategy_composition: None,
                    dns_guard: None,
                    passport_job: None,
                    ipv6: None,
                });
            }
        }
        if let Some((old_core, old_mode, new_core, new_mode)) = transition {
            self.home.push_event(
                ToastLevel::Info,
                crate::view_model::state_change_event(&old_core, old_mode, &new_core, new_mode),
            );
        }
    }

    /// Применяет статус IPv6/политики (`ipv6.status`, `ipv6.set_policy`,
    /// событие `ipv6.state`, `get_state.ipv6`).
    pub fn apply_ipv6_status(&mut self, status: Ipv6StatusView) {
        self.ipv6_status = Some(status);
        self.ipv6_loading = false;
        self.ipv6_pending = false;
        self.ipv6_error = None;
    }

    /// Применяет ошибку IPv6-политики (inline в Диагностике).
    pub fn apply_ipv6_error(&mut self, message: String) {
        self.ipv6_loading = false;
        self.ipv6_pending = false;
        self.ipv6_error = Some(message);
    }

    /// Синхронизирует статус IPv6 из `get_state.ipv6` (если служба его отдала).
    pub fn sync_ipv6(&mut self, status: Option<Ipv6StatusView>) {
        let Some(status) = status else {
            return;
        };
        self.ipv6_status = Some(status);
        self.ipv6_loading = false;
        self.ipv6_pending = false;
        self.ipv6_error = None;
    }

    /// Применяет обновлённое состояние сервиса (ответ `set_service`).
    pub fn apply_service(&mut self, service: ServiceStateView) {
        let Some(snapshot) = &mut self.snapshot else {
            return;
        };
        match snapshot
            .services
            .iter_mut()
            .find(|existing| existing.id == service.id)
        {
            Some(existing) => *existing = service,
            None => snapshot.services.push(service),
        }
    }

    /// Применяет событие `service_status` (runtime-состояние сервиса).
    pub fn apply_service_status(&mut self, event: &ServiceStatusEvent) {
        let Some(snapshot) = &mut self.snapshot else {
            return;
        };
        if let Some(existing) = snapshot
            .services
            .iter_mut()
            .find(|service| service.id == event.id)
        {
            existing.runtime = event.runtime.clone();
            return;
        }
        let enabled = !matches!(event.runtime, ServiceRuntime::Disabled);
        snapshot.services.push(ServiceStateView {
            id: event.id.clone(),
            enabled,
            route: ServiceRoute::Auto,
            runtime: event.runtime.clone(),
        });
    }

    /// Добавляет запись пробы в начало списка последних проб.
    pub fn apply_probe_record(&mut self, record: ProbeRecord) {
        self.last_probes.insert(0, record);
        self.last_probes.truncate(MAX_PROBES);
    }

    /// Применяет событие `probe_result`.
    pub fn apply_probe_event(&mut self, event: ProbeResultEvent) {
        self.apply_probe_record(ProbeRecord {
            service_id: event.service_id,
            probe: event.probe,
            result: event.result,
            at: None,
        });
    }

    /// Применяет результат `get_diagnostics` (заменяет пробы/статусы движков,
    /// инциденты и preflight-предупреждения).
    pub fn apply_diagnostics(&mut self, diagnostics: DiagnosticsResult) {
        self.last_probes = diagnostics.last_probes.clone();
        self.last_probes.truncate(MAX_PROBES);
        self.engine_status = diagnostics.engine_status.clone();
        self.netguard_summary = diagnostics.netguard_snapshot_summary.clone();
        self.diagnostics.apply_diagnostics(diagnostics);
        self.diagnostics_loading = false;
    }

    /// Ошибка `get_diagnostics` (показывается в Центре диагностики с «Повторить»).
    pub fn apply_diagnostics_error(&mut self, message: &str) {
        self.diagnostics_loading = false;
        self.diagnostics.apply_diagnostics_error(message);
    }

    /// Отметка отправки `diagnose` из Центра диагностики.
    pub fn mark_diagnose_sent(&mut self, request: DiagnoseRequest) {
        self.diagnostics.mark_diagnose_sent(request);
    }

    /// Применяет ответ `diagnose` из Центра диагностики.
    pub fn apply_diagnose_report(&mut self, report: DiagnosisReport) {
        self.diagnostics.apply_report(report);
    }

    /// Ошибка `diagnose` из Центра диагностики (inline, с «Повторить»).
    pub fn apply_diagnose_error(&mut self, message: &str) {
        self.diagnostics.apply_error(message);
    }

    /// Применяет `telegram.smart_status`/`telegram.health_check`/`telegram.set_cf_domain`.
    pub fn apply_telegram_smart(&mut self, status: TelegramSmartStatus) {
        self.telegram_smart.apply_status(status);
    }

    /// Ошибка `telegram.smart_status`.
    pub fn apply_telegram_smart_error(&mut self, message: &str) {
        self.telegram_smart.apply_status_error(message);
    }

    /// Ошибка `telegram.health_check`.
    pub fn apply_telegram_health_error(&mut self, message: &str) {
        self.telegram_smart.apply_health_error(message);
    }

    /// Ошибка `telegram.set_cf_domain`.
    pub fn apply_telegram_cf_error(&mut self, message: &str) {
        self.telegram_smart.apply_cf_error(message);
    }

    /// Добавляет запись журнала (новые в начале, размер ограничен).
    pub fn push_log(&mut self, event: LogEvent) {
        self.logs.push_front(LogEntry {
            level: event.level,
            target: event.target,
            message: event.message,
        });
        self.logs.truncate(MAX_LOG_ENTRIES);
    }

    /// Применяет событие `toast`.
    pub fn push_toast(&mut self, event: ToastEvent) {
        self.push_notice(event.level, event.text);
    }

    /// Добавляет уведомление в список (новые в начале, не более [`MAX_TOASTS`]).
    pub fn push_notice(&mut self, level: ToastLevel, text: impl Into<String>) {
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1).max(1);
        self.toasts.push_front(ToastEntry {
            id,
            level,
            text: text.into(),
            created_at: Instant::now(),
        });
        self.toasts.truncate(MAX_TOASTS);
    }

    /// Удаляет уведомления с истёкшим временем жизни; возвращает `true`, если что-то удалено.
    pub fn prune_toasts(&mut self, now: Instant) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|toast| {
            now.saturating_duration_since(toast.created_at) < toast_ttl(toast.level)
        });
        self.toasts.len() != before
    }

    /// Ближайший момент, когда какое-либо уведомление должно быть скрыто.
    pub fn next_toast_expiry(&self) -> Option<Instant> {
        self.toasts
            .iter()
            .filter_map(|toast| toast.created_at.checked_add(toast_ttl(toast.level)))
            .min()
    }

    /// Закрывает уведомление по идентификатору.
    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
    }

    /// Закрывает все уведомления.
    pub fn clear_toasts(&mut self) {
        self.toasts.clear();
    }

    /// Запоминает идентификатор задачи подбора и включает признак подбора.
    ///
    /// Старый прогресс (например, `Done` от предыдущего подбора) сбрасывается,
    /// чтобы не путать его с новым подбором; первый `get_state` принесёт `Running`.
    pub fn set_job(&mut self, job_id: String) {
        self.job_id = Some(job_id);
        self.picking = true;
        self.pick = None;
        self.pick_cancel_requested = false;
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.pick = None;
        }
    }

    /// Применяет результат `export_report`.
    pub fn apply_export_report(&mut self, result: ExportReportResult) {
        let text = format!("Отчёт сохранён: {}", result.path);
        self.report_path = Some(result.path);
        self.push_notice(ToastLevel::Info, text);
    }

    /// Применяет состояние Telegram-моста (`telegram.connect`/`disconnect`).
    pub fn apply_telegram_state(&mut self, state: TelegramBridgeState) {
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.telegram.state = state;
        }
        self.normalize_telegram_client_stats();
        self.sync_telegram_link_with_state();
    }

    /// Применяет подтверждённую политику QUIC (`set_quic_policy`) и снимает pending.
    pub fn apply_quic_policy(&mut self, policy: QuicPolicy) {
        self.quic_pending = false;
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.quic_policy = policy;
        }
    }

    /// Текущая политика QUIC из снимка состояния (если снимок уже получен).
    pub fn quic_policy(&self) -> Option<QuicPolicy> {
        self.snapshot.as_ref().map(|snapshot| snapshot.quic_policy)
    }

    /// Применяет полный список своих сайтов и приложений.
    pub fn apply_custom_sites(&mut self, sites: Vec<CustomSiteView>) {
        self.custom_site_probes
            .retain(|id, _| sites.iter().any(|site| &site.id == id));
        self.custom_site_verdicts
            .retain(|id, _| sites.iter().any(|site| &site.id == id));
        self.custom_sites = sites;
        self.custom_sites_loaded = true;
        self.custom_sites_loading = false;
        self.custom_sites_error = None;
    }

    /// Запоминает ошибку загрузки списка своих сайтов.
    pub fn apply_custom_sites_error(&mut self, message: String) {
        self.custom_sites_loaded = true;
        self.custom_sites_loading = false;
        self.custom_sites_error = Some(message);
    }

    /// Отмечает успешное добавление своего сайта/приложения (pending снимается).
    pub fn apply_custom_site_added(&mut self, name: String, kind: CustomSiteKind) {
        self.custom_site_add_pending = false;
        self.custom_site_add_error = None;
        self.custom_site_added = Some(CustomSiteAdded { name, kind });
    }

    /// Отмечает успешное изменение своей записи (pending/ошибка снимаются).
    pub fn apply_custom_site_updated(&mut self, id: String, name: String, kind: CustomSiteKind) {
        self.custom_site_update_pending = None;
        self.custom_site_update_error = None;
        // Изменение записи делает прежнюю пробу/вердикт неактуальными.
        self.custom_site_probes.remove(&id);
        self.custom_site_verdicts.remove(&id);
        if self.custom_site_diagnosing.as_deref() == Some(id.as_str()) {
            self.custom_site_diagnosing = None;
        }
        self.custom_site_updated = Some(CustomSiteUpdated { id, name, kind });
    }

    /// Запоминает ошибку изменения своего сайта (показывается в форме).
    pub fn apply_custom_site_update_error(&mut self, message: String) {
        self.custom_site_update_pending = None;
        self.custom_site_update_error = Some(message);
    }

    /// Применяет результат импорта: список, отчёт added/skipped и причины.
    pub fn apply_custom_site_import(
        &mut self,
        sites: Vec<CustomSiteView>,
        report: CustomSiteImportReport,
    ) {
        self.custom_sites_loaded = true;
        self.custom_site_import_pending = false;
        self.custom_site_import_error = None;
        self.apply_custom_sites(sites);
        self.custom_site_import_report = Some(report);
    }

    /// Запоминает ошибку импорта (показывается в секции импорта).
    pub fn apply_custom_site_import_error(&mut self, message: String) {
        self.custom_site_import_pending = false;
        self.custom_site_import_error = Some(message);
    }

    /// Применяет результат экспорта (JSON и текст).
    pub fn apply_custom_site_export(&mut self, export: CustomSiteExportResult) {
        self.custom_site_export_pending = false;
        self.custom_site_export_error = None;
        self.custom_site_export = Some(export);
    }

    /// Запоминает ошибку экспорта.
    pub fn apply_custom_site_export_error(&mut self, message: String) {
        self.custom_site_export_pending = false;
        self.custom_site_export_error = Some(message);
    }

    /// Применяет список статических пресетов.
    pub fn apply_custom_site_presets(&mut self, presets: Vec<CustomSitePreset>) {
        self.custom_site_presets = presets;
        self.custom_site_presets_loaded = true;
        self.custom_site_presets_loading = false;
        self.custom_site_presets_error = None;
    }

    /// Запоминает ошибку загрузки пресетов (старый демон без метода — тихо пусто).
    pub fn apply_custom_site_presets_error(&mut self, message: String) {
        self.custom_site_presets_loaded = true;
        self.custom_site_presets_loading = false;
        self.custom_site_presets_error = Some(message);
    }

    /// Применяет результат ручной пробы своего сайта/приложения.
    pub fn apply_custom_site_probe(&mut self, site_id: String, record: ProbeRecord) {
        let failed = matches!(record.result, ProbeResult::Fail { .. });
        self.home
            .site_check
            .on_custom_probe(&site_id, &record.result);
        if failed {
            let name = self
                .custom_site(&site_id)
                .map(|site| site.name.clone())
                .unwrap_or_else(|| site_id.clone());
            let line = format!(
                "Проверка сайта «{name}»: {}",
                crate::view_model::probe_result_label(&record.result)
            );
            self.home.push_event(ToastLevel::Warn, line);
        }
        self.custom_site_probes.insert(site_id.clone(), record);
        self.custom_site_probing = None;
        // Новая проба: старый вердикт больше не актуален; при провале его
        // уточнит follow-up `diagnose` (вердикт придёт позже).
        self.custom_site_verdicts.remove(&site_id);
        if !failed && self.custom_site_diagnosing.as_deref() == Some(site_id.as_str()) {
            self.custom_site_diagnosing = None;
        }
    }

    /// Применяет вердикт диагностики проблемного своего сайта.
    pub fn apply_custom_site_verdict(&mut self, site_id: String, verdict: BlockerClass) {
        self.custom_site_diagnosing = None;
        self.custom_site_verdicts.insert(site_id, verdict);
    }

    /// Сбрасывает признак уточняющей диагностики (ошибка/таймаут `diagnose`).
    pub fn clear_custom_site_diagnosing(&mut self, site_id: &str) {
        if self.custom_site_diagnosing.as_deref() == Some(site_id) {
            self.custom_site_diagnosing = None;
        }
    }

    /// Вердикт диагностики своего сайта, если он есть.
    pub fn custom_site_verdict(&self, site_id: &str) -> Option<BlockerClass> {
        self.custom_site_verdicts.get(site_id).copied()
    }

    /// Последняя ручная проба своего сайта/приложения, если она была.
    pub fn latest_custom_site_probe(&self, site_id: &str) -> Option<&ProbeRecord> {
        self.custom_site_probes.get(site_id)
    }

    /// Находит свой сайт/приложение по идентификатору.
    pub fn custom_site(&self, id: &str) -> Option<&CustomSiteView> {
        self.custom_sites.iter().find(|site| site.id == id)
    }

    /// Добавляет уведомление об ошибке выполнения команды.
    pub fn push_command_error(&mut self, command_label: &str, message: &str) {
        self.push_notice(
            ToastLevel::Error,
            format!("Не удалось выполнить «{command_label}»: {message}"),
        );
    }

    /// Последний результат пробы для сервиса, если он есть.
    pub fn latest_probe_for(&self, service_id: &str) -> Option<&ProbeRecord> {
        self.last_probes
            .iter()
            .find(|record| record.service_id == service_id)
    }

    /// Находит сервис в текущем снимке состояния.
    pub fn service(&self, id: &str) -> Option<&ServiceStateView> {
        self.snapshot
            .as_ref()?
            .services
            .iter()
            .find(|service| service.id == id)
    }

    /// Текущее runtime-состояние ядра из снимка.
    pub fn core_state(&self) -> Option<&CoreState> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
    }

    /// Текущий режим из снимка.
    pub fn mode(&self) -> Option<Mode> {
        self.snapshot.as_ref().map(|snapshot| snapshot.mode)
    }
}

/// Синоним [`UiModel`] для внешнего кода (модель приложения).
pub type AppModel = UiModel;

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{
        EngineProcessStatus, ProbeClass, ProbeResult, ProbeResultEvent, TelegramClientStats,
        TelegramGetLinkResult, TelegramStatusView,
    };

    const FAKE_TEST_LINK: &str =
        "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff";

    fn sample_snapshot() -> GetStateResult {
        GetStateResult {
            core_state: CoreState::Off,
            mode: Mode::Auto,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Direct,
                },
                ServiceStateView {
                    id: "discord".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Direct,
                },
            ],
            health: HealthSummary {
                healthy: true,
                last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
                last_failure: None,
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: Default::default(),
            quic_policy: Default::default(),
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
        }
    }

    #[test]
    fn connection_transitions_reset_picking() {
        let mut model = UiModel::new();
        assert_eq!(model.connection, ConnectionState::Connecting);
        assert!(!model.is_connected());

        model.set_connection(ConnectionState::Connected);
        model.apply_hello(HelloResult::new("1.2.3", true));
        assert_eq!(model.daemon_version.as_deref(), Some("1.2.3"));
        assert_eq!(model.service_available, Some(true));
        model.set_job("job-1".to_owned());
        assert!(model.picking);

        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        assert!(!model.is_connected());
        assert!(!model.picking);
        assert_eq!(model.job_id, None);
        assert_eq!(model.daemon_version, None);
    }

    #[test]
    fn state_event_updates_snapshot_and_creates_minimal_one() {
        let mut model = UiModel::new();
        model.apply_state_event(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Dpi,
        });
        let snapshot = model.snapshot.as_ref().expect("снимок создан из события");
        assert_eq!(snapshot.core_state, CoreState::Active);
        assert_eq!(snapshot.mode, Mode::Dpi);
        assert_eq!(snapshot.telegram.port, DEFAULT_TELEGRAM_PORT);
        assert!(snapshot.services.is_empty());

        model.apply_state(sample_snapshot());
        model.apply_state_event(StateEvent {
            core_state: CoreState::Paused {
                until: "2026-12-27T12:00:00Z".to_owned(),
                reason: "user".to_owned(),
            },
            mode: Mode::Dpi,
        });
        let snapshot = model.snapshot.as_ref().unwrap();
        assert!(matches!(snapshot.core_state, CoreState::Paused { .. }));
        assert_eq!(snapshot.mode, Mode::Dpi);
        assert_eq!(snapshot.services.len(), 2);
    }

    #[test]
    fn service_events_and_responses_are_applied() {
        let mut model = UiModel::new();
        // Без снимка события сервисов игнорируются без паники.
        model.apply_service_status(&ServiceStatusEvent {
            id: "youtube".to_owned(),
            runtime: ServiceRuntime::Probing,
        });
        assert!(model.snapshot.is_none());

        model.apply_state(sample_snapshot());
        model.apply_service_status(&ServiceStatusEvent {
            id: "youtube".to_owned(),
            runtime: ServiceRuntime::Dpi {
                strategy_id: "general".to_owned(),
            },
        });
        let youtube = model.service("youtube").unwrap();
        assert_eq!(
            youtube.runtime,
            ServiceRuntime::Dpi {
                strategy_id: "general".to_owned()
            }
        );

        // Неизвестный сервис добавляется из события.
        model.apply_service_status(&ServiceStatusEvent {
            id: "github".to_owned(),
            runtime: ServiceRuntime::Failed {
                reason: "engine".to_owned(),
            },
        });
        let github = model.service("github").unwrap();
        assert!(github.enabled);
        assert_eq!(github.route, ServiceRoute::Auto);

        // Ответ set_service заменяет карточку сервиса.
        model.apply_service(ServiceStateView {
            id: "discord".to_owned(),
            enabled: false,
            route: ServiceRoute::Direct,
            runtime: ServiceRuntime::Disabled,
        });
        let discord = model.service("discord").unwrap();
        assert!(!discord.enabled);
        assert_eq!(discord.route, ServiceRoute::Direct);
        assert_eq!(discord.runtime, ServiceRuntime::Disabled);

        // Новый сервис из ответа добавляется.
        model.apply_service(ServiceStateView {
            id: "steam".to_owned(),
            enabled: true,
            route: ServiceRoute::Dpi,
            runtime: ServiceRuntime::Dpi {
                strategy_id: "general".to_owned(),
            },
        });
        assert!(model.service("steam").is_some());
    }

    #[test]
    fn probes_are_capped_and_newest_first() {
        let mut model = UiModel::new();
        for index in 0..(MAX_PROBES + 5) {
            model.apply_probe_event(ProbeResultEvent {
                service_id: "youtube".to_owned(),
                probe: format!("p{index}"),
                result: ProbeResult::Ok {
                    latency_ms: index as u32,
                    mbps: None,
                    timings: None,
                },
            });
        }
        assert_eq!(model.last_probes.len(), MAX_PROBES);
        assert_eq!(model.last_probes[0].probe, format!("p{}", MAX_PROBES + 4));
        assert_eq!(
            model.latest_probe_for("youtube").unwrap().probe,
            model.last_probes[0].probe
        );
        assert!(model.latest_probe_for("discord").is_none());

        let mut snapshot = sample_snapshot();
        snapshot.core_state = CoreState::Active;
        model.apply_state(snapshot);
        model.apply_diagnostics(DiagnosticsResult {
            last_probes: vec![ProbeRecord {
                service_id: "discord".to_owned(),
                probe: "gateway".to_owned(),
                result: ProbeResult::Fail {
                    class: ProbeClass::Timeout,
                    latency_ms: 4000,
                },
                at: Some("2026-12-27T10:00:00Z".to_owned()),
            }],
            engine_status: EngineStatus {
                dpi: Some(EngineProcessStatus {
                    running: true,
                    pid: Some(42),
                    version: Some("2.0.0".to_owned()),
                    detail: None,
                }),
                ..Default::default()
            },
            netguard_snapshot_summary: Some("ok".to_owned()),
            preflight_warnings: Vec::new(),
            incidents_recent: Vec::new(),
        });
        assert_eq!(model.last_probes.len(), 1);
        assert_eq!(model.last_probes[0].service_id, "discord");
        assert!(model.engine_status.dpi.as_ref().unwrap().running);
        assert_eq!(model.netguard_summary.as_deref(), Some("ok"));
    }

    #[test]
    fn logs_and_toasts_are_capped() {
        let mut model = UiModel::new();
        for index in 0..(MAX_LOG_ENTRIES + 3) {
            model.push_log(LogEvent {
                level: LogLevel::Info,
                target: "core".to_owned(),
                message: format!("m{index}"),
            });
        }
        assert_eq!(model.logs.len(), MAX_LOG_ENTRIES);
        assert_eq!(model.logs[0].message, format!("m{}", MAX_LOG_ENTRIES + 2));

        for index in 0..(MAX_TOASTS + 2) {
            model.push_toast(ToastEvent {
                level: ToastLevel::Warn,
                text: format!("t{index}"),
            });
        }
        assert_eq!(model.toasts.len(), MAX_TOASTS);
        assert_eq!(model.toasts[0].text, format!("t{}", MAX_TOASTS + 1));
        let id = model.toasts[0].id;
        model.dismiss_toast(id);
        assert!(model.toasts.iter().all(|toast| toast.id != id));
        model.clear_toasts();
        assert!(model.toasts.is_empty());

        model.push_command_error("Смена режима", "служба занята");
        assert!(model.toasts[0].text.contains("служба занята"));
        model.push_command_error("Смена режима", "служба занята");
        assert_ne!(model.toasts[0].id, model.toasts[1].id);
    }

    #[test]
    fn export_report_and_telegram_state_applied() {
        let mut model = UiModel::new();
        model.apply_state(sample_snapshot());
        model.apply_export_report(ExportReportResult {
            path: r"C:\PD\Perehod\reports\report.zip".to_owned(),
        });
        assert_eq!(
            model.report_path.as_deref(),
            Some(r"C:\PD\Perehod\reports\report.zip")
        );
        assert!(model.toasts[0]
            .text
            .contains(r"C:\PD\Perehod\reports\report.zip"));

        model.apply_telegram_state(TelegramBridgeState::Running { pid: 7, port: 1443 });
        let snapshot = model.snapshot.as_ref().unwrap();
        assert_eq!(
            snapshot.telegram.state,
            TelegramBridgeState::Running { pid: 7, port: 1443 }
        );

        // Ссылка tg:// живёт только пока мост запущен.
        model.telegram_link = Some(FAKE_TEST_LINK.to_owned());
        model.apply_telegram_state(TelegramBridgeState::Running { pid: 7, port: 1443 });
        assert!(model.telegram_link.is_some());
        model.apply_telegram_state(TelegramBridgeState::Degraded {
            reason: "watchdog".to_owned(),
        });
        assert!(model.telegram_link.is_none());
        model.telegram_link = Some(FAKE_TEST_LINK.to_owned());
        let mut snapshot = sample_snapshot();
        snapshot.telegram.state = TelegramBridgeState::Running { pid: 7, port: 1443 };
        model.apply_state(snapshot);
        assert!(model.telegram_link.is_some());
        model.apply_state(sample_snapshot());
        assert!(model.telegram_link.is_none());
    }

    #[test]
    fn model_never_stores_telegram_link() {
        // Даже если бы ссылка пришла, модель её не содержит: у неё нет такого поля.
        // Проверяем, что Debug модели не содержит фиктивной ссылки после всех событий.
        let mut model = UiModel::new();
        model.apply_state(sample_snapshot());
        model.push_log(LogEvent {
            level: LogLevel::Info,
            target: "ui".to_owned(),
            message: "redacted".to_owned(),
        });
        let link = TelegramGetLinkResult {
            link: "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
                .to_owned(),
            port: 1443,
            state: TelegramBridgeState::Stopped,
        };
        let debug = format!("{model:?}");
        assert!(!debug.contains("00112233445566778899aabbccddeeff"));
        // Сам тип ссылки не печатает секрет в Debug.
        let link_debug = format!("{link:?}");
        assert!(!link_debug.contains("00112233445566778899aabbccddeeff"));
    }

    fn pick_progress(
        state: PickProgressState,
        job_id: &str,
        message: Option<&str>,
    ) -> PickProgress {
        PickProgress {
            job_id: job_id.to_owned(),
            state,
            candidate_id: Some("general".to_owned()),
            candidate_index: 1,
            candidate_total: 4,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".to_owned()),
            probe_name: Some("web".to_owned()),
            started_at: "2026-12-28T10:00:00Z".to_owned(),
            finished_at: None,
            message: message.map(str::to_owned),
            ..PickProgress::default()
        }
    }

    fn snapshot_with_pick(pick: Option<PickProgress>) -> GetStateResult {
        let mut snapshot = sample_snapshot();
        snapshot.pick = pick;
        snapshot
    }

    #[test]
    fn pick_progress_applied_and_completion_toast_sent_once() {
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Running,
            "job-1",
            None,
        ))));
        assert!(model.picking);
        assert!(model.pick_is_running());
        assert_eq!(model.job_id.as_deref(), Some("job-1"));
        let stored = model.pick.as_ref().expect("прогресс сохранён");
        assert_eq!(stored.candidate_total, 4);
        assert_eq!(
            model.snapshot.as_ref().and_then(|s| s.pick.as_ref()),
            Some(stored)
        );

        // Событие state не теряет прогресс подбора.
        model.apply_state_event(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Auto,
        });
        assert!(model.pick_is_running());
        assert_eq!(
            model.pick.as_ref().map(|pick| pick.job_id.as_str()),
            Some("job-1")
        );

        // Промежуточный опрос не порождает уведомлений.
        let mut second = pick_progress(PickProgressState::Running, "job-1", None);
        second.candidate_index = 2;
        model.apply_state(snapshot_with_pick(Some(second)));
        assert!(model.toasts.is_empty());
        assert_eq!(
            model.pick.as_ref().map(|pick| pick.candidate_index),
            Some(2)
        );

        // Переход Running → Done: ровно один Info-toast с итогом.
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Done,
            "job-1",
            Some("выбрана стратегия «general»"),
        ))));
        assert!(!model.picking);
        assert!(!model.pick_is_running());
        assert_eq!(model.job_id, None);
        assert_eq!(model.toasts.len(), 1);
        assert_eq!(model.toasts[0].level, ToastLevel::Info);
        assert!(model.toasts[0].text.contains("Подбор завершён"));
        assert!(model.toasts[0].text.contains("general"));

        // Повторный опрос с тем же Done не дублирует toast.
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Done,
            "job-1",
            Some("выбрана стратегия «general»"),
        ))));
        assert_eq!(model.toasts.len(), 1);

        // Новый подбор: старый Done не мешает, приоритет у нового Running.
        model.set_job("job-2".to_owned());
        assert!(model.pick.is_none());
        assert!(model.snapshot.as_ref().is_some_and(|s| s.pick.is_none()));
        assert!(model.pick_is_running());
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Running,
            "job-2",
            None,
        ))));
        assert_eq!(model.job_id.as_deref(), Some("job-2"));
        assert!(model.pick_is_running());
        assert_eq!(model.toasts.len(), 1);

        // Провал нового подбора → Error-toast с причиной.
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Failed,
            "job-2",
            Some("нет подходящих стратегий"),
        ))));
        assert!(!model.pick_is_running());
        assert_eq!(model.toasts.len(), 2);
        assert_eq!(model.toasts[0].level, ToastLevel::Error);
        assert_eq!(
            model.toasts[0].text,
            "Не удалось подобрать: нет подходящих стратегий"
        );
    }

    #[test]
    fn finished_pick_from_previous_session_does_not_toast() {
        let mut model = UiModel::new();
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Done,
            "job-old",
            Some("выбрана стратегия «general»"),
        ))));
        assert!(model.toasts.is_empty());
        assert!(!model.pick_is_running());
        assert!(model.pick.is_some());
    }

    #[test]
    fn cancel_pick_flag_and_cleanup() {
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Running,
            "job-1",
            None,
        ))));
        model.apply_pick_cancel_result(PickCancelResult { cancelled: true });
        assert!(model.pick_cancel_requested);
        // Промежуточный Running не сбрасывает запрошенную отмену.
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Running,
            "job-1",
            None,
        ))));
        assert!(model.pick_cancel_requested);

        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Cancelled,
            "job-1",
            Some("откат: подбор отменён"),
        ))));
        assert!(!model.pick_cancel_requested);
        assert!(!model.pick_is_running());
        assert_eq!(model.toasts.len(), 1);
        assert_eq!(model.toasts[0].level, ToastLevel::Info);
        assert_eq!(model.toasts[0].text, "Подбор отменён");

        // Ответ cancelled=false: снимаем флаг и сообщаем, что отменять нечего.
        model.apply_pick_cancel_result(PickCancelResult { cancelled: false });
        assert!(!model.pick_cancel_requested);
        assert_eq!(model.toasts.len(), 2);
        assert!(model.toasts[0].text.contains("уже завершён"));

        // Отключение очищает прогресс и флаги.
        model.apply_state(snapshot_with_pick(Some(pick_progress(
            PickProgressState::Running,
            "job-3",
            None,
        ))));
        model.apply_pick_cancel_result(PickCancelResult { cancelled: true });
        assert!(model.pick_is_running());
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        assert!(!model.pick_is_running());
        assert!(model.pick.is_none());
        assert!(!model.pick_cancel_requested);
        assert!(model.snapshot.as_ref().is_some_and(|s| s.pick.is_none()));
    }

    #[test]
    fn pick_progress_missing_clears_pending_start() {
        let mut model = UiModel::new();
        model.set_job("job-9".to_owned());
        assert!(model.pick_is_running());
        model.apply_state(snapshot_with_pick(None));
        assert!(!model.pick_is_running());
        assert_eq!(model.job_id, None);
        assert!(model.pick.is_none());
    }

    fn sample_custom_site(id: &str, kind: CustomSiteKind, enabled: bool) -> CustomSiteView {
        CustomSiteView {
            id: id.to_owned(),
            name: format!("Сайт {id}"),
            kind,
            domains: vec!["example.com".to_owned()],
            enabled,
        }
    }

    #[test]
    fn custom_sites_list_and_probes_are_applied() {
        let mut model = UiModel::new();
        assert!(model.custom_sites.is_empty());
        assert!(!model.custom_sites_loaded);
        model.custom_sites_loading = true;
        model.apply_custom_sites(vec![
            sample_custom_site("custom-1", CustomSiteKind::Site, true),
            sample_custom_site("custom-2", CustomSiteKind::App, false),
        ]);
        assert_eq!(model.custom_sites.len(), 2);
        assert!(model.custom_sites_loaded);
        assert!(!model.custom_sites_loading);
        assert!(model.custom_sites_error.is_none());
        assert_eq!(
            model.custom_site("custom-2").unwrap().kind,
            CustomSiteKind::App
        );

        // Проба своего сайта хранится отдельно и не попадает в пробы сервисов.
        model.custom_site_probing = Some("custom-1".to_owned());
        model.apply_custom_site_probe(
            "custom-1".to_owned(),
            ProbeRecord {
                service_id: "custom-1".to_owned(),
                probe: MANUAL_PROBE_NAME.to_owned(),
                result: ProbeResult::Ok {
                    latency_ms: 55,
                    mbps: None,
                    timings: None,
                },
                at: None,
            },
        );
        assert!(model.custom_site_probing.is_none());
        assert!(model.latest_custom_site_probe("custom-1").is_some());
        assert!(model.latest_custom_site_probe("custom-2").is_none());
        assert!(model.last_probes.is_empty());

        // Удаление записи из списка убирает и её последнюю пробу.
        model.apply_custom_sites(vec![sample_custom_site(
            "custom-2",
            CustomSiteKind::App,
            false,
        )]);
        assert_eq!(model.custom_sites.len(), 1);
        assert!(model.latest_custom_site_probe("custom-1").is_none());
        assert!(model.latest_custom_site_probe("custom-2").is_none());
    }

    #[test]
    fn custom_site_errors_and_add_notice_reset_pending() {
        let mut model = UiModel::new();
        model.custom_sites_loading = true;
        model.apply_custom_sites_error("служба недоступна".to_owned());
        assert_eq!(
            model.custom_sites_error.as_deref(),
            Some("служба недоступна")
        );
        assert!(model.custom_sites_loaded);
        assert!(!model.custom_sites_loading);
        // Успешная загрузка очищает ошибку.
        model.apply_custom_sites(Vec::new());
        assert!(model.custom_sites_error.is_none());

        model.custom_site_add_pending = true;
        model.custom_site_add_error = Some("старая ошибка".to_owned());
        model.apply_custom_site_added("Notion".to_owned(), CustomSiteKind::App);
        assert!(!model.custom_site_add_pending);
        assert!(model.custom_site_add_error.is_none());
        assert_eq!(
            model.custom_site_added,
            Some(CustomSiteAdded {
                name: "Notion".to_owned(),
                kind: CustomSiteKind::App,
            })
        );
    }

    #[test]
    fn custom_site_update_import_export_presets_and_verdict_state() {
        let mut model = UiModel::new();
        model.apply_custom_sites(vec![sample_custom_site(
            "custom-1",
            CustomSiteKind::Site,
            true,
        )]);
        model.custom_site_probing = Some("custom-1".to_owned());
        model.apply_custom_site_probe(
            "custom-1".to_owned(),
            ProbeRecord {
                service_id: "custom-1".to_owned(),
                probe: MANUAL_PROBE_NAME.to_owned(),
                result: ProbeResult::Fail {
                    class: perehod_common::ProbeClass::TcpReset,
                    latency_ms: 0,
                },
                at: None,
            },
        );
        model.custom_site_diagnosing = Some("custom-1".to_owned());
        model.apply_custom_site_verdict("custom-1".to_owned(), BlockerClass::IpBlocked);
        assert_eq!(
            model.custom_site_verdict("custom-1"),
            Some(BlockerClass::IpBlocked)
        );
        assert!(model.custom_site_diagnosing.is_none());

        // Успешное изменение: pending/ошибка снимаются, проба/вердикт устаревают.
        model.custom_site_update_pending = Some("custom-1".to_owned());
        model.custom_site_update_error = Some("old".to_owned());
        model.apply_custom_site_updated(
            "custom-1".to_owned(),
            "New".to_owned(),
            CustomSiteKind::App,
        );
        assert!(model.custom_site_update_pending.is_none());
        assert!(model.custom_site_update_error.is_none());
        assert_eq!(
            model.custom_site_updated,
            Some(CustomSiteUpdated {
                id: "custom-1".to_owned(),
                name: "New".to_owned(),
                kind: CustomSiteKind::App,
            })
        );
        assert!(model.latest_custom_site_probe("custom-1").is_none());
        assert_eq!(model.custom_site_verdict("custom-1"), None);
        model.apply_custom_site_update_error("плохо".to_owned());
        assert_eq!(model.custom_site_update_error.as_deref(), Some("плохо"));

        // Импорт: список + отчёт added/skipped/причины.
        model.custom_site_import_pending = true;
        model.custom_site_import_error = Some("old".to_owned());
        model.apply_custom_site_import(
            vec![
                sample_custom_site("custom-1", CustomSiteKind::Site, true),
                sample_custom_site("custom-2", CustomSiteKind::App, false),
            ],
            CustomSiteImportReport {
                added: 1,
                skipped: 1,
                reasons: vec![CustomSiteImportSkip {
                    entry: "Dup".to_owned(),
                    reason: "уже используется".to_owned(),
                }],
            },
        );
        assert!(!model.custom_site_import_pending);
        assert!(model.custom_site_import_error.is_none());
        let report = model
            .custom_site_import_report
            .as_ref()
            .expect("отчёт импорта");
        assert_eq!((report.added, report.skipped), (1, 1));
        assert_eq!(report.reasons.len(), 1);
        assert_eq!(model.custom_sites.len(), 2);
        model.apply_custom_site_import_error("битый".to_owned());
        assert_eq!(model.custom_site_import_error.as_deref(), Some("битый"));

        // Экспорт: pending/ошибка/результат.
        model.custom_site_export_pending = true;
        model.apply_custom_site_export(CustomSiteExportResult {
            json: "{}".to_owned(),
            text: "T: a.com\n".to_owned(),
            count: 1,
        });
        assert!(!model.custom_site_export_pending);
        assert_eq!(model.custom_site_export.as_ref().map(|e| e.count), Some(1));
        model.apply_custom_site_export_error("нет".to_owned());
        assert_eq!(model.custom_site_export_error.as_deref(), Some("нет"));

        // Пресеты: загрузка/ошибка/список с предупреждением.
        model.custom_site_presets_loading = true;
        model.apply_custom_site_presets(vec![CustomSitePreset {
            id: "p".to_owned(),
            name: "P".to_owned(),
            description: "D".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec!["p.example.com".to_owned()],
            warning: Some("warn".to_owned()),
        }]);
        assert!(model.custom_site_presets_loaded);
        assert!(!model.custom_site_presets_loading);
        assert_eq!(model.custom_site_presets.len(), 1);
        assert_eq!(
            model.custom_site_presets[0].warning.as_deref(),
            Some("warn")
        );
        model.apply_custom_site_presets_error("ошибка".to_owned());
        assert_eq!(model.custom_site_presets_error.as_deref(), Some("ошибка"));

        // Сброс pending при отключении/переподключении.
        model.custom_site_update_pending = Some("custom-1".to_owned());
        model.custom_site_import_pending = true;
        model.custom_site_export_pending = true;
        model.custom_site_presets_loading = true;
        model.custom_site_diagnosing = Some("custom-1".to_owned());
        model.reset_pending_commands();
        assert!(model.custom_site_update_pending.is_none());
        assert!(!model.custom_site_import_pending);
        assert!(!model.custom_site_export_pending);
        assert!(!model.custom_site_presets_loading);
        assert!(model.custom_site_diagnosing.is_none());
        model.custom_site_presets_loaded = true;
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет".to_owned(),
        });
        assert!(!model.custom_site_presets_loaded);
        assert!(model.custom_site_presets_error.is_none());
    }

    #[test]
    fn disconnect_resets_pending_and_forces_custom_sites_reload() {
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_custom_sites(vec![sample_custom_site(
            "custom-1",
            CustomSiteKind::Site,
            true,
        )]);
        assert!(model.custom_sites_loaded);
        model.custom_sites_error = Some("old".to_owned());
        model.custom_site_add_pending = true;
        model.custom_site_probing = Some("custom-1".to_owned());
        model.service_probing = Some("youtube".to_owned());
        model.diagnostics_loading = true;
        model.report_loading = true;
        model.telegram_pending = true;
        model.subscription_pending = true;
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет".to_owned(),
        });
        assert!(!model.custom_sites_loaded);
        assert!(model.custom_sites_error.is_none());
        assert!(!model.custom_site_add_pending);
        assert!(model.custom_site_probing.is_none());
        assert!(model.service_probing.is_none());
        assert!(!model.diagnostics_loading);
        assert!(!model.report_loading);
        assert!(!model.telegram_pending);
        assert!(!model.subscription_pending);
        // Список остаётся в памяти до нового ответа службы.
        assert_eq!(model.custom_sites.len(), 1);
    }

    #[test]
    fn toasts_expire_by_ttl_and_report_next_expiry() {
        let mut model = UiModel::new();
        model.push_notice(ToastLevel::Info, "info");
        model.push_notice(ToastLevel::Error, "err");
        assert_eq!(model.toasts.len(), 2);
        assert!(model.next_toast_expiry().is_some());
        assert_eq!(toast_ttl(ToastLevel::Info), TOAST_TTL_SHORT);
        assert_eq!(toast_ttl(ToastLevel::Warn), TOAST_TTL_SHORT);
        assert_eq!(toast_ttl(ToastLevel::Error), TOAST_TTL_ERROR);

        let base = Instant::now();
        assert!(!model.prune_toasts(base + Duration::from_secs(5)));
        assert_eq!(model.toasts.len(), 2);
        // Через 7 секунд инфо скрывается, ошибка ещё видна.
        assert!(model.prune_toasts(base + Duration::from_secs(7)));
        assert_eq!(model.toasts.len(), 1);
        assert_eq!(model.toasts[0].level, ToastLevel::Error);
        // Через 11 секунд скрывается и ошибка.
        assert!(model.prune_toasts(base + Duration::from_secs(11)));
        assert!(model.toasts.is_empty());
        assert!(model.next_toast_expiry().is_none());
    }

    fn sample_tg_stats() -> TelegramClientStats {
        TelegramClientStats {
            total: 260,
            active: 2,
            ws: 0,
            h2: 5,
            h2_req: 12,
            cf: 257,
            tcp_fb: 0,
            bad: 0,
            err: 3,
            up_bytes: 1_572_864,
            down_bytes: 10_445,
        }
    }

    #[test]
    fn quic_policy_is_read_from_snapshot_and_applied() {
        let mut model = UiModel::new();
        assert_eq!(model.quic_policy(), None);
        let mut snapshot = sample_snapshot();
        snapshot.quic_policy = QuicPolicy::BlockUdp443;
        model.apply_state(snapshot);
        assert_eq!(model.quic_policy(), Some(QuicPolicy::BlockUdp443));

        model.quic_pending = true;
        model.apply_quic_policy(QuicPolicy::Fake);
        assert!(!model.quic_pending);
        assert_eq!(model.quic_policy(), Some(QuicPolicy::Fake));
        assert_eq!(
            model.snapshot.as_ref().map(|s| s.quic_policy),
            Some(QuicPolicy::Fake)
        );

        // Сброс pending-команд (обрыв/таймаут) снимает ожидание QUIC.
        model.quic_pending = true;
        model.reset_pending_commands();
        assert!(!model.quic_pending);
    }

    #[test]
    fn telegram_client_stats_are_preserved_and_reset() {
        let mut model = UiModel::new();
        let mut snapshot = sample_snapshot();
        snapshot.telegram.state = TelegramBridgeState::Running { pid: 7, port: 1443 };
        snapshot.telegram.client_stats = Some(sample_tg_stats());
        snapshot.telegram.client_seen = true;
        model.apply_state(snapshot);
        {
            let telegram = &model.snapshot.as_ref().unwrap().telegram;
            assert_eq!(telegram.client_stats.as_ref().unwrap().total, 260);
            assert!(telegram.client_seen);
        }

        // Событие state не затирает статистику Telegram.
        model.apply_state_event(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Auto,
        });
        {
            let telegram = &model.snapshot.as_ref().unwrap().telegram;
            assert_eq!(telegram.client_stats.as_ref().unwrap().cf, 257);
            assert!(telegram.client_seen);
        }
        // Обновление статуса моста в Running сохраняет статистику.
        model.apply_telegram_state(TelegramBridgeState::Running { pid: 8, port: 1443 });
        assert!(model.snapshot.as_ref().unwrap().telegram.client_seen);

        // Stopped/disconnect сбрасывают статистику и признак клиента.
        model.apply_telegram_state(TelegramBridgeState::Stopped);
        {
            let telegram = &model.snapshot.as_ref().unwrap().telegram;
            assert!(telegram.client_stats.is_none());
            assert!(!telegram.client_seen);
        }

        // Отключение IPC тоже сбрасывает статистику.
        let mut snapshot = sample_snapshot();
        snapshot.telegram.state = TelegramBridgeState::Running { pid: 7, port: 1443 };
        snapshot.telegram.client_stats = Some(sample_tg_stats());
        snapshot.telegram.client_seen = true;
        model.apply_state(snapshot);
        assert!(model.snapshot.as_ref().unwrap().telegram.client_seen);
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        let telegram = &model.snapshot.as_ref().unwrap().telegram;
        assert!(telegram.client_stats.is_none());
        assert!(!telegram.client_seen);
    }

    #[test]
    fn service_action_pending_is_independent_of_command_reset() {
        let mut model = UiModel::new();
        model.service_action_pending = true;
        model.quic_pending = true;
        model.reset_pending_commands();
        assert!(!model.quic_pending);
        assert!(
            model.service_action_pending,
            "фоновая команда службы не сбрасывается обрывом IPC"
        );
        model.service_action_pending = false;
        assert!(!model.service_action_pending);
    }

    fn optimize_sample_run(id: &str, at: &str, with_quality: bool) -> MeasurementRunSummary {
        use perehod_common::{PingRtt, PingSeries, ProbeFamily, QualityScore, SpeedResult};
        MeasurementRunSummary {
            id: id.to_owned(),
            kind: perehod_common::MeasurementKind::Full,
            at: at.to_owned(),
            network_profile_id: "np-1".to_owned(),
            route_snapshot: Default::default(),
            ping: vec![PingSeries {
                target: "youtube".to_owned(),
                kind: Some("tcp".to_owned()),
                family: ProbeFamily::V4,
                sent: 10,
                recv: 10,
                loss_pct: 0.0,
                rtt_ms: PingRtt {
                    min: 30.0,
                    avg: 35.0,
                    p50: 34.0,
                    p95: 40.0,
                    max: 45.0,
                },
                jitter_ms: 2.0,
                buckets_ms: vec![1; perehod_common::PING_BUCKET_COUNT],
            }],
            speed: Some(SpeedResult {
                down_mbps: 62.5,
                ..SpeedResult::default()
            }),
            dns: Vec::new(),
            mtu: None,
            trace: None,
            quality: with_quality.then(|| QualityScore {
                total: 7.8,
                components: Default::default(),
            }),
            notes: Vec::new(),
        }
    }

    fn optimize_sample_proposal(id: &str, risk: RiskLevel) -> OptimizeProposal {
        use perehod_common::{OptimizeAction, OptimizeProposalKind, QuicPolicy};
        OptimizeProposal {
            id: id.to_owned(),
            kind: OptimizeProposalKind::QuicPolicy,
            title: "Переключить QUIC на TCP".to_owned(),
            reason: "YouTube p50 650 мс".to_owned(),
            expected_effect: "YouTube откроется быстрее".to_owned(),
            risk,
            reversible: true,
            requires_confirm: risk != RiskLevel::Low,
            before: serde_json::json!({"quic_policy": "fake"}),
            action: OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443,
            },
        }
    }

    fn optimize_sample_record(state: OptimizeState) -> OptimizeRecord {
        OptimizeRecord {
            id: "opt-1".to_owned(),
            proposal: optimize_sample_proposal("prop-1", RiskLevel::Low),
            before_run_id: "run-1".to_owned(),
            after_run_id: None,
            state,
            outcome: None,
            applied_at: "2026-12-31T10:00:00Z".to_owned(),
            rollback_at: Some("2026-12-31T10:01:00Z".to_owned()),
            finished_at: None,
            error: None,
            effect_confirmed: None,
            effect_summary: None,
        }
    }

    #[test]
    fn optimize_metrics_load_and_result_flow() {
        let mut model = UiModel::new();
        model.optimize.mark_metrics_get_state_sent();
        assert!(model.optimize.metrics_loading);
        let run = optimize_sample_run("run-1", "2026-12-31T10:00:00Z", true);
        model.apply_metrics_get_state(MetricsGetStateResult {
            latest: Some(run.clone()),
            quality: run.quality.clone(),
        });
        assert!(model.optimize.metrics_loaded);
        assert!(!model.optimize.metrics_loading);
        assert_eq!(
            model.optimize.latest.as_ref().map(|r| r.id.as_str()),
            Some("run-1")
        );
        assert_eq!(model.optimize.quality.as_ref().map(|q| q.total), Some(7.8));
        assert!(model.optimize.plan_request_pending);
        assert_eq!(
            model.optimize.take_plan_request(),
            Some(Some("run-1".to_owned()))
        );
        assert_eq!(model.optimize.take_plan_request(), None);

        // История.
        model.optimize.mark_metrics_history_sent();
        let older = optimize_sample_run("run-0", "2026-12-31T09:00:00Z", true);
        model.apply_metrics_history(MetricsHistoryResult {
            runs: vec![run.clone(), older.clone()],
        });
        assert!(model.optimize.history_loaded);
        assert_eq!(model.optimize.history.len(), 2);
        assert!(!model.optimize.history_loading);

        // Новый результат: дедуп, свежий сверху, обновление качества и плана.
        model.optimize.plan_loaded = true;
        let newer = optimize_sample_run("run-2", "2026-12-31T11:00:00Z", true);
        model.apply_metrics_result(newer.clone());
        assert_eq!(
            model.optimize.latest.as_ref().map(|r| r.id.as_str()),
            Some("run-2")
        );
        assert_eq!(model.optimize.history.len(), 3);
        assert_eq!(model.optimize.history[0].id, "run-2");
        assert!(model.optimize.plan_request_pending);
        // Повторный тот же результат не дублируется.
        model.apply_metrics_result(newer);
        assert_eq!(model.optimize.history.len(), 3);

        // Старый get_state не затирает более свежий latest.
        model.apply_metrics_get_state(MetricsGetStateResult {
            latest: Some(run),
            quality: None,
        });
        assert_eq!(
            model.optimize.latest.as_ref().map(|r| r.id.as_str()),
            Some("run-2")
        );

        // История ограничена 30.
        for index in 0..40 {
            model.apply_metrics_result(optimize_sample_run(
                &format!("run-x-{index}"),
                &format!("2027-01-01T00:{index:02}:00Z"),
                false,
            ));
        }
        assert_eq!(
            model.optimize.history.len(),
            OPTIMIZE_HISTORY_LIMIT as usize
        );
        assert_eq!(model.optimize.history[0].id, "run-x-39");
        // Качество сохраняется, если новый замер без quality.
        assert_eq!(model.optimize.quality.as_ref().map(|q| q.total), Some(7.8));
    }

    #[test]
    fn optimize_run_progress_and_error_flow() {
        let mut model = UiModel::new();
        model
            .optimize
            .mark_run_sent(MetricsSuite::Quick, None, None);
        assert!(model.optimize.run_active());
        model.apply_metrics_run_accepted("metrics-1".to_owned(), MetricsSuite::Quick);
        assert!(model.optimize.run_active());
        assert_eq!(
            model.optimize.metrics_job.as_ref().map(|j| j.state),
            Some(MetricsJobState::Running)
        );
        model.apply_metrics_progress(MetricsProgressEvent {
            job_id: "metrics-1".to_owned(),
            stage: "ping".to_owned(),
            percent: 35,
        });
        assert_eq!(
            model.optimize.progress.as_ref().map(|p| p.percent),
            Some(35)
        );
        assert_eq!(
            model
                .optimize
                .metrics_job
                .as_ref()
                .and_then(|j| j.stage.as_deref()),
            Some("ping")
        );
        // Чужой прогресс не перетирает активную задачу.
        model.apply_metrics_progress(MetricsProgressEvent {
            job_id: "other".to_owned(),
            stage: "dns".to_owned(),
            percent: 90,
        });
        assert_eq!(
            model.optimize.progress.as_ref().map(|p| p.job_id.as_str()),
            Some("metrics-1")
        );

        let run = optimize_sample_run("run-1", "2026-12-31T10:00:00Z", true);
        model.apply_metrics_result(run.clone());
        assert!(!model.optimize.run_active());
        assert!(model.optimize.progress.is_none());
        assert_eq!(
            model.optimize.metrics_job.as_ref().map(|j| j.state),
            Some(MetricsJobState::Done)
        );
        assert!(model.optimize.run_error.is_none());
        assert!(model.optimize.last_request.is_none());

        // Ошибка события metrics.error.
        model.optimize.mark_run_sent(
            MetricsSuite::Ping,
            Some(vec!["example.com".to_owned()]),
            None,
        );
        model.apply_metrics_run_accepted("metrics-2".to_owned(), MetricsSuite::Ping);
        model.apply_metrics_error(&MetricsErrorEvent {
            job_id: "metrics-2".to_owned(),
            message: "сеть недоступна".to_owned(),
        });
        assert_eq!(model.optimize.run_error.as_deref(), Some("сеть недоступна"));
        assert!(!model.optimize.run_active());
        let retry = model.optimize.retry_request().expect("запрос для повтора");
        assert_eq!(retry.suite, MetricsSuite::Ping);
        assert_eq!(retry.targets, Some(vec!["example.com".to_owned()]));

        // Ошибка IPC (Conflict): последний запрос сохраняется для «Повторить».
        model
            .optimize
            .mark_run_sent(MetricsSuite::Speed, None, None);
        model.apply_metrics_run_failure("уже идёт измерение");
        assert_eq!(
            model.optimize.run_error.as_deref(),
            Some("уже идёт измерение")
        );
        assert_eq!(
            model.optimize.retry_request().map(|r| r.suite),
            Some(MetricsSuite::Speed)
        );
        assert!(!model.optimize.run_active());

        // Замещение старой задачи новой (get_state).
        model.optimize.sync_metrics_job(MetricsJobView {
            job_id: "metrics-3".to_owned(),
            state: MetricsJobState::Running,
            suite: MetricsSuite::Dns,
            stage: Some("dns".to_owned()),
            percent: 40,
            started_at: String::new(),
            finished_at: None,
            message: None,
        });
        assert!(model.optimize.run_active());
        assert_eq!(
            model.optimize.progress.as_ref().map(|p| p.stage.as_str()),
            Some("dns")
        );
        model
            .optimize
            .mark_run_sent(MetricsSuite::Route, None, None);
        assert!(model.optimize.trace_open);
    }

    #[test]
    fn optimize_get_state_syncs_job_and_optimization() {
        let mut model = UiModel::new();
        let mut snapshot = sample_snapshot();
        snapshot.metrics_job = Some(MetricsJobView {
            job_id: "metrics-9".to_owned(),
            state: MetricsJobState::Running,
            suite: MetricsSuite::Full,
            stage: Some("speed".to_owned()),
            percent: 55,
            started_at: String::new(),
            finished_at: None,
            message: None,
        });
        let record = optimize_sample_record(OptimizeState::PendingKeep);
        snapshot.optimization = Some(perehod_common::GetStateOptimization {
            active_record: Some(record.clone()),
            pending: Some(record.clone()),
            last_quality: Some(QualityScore {
                total: 6.5,
                components: Default::default(),
            }),
        });
        model.apply_state(snapshot);
        assert!(model.optimize.run_active());
        assert_eq!(
            model.optimize.progress.as_ref().map(|p| p.percent),
            Some(55)
        );
        assert_eq!(
            model.optimize.effective_quality().map(|q| q.total),
            Some(6.5)
        );
        assert_eq!(
            model.optimize.record.as_ref().map(|r| r.id.as_str()),
            Some("opt-1")
        );
        assert_eq!(
            model.optimize.pending.as_ref().map(|r| r.id.as_str()),
            Some("opt-1")
        );
        // Приоритет пилюли: идёт измерение → «Идёт измерение…».
        assert_eq!(model.optimize.header_pill().0, "Идёт измерение…");

        // Терминальная запись из get_state снимает pending.
        let mut terminal = record.clone();
        terminal.state = OptimizeState::Kept;
        terminal.outcome = Some(perehod_common::OptimizeOutcome::Kept);
        let mut snapshot = sample_snapshot();
        snapshot.optimization = Some(perehod_common::GetStateOptimization {
            active_record: Some(terminal),
            pending: None,
            last_quality: None,
        });
        model.optimize.metrics_job = None;
        model.apply_state(snapshot);
        assert!(model.optimize.pending.is_none());
        assert_eq!(
            model.optimize.record.as_ref().map(|r| r.state),
            Some(OptimizeState::Kept)
        );
    }

    #[test]
    fn optimize_state_machine_apply_keep_rollback() {
        let mut model = UiModel::new();
        let low = optimize_sample_proposal("prop-1", RiskLevel::Low);
        let medium = optimize_sample_proposal("prop-2", RiskLevel::Medium);
        model.apply_optimize_plan(OptimizePlanResult {
            proposals: vec![low.clone(), medium.clone()],
        });
        assert!(model.optimize.plan_loaded);
        assert_eq!(model.optimize.visible_proposal_count(), 2);
        // Локальное отклонение скрывает предложение, но не удаляет из плана.
        model.optimize.dismiss_proposal("prop-2");
        assert_eq!(model.optimize.visible_proposal_count(), 1);
        assert!(model.optimize.proposal_by_id("prop-2").is_some());

        // Применение Low: ответ PendingKeep.
        model.optimize.mark_apply_sent("prop-1");
        assert_eq!(model.optimize.apply_pending.as_deref(), Some("prop-1"));
        let mut pending = optimize_sample_record(OptimizeState::PendingKeep);
        pending.rollback_at = Some("2026-12-31T10:01:00Z".to_owned());
        model.apply_optimize_apply(OptimizeApplyResult {
            record: pending.clone(),
            rollback_at: pending.rollback_at.clone(),
        });
        assert!(model.optimize.apply_pending.is_none());
        assert_eq!(
            model.optimize.pending.as_ref().map(|r| r.id.as_str()),
            Some("opt-1")
        );
        // Применённое предложение скрыто из списка.
        assert_eq!(model.optimize.visible_proposal_count(), 0);
        assert!(model.optimize.dismissed.iter().any(|id| id == "prop-1"));

        // Событие optimize.state: эффект подтверждён.
        let mut confirmed = pending.clone();
        confirmed.state = OptimizeState::PendingKeep;
        confirmed.effect_confirmed = Some(true);
        confirmed.effect_summary = Some("YouTube p50 650 → 300 мс".to_owned());
        model.apply_optimize_state_event(confirmed.clone());
        assert_eq!(
            model
                .optimize
                .pending
                .as_ref()
                .and_then(|r| r.effect_confirmed),
            Some(true)
        );

        // Keep.
        model.optimize.mark_keep_sent();
        let mut kept = confirmed.clone();
        kept.state = OptimizeState::Kept;
        kept.outcome = Some(perehod_common::OptimizeOutcome::Kept);
        model.apply_optimize_record(kept.clone());
        assert!(model.optimize.pending.is_none());
        assert_eq!(
            model.optimize.record.as_ref().map(|r| r.state),
            Some(OptimizeState::Kept)
        );
        assert!(!model.optimize.keep_pending);

        // Rollback вручную.
        model.optimize.mark_rollback_sent();
        let mut rolled = kept.clone();
        rolled.state = OptimizeState::RolledBack;
        rolled.outcome = Some(perehod_common::OptimizeOutcome::RolledBackByUser);
        model.apply_optimize_record(rolled);
        assert_eq!(
            model.optimize.record.as_ref().and_then(|r| r.outcome),
            Some(perehod_common::OptimizeOutcome::RolledBackByUser)
        );
        assert!(!model.optimize.rollback_pending);

        // RollbackFailed.
        let mut failed = kept;
        failed.state = OptimizeState::RollbackFailed;
        failed.outcome = Some(perehod_common::OptimizeOutcome::RollbackFailed);
        failed.error = Some("netsh: отказ".to_owned());
        model.apply_optimize_state_event(failed);
        assert_eq!(
            model.optimize.record.as_ref().map(|r| r.state),
            Some(OptimizeState::RollbackFailed)
        );
        assert_eq!(model.optimize.header_pill().0, "Есть замечания");
        assert_eq!(
            model.optimize.header_pill().1,
            crate::view_model::StatusColor::Red
        );
    }

    #[test]
    fn optimize_auto_optimize_flow() {
        let mut model = UiModel::new();
        // Нет замеров → сначала быстрая проверка.
        assert_eq!(
            model.optimize.auto_optimize_request(),
            AutoOptimizeRequest::StartQuick
        );
        assert!(model.optimize.auto_plan_after_run);
        model
            .optimize
            .mark_run_sent(MetricsSuite::Quick, None, None);
        model.apply_metrics_run_accepted("metrics-1".to_owned(), MetricsSuite::Quick);
        // Пока идёт замер — занято.
        assert_eq!(
            model.optimize.auto_optimize_request(),
            AutoOptimizeRequest::Busy
        );
        model.apply_metrics_result(optimize_sample_run("run-1", "2026-12-31T10:00:00Z", true));
        assert!(!model.optimize.auto_plan_after_run);
        assert!(model.optimize.auto_plan);
        assert!(model.optimize.plan_request_pending);
        assert_eq!(
            model.optimize.take_plan_request(),
            Some(Some("run-1".to_owned()))
        );
        model.optimize.mark_plan_sent();
        assert!(model.optimize.plan_loading);
        // План: только Medium → авто-предложений нет.
        model.apply_optimize_plan(OptimizePlanResult {
            proposals: vec![optimize_sample_proposal("prop-m", RiskLevel::Medium)],
        });
        assert!(model.optimize.auto_modal.is_none());
        assert!(model
            .optimize
            .auto_note
            .as_deref()
            .is_some_and(|note| note.contains("Всё в порядке")));

        // Повторно с Low + Medium → модалка с Low.
        assert_eq!(
            model.optimize.auto_optimize_request(),
            AutoOptimizeRequest::PlanQueued
        );
        model.optimize.take_plan_request();
        model.apply_optimize_plan(OptimizePlanResult {
            proposals: vec![
                optimize_sample_proposal("prop-l", RiskLevel::Low),
                optimize_sample_proposal("prop-m", RiskLevel::Medium),
            ],
        });
        let choice = model.optimize.auto_modal.clone().expect("модалка авто");
        assert_eq!(choice.proposal_ids, vec!["prop-l".to_owned()]);
        assert_eq!(choice.selected.as_deref(), Some("prop-l"));
        model.optimize.auto_modal_select("prop-m"); // не входит в Low — игнорируется
        assert_eq!(
            model
                .optimize
                .auto_modal
                .as_ref()
                .and_then(|c| c.selected.as_deref()),
            Some("prop-l")
        );
        assert_eq!(
            model.optimize.take_auto_modal_selection().as_deref(),
            Some("prop-l")
        );
        assert!(model.optimize.auto_modal.is_none());

        // Отмена модалки.
        model.optimize.auto_plan = true;
        model.optimize.auto_modal = Some(AutoOptimizeChoice {
            proposal_ids: vec!["prop-l".to_owned()],
            selected: Some("prop-l".to_owned()),
        });
        model.optimize.cancel_auto_modal();
        assert!(model.optimize.auto_modal.is_none());
        assert!(!model.optimize.auto_plan);
    }

    #[test]
    fn optimize_confirm_modals_and_dismissals() {
        let mut model = UiModel::new();
        model.apply_optimize_plan(OptimizePlanResult {
            proposals: vec![
                optimize_sample_proposal("prop-l", RiskLevel::Low),
                optimize_sample_proposal("prop-m", RiskLevel::Medium),
            ],
        });
        model.optimize.open_risk_confirm("prop-m");
        assert_eq!(model.optimize.confirm_apply.as_deref(), Some("prop-m"));
        assert!(!model.optimize.confirm_risk_ack);
        model.optimize.open_risk_confirm("missing");
        assert_eq!(model.optimize.confirm_apply.as_deref(), Some("prop-m"));
        model.optimize.set_risk_ack(true);
        assert!(model.optimize.confirm_risk_ack);
        model.optimize.set_speed_confirm(true);
        assert!(model.optimize.speed_confirm);
        assert!(model.optimize.confirm_apply.is_none());
        model.optimize.set_speed_confirm(false);
        assert!(!model.optimize.speed_confirm);
        model.optimize.open_risk_confirm("prop-m");
        model.optimize.cancel_risk_confirm();
        assert!(model.optimize.confirm_apply.is_none());
        assert!(!model.optimize.confirm_risk_ack);

        // Ошибка optimize и её закрытие.
        model.optimize.optimize_error = Some("уже идёт оптимизация".to_owned());
        assert_eq!(model.optimize.header_pill().0, "Есть замечания");
        model.optimize.dismiss_record();
        assert!(model.optimize.optimize_error.is_none());
        // Скрытие терминальной записи.
        let kept = OptimizeRecord {
            state: OptimizeState::Kept,
            outcome: Some(perehod_common::OptimizeOutcome::Kept),
            ..optimize_sample_record(OptimizeState::Kept)
        };
        model.optimize.apply_optimize_state_event(kept);
        assert!(model.optimize.display_record().is_some());
        model.optimize.dismiss_record();
        assert!(model.optimize.display_record().is_none());
        // Новая запись снова показывается.
        model
            .optimize
            .apply_optimize_state_event(optimize_sample_record(OptimizeState::Applying));
        assert!(model.optimize.display_record().is_some());
    }

    #[test]
    fn optimize_custom_targets_validation_and_limit() {
        let mut model = UiModel::new();
        model.optimize.add_custom_target("  ").unwrap_err();
        assert!(model.optimize.target_error.is_some());
        model.optimize.add_custom_target("example.com:443").unwrap();
        assert!(model.optimize.target_error.is_none());
        let dup = model
            .optimize
            .add_custom_target("EXAMPLE.com:443")
            .unwrap_err();
        assert!(dup.contains("уже добавлена"));
        assert_eq!(model.optimize.custom_targets.len(), 1);
        for index in 0..9 {
            model
                .optimize
                .add_custom_target(&format!("host{index}.example"))
                .unwrap();
        }
        assert_eq!(model.optimize.custom_targets.len(), 10);
        let over = model
            .optimize
            .add_custom_target("eleventh.example")
            .unwrap_err();
        assert!(over.contains("10"));
        assert_eq!(model.optimize.custom_targets.len(), 10);
        model.optimize.remove_custom_target(0);
        assert_eq!(model.optimize.custom_targets.len(), 9);
        assert_eq!(model.optimize.custom_targets[0], "host0.example");
        model.optimize.remove_custom_target(999);
        assert_eq!(model.optimize.custom_targets.len(), 9);
    }

    #[test]
    fn optimize_compare_selection_and_history_refresh() {
        let mut model = UiModel::new();
        let old = optimize_sample_run("run-old", "2026-12-31T09:00:00Z", true);
        let new = optimize_sample_run("run-new", "2026-12-31T10:00:00Z", true);
        model.apply_metrics_history(MetricsHistoryResult {
            runs: vec![new.clone(), old.clone()],
        });
        // «Сравнить с прошлым» выбирает A=старый, B=новый.
        assert!(model.optimize.compare_with_past());
        assert!(model.optimize.compare_open);
        assert_eq!(model.optimize.compare_a.as_deref(), Some("run-old"));
        assert_eq!(model.optimize.compare_b.as_deref(), Some("run-new"));

        // Клик по A снимает выбор; выбор того же id в другой слот переносит его.
        model.optimize.select_compare(CompareSlot::A, "run-old");
        assert!(model.optimize.compare_a.is_none());
        model.optimize.select_compare(CompareSlot::A, "run-new");
        assert_eq!(model.optimize.compare_a.as_deref(), Some("run-new"));
        assert!(model.optimize.compare_b.is_none());
        model.optimize.select_compare(CompareSlot::B, "run-old");
        assert_eq!(model.optimize.compare_b.as_deref(), Some("run-old"));

        model.optimize.mark_metrics_compare_sent();
        assert!(model.optimize.compare_loading);
        let result = perehod_common::CompareResult {
            delta: perehod_common::CompareDelta {
                ping_p50_ms: Some(-5.0),
                ..Default::default()
            },
            verdict: perehod_common::CompareVerdict::Better,
            summary: "Стало лучше: пинг p50 -5.0 мс".to_owned(),
        };
        model.apply_metrics_compare(result.clone(), ("run-old".to_owned(), "run-new".to_owned()));
        assert!(model.optimize.compare.is_some());
        assert_eq!(
            model.optimize.compare_pair,
            Some(("run-old".to_owned(), "run-new".to_owned()))
        );
        assert!(!model.optimize.compare_loading);

        // Обновление истории без выбранного id очищает ссылку только на исчезнувший замер.
        model.apply_metrics_history(MetricsHistoryResult { runs: vec![new] });
        assert_eq!(model.optimize.compare_a.as_deref(), Some("run-new"));
        assert!(model.optimize.compare_b.is_none());
        model.optimize.close_compare();
        assert!(model.optimize.compare.is_none());
        assert!(!model.optimize.compare_open);

        // Меньше двух замеров — сравнение недоступно.
        let mut empty = OptimizeUi::default();
        assert!(!empty.compare_with_past());
        assert!(empty.compare_open);
    }

    #[test]
    fn optimize_monitor_ticks_points_stop_and_cap() {
        use perehod_common::PingSeries;
        let mut model = UiModel::new();
        let t0 = Instant::now();
        assert!(model
            .optimize
            .start_monitor("www.youtube.com:443", "YouTube", t0));
        assert!(!model.optimize.start_monitor("x", "x", t0));
        assert_eq!(model.optimize.monitor.remaining_secs(t0), 60);
        assert_eq!(
            model.optimize.monitor_tick(t0),
            MonitorTick::Send("www.youtube.com:443".to_owned())
        );
        // Повторный тик до ответа — Idle.
        assert_eq!(
            model.optimize.monitor_tick(t0 + Duration::from_millis(200)),
            MonitorTick::Idle
        );

        // Прогресс тика монитора не занимает hero-прогресс.
        model.apply_metrics_progress(MetricsProgressEvent {
            job_id: "mon-1".to_owned(),
            stage: "ping".to_owned(),
            percent: 50,
        });
        assert!(model.optimize.progress.is_none());
        assert!(!model.optimize.run_active());

        // Ответ metrics.run на тик монитора запоминает job_id и не занимает hero-прогресс.
        model.apply_metrics_run_accepted("mon-job-1".to_owned(), MetricsSuite::Ping);
        assert_eq!(model.optimize.monitor.job_id.as_deref(), Some("mon-job-1"));
        assert!(model.optimize.progress.is_none());
        assert!(!model.optimize.run_pending);
        // Синхронизация get_state с Running-задачей монитора не включает «Идёт измерение».
        model.optimize.sync_metrics_job(MetricsJobView {
            job_id: "mon-job-1".to_owned(),
            state: MetricsJobState::Running,
            suite: MetricsSuite::Ping,
            stage: Some("ping".to_owned()),
            percent: 20,
            started_at: String::new(),
            finished_at: None,
            message: None,
        });
        assert!(!model.optimize.run_active());
        // После остановки монитора задача монитора всё ещё не считается ручным замером.
        model.optimize.monitor.active = false;
        assert!(!model.optimize.run_active());
        model.optimize.monitor.active = true;
        model.optimize.metrics_job = None;
        model.optimize.progress = None;

        // Результат тика: серия custom-1 → точка.
        let mut run = optimize_sample_run("run-mon-1", "2026-12-31T10:00:01Z", true);
        run.ping = vec![PingSeries {
            target: "custom-1".to_owned(),
            sent: 1,
            recv: 1,
            rtt_ms: perehod_common::PingRtt {
                p50: 41.5,
                ..Default::default()
            },
            ..PingSeries::default()
        }];
        model.apply_metrics_result(run);
        assert_eq!(model.optimize.monitor.points.len(), 1);
        assert_eq!(model.optimize.monitor.last_rtt_ms, Some(41.5));
        assert!(!model.optimize.monitor.tick_in_flight);
        // Раньше интервала — Idle, через 1.3 с — новый тик.
        assert_eq!(
            model.optimize.monitor_tick(t0 + Duration::from_millis(600)),
            MonitorTick::Idle
        );
        assert_eq!(
            model
                .optimize
                .monitor_tick(t0 + Duration::from_millis(MONITOR_TICK_INTERVAL_MS)),
            MonitorTick::Send("www.youtube.com:443".to_owned())
        );

        // Мягкий пропуск при ошибке тика.
        model.apply_metrics_error(&MetricsErrorEvent {
            job_id: "mon-2".to_owned(),
            message: "занято".to_owned(),
        });
        assert!(!model.optimize.monitor.tick_in_flight);
        assert!(model
            .optimize
            .monitor
            .note
            .as_deref()
            .is_some_and(|note| note.contains("Пропуск")));
        assert!(model.optimize.run_error.is_none());

        // Тик без ответа > 6 с пропускается.
        let t_next = t0 + Duration::from_millis(MONITOR_TICK_INTERVAL_MS * 2);
        assert_eq!(
            model.optimize.monitor_tick(t_next),
            MonitorTick::Send("www.youtube.com:443".to_owned())
        );
        assert_eq!(
            model
                .optimize
                .monitor_tick(t_next + Duration::from_millis(MONITOR_TICK_STALE_MS)),
            MonitorTick::Send("www.youtube.com:443".to_owned())
        );

        // Точки ограничены 40.
        for index in 0..50 {
            model.optimize.monitor.tick_in_flight = true;
            let mut tick_run =
                optimize_sample_run(&format!("run-mon-{index}"), "2026-12-31T10:00:02Z", true);
            tick_run.ping = vec![PingSeries {
                target: "custom-1".to_owned(),
                sent: 1,
                recv: 1,
                rtt_ms: perehod_common::PingRtt {
                    p50: 30.0 + index as f64,
                    ..Default::default()
                },
                ..PingSeries::default()
            }];
            model.apply_metrics_result(tick_run);
        }
        assert_eq!(model.optimize.monitor.points.len(), MONITOR_MAX_POINTS);
        assert_eq!(model.optimize.monitor.last_rtt_ms, Some(79.0));

        // Таймер 60 с завершает монитор.
        assert_eq!(
            model
                .optimize
                .monitor_tick(t0 + Duration::from_secs(MONITOR_DURATION_SECS)),
            MonitorTick::Finished
        );
        assert!(!model.optimize.monitor.active);
        assert!(model
            .optimize
            .monitor
            .stop_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("60 секунд")));

        // Ручной стоп.
        assert!(model
            .optimize
            .start_monitor("discord.com:443", "Discord", t0));
        model.optimize.stop_monitor("остановлено пользователем");
        assert!(!model.optimize.monitor.active);
        assert_eq!(
            model.optimize.monitor.stop_reason.as_deref(),
            Some("остановлено пользователем")
        );

        // Нельзя запустить при активном замере.
        model.optimize.mark_run_sent(MetricsSuite::Full, None, None);
        assert!(!model.optimize.start_monitor("youtube", "YouTube", t0));
    }

    #[test]
    fn optimize_disconnect_resets_transient_and_monitor() {
        let mut model = UiModel::new();
        model.optimize.metrics_loaded = true;
        model.optimize.plan_loaded = true;
        let t0 = Instant::now();
        assert!(model
            .optimize
            .start_monitor("discord.com:443", "Discord", t0));
        model.optimize.monitor_tick(t0);
        model.optimize.mark_run_sent(MetricsSuite::Ping, None, None);
        model.optimize.mark_apply_sent("prop-1");
        model.set_connection(ConnectionState::Disconnected {
            reason: "служба остановлена".to_owned(),
        });
        assert!(!model.optimize.metrics_loaded);
        assert!(!model.optimize.plan_loaded);
        assert!(!model.optimize.run_pending);
        assert!(model.optimize.apply_pending.is_none());
        assert!(!model.optimize.monitor.active);
        assert_eq!(
            model.optimize.monitor.stop_reason.as_deref(),
            Some("Связь со службой потеряна")
        );
    }

    #[test]
    fn optimize_header_pill_reflects_state() {
        let mut optimize = OptimizeUi::default();
        assert_eq!(optimize.header_pill().0, "Всё в порядке");
        optimize.proposals = vec![
            optimize_sample_proposal("prop-1", RiskLevel::Low),
            optimize_sample_proposal("prop-2", RiskLevel::Medium),
        ];
        assert_eq!(optimize.header_pill().0, "Есть рекомендации 2");
        optimize.dismissed.push("prop-2".to_owned());
        assert_eq!(optimize.header_pill().0, "Есть рекомендации 1");
        optimize.mark_run_sent(MetricsSuite::Quick, None, None);
        assert_eq!(optimize.header_pill().0, "Идёт измерение…");
        optimize.run_pending = false;
        optimize.pending = Some(optimize_sample_record(OptimizeState::PendingKeep));
        assert_eq!(optimize.header_pill().0, "Есть замечания");
    }
}

#[cfg(test)]
mod home_integration_tests {
    use super::*;
    use perehod_common::{
        DiagnosisReport, MeasurementKind, PickProgress, ScenarioView, ServiceRoute, ServiceRuntime,
        StepStatus, SubscriptionStatusView, TelegramBridgeState, TelegramStatusView,
        DEFAULT_TELEGRAM_PORT,
    };
    use std::time::{Duration, Instant};

    fn state_with(core: CoreState, mode: Mode) -> GetStateResult {
        GetStateResult {
            core_state: core,
            mode,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "general".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "github".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Direct,
                    runtime: ServiceRuntime::Direct,
                },
            ],
            health: HealthSummary {
                healthy: true,
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: DEFAULT_TELEGRAM_PORT,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: SubscriptionStatusView::default(),
            quic_policy: QuicPolicy::Fake,
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
        }
    }

    fn scenario(
        id: &str,
        name: &str,
        enabled: &[&str],
        telegram: bool,
        direct: bool,
    ) -> ScenarioView {
        ScenarioView {
            id: id.to_owned(),
            name: name.to_owned(),
            description: "Описание".to_owned(),
            mode: if direct { Mode::Off } else { Mode::Auto },
            enabled_services: enabled.iter().map(|id| (*id).to_owned()).collect(),
            telegram_enabled: telegram,
            quic_policy: QuicPolicy::Fake,
            is_direct: direct,
            notes: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    fn scenarios_list() -> ScenariosListResult {
        ScenariosListResult {
            scenarios: vec![
                scenario("auto", "Авто", &["youtube", "discord"], true, false),
                scenario(
                    "streaming",
                    "Стриминг",
                    &["youtube", "twitch"],
                    false,
                    false,
                ),
                scenario("telegram", "Telegram", &["telegram"], true, false),
                scenario("direct", "Напрямую", &[], false, true),
            ],
            current: "auto".to_owned(),
            previous: None,
        }
    }

    fn report(verdict: BlockerClass) -> DiagnosisReport {
        DiagnosisReport {
            id: "diag-test".to_owned(),
            target: "service:youtube".to_owned(),
            target_kind: "service".to_owned(),
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            started_at: None,
            route: Default::default(),
            steps: vec![perehod_common::DiagnosisStep {
                id: "l7_ipv6".to_owned(),
                title: "IPv6".to_owned(),
                status: StepStatus::Skip,
                class: None,
                detail: "AAAA-записи нет".to_owned(),
                latency_ms: None,
            }],
            verdict,
            verdict_text_ru: "Текст вердикта".to_owned(),
            actions: Vec::new(),
            evidence: Vec::new(),
            timings: None,
        }
    }

    fn connected() -> UiModel {
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_state(state_with(CoreState::Off, Mode::Auto));
        model
    }

    fn pick(state: PickProgressState, job_id: &str) -> PickProgress {
        PickProgress {
            job_id: job_id.to_owned(),
            state,
            candidate_id: Some("general".to_owned()),
            candidate_index: 1,
            candidate_total: 2,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".to_owned()),
            probe_name: Some("web".to_owned()),
            started_at: "2026-12-31T10:00:00Z".to_owned(),
            finished_at: None,
            message: Some("general: ok".to_owned()),
            score: None,
            score_v2: None,
        }
    }

    #[test]
    fn onboarding_full_flow_checks_scenario_mode_and_probes() {
        let mut model = connected();
        model.apply_scenarios_list(scenarios_list());
        model.onboarding.open = true;
        model.onboarding.reopen();
        model.onboarding_begin();
        assert_eq!(model.onboarding.step, OnboardingStep::Checking);
        let now = Instant::now();
        let mut order = Vec::new();
        while let Some(OnboardingCommand::SendDiagnose(service)) = model.onboarding_poll(now) {
            order.push(service.clone());
            if service == "instagram" {
                model.onboarding.fail_check(&service, "timeout");
            } else {
                model
                    .onboarding
                    .apply_check_report(&service, report(BlockerClass::OkDirect));
            }
        }
        assert_eq!(order, vec!["youtube", "discord", "telegram", "instagram"]);
        assert!(model.onboarding.checks_finished());
        model.onboarding_checks_next();
        assert_eq!(model.onboarding.step, OnboardingStep::Recommendation);
        model.onboarding.select_scenario("streaming");
        model.onboarding_confirm_scenario();
        assert_eq!(model.onboarding.step, OnboardingStep::Summary);
        // streaming: youtube, twitch (без Telegram).
        assert_eq!(
            model.onboarding_probe_services(),
            vec!["youtube".to_owned(), "twitch".to_owned()]
        );
        assert!(!model.onboarding_scenario_telegram_enabled());
        model.onboarding_start_first_run();
        assert_eq!(model.onboarding.step, OnboardingStep::FirstRun);
        assert_eq!(
            model.onboarding.run_stage,
            OnboardingRunStage::ApplyingScenario
        );
        // 1) scenarios.apply
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendApplyScenario("streaming".to_owned()))
        );
        // Пока ответа нет — повторно не шлём.
        assert_eq!(model.onboarding_poll(now), None);
        model.apply_scenario_apply(ScenarioApplyResult {
            current: "streaming".to_owned(),
            previous: None,
            changed: true,
            preview: ScenarioPreview {
                scenario: scenario(
                    "streaming",
                    "Стриминг",
                    &["youtube", "twitch"],
                    false,
                    false,
                ),
                mode_change: None,
                services_enable: vec!["twitch".to_owned()],
                services_disable: vec!["discord".to_owned()],
                telegram_enabled_change: Some(false),
                quic_policy_change: None,
                scenario_change: None,
                app_filter_change: None,
                preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
                notes: Vec::new(),
                recommendations: Vec::new(),
            },
        });
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::EnablingMode);
        assert_eq!(model.home.current_scenario.as_deref(), Some("streaming"));
        assert_eq!(model.snapshot.as_ref().unwrap().scenario, "streaming");
        // 2) set_mode auto
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendSetModeAuto)
        );
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::WaitingPick);
        // Ядро ещё Off, грейс не истёк — ждём, ничего не шлём.
        assert_eq!(
            model.onboarding_poll(now + Duration::from_millis(500)),
            None
        );
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::WaitingPick);
        // Ядро стало активным после грейса → переходим к пробам.
        model.apply_state_event(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Auto,
        });
        assert_eq!(
            model.onboarding_poll(now + Duration::from_millis(1_600)),
            None
        );
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Probing);
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendProbe("youtube".to_owned()))
        );
        model.apply_service_probe_result(
            "youtube",
            ProbeResult::Ok {
                latency_ms: 40,
                mbps: None,
                timings: None,
            },
        );
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendProbe("twitch".to_owned()))
        );
        model.apply_service_probe_result(
            "twitch",
            ProbeResult::Ok {
                latency_ms: 55,
                mbps: None,
                timings: None,
            },
        );
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Done);
        assert!(model.onboarding.probe_succeeded());
        assert_eq!(model.onboarding.working_services().len(), 2);
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text.contains("Мастер настройки: защита включена")));
        // Завершение закрывает мастер; признаки сохраняет app.
        model.onboarding_finish();
        assert!(!model.onboarding.open);
    }

    #[test]
    fn onboarding_pick_failure_and_retry_and_scenario_error_soft() {
        let mut model = connected();
        let now = Instant::now();
        model.onboarding.open = true;
        model.onboarding.reopen();
        model.onboarding.select_scenario("auto");
        // Текущий сценарий auto совпадает → применение сценария не нужно.
        model.onboarding_start_first_run();
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::EnablingMode);
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendSetModeAuto)
        );
        // Новый подбор завершился провалом (job id отличается от baseline).
        let mut failed = pick(PickProgressState::Failed, "job-new");
        failed.message = Some("нет доступных кандидатов".to_owned());
        let mut state = state_with(CoreState::Off, Mode::Auto);
        state.pick = Some(failed);
        model.apply_state(state);
        assert_eq!(model.onboarding_poll(now), None);
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Failed);
        assert!(model
            .onboarding
            .run_error
            .as_deref()
            .unwrap()
            .contains("нет доступных кандидатов"));
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text.contains("Не удалось подобрать правило")));
        // Повтор возвращает этап включения режима.
        model.onboarding_retry_first_run();
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::EnablingMode);
        // Ошибка set_mode мягко переводит в Failed.
        model.onboarding_on_mode_error("служба занята");
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Failed);
        assert!(model
            .onboarding
            .run_error
            .as_deref()
            .unwrap()
            .contains("служба занята"));

        // Сценарий не применился — мягко продолжаем включать защиту.
        let mut model = connected();
        model.onboarding.open = true;
        model.onboarding.reopen();
        model.onboarding.select_scenario("streaming");
        model.onboarding_start_first_run();
        model.onboarding_poll(now);
        model.apply_scenario_apply_error("сценарий не найден");
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::EnablingMode);
        assert!(model
            .onboarding
            .run_error
            .as_deref()
            .unwrap()
            .contains("сценарий не найден"));
        assert!(model.home.apply_error.is_some());
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось применить сценарий")));
    }

    #[test]
    fn onboarding_disconnect_and_probe_error_are_honest() {
        let mut model = connected();
        let now = Instant::now();
        model.onboarding.open = true;
        model.onboarding.reopen();
        model.onboarding.select_scenario("auto");
        model.onboarding_start_first_run();
        model.onboarding_poll(now);
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Failed);
        assert!(model
            .onboarding
            .run_error
            .as_deref()
            .unwrap()
            .contains("Связь со службой потеряна"));
        // Восстановление и повтор: проба с ошибкой даёт честный итог.
        model.set_connection(ConnectionState::Connected);
        model.apply_state(state_with(CoreState::Active, Mode::Auto));
        model.onboarding_retry_first_run();
        model.onboarding_poll(now);
        model.onboarding_poll(now + Duration::from_millis(1_600));
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Probing);
        // auto: youtube, discord + telegram (мост).
        let services = model.onboarding_probe_services();
        assert_eq!(services, vec!["youtube", "discord", "telegram"]);
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendProbe("youtube".to_owned()))
        );
        model.apply_service_probe_result(
            "youtube",
            ProbeResult::Fail {
                class: perehod_common::ProbeClass::Timeout,
                latency_ms: 3000,
            },
        );
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendProbe("discord".to_owned()))
        );
        model.apply_service_probe_error("discord", "служба не ответила");
        assert_eq!(
            model.onboarding_poll(now),
            Some(OnboardingCommand::SendProbe("telegram".to_owned()))
        );
        model.apply_service_probe_result(
            "telegram",
            ProbeResult::Ok {
                latency_ms: 70,
                mbps: None,
                timings: None,
            },
        );
        assert_eq!(model.onboarding.run_stage, OnboardingRunStage::Done);
        assert!(!model.onboarding.probe_succeeded());
        assert_eq!(
            model.onboarding.working_services(),
            vec!["telegram".to_owned()]
        );
        assert_eq!(
            model.onboarding.failing_services(),
            vec!["youtube".to_owned(), "discord".to_owned()]
        );
        // Во время мастера пробы не тостятся как «Проверка …».
        assert!(!model
            .toasts
            .iter()
            .any(|toast| toast.text.starts_with("Проверка YouTube")));
    }

    #[test]
    fn home_events_record_state_mode_pick_and_scenario_changes() {
        let mut model = connected();
        // Смена состояния Active → событие.
        model.apply_state(state_with(CoreState::Active, Mode::Auto));
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text == "Защита включена"));
        let after_active = model.home.events.len();
        // Повторный тот же снимок не добавляет записей.
        model.apply_state(state_with(CoreState::Active, Mode::Auto));
        assert_eq!(model.home.events.len(), after_active);
        // Остановка → событие.
        model.apply_state(state_with(CoreState::Off, Mode::Off));
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text.contains("Обход остановлен")));
        // Событие state.
        model.apply_state_event(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Auto,
        });
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text == "Защита включена"));
        // Подбор: старт и завершение.
        let mut state = state_with(CoreState::Active, Mode::Auto);
        state.pick = Some(pick(PickProgressState::Running, "job-1"));
        model.apply_state(state);
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text == "Подбор правила запущен"));
        let mut state = state_with(CoreState::Active, Mode::Auto);
        state.pick = Some(pick(PickProgressState::Done, "job-1"));
        model.apply_state(state);
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text.starts_with("Подбор завершён")));
        // Применение сценария → событие + тост.
        model.apply_scenario_apply(ScenarioApplyResult {
            current: "direct".to_owned(),
            previous: Some("auto".to_owned()),
            changed: true,
            preview: ScenarioPreview {
                scenario: scenario("direct", "Напрямую", &[], false, true),
                mode_change: Some(perehod_common::ModeChange {
                    from: Mode::Auto,
                    to: Mode::Off,
                }),
                services_enable: Vec::new(),
                services_disable: Vec::new(),
                telegram_enabled_change: None,
                quic_policy_change: None,
                scenario_change: None,
                app_filter_change: None,
                preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
                notes: Vec::new(),
                recommendations: Vec::new(),
            },
        });
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text == "Сценарий „Напрямую“ применён"));
        assert_eq!(model.home.previous_scenario.as_deref(), Some("auto"));
        assert!(!model.home.events.is_empty());
    }

    #[test]
    fn home_requests_state_soft_errors_and_service_diagnose() {
        let mut model = connected();
        model.apply_scenarios_error("таймаут".to_owned());
        assert!(model.home.scenarios_loaded);
        assert!(model.home.scenarios_error.is_some());
        assert!(model.toasts.is_empty());
        model.home.scenarios_error = None;
        model.apply_scenarios_list(scenarios_list());
        assert!(model.home.scenarios_error.is_none());

        model.apply_network_profiles(NetworkProfilesResult {
            profiles: Vec::new(),
            current_id: Some("np-1".to_owned()),
            current_label: Some("Домашний Wi-Fi".to_owned()),
        });
        assert_eq!(model.home.network_label.as_deref(), Some("Домашний Wi-Fi"));
        model.apply_network_profiles_error();
        assert!(model.home.network_profiles_loaded);

        // Диагностика сервиса из карточки чипа.
        model.home.service_diagnose_pending = Some("youtube".to_owned());
        model.apply_service_diagnose("youtube", report(BlockerClass::IpBlocked));
        assert!(model.home.service_diagnose_pending.is_none());
        assert_eq!(
            model.home.service_diagnoses.get("youtube").unwrap().verdict,
            BlockerClass::IpBlocked
        );
        // Ошибка диагностики сервиса — тост, если это не мастер.
        model.apply_service_diagnose_error("youtube", false, "нет связи");
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось выполнить диагностику")));
        // Ошибка в мастере — без тоста, статус «не удалось проверить».
        model.onboarding.open = true;
        model.onboarding.start_checks();
        let service = model.onboarding.take_next_check().unwrap();
        let toasts_before = model.toasts.len();
        model.apply_service_diagnose_error(&service, true, "таймаут");
        assert_eq!(model.toasts.len(), toasts_before);
        assert!(matches!(
            model.onboarding.checks[0].1,
            CheckStatus::Failed(_)
        ));
    }

    #[test]
    fn service_probe_hooks_site_check_and_toast() {
        let mut model = connected();
        model.custom_sites.push(CustomSiteView {
            id: "custom-1".to_owned(),
            name: "Свой сайт".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec!["example.com".to_owned()],
            enabled: true,
        });
        model.home.site_check.start(vec![
            SiteCheckTarget::Service("youtube".to_owned()),
            SiteCheckTarget::CustomSite("custom-1".to_owned()),
        ]);
        assert_eq!(
            model.home.site_check.take_next(),
            Some(SiteCheckTarget::Service("youtube".to_owned()))
        );
        model.apply_service_probe_result(
            "youtube",
            ProbeResult::Ok {
                latency_ms: 80,
                mbps: Some(15.0),
                timings: None,
            },
        );
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Проверка YouTube")));
        assert_eq!(
            model.home.site_check.entry("svc:youtube").unwrap().state,
            SiteCheckState::Ok {
                latency_ms: 80,
                mbps: Some(15.0)
            }
        );
        assert!(model.home.site_check.running);
        assert_eq!(
            model.home.site_check.take_next(),
            Some(SiteCheckTarget::CustomSite("custom-1".to_owned()))
        );
        model.apply_custom_site_probe(
            "custom-1".to_owned(),
            ProbeRecord {
                service_id: "custom-1".to_owned(),
                probe: MANUAL_PROBE_NAME.to_owned(),
                result: ProbeResult::Fail {
                    class: perehod_common::ProbeClass::Timeout,
                    latency_ms: 5000,
                },
                at: None,
            },
        );
        assert!(!model.home.site_check.running);
        assert!(model.home.site_check.take_just_finished());
        assert!(matches!(
            model.home.site_check.entry("site:custom-1").unwrap().state,
            SiteCheckState::Failed { .. }
        ));
        // Ошибка команды пробы для сервиса из очереди — цель не зависает.
        model
            .home
            .site_check
            .start(vec![SiteCheckTarget::Service("discord".to_owned())]);
        model.home.site_check.take_next();
        model.apply_service_probe_error("discord", "таймаут");
        assert!(!model.home.site_check.running);
        assert!(matches!(
            model.home.site_check.entry("svc:discord").unwrap().state,
            SiteCheckState::Error(_)
        ));
    }

    #[test]
    fn mobile_export_and_metrics_toasts_update_model_safely() {
        let mut model = connected();
        model.mobile_export.open_confirm();
        assert!(model.mobile_export.confirm_open);
        model.mobile_export.mark_sent();
        model.apply_mobile_export_success(MobileExportInfo {
            path: r"C:\Users\T\Documents\perehod-mobile.json".to_owned(),
            filename: "perehod-mobile.json".to_owned(),
            servers_count: 4,
            proxy_domains_count: 9,
        });
        assert!(model.mobile_export.result.is_some());
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Профиль для телефона сохранён")));
        model.apply_mobile_export_error("подписка не настроена");
        assert_eq!(
            model.mobile_export.error.as_deref(),
            Some("подписка не настроена")
        );
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось экспортировать профиль")));

        // Результат быстрого замера даёт тост и событие «Проверка связи завершена».
        let run = MeasurementRunSummary {
            id: "run-quick".to_owned(),
            kind: MeasurementKind::Quick,
            at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-1".to_owned(),
            route_snapshot: Default::default(),
            ping: Vec::new(),
            speed: None,
            dns: Vec::new(),
            mtu: None,
            trace: None,
            quality: Some(QualityScore {
                total: 7.2,
                components: Default::default(),
            }),
            notes: Vec::new(),
        };
        model.apply_metrics_result(run.clone());
        assert!(model.toasts.iter().any(|toast| toast
            .text
            .contains("Проверка связи завершена: оценка 7.2/10")));
        assert!(model
            .home
            .events
            .iter()
            .any(|event| event.text.contains("Проверка связи завершена")));
        // Тик монитора не порождает тост/событие.
        model.optimize.monitor.active = true;
        model.optimize.monitor.tick_in_flight = true;
        let toasts_before = model.toasts.len();
        let events_before = model.home.events.len();
        let mut tick = run;
        tick.id = "run-tick".to_owned();
        tick.kind = MeasurementKind::PingOnly;
        model.apply_metrics_result(tick);
        assert_eq!(model.toasts.len(), toasts_before);
        assert_eq!(model.home.events.len(), events_before);
    }

    fn strategy_fragment(
        id: &str,
        title: &str,
        priority: perehod_common::FragmentPriority,
    ) -> FragmentView {
        FragmentView {
            id: id.to_owned(),
            title: title.to_owned(),
            description: "Описание".to_owned(),
            priority,
            tags: vec!["youtube".to_owned()],
            for_services: vec!["youtube".to_owned()],
            provenance: "unit-test".to_owned(),
        }
    }

    fn strategy_preview() -> StrategyPreviewResult {
        let profile = perehod_common::StrategyProfile {
            id: "composed-12345678".to_owned(),
            engine: "winws2".to_owned(),
            title: "Композиция: youtube".to_owned(),
            for_services: vec!["youtube".to_owned()],
            isp_hints: Vec::new(),
            capture: perehod_common::CaptureSpec {
                tcp_out: vec![perehod_common::PortSpec::Port(443)],
                udp_out: Vec::new(),
            },
            filters: Vec::new(),
            raw_args: None,
            schema_version: 2,
            app_filter: None,
        };
        StrategyPreviewResult {
            profile_id: profile.id.clone(),
            profile,
            fragment_ids: vec!["youtube-frag".to_owned()],
            warnings: vec!["предупреждение".to_owned()],
            argv: vec!["winws2.exe".to_owned(), "--wf-tcp-out=443".to_owned()],
            best_score_v2: Some(0.87),
        }
    }

    #[test]
    fn strategy_builder_composition_preview_and_recompose_flow() {
        let mut model = connected();
        let mut snapshot = state_with(CoreState::Active, Mode::Auto);
        snapshot.strategy_composition = Some(perehod_common::StrategyCompositionView {
            strategy_id: Some("composed-12345678".to_owned()),
            fragments: vec!["youtube-frag".to_owned()],
            recipe_id: Some("composed-12345678".to_owned()),
            warnings: vec!["конфликт фильтров".to_owned()],
        });
        model.apply_state(snapshot);
        assert_eq!(
            model
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.strategy_composition.as_ref())
                .map(|composition| composition.fragments.clone()),
            Some(vec!["youtube-frag".to_owned()])
        );

        model.apply_strategy_fragments(StrategyFragmentsResult {
            fragments: vec![
                strategy_fragment(
                    "youtube-frag",
                    "YouTube правило",
                    perehod_common::FragmentPriority::High,
                ),
                strategy_fragment(
                    "general-frag",
                    "Общее правило",
                    perehod_common::FragmentPriority::Normal,
                ),
            ],
        });
        assert!(model.optimize.strategy_fragments_loaded);
        assert!(!model.optimize.strategy_fragments_loading);
        assert!(model.optimize.strategy_fragments_error.is_none());
        assert_eq!(
            model.optimize.strategy_fragment_title("youtube-frag"),
            "YouTube правило"
        );
        assert_eq!(model.optimize.strategy_fragment_title("unknown"), "unknown");

        // Пустой набор сервисов и сервис без фрагментов — понятные ошибки.
        model.optimize.open_strategy_builder(Vec::new());
        assert!(model.optimize.strategy_builder.open);
        let error = model.optimize.builder_recipe().unwrap_err();
        assert!(error.contains("Выберите хотя бы один сервис"), "{error}");
        model.optimize.toggle_builder_service("youtube");
        let error = model.optimize.builder_recipe().unwrap_err();
        assert!(
            error.contains("YouTube") && error.contains("не выбран ни один фрагмент"),
            "{error}"
        );

        // Выбор фрагмента → рецепт; повторный клик снимает выбор.
        model
            .optimize
            .toggle_builder_fragment("youtube", "youtube-frag");
        let recipe = model.optimize.builder_recipe().expect("рецепт");
        assert_eq!(recipe.per_service["youtube"][0].fragment_id, "youtube-frag");
        assert_eq!(recipe.ref_count(), 1);
        model
            .optimize
            .toggle_builder_fragment("youtube", "youtube-frag");
        assert!(model.optimize.builder_recipe().is_err());
        model
            .optimize
            .toggle_builder_fragment("youtube", "youtube-frag");

        // Предпросмотр: загрузка → результат → ошибка.
        model.optimize.mark_strategy_preview_sent();
        assert!(model.optimize.strategy_builder.preview_loading);
        model.apply_strategy_preview(strategy_preview());
        assert!(!model.optimize.strategy_builder.preview_loading);
        let preview = model
            .optimize
            .strategy_builder
            .preview
            .as_ref()
            .expect("предпросмотр");
        assert_eq!(preview.profile_id, "composed-12345678");
        assert_eq!(preview.fragment_ids, vec!["youtube-frag"]);
        assert_eq!(preview.best_score_v2, Some(0.87));
        model.apply_strategy_preview_error("рецепт композиции пуст");
        assert!(model.optimize.strategy_builder.preview.is_none());
        assert_eq!(
            model.optimize.strategy_builder.preview_error.as_deref(),
            Some("рецепт композиции пуст")
        );
        // Изменение выбора сбрасывает устаревший предпросмотр/ошибку.
        model
            .optimize
            .toggle_builder_fragment("youtube", "general-frag");
        assert!(model.optimize.strategy_builder.preview_error.is_none());

        // Пересборка: ответ {job_id} закрывает конструктор и запускает pick-прогресс.
        model.apply_strategy_recompose_accepted(StrategyRecomposeResult {
            job_id: "job-s".to_owned(),
        });
        assert!(model.pick_is_running());
        assert_eq!(model.job_id.as_deref(), Some("job-s"));
        assert!(!model.optimize.strategy_builder.open);
        assert_eq!(
            model.optimize.strategy_recompose_job_id.as_deref(),
            Some("job-s")
        );
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Пересборка стратегии запущена")));

        // Завершение задачи из get_state снимает флаг и поднимает итоговый тост.
        let mut done_state = state_with(CoreState::Active, Mode::Auto);
        done_state.pick = Some(pick(PickProgressState::Done, "job-s"));
        model.apply_state(done_state);
        assert!(!model.picking);
        assert!(model.optimize.strategy_recompose_job_id.is_none());
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Подбор завершён") || toast.text.contains("выбрана")));

        // Конфликт с идущим подбором — мягкий Info-тост и ошибка конструктора.
        model
            .optimize
            .open_strategy_builder(vec!["youtube".to_owned()]);
        model.apply_strategy_recompose_error("подбор стратегии уже выполняется", true);
        assert_eq!(
            model.optimize.strategy_builder.apply_error.as_deref(),
            Some("подбор стратегии уже выполняется")
        );
        assert!(!model.optimize.strategy_builder.apply_pending);
        assert!(model
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Подбор уже идёт")));

        // Ошибка загрузки фрагментов и сброс при обрыве связи.
        model.apply_strategy_fragments_error("таймаут".to_owned());
        assert!(model.optimize.strategy_fragments_loaded);
        assert_eq!(
            model.optimize.strategy_fragments_error.as_deref(),
            Some("таймаут")
        );
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        assert!(!model.optimize.strategy_fragments_loaded);
        assert!(model.optimize.strategy_fragments_error.is_none());
        assert!(!model.optimize.strategy_builder.open);
        assert!(model.optimize.strategy_recompose_job_id.is_none());
    }

    fn sample_passport_for_model(id: &str, network: &str) -> PassportReport {
        let target = perehod_common::PassportTargetReport {
            id: "instagram-web".to_owned(),
            name: "Instagram".to_owned(),
            service_id: Some("instagram".to_owned()),
            custom: false,
            target: "www.instagram.com".to_owned(),
            blocker: BlockerClass::IpBlocked,
            verdict: perehod_common::PassportVerdict::IpBlocked,
            note_ru: "Сервер недоступен по IP — DPI не поможет".to_owned(),
            latency_ms: None,
            evidence_short: None,
        };
        PassportReport {
            schema_version: 1,
            id: id.to_owned(),
            generated_at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: network.to_owned(),
            network_label: Some("Wi-Fi Home".to_owned()),
            fast: true,
            summary: perehod_common::PassportSummary {
                direct_ok: 1,
                blocked_ip: 1,
                total: 2,
                ..Default::default()
            },
            targets: vec![target],
            recommendations: vec!["Нужен резервный туннель".to_owned()],
            notes: Vec::new(),
        }
    }

    fn network_profiles_result(id: &str, label: &str, kind: NetworkKind) -> NetworkProfilesResult {
        NetworkProfilesResult {
            profiles: vec![perehod_common::NetworkProfile {
                id: id.to_owned(),
                label: label.to_owned(),
                kind,
                ..Default::default()
            }],
            current_id: Some(id.to_owned()),
            current_label: Some(label.to_owned()),
        }
    }

    #[test]
    fn passport_get_scan_progress_result_export_and_errors() {
        let mut model = UiModel::new();
        // Пустой get: не ошибка, loaded = true.
        model.passport.mark_get_sent();
        assert!(model.passport.loading);
        model.apply_passport_get(PassportGetResult::default());
        assert!(!model.passport.loading);
        assert!(model.passport.loaded);
        assert!(model.passport.report.is_none());
        assert!(model.passport.error.is_none());

        // Ошибка get.
        model.passport.mark_get_sent();
        model.apply_passport_get_error("служба недоступна");
        assert!(!model.passport.loading);
        assert_eq!(model.passport.error.as_deref(), Some("служба недоступна"));
        model.passport.error = None;

        // Запуск сканирования.
        model.passport.mark_scan_sent(true, false);
        assert!(model.passport.scan_pending);
        assert!(model.passport.is_scanning());
        assert_eq!(model.passport.last_request, Some((true, false)));
        model.apply_passport_scan_accepted(
            PassportScanResult {
                job_id: "passport-1-1".to_owned(),
            },
            true,
            false,
        );
        assert!(!model.passport.scan_pending);
        assert!(model.passport.is_scanning());
        assert_eq!(
            model.passport.job.as_ref().map(|job| job.state),
            Some(PassportJobState::Running)
        );

        // Прогресс от чужой задачи игнорируется.
        model.apply_passport_progress(PassportProgressEvent {
            job_id: "other".to_owned(),
            stage: "classify".to_owned(),
            done: 1,
            total: 2,
            percent: 50,
        });
        assert!(model.passport.progress.is_none());
        model.apply_passport_progress(PassportProgressEvent {
            job_id: "passport-1-1".to_owned(),
            stage: "classify".to_owned(),
            done: 1,
            total: 2,
            percent: 50,
        });
        assert_eq!(model.passport.percent(), 50);
        assert_eq!(model.passport.progress.as_ref().map(|p| p.done), Some(1));

        // Результат: отчёт, история, job done.
        let report = sample_passport_for_model("passport-1", "np-1");
        model.apply_passport_result(report.clone());
        assert!(!model.passport.is_scanning());
        assert_eq!(
            model.passport.report.as_ref().map(|r| r.id.as_str()),
            Some("passport-1")
        );
        assert_eq!(model.passport.history.len(), 1);
        assert_eq!(
            model.passport.job.as_ref().map(|job| job.state),
            Some(PassportJobState::Done)
        );
        assert_eq!(
            model.passport.job.as_ref().map(|job| job.percent),
            Some(100)
        );
        assert_eq!(model.passport.percent(), 100);

        // Повторный результат с тем же id не дублирует историю.
        model.apply_passport_result(report.clone());
        assert_eq!(model.passport.history.len(), 1);
        // Новая сеть/новый отчёт добавляется в начало, история ≤ 3.
        for index in 2..=5 {
            model.apply_passport_result(sample_passport_for_model(
                &format!("passport-{index}"),
                "np-1",
            ));
        }
        assert_eq!(
            model.passport.history.len(),
            perehod_common::MAX_PASSPORT_HISTORY
        );
        assert_eq!(
            model.passport.history.first().map(|h| h.id.as_str()),
            Some("passport-5")
        );

        // Ошибка события passport.error.
        model.passport.mark_scan_sent(false, true);
        model.apply_passport_scan_accepted(
            PassportScanResult {
                job_id: "passport-2-1".to_owned(),
            },
            false,
            true,
        );
        model.apply_passport_error(&PassportErrorEvent {
            job_id: "passport-2-1".to_owned(),
            message: "не удалось сохранить паспорт".to_owned(),
        });
        assert!(!model.passport.is_scanning());
        assert_eq!(
            model.passport.error.as_deref(),
            Some("не удалось сохранить паспорт")
        );
        assert_eq!(
            model.passport.job.as_ref().map(|job| job.state),
            Some(PassportJobState::Failed)
        );
        // Событие с другим job_id игнорируется.
        model.apply_passport_error(&PassportErrorEvent {
            job_id: "passport-3-1".to_owned(),
            message: "чужая ошибка".to_owned(),
        });
        assert_eq!(
            model.passport.error.as_deref(),
            Some("не удалось сохранить паспорт")
        );

        // Экспорт: pending -> ответ -> забираем содержимое.
        model.passport.mark_export_sent(PassportExportFormat::Txt);
        assert_eq!(
            model.passport.export_pending,
            Some(PassportExportFormat::Txt)
        );
        model.apply_passport_export(PassportExportResult {
            format: PassportExportFormat::Txt,
            content: "Паспорт".to_owned(),
            filename: "passport-5.txt".to_owned(),
        });
        assert!(model.passport.export_pending.is_none());
        let pending = model.passport.take_pending_export().expect("экспорт");
        assert_eq!(pending.content, "Паспорт");
        assert!(model.passport.take_pending_export().is_none());
        model.passport.mark_export_sent(PassportExportFormat::Json);
        model.apply_passport_export_error("нет отчёта");
        assert_eq!(model.passport.export_error.as_deref(), Some("нет отчёта"));
        assert!(model.passport.export_pending.is_none());
    }

    #[test]
    fn passport_sync_state_job_network_change_and_disconnect() {
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_network_profiles(network_profiles_result(
            "np-1",
            "Wi-Fi Home",
            NetworkKind::Wifi,
        ));
        assert_eq!(model.passport.network_id.as_deref(), Some("np-1"));
        assert_eq!(model.passport.network_label.as_deref(), Some("Wi-Fi Home"));
        assert_eq!(model.passport.network_kind, Some(NetworkKind::Wifi));

        model.apply_passport_result(sample_passport_for_model("passport-1", "np-1"));
        assert!(model.passport.loaded);

        // get_state.passport_job синхронизирует задачу.
        let mut state = state_with(CoreState::Off, Mode::Auto);
        state.passport_job = Some(PassportJobView {
            job_id: "passport-9-1".to_owned(),
            state: PassportJobState::Running,
            fast: false,
            include_custom: true,
            stage: Some("classify".to_owned()),
            done: 2,
            total: 10,
            percent: 20,
            started_at: "2026-12-31T10:00:00Z".to_owned(),
            finished_at: None,
            message: None,
        });
        model.apply_state(state);
        assert_eq!(
            model.passport.job.as_ref().map(|job| job.job_id.as_str()),
            Some("passport-9-1")
        );
        assert!(model.passport.is_scanning());
        assert_eq!(model.passport.percent(), 20);

        // Смена сети сбрасывает кэш паспорта (у каждой сети свой).
        model.apply_network_profiles(network_profiles_result(
            "np-2",
            "Ethernet",
            NetworkKind::Ethernet,
        ));
        assert_eq!(model.passport.network_id.as_deref(), Some("np-2"));
        assert!(model.passport.report.is_none());
        assert!(model.passport.history.is_empty());
        assert!(model.passport.job.is_none());
        assert!(!model.passport.loaded);

        // Повторное применение того же профиля не сбрасывает загруженный отчёт.
        model.apply_passport_result(sample_passport_for_model("passport-2", "np-2"));
        model.apply_network_profiles(network_profiles_result(
            "np-2",
            "Ethernet",
            NetworkKind::Ethernet,
        ));
        assert!(model.passport.report.is_some());

        // Отключение очищает состояние паспорта.
        model.set_connection(ConnectionState::Disconnected {
            reason: "нет связи".to_owned(),
        });
        assert!(model.passport.report.is_none());
        assert!(model.passport.history.is_empty());
        assert!(!model.passport.loaded);
        assert!(model.passport.job.is_none());
        assert!(!model.passport.is_scanning());
    }

    #[test]
    fn ipv6_status_syncs_from_state_status_event_and_resets_on_disconnect() {
        use perehod_common::{Ipv6EffectiveMode, Ipv6Mode, Ipv6StatusView};
        let mut model = connected();
        let broken = Ipv6StatusView {
            global: true,
            working: Some(false),
            mode: Ipv6Mode::Auto,
            effective_mode: Ipv6EffectiveMode::PreferIpv4,
            prefer_ipv4_domains: vec!["youtube.com".to_owned(), "discord.com".to_owned()],
            dns_shield_enabled: false,
            hint: Some(perehod_common::IPV6_DNS_SHIELD_HINT.to_owned()),
        };
        let mut state = state_with(CoreState::Off, Mode::Auto);
        state.ipv6 = Some(broken.clone());
        model.apply_state(state);
        let synced = model.ipv6_status.as_ref().expect("ipv6 из get_state");
        assert_eq!(synced.effective_mode, Ipv6EffectiveMode::PreferIpv4);
        assert_eq!(synced.prefer_ipv4_domains.len(), 2);
        assert_eq!(
            synced.hint.as_deref(),
            Some(perehod_common::IPV6_DNS_SHIELD_HINT)
        );

        // Статус ipv6.status/ipv6.state перезаписывает и снимает pending/ошибку.
        model.ipv6_pending = true;
        model.ipv6_error = Some("старая ошибка".to_owned());
        let fixed = Ipv6StatusView {
            working: Some(true),
            effective_mode: Ipv6EffectiveMode::System,
            prefer_ipv4_domains: Vec::new(),
            dns_shield_enabled: true,
            hint: None,
            ..broken.clone()
        };
        model.apply_ipv6_status(fixed.clone());
        assert_eq!(model.ipv6_status.as_ref(), Some(&fixed));
        assert!(!model.ipv6_pending);
        assert!(model.ipv6_error.is_none());
        // Ошибка команды выставляется и не стирает последний статус.
        model.apply_ipv6_error("некорректный домен".to_owned());
        assert_eq!(model.ipv6_error.as_deref(), Some("некорректный домен"));
        assert!(!model.ipv6_loading);
        assert!(!model.ipv6_pending);
        assert!(model.ipv6_status.is_some());
        // get_state без ipv6 (старый демон) не стирает известный статус.
        model.apply_state(state_with(CoreState::Off, Mode::Auto));
        assert!(model.ipv6_status.is_some());
        // Обрыв связи сбрасывает статус/ошибки.
        model.set_connection(ConnectionState::Disconnected {
            reason: "служба остановлена".to_owned(),
        });
        assert!(model.ipv6_status.is_none());
        assert!(model.ipv6_error.is_none());
        assert!(!model.ipv6_loading);
        assert!(!model.ipv6_pending);
    }

    #[test]
    fn diagnostics_center_model_flow_and_errors() {
        let mut model = UiModel::new();
        model.mark_diagnose_sent(DiagnoseRequest::Service("youtube".to_owned()));
        assert!(model.diagnostics.running);
        assert!(model.diagnostics.error.is_none());
        assert_eq!(
            model.diagnostics.last_request,
            Some(DiagnoseRequest::Service("youtube".to_owned()))
        );
        assert_eq!(
            model
                .diagnostics
                .last_request
                .as_ref()
                .map(|r| r.label_ru()),
            Some("YouTube".to_owned())
        );

        let report = report(BlockerClass::SniReset);
        model.apply_diagnose_report(report.clone());
        assert!(!model.diagnostics.running);
        assert!(!model.diagnostics.details_open);
        assert_eq!(model.diagnostics.report, Some(report));

        // Ошибка не теряет прошлый отчёт; последний запрос остаётся для повтора.
        model.apply_diagnose_error("таймаут");
        assert!(!model.diagnostics.running);
        assert_eq!(model.diagnostics.error.as_deref(), Some("таймаут"));
        assert!(model.diagnostics.report.is_some());

        model.mark_diagnose_sent(DiagnoseRequest::Url("https://example.com/".to_owned()));
        assert!(model.diagnostics.error.is_none());
        assert_eq!(
            model
                .diagnostics
                .last_request
                .as_ref()
                .map(|r| r.label_ru())
                .as_deref(),
            Some("https://example.com/••••")
        );

        // get_diagnostics: инциденты (≤5), preflight, сброс ошибки.
        let incidents: Vec<IncidentSummaryView> = (0..7)
            .map(|index| IncidentSummaryView {
                id: format!("incident-{index}.json"),
                at: "2026-12-31T10:00:00Z".to_owned(),
                action: perehod_common::IncidentAction::CanaryFailure,
                outcome: perehod_common::IncidentOutcome::SwitchedStandby,
                active_strategy: Some("general".to_owned()),
                candidate: None,
                network_id: None,
            })
            .collect();
        model.diagnostics.diagnostics_error = Some("ошибка".to_owned());
        model.apply_diagnostics(DiagnosticsResult {
            last_probes: Vec::new(),
            engine_status: EngineStatus::default(),
            netguard_snapshot_summary: None,
            preflight_warnings: vec!["сторонний VPN".to_owned()],
            incidents_recent: incidents,
        });
        assert!(!model.diagnostics_loading);
        assert!(model.diagnostics.diagnostics_error.is_none());
        assert_eq!(model.diagnostics.incidents_recent.len(), 5);
        assert_eq!(model.diagnostics.preflight_warnings, vec!["сторонний VPN"]);
        assert_eq!(model.netguard_summary, None);

        model.apply_diagnostics_error("служба недоступна");
        assert_eq!(
            model.diagnostics.diagnostics_error.as_deref(),
            Some("служба недоступна")
        );
        model.mark_diagnose_sent(DiagnoseRequest::Service("discord".to_owned()));
        model.set_connection(ConnectionState::Disconnected {
            reason: "служба остановлена".to_owned(),
        });
        assert!(!model.diagnostics.running);
        assert!(model.diagnostics.error.is_none());
        assert!(model.diagnostics.diagnostics_error.is_none());
        assert!(model.diagnostics.incidents_recent.is_empty());
        assert!(model.diagnostics.preflight_warnings.is_empty());
    }

    #[test]
    fn telegram_smart_model_flow_errors_and_disconnect() {
        use perehod_common::TelegramClientStats;
        let mut model = UiModel::new();
        model.telegram_smart.mark_status_sent();
        assert!(model.telegram_smart.loading);
        model.telegram_smart.mark_health_sent();
        assert!(model.telegram_smart.health_pending);

        let status = perehod_common::build_telegram_smart_status(
            &TelegramStatusView {
                state: TelegramBridgeState::Running { pid: 1, port: 1443 },
                port: 1443,
                secret_configured: true,
                client_stats: Some(TelegramClientStats {
                    total: 2,
                    active: 1,
                    cf: 1,
                    ..TelegramClientStats::default()
                }),
                client_seen: true,
            },
            None,
            Some("example.com".to_owned()),
            true,
        );
        model.apply_telegram_smart(status.clone());
        assert_eq!(model.telegram_smart.status, Some(status));
        assert!(!model.telegram_smart.loading);
        assert!(!model.telegram_smart.health_pending);
        assert!(!model.telegram_smart.cf_pending);
        assert!(model.telegram_smart.error.is_none());
        assert!(model.telegram_smart.cf_error.is_none());

        model.telegram_smart.mark_cf_sent();
        model.apply_telegram_cf_error("домен занят");
        assert!(!model.telegram_smart.cf_pending);
        assert_eq!(
            model.telegram_smart.cf_error.as_deref(),
            Some("домен занят")
        );
        model.telegram_smart.mark_health_sent();
        model.apply_telegram_health_error("таймаут");
        assert!(!model.telegram_smart.health_pending);
        assert_eq!(model.telegram_smart.error.as_deref(), Some("таймаут"));

        model.telegram_smart.mark_status_sent();
        model.apply_telegram_smart_error("неизвестный метод");
        assert!(!model.telegram_smart.loading);
        assert_eq!(
            model.telegram_smart.error.as_deref(),
            Some("неизвестный метод")
        );

        model.set_connection(ConnectionState::Disconnected {
            reason: "служба остановлена".to_owned(),
        });
        assert!(model.telegram_smart.status.is_none());
        assert!(model.telegram_smart.error.is_none());
        assert!(model.telegram_smart.cf_error.is_none());
        assert!(!model.telegram_smart.loading);
        assert!(!model.telegram_smart.health_pending);
        assert!(!model.telegram_smart.cf_pending);
    }

    #[test]
    fn app_filter_status_marks_apply_errors_and_disconnect_reset() {
        use perehod_common::{AppFilterMode, AppFilterStatusResult};

        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.optimize.mark_app_filter_status_sent();
        assert!(model.optimize.app_filter_loading);
        let status = AppFilterStatusResult {
            supported: true,
            engine_version: Some("1.0.9".to_owned()),
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".to_owned()],
            presets: Vec::new(),
        };
        model.apply_app_filter_status(status.clone());
        assert_eq!(model.optimize.app_filter, Some(status.clone()));
        assert!(!model.optimize.app_filter_loading);
        assert!(!model.optimize.app_filter_pending);
        assert!(model.optimize.app_filter_error.is_none());

        model.optimize.mark_app_filter_action_sent();
        assert!(model.optimize.app_filter_pending);
        model
            .optimize
            .apply_app_filter_error("пресет не найден".to_owned());
        assert!(!model.optimize.app_filter_pending);
        assert_eq!(
            model.optimize.app_filter_error.as_deref(),
            Some("пресет не найден")
        );

        model.set_connection(ConnectionState::Disconnected {
            reason: "служба остановлена".to_owned(),
        });
        assert!(model.optimize.app_filter.is_none());
        assert!(model.optimize.app_filter_error.is_none());
        assert!(!model.optimize.app_filter_loading);
        assert!(!model.optimize.app_filter_pending);
    }
}
