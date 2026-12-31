//! Состояние UI (`UiModel`), обновляемое из IPC-событий и ответов службы.
//!
//! Модель не содержит секретов: `telegram.get_link` в неё не сохраняется
//! (ссылка с секретом передаётся только в отдельный колбэк IPC-клиента).
//! Новые записи журнала и проб хранятся в начале списка, размеры ограничены.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use perehod_common::{
    BlockerClass, CoreState, CustomSiteExportResult, CustomSiteImportSkip, CustomSiteKind,
    CustomSitePreset, CustomSiteView, DiagnosticsResult, EngineStatus, ExportReportResult,
    GetStateResult, HealthSummary, HelloResult, LogEvent, LogLevel, Mode, PickCancelResult,
    PickProgress, PickProgressState, ProbeRecord, ProbeResult, ProbeResultEvent, QuicPolicy,
    ServiceRoute, ServiceRuntime, ServiceStateView, ServiceStatusEvent, StateEvent,
    TelegramBridgeState, TelegramStatusView, ToastEvent, ToastLevel, DEFAULT_TELEGRAM_PORT,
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
        let progress = state.pick.clone();
        self.apply_pick(progress);
        // Актуальный прогресс всегда синхронизирован с полем `pick`.
        state.pick = self.pick.clone();
        self.snapshot = Some(state);
        self.normalize_telegram_client_stats();
        self.sync_telegram_link_with_state();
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
                    self.push_notice(level, text);
                    self.picking = false;
                    self.job_id = None;
                    self.pick_cancel_requested = false;
                }
                self.pick = Some(progress);
            }
            None => {
                if self.picking || previous_running.is_some() {
                    // Служба не сообщает прогресс (старая версия/перезапуск) — снимаем ожидание.
                    self.picking = false;
                    self.job_id = None;
                    self.pick_cancel_requested = false;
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
        match &mut self.snapshot {
            Some(snapshot) => {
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
                });
            }
        }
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

    /// Применяет результат `get_diagnostics` (заменяет пробы/статусы движков).
    pub fn apply_diagnostics(&mut self, diagnostics: DiagnosticsResult) {
        self.last_probes = diagnostics.last_probes;
        self.last_probes.truncate(MAX_PROBES);
        self.engine_status = diagnostics.engine_status;
        self.netguard_summary = diagnostics.netguard_snapshot_summary;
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

    /// Запоминает результат ручной пробы своего сайта/приложения.
    pub fn apply_custom_site_probe(&mut self, site_id: String, record: ProbeRecord) {
        let failed = matches!(record.result, ProbeResult::Fail { .. });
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
}
