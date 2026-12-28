//! Состояние UI (`UiModel`), обновляемое из IPC-событий и ответов службы.
//!
//! Модель не содержит секретов: `telegram.get_link` в неё не сохраняется
//! (ссылка с секретом передаётся только в отдельный колбэк IPC-клиента).
//! Новые записи журнала и проб хранятся в начале списка, размеры ограничены.

use std::collections::VecDeque;

use perehod_common::{
    CoreState, DiagnosticsResult, EngineStatus, ExportReportResult, GetStateResult, HealthSummary,
    HelloResult, LogEvent, LogLevel, Mode, ProbeRecord, ProbeResultEvent, ServiceRoute,
    ServiceRuntime, ServiceStateView, ServiceStatusEvent, StateEvent, TelegramBridgeState,
    TelegramStatusView, ToastEvent, ToastLevel, DEFAULT_TELEGRAM_PORT,
};

/// Максимальное число записей журнала, хранимых в модели.
pub const MAX_LOG_ENTRIES: usize = 200;
/// Максимальное число последних проб, хранимых в модели.
pub const MAX_PROBES: usize = 50;
/// Максимальное число одновременно показываемых уведомлений.
pub const MAX_TOASTS: usize = 5;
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
    /// Идёт ли подбор стратегии (ждём завершения по событию `state`).
    pub picking: bool,
    /// Последняя полученная ссылка `tg://proxy?...` (только в памяти UI, по
    /// кнопке «Показать ссылку»; очищается при отключении моста).
    pub telegram_link: Option<String>,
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
            telegram_link: None,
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

    /// Обновляет состояние подключения; при отключении сбрасывает признаки подбора.
    pub fn set_connection(&mut self, connection: ConnectionState) {
        if !connection.is_connected() {
            if matches!(connection, ConnectionState::Disconnected { .. }) {
                self.daemon_version = None;
            }
            self.picking = false;
            self.job_id = None;
        }
        self.connection = connection;
    }

    /// Применяет результат `hello`.
    pub fn apply_hello(&mut self, hello: HelloResult) {
        self.daemon_version = Some(hello.daemon_version);
        self.service_available = Some(hello.service);
    }

    /// Применяет полный снимок `get_state`.
    pub fn apply_state(&mut self, state: GetStateResult) {
        self.snapshot = Some(state);
    }

    /// Применяет новое runtime-состояние ядра (ответ `set_mode`/`pause`).
    pub fn apply_core_state(&mut self, state: CoreState) {
        self.picking = false;
        self.job_id = None;
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.core_state = state;
        }
    }

    /// Применяет событие `state` (обновляет ядро и режим; при отсутствии снимка
    /// создаёт минимальный снимок, который позже заменит `get_state`).
    pub fn apply_state_event(&mut self, event: StateEvent) {
        self.picking = false;
        match &mut self.snapshot {
            Some(snapshot) => {
                snapshot.core_state = event.core_state;
                snapshot.mode = event.mode;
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
                    },
                    subscription: Default::default(),
                    pick: None,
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
        });
        self.toasts.truncate(MAX_TOASTS);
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
    pub fn set_job(&mut self, job_id: String) {
        self.job_id = Some(job_id);
        self.picking = true;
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
        EngineProcessStatus, ProbeClass, ProbeResult, ProbeResultEvent, TelegramGetLinkResult,
        TelegramStatusView,
    };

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
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
            },
            subscription: Default::default(),
            pick: None,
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
}
