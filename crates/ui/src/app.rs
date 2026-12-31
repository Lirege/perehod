//! Окно egui/eframe: экраны «Статус», «Сервисы», «Telegram», «Диагностика»,
//! «Настройки», сворачивание в трей и обработка действий пользователя.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use eframe::egui::{self, Frame, Margin, ScrollArea};
use perehod_common::{MetricsSuite, Mode, ToastLevel};

use crate::actions::UiAction;
use crate::ipc_client::{IpcClient, IpcClientConfig, IpcCommand};
use crate::model::{AutoOptimizeRequest, MonitorTick, UiModel, OPTIMIZE_HISTORY_LIMIT};
use crate::panels::custom_sites::SiteFormState;
use crate::panels::diagnostics::diagnostics_tab;
use crate::panels::optimize::optimize_tab;
use crate::panels::services::services_tab;
use crate::panels::settings::{settings_tab, SettingsTabContext};
use crate::panels::status::status_tab;
use crate::panels::telegram::telegram_tab;
use crate::settings::{
    self, AutostartStatus, ServiceAction, ThemeMode, UiSettings, UI_SETTINGS_SCHEMA_VERSION,
};
use crate::single_instance::{ShowEvent, ShowWatcher, UI_SHOW_EVENT};
use crate::telegram_open::open_telegram_link;
use crate::theme::{self, Theme};
use crate::tray::{TrayHandle, TraySignals};
use crate::view_model::{self, StatusColor, Tab};
use crate::widgets::nav::{header_ui, nav_ui};
use crate::widgets::toasts::toasts_ui;
use crate::window_ops::{open_folder_in_explorer, report_folder_for, sync_native_theme};

/// Заголовок главного окна (включает авторскую подпись).
pub const WINDOW_TITLE: &str = "Perehod — Переход · by Lirege";

/// Приложение Perehod UI (eframe).
pub struct PerehodApp {
    model: Arc<Mutex<UiModel>>,
    client: IpcClient,
    tab: Tab,
    subscription_input: String,
    tray: Option<TrayHandle>,
    signals: TraySignals,
    exiting: bool,
    tray_visual: Option<(StatusColor, String)>,
    tray_error_logged: bool,
    show_requested: Arc<AtomicBool>,
    _show_watcher: Option<ShowWatcher>,
    tray_hint_shown: bool,
    last_state_poll_at: Option<Instant>,
    pending_state_poll: Option<(u64, Instant)>,
    last_sites_poll_at: Option<Instant>,
    theme_mode: ThemeMode,
    system_is_light: bool,
    autostart_status: AutostartStatus,
    site_form: SiteFormState,
    /// Поле ввода своей цели пинга на вкладке «Оптимизация».
    optimize_target_input: String,
    confirm_delete_site: Option<String>,
    confirm_remove_subscription: bool,
    confirm_stop_bypass: bool,
    /// Подтверждение действия со службой (Start/Stop/Restart).
    confirm_service_action: Option<ServiceAction>,
    /// Фоновый поток elevated-команды службе (UAC/ShellExecuteW) и его результат.
    service_action_rx: Option<(ServiceAction, Receiver<Result<(), String>>)>,
    /// Ожидаем отключение→подключение IPC после перезапуска службы (для одного toast).
    restart_waiting_for_disconnect: bool,
    restart_seen_disconnect: bool,
    /// При скрытом старте окно не должно мелькать до обработки первого кадра.
    hide_on_first_logic: bool,
    /// Если запрошен скрытый старт, но трей не создался — принудительно показать окно.
    show_on_first_logic: bool,
    /// Момент последней проверки системной темы (для режима «Системная»).
    last_system_theme_check: Instant,
}

impl PerehodApp {
    /// Создаёт приложение: применяет тему из локальных настроек, запускает
    /// IPC-клиент, создаёт трей, событие показа окна и модель.
    ///
    /// При `start_hidden = true` окно изначально скрыто (запуск в трей),
    /// трей и фоновая логика работают; окно показывается по клику в трее,
    /// пункту «Открыть» или повторному запуску.
    ///
    /// Если трей не удалось создать, приложение продолжает работать без него
    /// (ошибка пишется в stderr, закрытие окна завершает процесс).
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        mut config: IpcClientConfig,
        start_hidden: bool,
    ) -> Self {
        let ui_settings = settings::load_settings();
        let theme_mode = ui_settings.theme;
        let system_is_light = settings::system_theme() == ThemeMode::Light;
        let resolved_theme = Theme::resolve(theme_mode, system_is_light);
        theme::setup_style(&cc.egui_ctx, resolved_theme);
        sync_native_theme(&cc.egui_ctx, resolved_theme);
        let autostart_status = settings::autostart_status();

        let model = Arc::new(Mutex::new(UiModel::new()));
        let repaint_ctx = cc.egui_ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || repaint_ctx.request_repaint());
        // Ссылка tg:// доставляется колбэком (показывается на экране Telegram
        // по кнопке «Показать ссылку», в логи не пишется).
        let link_model = Arc::clone(&model);
        let link_repaint = cc.egui_ctx.clone();
        config.on_telegram_link = Some(Arc::new(move |result| {
            if let Ok(mut model) = link_model.lock() {
                model.telegram_link = Some(result.link);
            }
            link_repaint.request_repaint();
        }));
        let show_requested = Arc::new(AtomicBool::new(false));
        let show_watcher = match ShowEvent::create_named(UI_SHOW_EVENT) {
            Ok(event) => Some(ShowWatcher::spawn(
                Arc::new(event),
                Arc::clone(&show_requested),
                Arc::clone(&repaint),
            )),
            Err(err) => {
                eprintln!("perehod-ui: не удалось создать событие показа окна: {err}");
                None
            }
        };
        let client = IpcClient::start(config, model.clone(), Some(repaint.clone()));
        let signals = TraySignals::new();
        let tray = match TrayHandle::new(signals.clone(), client.sender(), repaint) {
            Ok(tray) => Some(tray),
            Err(err) => {
                eprintln!("perehod-ui: трей недоступен: {err}");
                None
            }
        };
        // Если трей не создан, скрытый старт недопустим — иначе окно нечем открыть.
        let hide_on_start = start_hidden && tray.is_some();
        let show_on_first_logic = start_hidden && tray.is_none();
        Self {
            model,
            client,
            tab: Tab::Status,
            subscription_input: String::new(),
            tray,
            signals,
            exiting: false,
            tray_visual: None,
            tray_error_logged: false,
            show_requested,
            _show_watcher: show_watcher,
            tray_hint_shown: false,
            last_state_poll_at: Some(Instant::now()),
            pending_state_poll: None,
            last_sites_poll_at: Some(Instant::now()),
            theme_mode,
            system_is_light,
            autostart_status,
            site_form: SiteFormState::default(),
            optimize_target_input: String::new(),
            confirm_delete_site: None,
            confirm_remove_subscription: false,
            confirm_stop_bypass: false,
            confirm_service_action: None,
            service_action_rx: None,
            restart_waiting_for_disconnect: false,
            restart_seen_disconnect: false,
            hide_on_first_logic: hide_on_start,
            show_on_first_logic,
            last_system_theme_check: Instant::now(),
        }
    }

    /// Фоновый опрос состояния службы: раз в 5 с в покое и чаще (400 мс) во
    /// время подбора стратегии. Не допускает накопления запросов в очереди IPC:
    /// новый `get_state` отправляется только после ответа на предыдущий
    /// (или по таймауту ожидания). UI-поток не блокируется.
    fn poll_state(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let (connected, pick_running, optimize_busy, revision) = {
            let model = lock_model(&self.model);
            (
                model.is_connected(),
                model.pick_is_running(),
                model.optimize.run_active()
                    || model.optimize.monitor.active
                    || model.optimize.pending.is_some()
                    || model.optimize.apply_pending.is_some()
                    || model.optimize.plan_loading
                    || model.optimize.metrics_loading,
                model.state_revision,
            )
        };
        if !connected {
            self.pending_state_poll = None;
            return;
        }
        if let Some((sent_revision, sent_at)) = self.pending_state_poll {
            if revision != sent_revision || now.duration_since(sent_at) >= Duration::from_secs(6) {
                self.pending_state_poll = None;
            }
        }
        let interval = if pick_running {
            Duration::from_millis(400)
        } else if optimize_busy {
            Duration::from_millis(700)
        } else {
            Duration::from_secs(5)
        };
        let last_poll = self.last_state_poll_at.unwrap_or(now);
        let due_at = last_poll + interval;
        if self.pending_state_poll.is_none() && now >= due_at {
            match self.client.send(IpcCommand::GetState) {
                Ok(()) => {
                    self.last_state_poll_at = Some(now);
                    self.pending_state_poll = Some((revision, now));
                }
                Err(err) => {
                    lock_model(&self.model).push_notice(
                        ToastLevel::Error,
                        format!("Не удалось запросить состояние службы: {err}"),
                    );
                }
            }
        }
        let next_poll = self.last_state_poll_at.unwrap_or(now) + interval;
        let until_poll = next_poll
            .saturating_duration_since(now)
            .max(Duration::from_millis(50));
        if pick_running || optimize_busy {
            // Спиннер и прогресс-бар обновляются плавно, а к моменту следующего
            // опроса будим logic точно в срок (≤ 10 Гц).
            let cap = if pick_running { 250 } else { 300 };
            let wait = if self.pending_state_poll.is_some() {
                Duration::from_millis(cap)
            } else {
                until_poll.min(Duration::from_millis(cap))
            };
            ctx.request_repaint_after(wait);
        } else {
            ctx.request_repaint_after(until_poll);
        }
    }

    /// Отправляет запросы данных вкладки «Оптимизация» (последний замер,
    /// история, статус оптимизатора).
    fn send_optimize_load(&self) {
        let _ = self.client.send(IpcCommand::MetricsGetState);
        let _ = self.client.send(IpcCommand::MetricsHistory {
            kind: None,
            limit: Some(OPTIMIZE_HISTORY_LIMIT),
        });
        let _ = self.client.send(IpcCommand::OptimizeStatus);
    }

    /// Тик живого монитора пинга: раз в ~1.3 с отправляет одиночный замер
    /// `metrics.run { suite: "ping", targets: [host], samples: 1 }`.
    fn poll_monitor(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let tick = lock_model(&self.model).optimize.monitor_tick(now);
        match tick {
            MonitorTick::Idle => {}
            MonitorTick::Finished => {
                lock_model(&self.model).push_notice(ToastLevel::Info, "Монитор пинга завершён");
                ctx.request_repaint();
            }
            MonitorTick::Send(host) => {
                let result = self.client.send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Ping,
                    targets: Some(vec![host]),
                    samples: Some(1),
                });
                if let Err(err) = result {
                    let mut model = lock_model(&self.model);
                    model
                        .optimize
                        .stop_monitor("Не удалось отправить тик монитора");
                    model.push_notice(
                        ToastLevel::Error,
                        format!("Монитор пинга остановлен: {err}"),
                    );
                    ctx.request_repaint();
                }
            }
        }
        let active = lock_model(&self.model).optimize.monitor.active;
        if active {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    /// Догрузка данных вкладки при входе/переподключении и отправка
    /// отложенного запроса `optimize.plan` (после замера/автооптимизации).
    fn poll_optimize_requests(&mut self, ctx: &egui::Context) {
        let (connected, need_load, need_plan) = {
            let model = lock_model(&self.model);
            let connected = model.is_connected();
            let need_load = connected
                && self.tab == Tab::Optimize
                && !model.optimize.metrics_loaded
                && !model.optimize.metrics_loading
                && model.optimize.metrics_error.is_none();
            let need_plan = connected
                && model.optimize.plan_request_pending
                && !model.optimize.plan_loading
                && (model.optimize.metrics_loaded || model.optimize.latest.is_some());
            (connected, need_load, need_plan)
        };
        if need_load {
            self.send_optimize_load();
            ctx.request_repaint();
        }
        if connected && need_plan {
            if let Some(run_id) = lock_model(&self.model).optimize.take_plan_request() {
                if let Err(err) = self.client.send(IpcCommand::OptimizePlan { run_id }) {
                    lock_model(&self.model).push_notice(
                        ToastLevel::Error,
                        format!("Не удалось запросить рекомендации: {err}"),
                    );
                } else {
                    ctx.request_repaint();
                }
            }
        }
    }

    /// Периодически обновляет список своих сайтов и приложений (на экране
    /// «Сервисы» — раз в 15 с, в остальное время реже), чтобы подхватывать
    /// изменения со стороны службы. После подключения список запрашивает сам
    /// IPC-клиент.
    fn poll_custom_sites(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let can_request = {
            let model = lock_model(&self.model);
            model.is_connected()
                && !model.custom_sites_loading
                && !model.custom_site_add_pending
                && model.custom_site_update_pending.is_none()
                && !model.custom_site_import_pending
                && !model.custom_site_export_pending
                && model.custom_site_removing.is_none()
                && model.custom_site_toggling.is_none()
        };
        if !can_request {
            return;
        }
        let interval = if self.tab == Tab::Services {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(60)
        };
        let last = self.last_sites_poll_at.unwrap_or(now);
        if now.duration_since(last) >= interval {
            self.last_sites_poll_at = Some(now);
            if let Err(err) = self.client.send(IpcCommand::CustomSitesList) {
                lock_model(&self.model).push_notice(
                    ToastLevel::Error,
                    format!("Не удалось запросить список своих сайтов: {err}"),
                );
            } else {
                ctx.request_repaint();
            }
        }
    }

    fn show_window(&self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    fn apply_theme_mode(&mut self, ctx: &egui::Context, mode: ThemeMode) {
        self.theme_mode = mode;
        self.system_is_light = settings::system_theme() == ThemeMode::Light;
        let resolved = Theme::resolve(mode, self.system_is_light);
        theme::setup_style(ctx, resolved);
        sync_native_theme(ctx, resolved);
        let payload = UiSettings {
            schema_version: UI_SETTINGS_SCHEMA_VERSION,
            theme: mode,
        };
        if let Err(err) = settings::save_settings(&payload) {
            lock_model(&self.model).push_notice(
                ToastLevel::Error,
                format!("Не удалось сохранить настройки темы: {err}"),
            );
        }
        ctx.request_repaint();
    }

    /// Запускает elevated-команду управления службой в фоне (UAC-диалог не блокирует UI).
    fn start_service_action(&mut self, ctx: &egui::Context, action: ServiceAction) {
        if self.service_action_rx.is_some() {
            return;
        }
        lock_model(&self.model).service_action_pending = true;
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        let spawn_result = std::thread::Builder::new()
            .name("perehod-ui-service".to_owned())
            .spawn(move || {
                let result = settings::control_service(action);
                let _ = tx.send(result);
                repaint.request_repaint();
            });
        match spawn_result {
            Ok(_handle) => {
                self.service_action_rx = Some((action, rx));
            }
            Err(err) => {
                let mut model = lock_model(&self.model);
                model.service_action_pending = false;
                model.push_notice(
                    ToastLevel::Error,
                    format!("Не удалось запустить управление службой: {err}"),
                );
            }
        }
        ctx.request_repaint();
    }

    /// Забирает результат фоновой команды службе (если он уже готов) и показывает toast.
    fn poll_service_action(&mut self, ctx: &egui::Context) {
        let Some((action, rx)) = self.service_action_rx.take() else {
            return;
        };
        let outcome = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => {
                self.service_action_rx = Some((action, rx));
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(TryRecvError::Disconnected) => {
                Err("операция управления службой прервалась".to_owned())
            }
        };
        let mut model = lock_model(&self.model);
        model.service_action_pending = false;
        match outcome {
            Ok(()) => {
                model.push_notice(
                    ToastLevel::Info,
                    format!("Команда отправлена службе: {}", action.label_ru()),
                );
                if action == ServiceAction::Restart {
                    // Один toast «Служба перезапущена» после возврата соединения.
                    self.restart_waiting_for_disconnect = true;
                    self.restart_seen_disconnect = !model.is_connected();
                }
            }
            Err(err) => model.push_notice(ToastLevel::Error, err),
        }
        drop(model);
        ctx.request_repaint();
    }

    /// Отслеживает перезапуск службы: один toast после отключения и возврата IPC.
    fn track_service_restart(&mut self, ctx: &egui::Context) {
        if !self.restart_waiting_for_disconnect {
            return;
        }
        let connected = lock_model(&self.model).is_connected();
        if !connected {
            self.restart_seen_disconnect = true;
        } else if self.restart_seen_disconnect {
            self.restart_waiting_for_disconnect = false;
            self.restart_seen_disconnect = false;
            lock_model(&self.model).push_notice(ToastLevel::Info, "Служба перезапущена");
            ctx.request_repaint();
        }
    }

    fn apply_actions(&mut self, ctx: &egui::Context, actions: Vec<UiAction>) {
        let had_actions = !actions.is_empty();
        for action in actions {
            match action {
                UiAction::SelectTab(tab) => {
                    if tab == Tab::Settings {
                        // Состояние автозапуска и системной темы читаем при открытии экрана.
                        self.autostart_status = settings::autostart_status();
                        self.system_is_light = settings::system_theme() == ThemeMode::Light;
                        if self.theme_mode == ThemeMode::System {
                            let resolved = Theme::resolve(self.theme_mode, self.system_is_light);
                            theme::setup_style(ctx, resolved);
                            sync_native_theme(ctx, resolved);
                        }
                    }
                    if tab == Tab::Services {
                        // При входе на экран обновим список своих сайтов пораньше.
                        self.last_sites_poll_at = None;
                    }
                    if self.tab == Tab::Optimize && tab != Tab::Optimize {
                        // Уход с вкладки останавливает живой монитор пинга.
                        lock_model(&self.model)
                            .optimize
                            .stop_monitor("Монитор остановлен: вы ушли с вкладки");
                    }
                    if tab == Tab::Optimize {
                        let connected = lock_model(&self.model).is_connected();
                        if connected {
                            // Освежим данные вкладки при входе (если ещё не грузятся).
                            let can_load = {
                                let model = lock_model(&self.model);
                                !model.optimize.metrics_loading
                                    && !model.optimize.history_loading
                                    && !model.optimize.optimize_loading
                            };
                            if can_load {
                                self.send_optimize_load();
                            }
                        }
                    }
                    self.confirm_stop_bypass = false;
                    self.tab = tab;
                }
                UiAction::Send(command) => {
                    let is_cancel_pick = matches!(command, IpcCommand::CancelPick);
                    let is_proxy_import = matches!(command, IpcCommand::ProxyImport(_));
                    let is_telegram_disconnect = matches!(command, IpcCommand::TelegramDisconnect);
                    let is_set_mode_off = matches!(command, IpcCommand::SetMode(Mode::Off));
                    if matches!(command, IpcCommand::MetricsRun { .. }) {
                        // Ручной замер останавливает живой монитор (тики идут мимо UiAction).
                        lock_model(&self.model)
                            .optimize
                            .stop_monitor("Монитор остановлен: запущен новый замер");
                    }
                    match self.client.send(command) {
                        Ok(()) => {
                            if is_set_mode_off {
                                self.confirm_stop_bypass = false;
                            }
                            let mut model = lock_model(&self.model);
                            if is_proxy_import {
                                self.subscription_input.clear();
                            }
                            if is_telegram_disconnect {
                                model.telegram_link = None;
                            }
                            if is_cancel_pick {
                                // Сразу показываем «Отмена…», не дожидаясь ответа службы.
                                model.pick_cancel_requested = true;
                            }
                        }
                        Err(err) => {
                            let mut model = lock_model(&self.model);
                            if is_cancel_pick {
                                model.pick_cancel_requested = false;
                            }
                            model.push_notice(
                                ToastLevel::Error,
                                format!("Не удалось отправить команду: {err}"),
                            );
                        }
                    }
                }
                UiAction::Notice(text) => {
                    lock_model(&self.model).push_notice(ToastLevel::Error, text)
                }
                UiAction::Info(text) => lock_model(&self.model).push_notice(ToastLevel::Info, text),
                UiAction::DismissToast(id) => lock_model(&self.model).dismiss_toast(id),
                UiAction::ClearToasts => lock_model(&self.model).clear_toasts(),
                UiAction::ClearSiteFormError => {
                    lock_model(&self.model).custom_site_add_error = None;
                }
                UiAction::ClearSiteUpdateError => {
                    lock_model(&self.model).custom_site_update_error = None;
                }
                UiAction::ClearSiteImportError => {
                    lock_model(&self.model).custom_site_import_error = None;
                }
                UiAction::OpenTelegramLink(link) => match open_telegram_link(&link) {
                    Ok(()) => {}
                    Err(err) => lock_model(&self.model).push_notice(
                        ToastLevel::Error,
                        format!(
                            "Не удалось открыть Telegram: {err}. {}",
                            view_model::TELEGRAM_OPEN_FAILURE_HINT
                        ),
                    ),
                },
                UiAction::OpenReportFolder(path) => {
                    let folder = report_folder_for(&path);
                    if let Err(err) = open_folder_in_explorer(&folder) {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось открыть папку отчёта: {err}"),
                        );
                    }
                }
                UiAction::RetryConnection => match self.client.reconnect() {
                    Ok(()) => {
                        lock_model(&self.model).begin_reconnect();
                        ctx.request_repaint();
                    }
                    Err(err) => {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось повторить подключение: {err}"),
                        );
                    }
                },
                UiAction::ControlService(action) => {
                    self.confirm_service_action = None;
                    self.start_service_action(ctx, action);
                }
                UiAction::SetThemeMode(mode) => self.apply_theme_mode(ctx, mode),
                UiAction::SetAutostart(enabled) => match settings::set_autostart(enabled) {
                    Ok(()) => {
                        self.autostart_status = settings::autostart_status();
                        let text = if enabled {
                            "Автозапуск включён — Perehod будет запускаться в трее при входе в Windows"
                        } else {
                            "Автозапуск выключен"
                        };
                        lock_model(&self.model).push_notice(ToastLevel::Info, text);
                        ctx.request_repaint();
                    }
                    Err(err) => {
                        self.autostart_status = settings::autostart_status();
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось изменить автозапуск: {err}"),
                        );
                        ctx.request_repaint();
                    }
                },
                UiAction::OptimizeSetMonitorTarget(target) => {
                    lock_model(&self.model).optimize.monitor_target = Some(target);
                }
                UiAction::OptimizeStartMonitor { host, label } => {
                    let started = lock_model(&self.model).optimize.start_monitor(
                        &host,
                        &label,
                        Instant::now(),
                    );
                    if started {
                        ctx.request_repaint();
                    } else {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Info,
                            "Монитор уже идёт или выполняется замер — дождитесь завершения",
                        );
                    }
                }
                UiAction::OptimizeStopMonitor => {
                    lock_model(&self.model)
                        .optimize
                        .stop_monitor("Монитор остановлен");
                    ctx.request_repaint();
                }
                UiAction::OptimizeHideTrace => {
                    lock_model(&self.model).optimize.trace_open = false;
                }
                UiAction::OptimizeDismissProposal(id) => {
                    lock_model(&self.model).optimize.dismiss_proposal(&id);
                }
                UiAction::OptimizeOpenRiskConfirm(id) => {
                    lock_model(&self.model).optimize.open_risk_confirm(&id);
                }
                UiAction::OptimizeCancelRiskConfirm => {
                    lock_model(&self.model).optimize.cancel_risk_confirm();
                }
                UiAction::OptimizeRiskAck(value) => {
                    lock_model(&self.model).optimize.confirm_risk_ack = value;
                }
                UiAction::OptimizeSubmitRiskConfirm => {
                    let proposal_id = {
                        let model = lock_model(&self.model);
                        if model.optimize.confirm_risk_ack {
                            model
                                .optimize
                                .confirm_apply
                                .clone()
                                .filter(|id| model.optimize.proposal_by_id(id).is_some())
                        } else {
                            None
                        }
                    };
                    if let Some(proposal_id) = proposal_id {
                        lock_model(&self.model).optimize.cancel_risk_confirm();
                        if let Err(err) = self.client.send(IpcCommand::OptimizeApply {
                            proposal_id,
                            confirm: true,
                        }) {
                            lock_model(&self.model).push_notice(
                                ToastLevel::Error,
                                format!("Не удалось отправить команду: {err}"),
                            );
                        }
                    }
                }
                UiAction::OptimizeAutoRequest => {
                    let request = lock_model(&self.model).optimize.auto_optimize_request();
                    match request {
                        AutoOptimizeRequest::StartQuick => {
                            lock_model(&self.model).push_notice(
                                ToastLevel::Info,
                                "Сначала быстрая проверка, затем подберём безопасные улучшения",
                            );
                            if let Err(err) = self.client.send(IpcCommand::MetricsRun {
                                suite: MetricsSuite::Quick,
                                targets: None,
                                samples: None,
                            }) {
                                lock_model(&self.model).push_notice(
                                    ToastLevel::Error,
                                    format!("Не удалось запустить замер: {err}"),
                                );
                            }
                        }
                        AutoOptimizeRequest::PlanQueued => {
                            ctx.request_repaint();
                        }
                        AutoOptimizeRequest::Busy => {
                            lock_model(&self.model).push_notice(
                                ToastLevel::Info,
                                "Идёт измерение или монитор — дождитесь завершения",
                            );
                        }
                    }
                }
                UiAction::OptimizeAutoCancel => {
                    lock_model(&self.model).optimize.cancel_auto_modal();
                }
                UiAction::OptimizeAutoSelect(id) => {
                    lock_model(&self.model).optimize.auto_modal_select(&id);
                }
                UiAction::OptimizeAutoSubmit => {
                    let selected = lock_model(&self.model).optimize.take_auto_modal_selection();
                    if let Some(proposal_id) = selected {
                        if let Err(err) = self.client.send(IpcCommand::OptimizeApply {
                            proposal_id,
                            confirm: true,
                        }) {
                            lock_model(&self.model).push_notice(
                                ToastLevel::Error,
                                format!("Не удалось отправить команду: {err}"),
                            );
                        }
                    }
                }
                UiAction::OptimizeSpeedConfirm(open) => {
                    lock_model(&self.model).optimize.set_speed_confirm(open);
                }
                UiAction::OptimizeSelectCompare(slot, run_id) => {
                    lock_model(&self.model)
                        .optimize
                        .select_compare(slot, &run_id);
                }
                UiAction::OptimizeCompareWithPast => {
                    let enough = lock_model(&self.model).optimize.compare_with_past();
                    if !enough {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Info,
                            "Пока мало замеров для сравнения — нужно хотя бы два. Выполните ещё один замер.",
                        );
                    }
                }
                UiAction::OptimizeCloseCompare => {
                    lock_model(&self.model).optimize.close_compare();
                }
                UiAction::OptimizeRemoveTarget(index) => {
                    lock_model(&self.model).optimize.remove_custom_target(index);
                }
                UiAction::OptimizeAddTarget => {
                    let text = self.optimize_target_input.clone();
                    let result = lock_model(&self.model).optimize.add_custom_target(&text);
                    if result.is_ok() {
                        self.optimize_target_input.clear();
                    }
                }
                UiAction::OptimizeDismissRecord => {
                    let mut model = lock_model(&self.model);
                    if model.optimize.optimize_error.is_some() {
                        model.optimize.optimize_error = None;
                    } else {
                        model.optimize.dismiss_record();
                    }
                }
                UiAction::OptimizeOpenCandidates => {
                    lock_model(&self.model).optimize.candidates_open = true;
                }
                UiAction::OptimizeCloseCandidates => {
                    lock_model(&self.model).optimize.candidates_open = false;
                }
                UiAction::OptimizeRetryLoad => {
                    self.send_optimize_load();
                }
                UiAction::OptimizeRetryRun => {
                    let request = lock_model(&self.model).optimize.retry_request();
                    if let Some(request) = request {
                        if let Err(err) = self.client.send(IpcCommand::MetricsRun {
                            suite: request.suite,
                            targets: request.targets,
                            samples: request.samples,
                        }) {
                            lock_model(&self.model).push_notice(
                                ToastLevel::Error,
                                format!("Не удалось повторить замер: {err}"),
                            );
                        }
                    }
                }
                UiAction::OptimizeRetryPlan => {
                    let run_id = {
                        let model = lock_model(&self.model);
                        model
                            .optimize
                            .latest
                            .as_ref()
                            .map(|run| run.id.clone())
                            .filter(|id| !id.is_empty())
                    };
                    if let Err(err) = self.client.send(IpcCommand::OptimizePlan { run_id }) {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось запросить рекомендации: {err}"),
                        );
                    }
                }
                UiAction::OptimizeRetryHistory => {
                    if let Err(err) = self.client.send(IpcCommand::MetricsHistory {
                        kind: None,
                        limit: Some(OPTIMIZE_HISTORY_LIMIT),
                    }) {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось запросить историю: {err}"),
                        );
                    }
                }
                UiAction::OptimizeClearCompareError => {
                    lock_model(&self.model).optimize.compare_error = None;
                }
                UiAction::ExitApp => {
                    self.exiting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if had_actions {
            ctx.request_repaint();
        }
    }

    fn update_tray(&mut self) {
        let Some(tray) = &self.tray else {
            return;
        };
        let (color, tooltip) = {
            let model = lock_model(&self.model);
            let color = view_model::tray_status_color(&model.connection, model.snapshot.as_ref());
            let headline = view_model::status_headline(&model.connection, model.snapshot.as_ref());
            (color, format!("Perehod — {headline}"))
        };
        if self.tray_visual.as_ref() == Some(&(color, tooltip.clone())) {
            return;
        }
        match tray.set_status(color, &tooltip) {
            Ok(()) => self.tray_visual = Some((color, tooltip)),
            Err(err) => {
                if !self.tray_error_logged {
                    eprintln!("perehod-ui: не удалось обновить иконку трея: {err}");
                    self.tray_error_logged = true;
                }
            }
        }
    }
}

impl eframe::App for PerehodApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_state(ctx);
        self.poll_custom_sites(ctx);
        self.poll_optimize_requests(ctx);
        self.poll_monitor(ctx);
        self.poll_service_action(ctx);
        self.track_service_restart(ctx);

        // Успешное добавление своего сайта: закрываем форму и показываем toast.
        let added = {
            let mut model = lock_model(&self.model);
            model.custom_site_added.take()
        };
        if let Some(added) = added {
            self.site_form.reset();
            lock_model(&self.model).push_notice(
                ToastLevel::Info,
                view_model::custom_site_added_notice(added.kind, &added.name),
            );
            ctx.request_repaint();
        }

        // Успешное изменение своей записи: закрываем форму редактирования и toast.
        let updated = lock_model(&self.model).custom_site_updated.take();
        if let Some(updated) = updated {
            if self.site_form.is_editing(&updated.id) {
                self.site_form.cancel_edit();
            }
            lock_model(&self.model).push_notice(
                ToastLevel::Info,
                view_model::custom_site_updated_notice(updated.kind, &updated.name),
            );
            ctx.request_repaint();
        }

        let show_from_second_instance = self.show_requested.swap(false, Ordering::SeqCst);
        let mut show = show_from_second_instance || self.signals.take_open();
        if self.show_on_first_logic {
            self.show_on_first_logic = false;
            // Скрытый старт без трея: показать окно, чтобы не оставить невидимый процесс.
            show = true;
        }
        if self.hide_on_first_logic {
            self.hide_on_first_logic = false;
            if !show {
                // Страховка скрытого старта: окно не показывается до первого
                // явного запроса «Открыть» из трея или второго запуска.
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }
        if show {
            self.show_window(ctx);
        }

        // В режиме «Системная» следим за сменой темы Windows (раз в 2 с).
        let now_theme = Instant::now();
        if self.theme_mode == ThemeMode::System {
            if now_theme.duration_since(self.last_system_theme_check) >= Duration::from_secs(2) {
                self.last_system_theme_check = now_theme;
                let is_light = settings::system_theme() == ThemeMode::Light;
                if is_light != self.system_is_light {
                    self.system_is_light = is_light;
                    let resolved = Theme::resolve(self.theme_mode, is_light);
                    theme::setup_style(ctx, resolved);
                    sync_native_theme(ctx, resolved);
                    ctx.request_repaint();
                }
            }
            ctx.request_repaint_after(Duration::from_secs(2));
        }
        if self.signals.take_exit() {
            // Выход из трея закрывает только UI; служба и обход продолжают работать.
            self.exiting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if ctx.input(|input| input.viewport().close_requested())
            && !self.exiting
            && self.tray.is_some()
        {
            // Закрытие крестиком сворачивает окно в трей (выход — «Выход» в меню трея/настройках).
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            if !self.tray_hint_shown {
                self.tray_hint_shown = true;
                let mut model = lock_model(&self.model);
                model.push_notice(
                    ToastLevel::Info,
                    "Perehod свёрнут в трей — иконка рядом с часами. Кликните по ней или запустите perehod-ui снова, чтобы открыть окно.",
                );
            }
        }
        self.update_tray();

        // Автоскрытие тостов (6 с для инфо/предупреждений, 10 с для ошибок).
        let now = Instant::now();
        let (removed, next_expiry) = {
            let mut model = lock_model(&self.model);
            let removed = model.prune_toasts(now);
            (removed, model.next_toast_expiry())
        };
        if removed {
            ctx.request_repaint();
        }
        if let Some(expiry) = next_expiry {
            let wait = expiry
                .saturating_duration_since(now)
                .max(Duration::from_millis(50));
            ctx.request_repaint_after(wait);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let model = lock_model(&self.model).clone();
        let palette = theme::palette(ui.ctx());
        let compact_nav = ui.available_width() < 900.0;
        let mut actions = Vec::new();
        if ui.ctx().input(|input| input.key_pressed(egui::Key::Escape)) {
            // Esc закрывает открытую форму/подтверждение, ничего не меняя.
            if self.site_form.open && !model.custom_site_add_pending {
                self.site_form.reset();
                actions.push(UiAction::ClearSiteFormError);
            }
            if self.site_form.editing.is_some() && model.custom_site_update_pending.is_none() {
                self.site_form.cancel_edit();
                actions.push(UiAction::ClearSiteUpdateError);
            }
            self.confirm_delete_site = None;
            self.confirm_remove_subscription = false;
            self.confirm_stop_bypass = false;
            self.confirm_service_action = None;
            {
                let mut model = lock_model(&self.model);
                model.optimize.cancel_risk_confirm();
                model.optimize.set_speed_confirm(false);
                model.optimize.cancel_auto_modal();
                model.optimize.candidates_open = false;
            }
            ui.ctx().request_repaint();
        }
        egui::Panel::left("perehod_nav")
            .exact_size(if compact_nav { 68.0 } else { 232.0 })
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(palette.sidebar)
                    .inner_margin(Margin::same(0)),
            )
            .show(ui, |ui| {
                nav_ui(ui, &model, self.tab, compact_nav, &mut actions);
            });
        egui::CentralPanel::default()
            .frame(Frame::new().fill(palette.bg).inner_margin(Margin::same(0)))
            .show(ui, |ui| {
                Frame::new()
                    .inner_margin(Margin {
                        left: 28,
                        right: 28,
                        top: 22,
                        bottom: 12,
                    })
                    .show(ui, |ui| {
                        header_ui(ui, &model, self.tab);
                    });
                ScrollArea::vertical()
                    .id_salt(match self.tab {
                        Tab::Status => "status_scroll",
                        Tab::Optimize => "optimize_scroll",
                        Tab::Services => "services_scroll",
                        Tab::Telegram => "telegram_scroll",
                        Tab::Diagnostics => "diagnostics_scroll",
                        Tab::Settings => "settings_scroll",
                    })
                    .auto_shrink(egui::Vec2b::new(false, false))
                    .show(ui, |ui| {
                        Frame::new()
                            .inner_margin(Margin {
                                left: 28,
                                right: 28,
                                top: 4,
                                bottom: 24,
                            })
                            .show(ui, |ui| match self.tab {
                                Tab::Status => status_tab(
                                    ui,
                                    &model,
                                    &mut self.confirm_stop_bypass,
                                    &mut self.confirm_service_action,
                                    &mut actions,
                                ),
                                Tab::Optimize => optimize_tab(
                                    ui,
                                    &model,
                                    &mut self.optimize_target_input,
                                    &mut self.confirm_service_action,
                                    &mut actions,
                                ),
                                Tab::Services => services_tab(
                                    ui,
                                    &model,
                                    &mut self.site_form,
                                    &mut self.confirm_delete_site,
                                    &mut self.confirm_service_action,
                                    &mut actions,
                                ),
                                Tab::Telegram => telegram_tab(
                                    ui,
                                    &model,
                                    &mut self.confirm_service_action,
                                    &mut actions,
                                ),
                                Tab::Diagnostics => diagnostics_tab(ui, &model, &mut actions),
                                Tab::Settings => {
                                    let mut ctx = SettingsTabContext {
                                        theme_mode: self.theme_mode,
                                        system_is_light: self.system_is_light,
                                        autostart_status: &self.autostart_status,
                                        subscription_input: &mut self.subscription_input,
                                        confirm_remove_subscription: &mut self
                                            .confirm_remove_subscription,
                                        confirm_service_action: &mut self.confirm_service_action,
                                    };
                                    settings_tab(ui, &model, &mut ctx, &mut actions);
                                }
                            });
                    });
            });
        toasts_ui(ui.ctx(), &model, &mut actions);
        self.apply_actions(ui.ctx(), actions);
        if model.pick_is_running() {
            // Анимация спиннера и прогресс-бара во время подбора стратегии.
            ui.ctx().request_repaint_after(Duration::from_millis(120));
        }
        if model.optimize.run_active() || model.optimize.monitor.active {
            // Прогресс замера/монитора: обновление UI не чаще 5 Гц.
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        } else if model.optimize.pending.is_some() {
            // Обратный отсчёт «Оставить / Вернуть как было» — раз в ~0.5 с.
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }
}

fn lock_model(model: &Arc<Mutex<UiModel>>) -> MutexGuard<'_, UiModel> {
    model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_title_contains_brand_and_author() {
        assert!(WINDOW_TITLE.contains("Perehod"));
        assert!(WINDOW_TITLE.contains("Переход"));
        assert!(WINDOW_TITLE.contains(view_model::AUTHOR_CREDIT));
        assert!(WINDOW_TITLE.contains("by Lirege"));
    }
}
