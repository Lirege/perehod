//! Окно egui/eframe: экраны «Статус», «Сервисы», «Telegram», «Диагностика»,
//! «Настройки», сворачивание в трей и обработка действий пользователя.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Layout, Margin,
    RichText, ScrollArea, Sense, Stroke, Ui, Vec2,
};
use perehod_common::{
    CoreState, CustomSiteKind, CustomSiteView, LogLevel, Mode, PickProgressState, QuicPolicy,
    ServiceRoute, ServiceStateView, TelegramBridgeState, ToastLevel,
};
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::ipc_client::{classify_subscription_input, IpcClient, IpcClientConfig, IpcCommand};
use crate::model::{ConnectionState, UiModel};
use crate::settings::{
    self, AutostartStatus, RegRoot, ServiceAction, ThemeMode, UiSettings,
    UI_SETTINGS_SCHEMA_VERSION,
};
use crate::single_instance::{ShowEvent, ShowWatcher, UI_SHOW_EVENT};
use crate::theme::{self, ButtonStyle, Theme};
use crate::tray::{TrayHandle, TraySignals};
use crate::view_model::{self, ServiceGroup, StatusColor, Tab};

/// Заголовок главного окна (включает авторскую подпись).
pub const WINDOW_TITLE: &str = "Perehod — Переход · by Lirege";

/// Действие пользователя в интерфейсе, применяемое после отрисовки кадра.
enum UiAction {
    SelectTab(Tab),
    Send(IpcCommand),
    Notice(String),
    Info(String),
    DismissToast(u64),
    ClearToasts,
    OpenTelegramLink(String),
    OpenReportFolder(String),
    RetryConnection,
    SetThemeMode(ThemeMode),
    SetAutostart(bool),
    ControlService(ServiceAction),
    ClearSiteFormError,
    ExitApp,
}

/// Локальное состояние формы добавления своего сайта/приложения.
#[derive(Debug, Clone, Default)]
struct SiteFormState {
    open: bool,
    name: String,
    kind: CustomSiteKind,
    domains: String,
}

impl SiteFormState {
    fn reset(&mut self) {
        self.open = false;
        self.name.clear();
        self.domains.clear();
        self.kind = CustomSiteKind::Site;
    }
}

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
        let (connected, pick_running, revision) = {
            let model = lock_model(&self.model);
            (
                model.is_connected(),
                model.pick_is_running(),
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
        if pick_running {
            // Спиннер и прогресс-бар обновляются плавно, а к моменту следующего
            // опроса (400 мс) будим logic точно в срок.
            let wait = if self.pending_state_poll.is_some() {
                Duration::from_millis(250)
            } else {
                until_poll.min(Duration::from_millis(250))
            };
            ctx.request_repaint_after(wait);
        } else {
            ctx.request_repaint_after(until_poll);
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
                    self.confirm_stop_bypass = false;
                    self.tab = tab;
                }
                UiAction::Send(command) => {
                    let is_cancel_pick = matches!(command, IpcCommand::CancelPick);
                    let is_proxy_import = matches!(command, IpcCommand::ProxyImport(_));
                    let is_telegram_disconnect = matches!(command, IpcCommand::TelegramDisconnect);
                    let is_set_mode_off = matches!(command, IpcCommand::SetMode(Mode::Off));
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
            self.confirm_delete_site = None;
            self.confirm_remove_subscription = false;
            self.confirm_stop_bypass = false;
            self.confirm_service_action = None;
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
    }
}

fn lock_model(model: &Arc<Mutex<UiModel>>) -> MutexGuard<'_, UiModel> {
    model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn tab_header(tab: Tab) -> (&'static str, &'static str) {
    match tab {
        Tab::Status => ("Статус", "Что сейчас происходит и что можно сделать"),
        Tab::Services => (
            "Сервисы",
            "Какие сайты и приложения обходить и каким маршрутом",
        ),
        Tab::Telegram => (
            "Telegram",
            "Мост для Telegram Desktop: текст и медиа без блокировок",
        ),
        Tab::Diagnostics => (
            "Диагностика",
            "Движки, пробы и журнал — для проверки и отчёта",
        ),
        Tab::Settings => ("Настройки", "Оформление, автозапуск, подписка и служба"),
    }
}

fn hero_dot(ui: &mut Ui, status: StatusColor) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let color = theme::status_color(ui.ctx(), status);
        let center = rect.center();
        ui.painter()
            .circle_filled(center, 19.0, theme::tint(color, 0.16));
        ui.painter()
            .circle_stroke(center, 19.0, Stroke::new(1.0, theme::tint(color, 0.35)));
        ui.painter().circle_filled(center, 11.0, color);
    }
    response
}

fn paint_logo(ui: &mut Ui) {
    let p = theme::palette(ui.ctx());
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), p.accent);
    let center = rect.center();
    let stroke = Stroke::new(2.2, p.accent_dark);
    // Две встречные стрелки — символ «перехода» трафика.
    painter.line_segment(
        [
            egui::pos2(center.x - 9.0, center.y - 4.0),
            egui::pos2(center.x + 8.0, center.y - 4.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x + 3.5, center.y - 8.5),
            egui::pos2(center.x + 8.0, center.y - 4.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x + 3.5, center.y + 0.5),
            egui::pos2(center.x + 8.0, center.y - 4.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x - 8.0, center.y + 4.0),
            egui::pos2(center.x + 9.0, center.y + 4.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x - 3.5, center.y + 8.5),
            egui::pos2(center.x - 8.0, center.y + 4.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x - 3.5, center.y - 0.5),
            egui::pos2(center.x - 8.0, center.y + 4.0),
        ],
        stroke,
    );
}

fn paint_nav_icon(
    painter: &egui::Painter,
    center: egui::Pos2,
    tab: Tab,
    color: Color32,
    knob_fill: Color32,
) {
    let stroke = Stroke::new(1.8, color);
    match tab {
        Tab::Status => {
            painter.circle_stroke(center, 6.5, stroke);
            painter.circle_filled(center, 2.6, color);
        }
        Tab::Services => {
            for dx in [-4.5_f32, 1.5_f32] {
                for dy in [-4.5_f32, 1.5_f32] {
                    let rect = egui::Rect::from_min_size(
                        egui::pos2(center.x + dx, center.y + dy),
                        Vec2::splat(3.6),
                    );
                    painter.rect_filled(rect, CornerRadius::same(1), color);
                }
            }
        }
        Tab::Telegram => {
            let points = vec![
                egui::pos2(center.x - 7.0, center.y - 1.0),
                egui::pos2(center.x + 7.0, center.y - 6.0),
                egui::pos2(center.x + 1.0, center.y + 6.5),
                egui::pos2(center.x - 1.5, center.y + 1.5),
            ];
            painter.add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
        }
        Tab::Diagnostics => {
            let bars = [(-5.0_f32, 7.0_f32), (0.0, 12.0), (5.0, 5.0)];
            for (dx, height) in bars {
                let rect = egui::Rect::from_min_size(
                    egui::pos2(center.x + dx - 1.6, center.y + 6.0 - height),
                    egui::vec2(3.2, height),
                );
                painter.rect_filled(rect, CornerRadius::same(1), color);
            }
        }
        Tab::Settings => {
            for (i, dy) in [-5.0_f32, 0.0, 5.0].into_iter().enumerate() {
                painter.line_segment(
                    [
                        egui::pos2(center.x - 6.5, center.y + dy),
                        egui::pos2(center.x + 6.5, center.y + dy),
                    ],
                    stroke,
                );
                let knob_x = match i {
                    0 => center.x + 2.5,
                    1 => center.x - 2.5,
                    _ => center.x + 0.5,
                };
                painter.circle_filled(egui::pos2(knob_x, center.y + dy), 2.0, knob_fill);
                painter.circle_stroke(egui::pos2(knob_x, center.y + dy), 2.0, stroke);
            }
        }
    }
}

fn nav_item(ui: &mut Ui, tab: Tab, active: bool, compact: bool) -> egui::Response {
    let p = theme::palette(ui.ctx());
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 42.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if active {
            theme::tint(p.accent, 0.14)
        } else if response.hovered() {
            p.surface
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
        }
        if active {
            let bar = egui::Rect::from_min_size(
                egui::pos2(rect.left(), rect.top() + 10.0),
                egui::vec2(3.0, rect.height() - 20.0),
            );
            ui.painter()
                .rect_filled(bar, CornerRadius::same(2), p.accent);
        }
        let icon_color = if active {
            p.accent
        } else if response.hovered() {
            p.text
        } else {
            p.text_muted
        };
        if compact {
            paint_nav_icon(ui.painter(), rect.center(), tab, icon_color, p.sidebar);
        } else {
            paint_nav_icon(
                ui.painter(),
                egui::pos2(rect.left() + 24.0, rect.center().y),
                tab,
                icon_color,
                p.sidebar,
            );
            let text_color = if active {
                p.text
            } else if response.hovered() {
                p.text_soft
            } else {
                p.text_muted
            };
            ui.painter().text(
                egui::pos2(rect.left() + 44.0, rect.center().y),
                Align2::LEFT_CENTER,
                tab.title(),
                FontId::proportional(14.5),
                text_color,
            );
        }
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(9),
                Stroke::new(2.0, p.accent),
                egui::StrokeKind::Inside,
            );
        }
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, active, tab.title()));
    if active {
        response.on_hover_cursor(CursorIcon::Default)
    } else {
        response.on_hover_cursor(CursorIcon::PointingHand)
    }
}

fn nav_ui(ui: &mut Ui, model: &UiModel, current: Tab, compact: bool, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .inner_margin(if compact {
            Margin {
                left: 8,
                right: 8,
                top: 14,
                bottom: 10,
            }
        } else {
            Margin {
                left: 14,
                right: 14,
                top: 18,
                bottom: 16,
            }
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if compact {
                ui.vertical_centered(|ui| {
                    paint_logo(ui);
                });
                ui.add_space(14.0);
            } else {
                ui.horizontal(|ui| {
                    paint_logo(ui);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new("Perehod").size(20.0).color(p.text));
                        ui.label(RichText::new("Переход").size(12.5).color(p.text_muted));
                    });
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    Frame::new()
                        .fill(theme::tint(p.accent, 0.12))
                        .stroke(Stroke::new(1.0, theme::tint(p.accent, 0.32)))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(view_model::AUTHOR_CREDIT)
                                    .size(11.5)
                                    .color(p.accent),
                            );
                        });
                });
                ui.add_space(20.0);
            }
            for tab in Tab::ALL {
                let response = nav_item(ui, tab, current == tab, compact);
                let response = if compact {
                    response.on_hover_text(tab.title())
                } else {
                    response
                };
                if response.clicked() && current != tab {
                    actions.push(UiAction::SelectTab(tab));
                }
                ui.add_space(4.0);
            }
        });

    // Нижняя часть панели: подключение, версия службы и авторская подпись.
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        Frame::new()
            .inner_margin(if compact {
                Margin {
                    left: 8,
                    right: 8,
                    top: 10,
                    bottom: 12,
                }
            } else {
                Margin {
                    left: 14,
                    right: 14,
                    top: 10,
                    bottom: 14,
                }
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if compact {
                    ui.vertical_centered(|ui| {
                        let dot = theme::status_dot(
                            ui,
                            view_model::connection_color(&model.connection),
                            10.0,
                        );
                        dot.on_hover_text(view_model::connection_label(&model.connection));
                    });
                    ui.add_space(8.0);
                    ui.separator();
                    return;
                }
                ui.label(
                    RichText::new(view_model::AUTHOR_CREDIT)
                        .size(11.5)
                        .color(p.accent),
                );
                ui.add_space(4.0);
                let version_text = match &model.daemon_version {
                    Some(version) => format!("Служба {version}"),
                    None => "Служба не найдена".to_owned(),
                };
                ui.label(RichText::new(version_text).size(11.5).color(p.text_dim));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    theme::status_dot(ui, view_model::connection_color(&model.connection), 9.0);
                    ui.label(
                        RichText::new(view_model::connection_label(&model.connection))
                            .size(12.5)
                            .color(p.text_soft),
                    );
                });
                ui.add_space(10.0);
                ui.separator();
            });
    });
}

fn header_ui(ui: &mut Ui, model: &UiModel, tab: Tab) {
    let p = theme::palette(ui.ctx());
    let (title, subtitle) = tab_header(tab);
    let total = ui.available_width();
    let pill_width = (total * 0.34).clamp(170.0, 230.0);
    let left_width = (total - pill_width - 12.0).max(160.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(left_width, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_width(left_width);
                ui.label(RichText::new(title).size(24.0).color(p.text));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(subtitle).size(13.0).color(p.text_muted)).wrap(),
                );
            },
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let status = view_model::tray_status_color(&model.connection, model.snapshot.as_ref());
            let label = view_model::header_status_label(&model.connection, model.snapshot.as_ref());
            theme::status_pill(ui, &label, status);
        });
    });
}

/// Сообщает окну выбранную тему, чтобы заголовок окна и системные элементы
/// (например, рамка в Windows) совпадали с темой приложения.
fn sync_native_theme(ctx: &egui::Context, theme: Theme) {
    let system_theme = match theme {
        Theme::Light => egui::SystemTheme::Light,
        Theme::Dark => egui::SystemTheme::Dark,
    };
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(system_theme));
}

fn toasts_ui(ctx: &egui::Context, model: &UiModel, actions: &mut Vec<UiAction>) {
    if model.toasts.is_empty() {
        return;
    }
    let p = theme::palette(ctx);
    egui::Area::new(egui::Id::unique("perehod_toasts"))
        .order(egui::Order::Foreground)
        .anchor(Align2::RIGHT_TOP, egui::vec2(-18.0, 18.0))
        .interactable(true)
        .show(ctx, |ui| {
            ui.set_width(340.0);
            // Фиксированная высота обязательна: `with_layout` с выравниванием
            // по центру в auto-sized `Area` иначе бесконечно растягивает его
            // по вертикали, и уведомление уезжает за пределы окна.
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 24.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    if theme::button(
                        ui,
                        "Очистить",
                        ButtonStyle::Ghost,
                        true,
                        Vec2::new(0.0, 24.0),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::ClearToasts);
                    }
                },
            );
            ui.add_space(4.0);
            for toast in &model.toasts {
                let color = view_model::toast_level_color(toast.level);
                let accent = p.status_color(color);
                let level = view_model::toast_level_label(toast.level);
                Frame::new()
                    .fill(p.card)
                    .stroke(Stroke::new(1.0, theme::tint(accent, 0.5)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            theme::status_dot(ui, color, 8.0);
                            ui.label(RichText::new(level).size(11.5).color(accent));
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), 22.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    if theme::button(
                                        ui,
                                        "×",
                                        ButtonStyle::Ghost,
                                        true,
                                        Vec2::new(24.0, 22.0),
                                    )
                                    .on_hover_text("Закрыть уведомление")
                                    .clicked()
                                    {
                                        actions.push(UiAction::DismissToast(toast.id));
                                    }
                                },
                            );
                        });
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(RichText::new(&toast.text).size(13.0).color(p.text))
                                .wrap(),
                        );
                    });
                ui.add_space(8.0);
            }
        });
}

fn unavailable_card(
    ui: &mut Ui,
    model: &UiModel,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let service_pending = model.service_action_pending;
    match &model.connection {
        ConnectionState::Disconnected { reason } => {
            theme::accent_card(ui, p.red, |ui| {
                ui.horizontal_top(|ui| {
                    hero_dot(ui, StatusColor::Gray);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Служба недоступна")
                                .size(22.0)
                                .color(p.text),
                        );
                        ui.add_space(3.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Perehod UI запущен, но не может связаться со службой perehod-daemon. Пока связи нет, обход не работает — обычный интернет при этом доступен.",
                                )
                                .size(13.5)
                                .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    });
                });
                ui.add_space(14.0);
                Frame::new()
                    .fill(p.bg_deep)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Как запустить службу")
                                .size(13.0)
                                .color(p.text_soft),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::SERVICE_INSTALL_HINT)
                                    .size(13.0)
                                    .color(p.text_muted),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Причина: {reason}"))
                                .size(12.0)
                                .color(p.text_dim),
                        );
                    });
                ui.add_space(12.0);
                if *confirm_service == Some(ServiceAction::Start) {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Запустить службу Perehod? Потребуются права администратора (запрос UAC). После запуска обход и Telegram заработают автоматически.",
                            )
                            .size(12.5)
                            .color(p.yellow),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if theme::primary_button(
                            ui,
                            "Запустить службу",
                            !service_pending,
                            Vec2::new(0.0, 36.0),
                        )
                        .clicked()
                        {
                            *confirm_service = None;
                            actions.push(UiAction::ControlService(ServiceAction::Start));
                            ui.ctx().request_repaint();
                        }
                        if theme::button(
                            ui,
                            "Отмена",
                            ButtonStyle::Ghost,
                            !service_pending,
                            Vec2::new(0.0, 36.0),
                        )
                        .clicked()
                        {
                            *confirm_service = None;
                            ui.ctx().request_repaint();
                        }
                        if service_pending {
                            ui.spinner();
                            theme::caption(ui, "Отправляем команду…");
                        }
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        if theme::secondary_button(
                            ui,
                            "Повторить подключение",
                            true,
                            Vec2::new(0.0, 36.0),
                        )
                        .on_hover_text(
                            "Сбросить задержку и сразу повторить подключение и рукопожатие",
                        )
                        .clicked()
                        {
                            actions.push(UiAction::RetryConnection);
                        }
                        ui.add_space(6.0);
                        let start = theme::primary_button(
                            ui,
                            "Запустить службу…",
                            !service_pending,
                            Vec2::new(0.0, 36.0),
                        );
                        let start = if service_pending {
                            start.on_hover_text("Команда уже отправляется…")
                        } else {
                            start
                        };
                        if start.clicked() {
                            *confirm_service = Some(ServiceAction::Start);
                            ui.ctx().request_repaint();
                        }
                        if service_pending {
                            ui.spinner();
                            theme::caption(ui, "Отправляем команду…");
                        } else {
                            ui.add_space(6.0);
                            theme::caption(
                                ui,
                                "Приложение переподключается само, как только служба запустится.",
                            );
                        }
                    });
                }
            });
        }
        ConnectionState::Connecting => {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Подключение к службе…")
                            .size(15.0)
                            .color(p.text),
                    );
                });
                ui.add_space(4.0);
                theme::caption(ui, "Проверяем связь с perehod-daemon.");
            });
        }
        ConnectionState::Connected => {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Ожидание состояния службы…")
                            .size(15.0)
                            .color(p.text),
                    );
                });
                ui.add_space(4.0);
                theme::caption(ui, "Служба подключена, получаем первый снимок состояния.");
            });
        }
    }
}

fn pick_progress_card(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let cancel_requested = model.pick_cancel_requested;
    let running_pick = model
        .pick
        .as_ref()
        .filter(|pick| pick.state == PickProgressState::Running);
    theme::accent_card(ui, p.accent, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Подбор стратегии");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::status_pill(ui, "Идёт подбор", StatusColor::Yellow);
            });
        });
        ui.add_space(10.0);
        match running_pick {
            Some(pick) => {
                let fraction = view_model::pick_progress_fraction(pick);
                let percent = format!("{:.0}%", (fraction * 100.0).clamp(0.0, 100.0));
                let bar_width = (ui.available_width() - 64.0).max(80.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::ProgressBar::new(fraction)
                            .desired_width(bar_width)
                            .desired_height(14.0)
                            .fill(p.accent)
                            .corner_radius(CornerRadius::same(7)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(percent).size(12.5).color(p.text_muted));
                    });
                });
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::pick_progress_line(pick))
                            .size(14.5)
                            .color(p.text),
                    )
                    .wrap(),
                );
            }
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Запускаем подбор стратегий…")
                            .size(14.5)
                            .color(p.text),
                    );
                });
                ui.add_space(4.0);
                theme::caption(ui, "Первый прогресс появится через пару секунд.");
            }
        }
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Перебираем профили и проверяем YouTube и Discord — это может занять 1–2 минуты. Окно можно свернуть в трей, подбор продолжится.",
                )
                .size(12.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            let cancel_label = if cancel_requested {
                "Отмена…"
            } else {
                "Отменить подбор"
            };
            let cancel = theme::danger_button(
                ui,
                cancel_label,
                connected && !cancel_requested,
                Vec2::new(0.0, 36.0),
            );
            if cancel.clicked() {
                actions.push(UiAction::Send(IpcCommand::CancelPick));
            }
            ui.add_space(4.0);
            if cancel_requested {
                theme::caption(ui, "Отмена запрошена — дождитесь завершения подбора.");
            } else {
                theme::caption(
                    ui,
                    "Отмена не меняет режим и текущие маршруты — подбор просто остановится.",
                );
            }
        });
    });
    ui.add_space(12.0);
}

fn status_tab(
    ui: &mut Ui,
    model: &UiModel,
    confirm_stop: &mut bool,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let snapshot = model.snapshot.as_ref();
    if !connected || snapshot.is_none() {
        ui.add_space(4.0);
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    let Some(snapshot) = snapshot else {
        return;
    };

    let status = view_model::tray_status_color(&model.connection, Some(snapshot));
    let status_color = p.status_color(status);
    let title = view_model::hero_title(&model.connection, Some(snapshot));
    let subtitle = view_model::hero_subtitle(&model.connection, Some(snapshot));
    let pick_running = model.pick_is_running();

    theme::accent_card(ui, status_color, |ui| {
        ui.horizontal_top(|ui| {
            hero_dot(ui, status);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(26.0).color(p.text));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(subtitle).size(13.5).color(p.text_muted)).wrap(),
                );
            });
        });
        ui.add_space(16.0);

        let gap = 10.0;
        let metric_width = ((ui.available_width() - gap * 2.0) / 3.0 - 1.0).max(120.0);
        let health_value = view_model::health_headline(&snapshot.health);
        let health_hint = view_model::health_detail(&snapshot.health);
        let health_color = p.status_color(view_model::health_color(&snapshot.health));
        let strategy = view_model::active_strategy_label(snapshot);
        let strategy_hint = view_model::active_services_hint(snapshot);
        let mode_value = view_model::mode_label(snapshot.mode);
        let mode_hint = view_model::mode_description(snapshot.mode);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            theme::metric_card(ui, metric_width, "Режим", mode_value, mode_hint, p.text);
            theme::metric_card(
                ui,
                metric_width,
                "Здоровье",
                &health_value,
                &health_hint,
                health_color,
            );
            theme::metric_card(
                ui,
                metric_width,
                "Стратегия",
                &strategy,
                &strategy_hint,
                p.accent,
            );
        });
    });
    ui.add_space(12.0);

    if pick_running {
        pick_progress_card(ui, model, actions);
    }

    // Управление: режим и главные действия.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Режим работы");
        ui.add_space(6.0);
        let modes = [Mode::Auto, Mode::Dpi, Mode::Off];
        let labels = [
            view_model::mode_label(Mode::Auto),
            view_model::mode_label(Mode::Dpi),
            view_model::mode_label(Mode::Off),
        ];
        let selected = modes
            .iter()
            .position(|mode| *mode == snapshot.mode)
            .unwrap_or(0);
        if let Some(index) = theme::segmented(ui, &labels, selected, connected && !pick_running) {
            if modes[index] != snapshot.mode {
                actions.push(UiAction::Send(IpcCommand::SetMode(modes[index])));
            }
        }
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Авто — DPI-обход и VPN-фолбэк по подписке. Только DPI — без VPN. Выкл — весь трафик идёт напрямую.",
                )
                .size(12.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
        if pick_running {
            ui.add_space(4.0);
            theme::caption(ui, "Смена режима недоступна, пока идёт подбор.");
        }
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(12.0);

        let bypass_running =
            !matches!(snapshot.core_state, CoreState::Off) || snapshot.mode != Mode::Off;
        if pick_running {
            *confirm_stop = false;
        }
        ui.horizontal_wrapped(|ui| {
            let pick_label = if pick_running {
                "Идёт подбор…"
            } else {
                "Подобрать и включить"
            };
            let pick = theme::primary_button(
                ui,
                pick_label,
                connected && !pick_running,
                Vec2::new(0.0, 46.0),
            );
            let pick = if pick_running {
                pick.on_hover_text(
                    "Идёт подбор стратегий — дождитесь завершения или отмените подбор",
                )
            } else if !connected {
                pick.on_hover_text("Служба недоступна")
            } else {
                pick
            };
            if pick.clicked() {
                actions.push(UiAction::Send(IpcCommand::PickStrategy { services: None }));
            }
            ui.add_space(6.0);
            if pick_running {
                let cancel_requested = model.pick_cancel_requested;
                let label = if cancel_requested {
                    "Отмена…"
                } else {
                    "Отменить подбор"
                };
                let cancel = theme::danger_button(
                    ui,
                    label,
                    connected && !cancel_requested,
                    Vec2::new(0.0, 46.0),
                );
                if cancel.clicked() {
                    actions.push(UiAction::Send(IpcCommand::CancelPick));
                }
            } else {
                let stop_label = if *confirm_stop {
                    "Точно остановить обход?"
                } else {
                    "Остановить обход"
                };
                let stop = theme::danger_button(
                    ui,
                    stop_label,
                    connected && bypass_running,
                    Vec2::new(0.0, 46.0),
                )
                .on_hover_text("Перевести весь трафик напрямую");
                if stop.clicked() {
                    if *confirm_stop {
                        *confirm_stop = false;
                        actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Off)));
                    } else {
                        *confirm_stop = true;
                    }
                    ui.ctx().request_repaint();
                }
                if *confirm_stop {
                    ui.add_space(4.0);
                    if theme::button(ui, "Отмена", ButtonStyle::Ghost, true, Vec2::new(0.0, 46.0))
                        .clicked()
                    {
                        *confirm_stop = false;
                        ui.ctx().request_repaint();
                    }
                }
            }
        });
        if pick_running {
            ui.add_space(8.0);
            theme::caption(
                ui,
                "Подбор можно отменить — текущий режим и маршруты не изменятся.",
            );
        } else if *confirm_stop {
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Обход будет выключен — весь трафик пойдёт напрямую. Нажмите «Точно остановить обход?» ещё раз или «Отмена».",
                    )
                    .size(12.5)
                    .color(p.yellow),
                )
                .wrap(),
            );
        } else if bypass_running {
            ui.add_space(8.0);
            theme::caption(
                ui,
                "«Остановить обход» выключит DPI и VPN — трафик пойдёт напрямую. Служба продолжит работать.",
            );
        } else {
            ui.add_space(8.0);
            theme::caption(ui, "Обход уже выключен — трафик идёт напрямую.");
        }
        if !pick_running {
            if let Some(pick) = model.pick.as_ref() {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    theme::status_dot(ui, view_model::pick_state_color(pick.state), 8.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(view_model::pick_completion_notice(pick).1)
                                .size(12.5)
                                .color(p.text_muted),
                        )
                        .wrap(),
                    );
                });
            }
        }
    });
    ui.add_space(12.0);

    // Активные маршруты.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Активные маршруты");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let enabled = snapshot
                    .services
                    .iter()
                    .filter(|service| service.enabled)
                    .count();
                theme::pill(ui, format!("{enabled} вкл."), p.accent);
            });
        });
        ui.add_space(8.0);
        let active: Vec<&ServiceStateView> = snapshot
            .services
            .iter()
            .filter(|service| service.enabled)
            .collect();
        if active.is_empty() {
            ui.label(
                RichText::new("Пока всё идёт напрямую")
                    .size(14.0)
                    .color(p.text_soft),
            );
            ui.add_space(2.0);
            theme::caption(ui, "Нет включённых сервисов — весь трафик идёт без обхода.");
        } else {
            let all_direct = view_model::all_routes_direct(snapshot);
            if all_direct {
                ui.label(
                    RichText::new("Пока всё идёт напрямую")
                        .size(14.0)
                        .color(p.text_soft),
                );
                ui.add_space(2.0);
                theme::caption(
                    ui,
                    "Сервисы включены, но обход к ним пока не применяется — нажмите «Подобрать и включить».",
                );
                ui.add_space(8.0);
            }
            for (index, service) in active.iter().enumerate() {
                let route_color = if service.route == ServiceRoute::Direct {
                    p.text_muted
                } else {
                    p.accent
                };
                Frame::new()
                    .fill(p.bg_deep)
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            theme::status_dot(ui, view_model::service_status_color(service), 9.0);
                            ui.label(
                                RichText::new(view_model::service_title(&service.id))
                                    .size(14.0)
                                    .color(p.text),
                            );
                            ui.add_space(4.0);
                            theme::pill(ui, view_model::route_label(service.route), route_color);
                            let runtime_color =
                                p.status_color(view_model::runtime_color(&service.runtime));
                            ui.label(
                                RichText::new(view_model::runtime_label(&service.runtime))
                                    .size(12.5)
                                    .color(runtime_color),
                            );
                        });
                    });
                if index + 1 < active.len() {
                    ui.add_space(6.0);
                }
            }
        }
        ui.add_space(8.0);
        let custom_enabled = model
            .custom_sites
            .iter()
            .filter(|site| site.enabled)
            .count();
        if theme::button(
            ui,
            &format!("Свои сайты и приложения: {custom_enabled} в обходе →"),
            ButtonStyle::Ghost,
            true,
            Vec2::new(0.0, 28.0),
        )
        .clicked()
        {
            actions.push(UiAction::SelectTab(Tab::Services));
        }
    });
    ui.add_space(12.0);

    // Здоровье.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Здоровье");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let headline = view_model::health_headline(&snapshot.health);
                theme::status_badge(ui, &headline, view_model::health_color(&snapshot.health));
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            theme::status_dot(ui, view_model::health_color(&snapshot.health), 10.0);
            ui.label(
                RichText::new(view_model::health_summary(&snapshot.health))
                    .size(14.0)
                    .color(p.text_soft),
            );
        });
        ui.add_space(8.0);
        if let Some(at) = snapshot.health.last_check_at.as_deref() {
            let time = view_model::format_rfc3339_time(at);
            if time != "—" {
                ui.label(
                    RichText::new(format!("Последняя проверка: {time}"))
                        .size(12.5)
                        .color(p.text_muted),
                );
            }
        }
        if let Some(class) = snapshot.health.last_failure {
            ui.label(
                RichText::new(format!(
                    "Последний сбой: {}",
                    view_model::probe_class_label(class)
                ))
                .size(12.5)
                .color(p.yellow),
            );
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Perehod проверяет связь сам; при сбое обход отключается, чтобы интернет не пропал.",
        );
    });
}

fn services_tab(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    confirm_delete: &mut Option<String>,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    if !model.connection.is_connected() || model.snapshot.is_none() {
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    let Some(snapshot) = &model.snapshot else {
        return;
    };
    if snapshot.services.is_empty() {
        theme::card(ui, |ui| {
            let p = theme::palette(ui.ctx());
            ui.label(
                RichText::new("Служба не вернула список сервисов")
                    .size(14.0)
                    .color(p.text_soft),
            );
            ui.add_space(2.0);
            theme::caption(ui, "Попробуйте обновить состояние чуть позже.");
        });
        ui.add_space(4.0);
    } else {
        let enabled_count = snapshot
            .services
            .iter()
            .filter(|service| service.enabled)
            .count();
        theme::caption(
            ui,
            &format!(
                "Включено сервисов: {enabled_count} из {}",
                snapshot.services.len()
            ),
        );
        ui.add_space(4.0);
    }

    // «Основные» → «Мои сайты и приложения» → «Контрольные» → «Каталог».
    render_service_group(ui, snapshot, model, ServiceGroup::Main, actions);
    custom_sites_section(ui, model, site_form, confirm_delete, actions);
    render_service_group(ui, snapshot, model, ServiceGroup::Control, actions);
    render_service_group(ui, snapshot, model, ServiceGroup::Catalog, actions);
}

fn render_service_group(
    ui: &mut Ui,
    snapshot: &perehod_common::GetStateResult,
    model: &UiModel,
    group: ServiceGroup,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let services: Vec<&ServiceStateView> = snapshot
        .services
        .iter()
        .filter(|service| view_model::service_group(&service.id) == group)
        .collect();
    if services.is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(view_model::service_group_title(group))
                .size(17.0)
                .color(p.text),
        );
        let group_enabled = services.iter().filter(|service| service.enabled).count();
        theme::pill(
            ui,
            format!("{group_enabled} из {}", services.len()),
            p.text_muted,
        );
    });
    ui.add_space(2.0);
    ui.add(
        egui::Label::new(
            RichText::new(view_model::service_group_hint(group))
                .size(12.0)
                .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(8.0);
    for service in services {
        service_card(ui, service, model, actions);
        ui.add_space(8.0);
    }
}

fn service_card(
    ui: &mut Ui,
    service: &ServiceStateView,
    model: &UiModel,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let is_control = view_model::service_group(&service.id) == ServiceGroup::Control;
    let connected = model.connection.is_connected();
    let has_subscription = model
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.subscription.configured);
    let probing_this = model.service_probing.as_deref() == Some(service.id.as_str());
    let any_probing = model.service_probing.is_some();
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::status_dot(ui, view_model::service_status_color(service), 10.0);
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::service_title(&service.id))
                        .size(16.0)
                        .color(p.text),
                )
                .truncate(),
            );
            ui.label(
                RichText::new(&service.id)
                    .size(11.5)
                    .color(p.text_dim)
                    .monospace(),
            );
            if is_control {
                theme::pill(ui, "контрольный", p.indigo);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let runtime_text = view_model::runtime_label(&service.runtime);
                theme::status_badge(
                    ui,
                    &runtime_text,
                    view_model::runtime_color(&service.runtime),
                );
                ui.add_space(8.0);
                let mut enabled = if is_control { true } else { service.enabled };
                let toggle = theme::toggle_with_enabled(ui, &mut enabled, connected && !is_control);
                let toggle = if is_control {
                    toggle.on_hover_text("Контрольный сервис всегда включён и идёт напрямую")
                } else {
                    toggle
                };
                if !is_control && toggle.changed() {
                    actions.push(UiAction::Send(IpcCommand::SetService {
                        id: service.id.clone(),
                        enabled: Some(enabled),
                        route: None,
                    }));
                }
                ui.add_space(6.0);
                let shown_enabled = is_control || service.enabled;
                ui.label(
                    RichText::new(if shown_enabled { "Вкл" } else { "Выкл" })
                        .size(12.0)
                        .color(if shown_enabled {
                            p.text_soft
                        } else {
                            p.text_dim
                        }),
                );
            });
        });
        ui.add_space(10.0);
        if is_control {
            ui.label(
                RichText::new("Маршрут: всегда напрямую — контрольный сервис")
                    .size(13.0)
                    .color(p.text_muted),
            );
            ui.add_space(4.0);
            theme::caption(
                ui,
                "Защищённый сервис: маршрут заблокирован и всегда идёт напрямую.",
            );
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Маршрут").size(12.5).color(p.text_muted));
                ui.add_space(6.0);
                let routes = [
                    ServiceRoute::Auto,
                    ServiceRoute::Dpi,
                    ServiceRoute::Vpn,
                    ServiceRoute::Direct,
                ];
                let labels = [
                    view_model::route_label(ServiceRoute::Auto),
                    view_model::route_label(ServiceRoute::Dpi),
                    view_model::route_label(ServiceRoute::Vpn),
                    view_model::route_label(ServiceRoute::Direct),
                ];
                let selected = routes
                    .iter()
                    .position(|route| *route == service.route)
                    .unwrap_or(0);
                let disabled_routes: Vec<(usize, &str)> = if has_subscription {
                    Vec::new()
                } else {
                    vec![(2, "Нужна подписка: Настройки → Подписка")]
                };
                if let Some(index) = theme::segmented_with_disabled(
                    ui,
                    &labels,
                    selected,
                    connected,
                    &disabled_routes,
                ) {
                    if routes[index] != service.route {
                        actions.push(UiAction::Send(IpcCommand::SetService {
                            id: service.id.clone(),
                            enabled: None,
                            route: Some(routes[index]),
                        }));
                    }
                }
            });
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let probe_label = if probing_this {
                "Проверяем…"
            } else {
                "Проверить"
            };
            if theme::secondary_button(
                ui,
                probe_label,
                connected && !any_probing,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProbeService {
                    id: service.id.clone(),
                }));
            }
            if probing_this {
                ui.spinner();
            }
            ui.add_space(8.0);
            match model.latest_probe_for(&service.id) {
                Some(record) => {
                    theme::status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                    let mut text = format!(
                        "Последняя проба: {}: {}",
                        record.probe,
                        view_model::probe_result_label(&record.result)
                    );
                    if let Some(at) = record.at.as_deref() {
                        let time = view_model::format_rfc3339_time(at);
                        if time != "—" {
                            text.push_str(&format!(" · {time}"));
                        }
                    }
                    ui.add(
                        egui::Label::new(RichText::new(text).size(12.5).color(p.text_muted)).wrap(),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Проб ещё не было")
                            .size(12.5)
                            .color(p.text_dim),
                    );
                }
            }
        });
    });
}

fn domain_chip(ui: &mut Ui, domain: &str) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .fill(p.bg_deep)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(domain)
                        .monospace()
                        .size(11.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
        });
}

fn custom_sites_section(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    confirm_delete: &mut Option<String>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let enabled_count = model
        .custom_sites
        .iter()
        .filter(|site| site.enabled)
        .count();

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(view_model::CUSTOM_SITES_GROUP_TITLE)
                .size(17.0)
                .color(p.text),
        );
        theme::pill(
            ui,
            view_model::custom_sites_counter_label(enabled_count, model.custom_sites.len()),
            p.accent,
        );
    });
    ui.add_space(2.0);
    ui.add(
        egui::Label::new(
            RichText::new(view_model::CUSTOM_SITES_GROUP_HINT)
                .size(12.0)
                .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(8.0);

    if !site_form.open {
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "+ Добавить сайт или приложение",
                connected && !model.custom_site_add_pending,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                site_form.open = true;
                actions.push(UiAction::ClearSiteFormError);
                ui.ctx().request_repaint();
            }
            if !connected {
                theme::caption(ui, "Служба недоступна — добавление сейчас недоступно.");
            }
        });
        ui.add_space(8.0);
    } else {
        custom_site_form(ui, model, site_form, actions);
        ui.add_space(8.0);
    }

    let loading = model.custom_sites_loading
        || (!model.custom_sites_loaded && model.custom_sites_error.is_none());
    if let Some(error) = model.custom_sites_error.as_deref() {
        Frame::new()
            .fill(theme::tint(p.red, 0.08))
            .stroke(Stroke::new(1.0, theme::tint(p.red, 0.6)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Не удалось загрузить список своих сайтов: {error}"
                            ))
                            .size(12.5)
                            .color(p.red_soft),
                        )
                        .wrap(),
                    );
                    if theme::secondary_button(
                        ui,
                        "Повторить",
                        connected && !model.custom_sites_loading,
                        Vec2::new(0.0, 28.0),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::Send(IpcCommand::CustomSitesList));
                    }
                });
            });
        ui.add_space(8.0);
    }

    if model.custom_sites.is_empty() {
        if loading {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Загружаем список своих сайтов…")
                            .size(13.5)
                            .color(p.text_soft),
                    );
                });
            });
        } else if model.custom_sites_error.is_none() {
            theme::card(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::CUSTOM_SITES_EMPTY_TEXT)
                            .size(14.0)
                            .color(p.text_soft),
                    )
                    .wrap(),
                );
            });
        }
    } else {
        for site in &model.custom_sites {
            custom_site_card(ui, site, model, confirm_delete, actions);
            ui.add_space(8.0);
        }
    }
}

fn custom_site_form(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pending = model.custom_site_add_pending;
    let editable = connected && !pending;
    theme::accent_card(ui, p.accent, |ui| {
        theme::section_title(ui, "Новый сайт или приложение");
        ui.add_space(8.0);
        let labels = ["Сайт", "Приложение"];
        let selected = match site_form.kind {
            CustomSiteKind::Site => 0,
            CustomSiteKind::App => 1,
        };
        if let Some(index) = theme::segmented(ui, &labels, selected, editable) {
            site_form.kind = if index == 0 {
                CustomSiteKind::Site
            } else {
                CustomSiteKind::App
            };
            ui.ctx().request_repaint();
        }
        ui.add_space(10.0);
        ui.label(RichText::new("Название").size(12.5).color(p.text_muted));
        ui.add_space(4.0);
        let name_hint = match site_form.kind {
            CustomSiteKind::Site => "Например, Мой рабочий сайт",
            CustomSiteKind::App => "Например, Notion",
        };
        ui.add_enabled(
            editable,
            egui::TextEdit::singleline(&mut site_form.name)
                .hint_text(name_hint)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(13.5)),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new("Домены или ссылки")
                .size(12.5)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        ui.add_enabled(
            editable,
            egui::TextEdit::multiline(&mut site_form.domains)
                .hint_text("example.com, https://app.example.org, cdn.example.net")
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(13.5)),
        );
        if let Some(error) = model.custom_site_add_error.as_deref() {
            ui.add_space(8.0);
            Frame::new()
                .fill(theme::tint(p.red, 0.08))
                .stroke(Stroke::new(1.0, theme::tint(p.red, 0.65)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(RichText::new(error).size(12.5).color(p.red_soft)).wrap(),
                    );
                });
        }
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::CUSTOM_SITE_DOMAINS_HELPER)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(12.0);
        let can_save =
            editable && !site_form.name.trim().is_empty() && !site_form.domains.trim().is_empty();
        ui.horizontal_wrapped(|ui| {
            let save_label = if pending {
                "Сохранение…"
            } else {
                "Сохранить"
            };
            if theme::primary_button(ui, save_label, can_save, Vec2::new(0.0, 36.0)).clicked() {
                actions.push(UiAction::Send(IpcCommand::CustomSiteAdd {
                    name: site_form.name.trim().to_owned(),
                    kind: site_form.kind,
                    domains: site_form.domains.trim().to_owned(),
                }));
            }
            if pending {
                ui.spinner();
            }
            if theme::secondary_button(ui, "Отмена", !pending, Vec2::new(0.0, 36.0)).clicked()
            {
                site_form.reset();
                actions.push(UiAction::ClearSiteFormError);
            }
            if !connected {
                theme::caption(ui, "Служба недоступна — сохранение сейчас недоступно.");
            }
        });
    });
}

fn custom_site_card(
    ui: &mut Ui,
    site: &CustomSiteView,
    model: &UiModel,
    confirm_delete: &mut Option<String>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let probing_this = model.custom_site_probing.as_deref() == Some(site.id.as_str());
    let any_probing = model.custom_site_probing.is_some();
    let toggling_this = model.custom_site_toggling.as_deref() == Some(site.id.as_str());
    let removing_this = model.custom_site_removing.as_deref() == Some(site.id.as_str());
    let confirming = confirm_delete.as_deref() == Some(site.id.as_str());
    let badge_color = match site.kind {
        CustomSiteKind::Site => p.accent,
        CustomSiteKind::App => p.indigo,
    };
    let dpi_active = model
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| matches!(snapshot.core_state, CoreState::Active));
    let (status_label, status_color) = if !site.enabled {
        ("Выключено", StatusColor::Gray)
    } else if dpi_active {
        ("В обходе", StatusColor::Green)
    } else {
        ("Включится с обходом", StatusColor::Yellow)
    };

    theme::card(ui, |ui| {
        // Название/бейдж/тумблер переносятся на новую строку, если не помещаются.
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(
                ui,
                if site.enabled {
                    StatusColor::Green
                } else {
                    StatusColor::Gray
                },
                10.0,
            );
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(&site.name).size(16.0).color(p.text)).wrap());
            theme::pill(
                ui,
                view_model::custom_site_kind_badge(site.kind),
                badge_color,
            );
            ui.add_space(4.0);
            let mut enabled = site.enabled;
            if theme::toggle_with_enabled(ui, &mut enabled, connected && !toggling_this).changed()
                && !toggling_this
            {
                actions.push(UiAction::Send(IpcCommand::CustomSiteSetEnabled {
                    id: site.id.clone(),
                    enabled,
                }));
            }
            ui.label(
                RichText::new(if site.enabled { "Вкл" } else { "Выкл" })
                    .size(12.0)
                    .color(if site.enabled {
                        p.text_soft
                    } else {
                        p.text_dim
                    }),
            );
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_badge(ui, status_label, status_color);
        });
        ui.add_space(8.0);
        if site.domains.is_empty() {
            ui.label(
                RichText::new("Домены не указаны")
                    .size(12.5)
                    .color(p.text_dim),
            );
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                for domain in &site.domains {
                    domain_chip(ui, domain);
                }
            });
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let probe_label = if probing_this {
                "Проверяем…"
            } else {
                "Проверить"
            };
            if theme::secondary_button(
                ui,
                probe_label,
                connected && !any_probing,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::CustomSiteProbe {
                    id: site.id.clone(),
                }));
            }
            if probing_this {
                ui.spinner();
            }
            ui.add_space(4.0);
            if confirming {
                let remove_label = if removing_this {
                    "Удаляем…"
                } else {
                    "Точно удалить?"
                };
                if theme::danger_button(
                    ui,
                    remove_label,
                    connected && !removing_this,
                    Vec2::new(0.0, 30.0),
                )
                .clicked()
                {
                    *confirm_delete = None;
                    actions.push(UiAction::Send(IpcCommand::CustomSiteRemove {
                        id: site.id.clone(),
                    }));
                    ui.ctx().request_repaint();
                }
                if theme::button(ui, "Отмена", ButtonStyle::Ghost, true, Vec2::new(0.0, 30.0))
                    .clicked()
                {
                    *confirm_delete = None;
                    ui.ctx().request_repaint();
                }
            } else if theme::danger_button(
                ui,
                "Удалить",
                connected && !toggling_this && !removing_this,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                *confirm_delete = Some(site.id.clone());
                ui.ctx().request_repaint();
            }
            if removing_this {
                ui.spinner();
            }
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| match model.latest_custom_site_probe(&site.id) {
            Some(record) => {
                theme::status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Последняя проба: {}",
                            view_model::custom_site_probe_summary(record)
                        ))
                        .size(12.5)
                        .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
            None => {
                ui.label(
                    RichText::new("Проб ещё не было")
                        .size(12.5)
                        .color(p.text_dim),
                );
            }
        });
    });
}

fn step_row(ui: &mut Ui, number: u32, title: &str, hint: &str) {
    let p = theme::palette(ui.ctx());
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
        if ui.is_rect_visible(rect) {
            ui.painter()
                .circle_filled(rect.center(), 12.0, theme::tint(p.accent, 0.16));
            ui.painter().circle_stroke(
                rect.center(),
                12.0,
                Stroke::new(1.0, theme::tint(p.accent, 0.5)),
            );
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                number.to_string(),
                FontId::proportional(12.5),
                p.accent,
            );
        }
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(14.0).color(p.text));
            ui.add(egui::Label::new(RichText::new(hint).size(12.5).color(p.text_muted)).wrap());
        });
    });
    ui.add_space(8.0);
}

fn telegram_tab(
    ui: &mut Ui,
    model: &UiModel,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    if !connected || model.snapshot.is_none() {
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    let Some(snapshot) = &model.snapshot else {
        return;
    };
    let state = &snapshot.telegram.state;
    let status = view_model::telegram_color(state);
    let status_color = p.status_color(status);
    let label = view_model::telegram_hero_label(state);
    let reason = view_model::telegram_reason(state);
    let failed = matches!(state, TelegramBridgeState::Failed { .. });
    let running = matches!(state, TelegramBridgeState::Running { .. });
    let (client_text, client_color) = view_model::telegram_client_status(&snapshot.telegram);
    let client_color_egui = p.status_color(client_color);
    let client_stats_line = if running {
        snapshot
            .telegram
            .client_stats
            .as_ref()
            .map(view_model::telegram_client_stats_line)
    } else {
        None
    };
    let show_not_seen_hint = running && !snapshot.telegram.client_seen;

    theme::accent_card(ui, status_color, |ui| {
        ui.horizontal_top(|ui| {
            hero_dot(ui, status);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Мост для Telegram Desktop")
                        .size(21.0)
                        .color(p.text),
                );
                ui.add_space(3.0);
                ui.label(RichText::new(&label).size(15.0).color(status_color));
                if let Some(reason) = reason {
                    ui.add_space(3.0);
                    let reason_color = if failed { p.red_soft } else { p.text_soft };
                    ui.add(
                        egui::Label::new(RichText::new(reason).size(13.0).color(reason_color))
                            .wrap(),
                    );
                }
                ui.add_space(2.0);
                ui.label(
                    RichText::new(view_model::telegram_meta_line(&snapshot.telegram))
                        .size(12.0)
                        .color(p.text_muted),
                );
                if running {
                    ui.add_space(8.0);
                    ui.horizontal_top(|ui| {
                        theme::status_dot(ui, client_color, 10.0);
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&client_text)
                                    .size(13.5)
                                    .color(client_color_egui),
                            )
                            .wrap(),
                        );
                    });
                    if let Some(line) = &client_stats_line {
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(line)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    }
                }
            });
        });
        ui.add_space(12.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Мост превращает трафик Telegram Desktop в WebSocket и помогает обойти блокировку. Работают только текст и медиа — звонки не поддерживаются.",
                )
                .size(13.5)
                .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    let help: Option<(Color32, Color32, StatusColor, String)> = match state {
        TelegramBridgeState::Failed { reason } => Some((
            p.red,
            p.red_soft,
            StatusColor::Red,
            view_model::telegram_failure_help(reason),
        )),
        TelegramBridgeState::Degraded { .. } => Some((
            p.yellow,
            p.yellow,
            StatusColor::Yellow,
            "Попробуйте отключить и снова подключить мост; если не поможет — загляните в «Диагностику»."
                .to_owned(),
        )),
        _ => None,
    };
    if let Some((accent, title_color, dot_color, text)) = help {
        theme::accent_card(ui, accent, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, dot_color, 10.0);
                ui.label(RichText::new("Что сделать").size(15.0).color(title_color));
            });
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(text).size(13.0).color(p.text_muted)).wrap());
        });
        ui.add_space(12.0);
    }

    theme::card(ui, |ui| {
        theme::section_title(ui, "Как подключить");
        ui.add_space(8.0);
        step_row(
            ui,
            1,
            "Подключите мост",
            "Нажмите «Подключить» — служба запустит локальный прокси для Telegram.",
        );
        step_row(
            ui,
            2,
            "Покажите ссылку",
            "Появится ссылка tg://… — её можно открыть в один клик или скопировать.",
        );
        step_row(
            ui,
            3,
            "Откройте в Telegram",
            "Telegram Desktop предложит подключить прокси — подтвердите.",
        );
        if show_not_seen_hint {
            ui.add_space(4.0);
            Frame::new()
                .fill(theme::tint(p.yellow, 0.10))
                .stroke(Stroke::new(1.0, theme::tint(p.yellow, 0.45)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Telegram Desktop ещё не подключался. Если ссылка не открылась — скопируйте её и отправьте себе в «Избранное», затем нажмите на неё в Telegram.",
                            )
                            .size(12.5)
                            .color(p.yellow),
                        )
                        .wrap(),
                    );
                });
        }
    });
    ui.add_space(12.0);

    let pending = model.telegram_pending;
    let can_connect = view_model::telegram_can_connect(state);
    let can_disconnect = view_model::telegram_can_disconnect(state);
    let can_show_link = view_model::telegram_can_show_link(state);
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "Подключить",
                connected && !pending && can_connect,
                Vec2::new(0.0, 38.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::TelegramConnect));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            if theme::secondary_button(
                ui,
                "Отключить",
                connected && !pending && can_disconnect,
                Vec2::new(0.0, 38.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::TelegramDisconnect));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            let show_link = theme::secondary_button(
                ui,
                "Показать ссылку",
                connected && !pending && can_show_link,
                Vec2::new(0.0, 38.0),
            );
            let show_link = if can_show_link {
                show_link
            } else {
                show_link.on_hover_text("Ссылка доступна, когда мост запущен")
            };
            if show_link.clicked() {
                actions.push(UiAction::Send(IpcCommand::TelegramGetLink));
            }
            if pending {
                ui.spinner();
                theme::caption(ui, "Выполняется команда…");
            }
        });
        if !can_show_link {
            ui.add_space(6.0);
            theme::caption(
                ui,
                "Кнопка «Показать ссылку» станет активной, когда мост запущен.",
            );
        }
        if let Some(link) = &model.telegram_link {
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(12.0);
            ui.label(
                RichText::new("Ссылка для Telegram Desktop")
                    .size(13.0)
                    .color(p.text_muted),
            );
            ui.add_space(4.0);
            Frame::new()
                .fill(p.bg_deep)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(RichText::new(link).monospace().size(12.5).color(p.text))
                            .wrap(),
                    );
                });
            ui.add_space(10.0);
            Frame::new()
                .fill(theme::tint(p.yellow, 0.10))
                .stroke(Stroke::new(1.0, theme::tint(p.yellow, 0.45)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "{} {}",
                                view_model::TELEGRAM_SECRET_WARNING,
                                "Скопируйте ссылку и вставьте в Telegram → Настройки → Продвинутые → Прокси."
                            ))
                            .size(12.5)
                            .color(p.yellow),
                        )
                        .wrap(),
                    );
                });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, "Открыть в Telegram", true, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    actions.push(UiAction::OpenTelegramLink(link.clone()));
                }
                if theme::secondary_button(ui, "Скопировать ссылку", true, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    ui.ctx().copy_text(link.clone());
                    actions.push(UiAction::Info(
                        "Ссылка скопирована в буфер обмена".to_owned(),
                    ));
                }
                ui.add_space(4.0);
                theme::caption(
                    ui,
                    "Секрет ссылки не сохраняется в логах и отчётах — не пересылайте её посторонним.",
                );
            });
        }
    });
}

fn diagnostics_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    ui.horizontal_wrapped(|ui| {
        let refresh_label = if model.diagnostics_loading {
            "Обновляем…"
        } else {
            "Обновить"
        };
        if theme::secondary_button(
            ui,
            refresh_label,
            connected && !model.diagnostics_loading,
            Vec2::new(0.0, 34.0),
        )
        .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::GetDiagnostics));
            actions.push(UiAction::Send(IpcCommand::GetState));
        }
        if model.diagnostics_loading {
            ui.spinner();
        }
        let report_label = if model.report_loading {
            "Собираем отчёт…"
        } else {
            "Собрать отчёт"
        };
        if theme::primary_button(
            ui,
            report_label,
            connected && !model.report_loading,
            Vec2::new(0.0, 34.0),
        )
        .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ExportReport));
        }
        if model.report_loading {
            ui.spinner();
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Отчёт не содержит секретов: ключи, токены и ссылки вырезаются перед упаковкой.",
        );
    });
    ui.add_space(10.0);

    if let Some(path) = &model.report_path {
        theme::accent_card(ui, p.green, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Green, 10.0);
                ui.label(RichText::new("Отчёт готов").size(14.5).color(p.green));
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(path)
                        .monospace()
                        .size(12.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(ui, "Открыть папку отчёта", true, Vec2::new(0.0, 32.0))
                    .clicked()
                {
                    actions.push(UiAction::OpenReportFolder(path.clone()));
                }
                if theme::secondary_button(ui, "Скопировать путь", true, Vec2::new(0.0, 32.0))
                    .clicked()
                {
                    ui.ctx().copy_text(path.clone());
                    actions.push(UiAction::Info("Путь к отчёту скопирован".to_owned()));
                }
            });
        });
        ui.add_space(12.0);
    }

    if !connected {
        theme::accent_card(ui, p.yellow, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 10.0);
                ui.label(
                    RichText::new("Служба недоступна — данные могут быть неполными")
                        .size(13.5)
                        .color(p.text_soft),
                );
            });
        });
        ui.add_space(12.0);
    }

    theme::card(ui, |ui| {
        theme::section_title(ui, "Движки");
        ui.add_space(8.0);
        for (name, detail, color) in view_model::engine_status_entries(&model.engine_status) {
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, color, 9.0);
                ui.add_space(2.0);
                ui.label(RichText::new(&name).size(14.0).color(p.text));
                ui.label(RichText::new(&detail).size(13.0).color(p.text_muted));
            });
            ui.add_space(4.0);
        }
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        theme::section_title(ui, "Сеть и NetGuard");
        ui.add_space(6.0);
        match &model.netguard_summary {
            Some(summary) => ui
                .add(egui::Label::new(RichText::new(summary).size(13.5).color(p.text_soft)).wrap()),
            None => ui.label(
                RichText::new("Данных NetGuard пока нет — нажмите «Обновить».")
                    .size(13.5)
                    .color(p.text_muted),
            ),
        };
        ui.add_space(4.0);
        theme::caption(
            ui,
            "NetGuard следит за DNS и сетевыми настройками. При сбое обход отключается, а обычный интернет продолжает работать.",
        );
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Последние пробы");
            theme::pill(ui, format!("{}", model.last_probes.len()), p.text_muted);
        });
        ui.add_space(8.0);
        if model.last_probes.is_empty() {
            theme::caption(ui, "Проб пока нет.");
        } else {
            ScrollArea::vertical()
                .id_salt("probes_scroll")
                .max_height(170.0)
                .auto_shrink(egui::Vec2b::new(false, false))
                .show(ui, |ui| {
                    for record in &model.last_probes {
                        ui.horizontal_wrapped(|ui| {
                            theme::status_dot(
                                ui,
                                view_model::probe_result_color(&record.result),
                                8.0,
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(view_model::format_probe_record(record))
                                        .size(13.0)
                                        .color(p.text_soft),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(3.0);
                    }
                });
        }
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Журнал");
            theme::pill(ui, format!("{}", model.logs.len()), p.text_muted);
        });
        ui.add_space(8.0);
        if model.logs.is_empty() {
            theme::caption(ui, "Журнал пуст.");
        } else {
            ScrollArea::vertical()
                .id_salt("log_scroll")
                .max_height(230.0)
                .auto_shrink(egui::Vec2b::new(false, false))
                .show(ui, |ui| {
                    for entry in &model.logs {
                        let color = match entry.level {
                            LogLevel::Error => p.red,
                            LogLevel::Warn => p.yellow,
                            LogLevel::Info => p.text_muted,
                            LogLevel::Debug => p.text_dim,
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::format_log_entry(entry))
                                    .monospace()
                                    .size(12.0)
                                    .color(color),
                            )
                            .wrap(),
                        );
                    }
                });
        }
        ui.add_space(6.0);
        theme::caption(ui, "Журнал уже очищен от секретов службой.");
    });
}

struct SettingsTabContext<'a> {
    theme_mode: ThemeMode,
    system_is_light: bool,
    autostart_status: &'a AutostartStatus,
    subscription_input: &'a mut String,
    confirm_remove_subscription: &'a mut bool,
    confirm_service_action: &'a mut Option<ServiceAction>,
}

fn settings_tab(
    ui: &mut Ui,
    model: &UiModel,
    ctx: &mut SettingsTabContext<'_>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let theme_mode = ctx.theme_mode;
    let system_is_light = ctx.system_is_light;
    let autostart_status = ctx.autostart_status;
    let subscription_input = &mut *ctx.subscription_input;
    let confirm_remove_subscription = &mut *ctx.confirm_remove_subscription;
    let confirm_service_action = &mut *ctx.confirm_service_action;
    let service_pending = model.service_action_pending;

    // Подписка.
    let subscription_pending = model.subscription_pending;
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Подписка");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let configured = matches!(
                    (&model.connection, &model.snapshot),
                    (ConnectionState::Connected, Some(snapshot))
                        if snapshot.subscription.configured
                );
                theme::status_badge(
                    ui,
                    if configured {
                        "Настроена"
                    } else {
                        "Не настроена"
                    },
                    if configured {
                        StatusColor::Green
                    } else {
                        StatusColor::Gray
                    },
                );
            });
        });
        ui.add_space(8.0);
        let configured = match (&model.connection, &model.snapshot) {
            (ConnectionState::Connected, Some(snapshot)) => {
                ui.label(
                    RichText::new(view_model::subscription_summary(&snapshot.subscription))
                        .size(13.5)
                        .color(p.text_soft),
                );
                snapshot.subscription.configured
            }
            (ConnectionState::Disconnected { .. }, _) => {
                theme::caption(ui, view_model::SERVICE_UNAVAILABLE_TEXT);
                false
            }
            _ => {
                theme::caption(ui, "Ожидание данных от службы…");
                false
            }
        };
        ui.add_space(10.0);
        ui.add_enabled(
            connected && !subscription_pending,
            egui::TextEdit::singleline(subscription_input)
                .password(true)
                .hint_text("https://… , incy://crypt1/… , JSON sing-box или share-ссылки")
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 10))
                .font(FontId::proportional(13.5)),
        );
        ui.add_space(10.0);
        if !configured {
            *confirm_remove_subscription = false;
        }
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "Импортировать",
                connected && !subscription_pending && !subscription_input.trim().is_empty(),
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                match classify_subscription_input(subscription_input) {
                    Ok(input) => {
                        actions.push(UiAction::Send(IpcCommand::ProxyImport(input)));
                        actions.push(UiAction::Send(IpcCommand::GetState));
                    }
                    Err(message) => actions.push(UiAction::Notice(message)),
                }
            }
            if theme::secondary_button(
                ui,
                "Обновить подписку",
                connected && !subscription_pending && configured,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProxyRefreshSubscription));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            if *confirm_remove_subscription {
                if theme::danger_button(
                    ui,
                    "Точно удалить подписку?",
                    connected && !subscription_pending && configured,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    *confirm_remove_subscription = false;
                    actions.push(UiAction::Send(IpcCommand::ProxyRemoveSubscription));
                    actions.push(UiAction::Send(IpcCommand::GetState));
                    ui.ctx().request_repaint();
                }
                if theme::button(ui, "Отмена", ButtonStyle::Ghost, true, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    *confirm_remove_subscription = false;
                    ui.ctx().request_repaint();
                }
            } else if theme::danger_button(
                ui,
                "Удалить",
                connected && !subscription_pending && configured,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                *confirm_remove_subscription = true;
                ui.ctx().request_repaint();
            }
            if subscription_pending {
                ui.spinner();
                theme::caption(ui, "Выполняется…");
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Ключ или ссылка передаётся службе один раз и хранится только в защищённом хранилище Windows (DPAPI). В логах и отчётах его нет. Поддерживаются https://, incy://crypt1/…, JSON sing-box и share-ссылки.",
                )
                .size(12.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // Контрольные сервисы.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Контрольные сервисы");
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for id in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
                theme::pill(ui, view_model::service_title(id), p.indigo);
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "OpenCode, GitHub, Яндекс, Госуслуги и Steam всегда идут напрямую и проверяются при любой стратегии. Это контроль: если они перестали открываться — значит, проблема не в обходе, а в самом интернете.",
                )
                .size(13.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // QUIC: рабочее переключение политики (значение из снимка состояния).
    theme::card(ui, |ui| {
        theme::section_title(ui, "QUIC");
        ui.add_space(8.0);
        let policy = model.snapshot.as_ref().map(|snapshot| snapshot.quic_policy);
        let pending = model.quic_pending;
        let available = connected && policy.is_some() && !pending;
        let current = policy.unwrap_or(QuicPolicy::Fake);
        let labels = [
            view_model::quic_policy_label(QuicPolicy::Fake),
            view_model::quic_policy_label(QuicPolicy::BlockUdp443),
        ];
        let selected = match current {
            QuicPolicy::Fake => 0,
            QuicPolicy::BlockUdp443 => 1,
        };
        let disabled_hint = if !connected {
            "Служба недоступна — смена политики QUIC недоступна"
        } else if pending {
            "Применяется политика QUIC…"
        } else {
            "Дождитесь данных службы"
        };
        let disabled: Vec<(usize, &str)> = if available {
            Vec::new()
        } else {
            vec![(0, disabled_hint), (1, disabled_hint)]
        };
        if let Some(index) =
            theme::segmented_with_disabled(ui, &labels, selected, available, &disabled)
        {
            let new_policy = if index == 0 {
                QuicPolicy::Fake
            } else {
                QuicPolicy::BlockUdp443
            };
            if new_policy != current {
                actions.push(UiAction::Send(IpcCommand::SetQuicPolicy(new_policy)));
                ui.ctx().request_repaint();
            }
        }
        if pending {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Применяем политику QUIC…");
            });
        }
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::QUIC_POLICY_HELP)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        if !connected {
            ui.add_space(4.0);
            theme::caption(ui, "Служба недоступна — смена политики QUIC недоступна.");
        } else if policy.is_none() {
            ui.add_space(4.0);
            theme::caption(ui, "Ожидание данных о политике QUIC от службы…");
        }
    });
    ui.add_space(12.0);

    // Пауза.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Пауза");
            if let Some(CoreState::Paused { until, .. }) =
                model.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
            {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    theme::status_badge(
                        ui,
                        &format!("до {}", view_model::format_rfc3339_time(until)),
                        StatusColor::Yellow,
                    );
                });
            }
        });
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Временная пауза выключает обход: интернет работает напрямую, а затем защита включится сама.",
        );
        ui.add_space(8.0);
        let paused = matches!(
            model.snapshot.as_ref().map(|snapshot| &snapshot.core_state),
            Some(CoreState::Paused { .. })
        );
        if paused {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 9.0);
                if let Some(CoreState::Paused { until, .. }) =
                    model.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
                {
                    ui.label(
                        RichText::new(format!(
                            "Действует пауза до {}",
                            view_model::format_rfc3339_time(until)
                        ))
                        .size(13.0)
                        .color(p.text_soft),
                    );
                }
            });
            ui.add_space(6.0);
        }
        ui.horizontal_wrapped(|ui| {
            if theme::secondary_button(ui, "Пауза 30 мин", connected, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 30 }));
            }
            if theme::secondary_button(ui, "Пауза 60 мин", connected, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 60 }));
            }
            if theme::secondary_button(ui, "Снять паузу", connected && paused, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 0 }));
            }
        });
    });
    ui.add_space(12.0);

    // Оформление.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Оформление");
        ui.add_space(6.0);
        let labels: Vec<&str> = ThemeMode::ALL
            .iter()
            .map(|mode| view_model::theme_mode_label(*mode))
            .collect();
        let selected = ThemeMode::ALL
            .iter()
            .position(|mode| *mode == theme_mode)
            .unwrap_or(0);
        if let Some(index) = theme::segmented(ui, &labels, selected, true) {
            let new_mode = ThemeMode::ALL[index];
            if new_mode != theme_mode {
                actions.push(UiAction::SetThemeMode(new_mode));
            }
        }
        ui.add_space(8.0);
        theme::caption(
            ui,
            &view_model::theme_mode_description(theme_mode, system_is_light),
        );
        ui.add_space(2.0);
        theme::caption(
            ui,
            "Тема применяется сразу и запоминается на этом компьютере.",
        );
    });
    ui.add_space(12.0);

    // Автозапуск.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Автозапуск");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let mut autostart = matches!(autostart_status, AutostartStatus::Enabled);
            if theme::toggle(ui, &mut autostart).changed() {
                actions.push(UiAction::SetAutostart(autostart));
            }
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Запускать Perehod при входе в Windows (в трей)")
                        .size(13.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
        });
        if let AutostartStatus::Other(value) = autostart_status {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 9.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Автозапуск настроен на другую копию Perehod — переключите тумблер, чтобы исправить.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
            });
            ui.add_space(2.0);
            theme::caption(ui, &format!("Сейчас в автозапуске: {value}"));
        }
        ui.add_space(6.0);
        theme::caption(ui, view_model::AUTOSTART_CAPTION);
    });
    ui.add_space(12.0);

    // Служба.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Служба");
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, view_model::connection_color(&model.connection), 9.0);
            ui.label(
                RichText::new(view_model::connection_label(&model.connection))
                    .size(13.5)
                    .color(p.text_soft),
            );
            if let Some(version) = &model.daemon_version {
                ui.label(
                    RichText::new(format!("версия {version}"))
                        .size(12.5)
                        .color(p.text_muted),
                );
            }
        });
        ui.add_space(10.0);
        match *confirm_service_action {
            Some(ServiceAction::Restart) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Перезапустить службу? Обход и Telegram прервутся на несколько секунд и запустятся заново.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::secondary_button(
                        ui,
                        "Перезапустить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Restart));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            Some(ServiceAction::Stop) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Остановить службу? Обход, VPN и Telegram-мост перестанут работать, интернет пойдёт напрямую. Запустить снова можно кнопкой „Запустить службу“ или перезагрузкой/ярлыком.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::danger_button(
                        ui,
                        "Остановить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Stop));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            Some(ServiceAction::Start) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Запустить службу Perehod? Потребуются права администратора (запрос UAC). После запуска обход и Telegram заработают автоматически.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::primary_button(
                        ui,
                        "Запустить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Start));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            None => {
                ui.horizontal_wrapped(|ui| {
                    if !connected {
                        if theme::primary_button(
                            ui,
                            "Запустить службу…",
                            !service_pending,
                            Vec2::new(0.0, 36.0),
                        )
                        .clicked()
                        {
                            *confirm_service_action = Some(ServiceAction::Start);
                            ui.ctx().request_repaint();
                        }
                        ui.add_space(4.0);
                    }
                    if theme::secondary_button(
                        ui,
                        "Перезапустить службу…",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = Some(ServiceAction::Restart);
                        ui.ctx().request_repaint();
                    }
                    if theme::danger_button(
                        ui,
                        "Остановить службу…",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = Some(ServiceAction::Stop);
                        ui.ctx().request_repaint();
                    }
                });
            }
        }
        if service_pending {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Отправляем команду…");
            });
        }
        ui.add_space(10.0);
        if theme::secondary_button(ui, "Выйти из приложения", true, Vec2::new(0.0, 36.0))
            .on_hover_text("Закрыть окно и иконку трея. Служба и обход продолжат работать.")
            .clicked()
        {
            actions.push(UiAction::ExitApp);
        }
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::SERVICE_BACKGROUND_NOTE)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // О программе.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "О программе");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::pill(ui, view_model::AUTHOR_CREDIT, p.accent);
            });
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(view_model::PRODUCT_NAME)
                .size(16.0)
                .color(p.text),
        );
        ui.add_space(2.0);
        ui.label(
            RichText::new(format!("Автор: Lirege ({})", view_model::AUTHOR_CREDIT))
                .size(13.0)
                .color(p.text_soft),
        );
        ui.label(
            RichText::new(format!("Версия {}", view_model::UI_VERSION))
                .size(13.0)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Лёгкое нативное приложение для Windows: обход DPI, VPN-фолбэк и мост для Telegram. Работает без прав администратора.",
        );
    });
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Открывает цель через оболочку Windows (`ShellExecuteW`); успех — результат > 32.
fn shell_execute(operation: &str, target: &str) -> bool {
    let operation_w = to_wide(operation);
    let target_w = to_wide(target);
    // SAFETY: передаём валидные UTF-16 строки с нулевым терминатором;
    // ShellExecuteW не сохраняет указатели после возврата.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation_w.as_ptr()),
            PCWSTR(target_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    (result.0 as isize) > 32
}

/// Открывает ссылку `tg://...`: проверяет обработчик протокола `tg://`
/// (HKCU/HKCR `Software\Classes\tg\shell\open\command`), затем открывает через
/// ShellExecuteW; если обработчика нет/он битый — ищет `Telegram.exe` и
/// запускает его с ссылкой.
///
/// Текст ссылки (с секретом) не логируется и не попадает в сообщения об ошибках.
fn open_telegram_link(link: &str) -> Result<(), String> {
    if !link.starts_with("tg://") {
        return Err("некорректная ссылка Telegram".to_owned());
    }
    if telegram_tg_handler_available() && shell_execute("open", link) {
        return Ok(());
    }
    let Some(exe) = find_telegram_exe() else {
        return Err("Telegram не найден или протокол tg:// не зарегистрирован".to_owned());
    };
    std::process::Command::new(&exe)
        .arg(link)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("не удалось запустить Telegram: {err}"))
}

/// Раскрывает `%VAR%` в строке команды Windows; неизвестные переменные оставляет как есть.
fn expand_windows_env(raw: &str, env: impl Fn(&str) -> Option<String>) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            result.push_str(&rest[start..]);
            return result;
        };
        let name = &after[..end];
        match env(name) {
            Some(value) if !name.is_empty() => result.push_str(&value),
            _ => {
                result.push('%');
                result.push_str(name);
                result.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    result.push_str(rest);
    result
}

/// Извлекает путь к exe из команды `tg`-обработчика (например,
/// `"D:\Telegram Desktop\Telegram.exe" -- "%1"`), раскрывая `%LOCALAPPDATA%`.
fn tg_handler_exe(command: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let expanded = expand_windows_env(command.trim(), env);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        // Без кавычек: путь до `.exe` (включая пробелы в пути) или до первого пробела.
        let lower = trimmed.to_ascii_lowercase();
        let cut = if let Some(index) = lower.find(".exe") {
            index + ".exe".len()
        } else {
            trimmed.find(char::is_whitespace).unwrap_or(trimmed.len())
        };
        &trimmed[..cut]
    };
    let exe = exe.trim();
    (!exe.is_empty()).then(|| PathBuf::from(exe))
}

/// Зарегистрирован ли рабочий обработчик `tg://` (exe из команды существует).
fn telegram_tg_handler_available() -> bool {
    let key = r"Software\Classes\tg\shell\open\command";
    for root in [RegRoot::CurrentUser, RegRoot::ClassesRoot] {
        let Some(raw) = settings::reg_read_string(root, key, "") else {
            continue;
        };
        let Some(exe) = tg_handler_exe(&raw, |name| std::env::var(name).ok()) else {
            continue;
        };
        if exe.is_file() {
            return true;
        }
    }
    false
}

/// Убирает `,0`-индекс иконки из значения `DisplayIcon` и лишние кавычки.
fn trim_icon_index(value: &str) -> &str {
    if let Some((prefix, suffix)) = value.rsplit_once(',') {
        let suffix = suffix.trim();
        if !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit()) {
            return prefix.trim();
        }
    }
    value
}

/// Преобразует строку из реестра (`DisplayIcon`, `InstallLocation`, App Paths)
/// в путь к `Telegram.exe`.
fn telegram_candidate_from_value(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_icon = trim_icon_index(trimmed);
    let cleaned = without_icon.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.to_ascii_lowercase().ends_with(".exe") {
        Some(PathBuf::from(cleaned))
    } else {
        Some(PathBuf::from(cleaned).join("Telegram.exe"))
    }
}

/// Типичные пути установки Telegram Desktop по переменным окружения и дискам.
fn telegram_known_paths(env: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for key in ["APPDATA", "LOCALAPPDATA"] {
        if let Some(base) = env(key).filter(|value| !value.trim().is_empty()) {
            paths.push(
                PathBuf::from(base)
                    .join("Telegram Desktop")
                    .join("Telegram.exe"),
            );
        }
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = env(key).filter(|value| !value.trim().is_empty()) {
            paths.push(
                PathBuf::from(base)
                    .join("Telegram Desktop")
                    .join("Telegram.exe"),
            );
        }
    }
    paths.push(PathBuf::from(
        r"C:\Program Files\Telegram Desktop\Telegram.exe",
    ));
    paths.push(PathBuf::from(r"D:\Telegram Desktop\Telegram.exe"));
    paths
}

fn find_telegram_exe() -> Option<PathBuf> {
    let roots = [RegRoot::CurrentUser, RegRoot::LocalMachine];
    // 1. App Paths\Telegram.exe → значение по умолчанию.
    for root in roots {
        let key = r"Software\Microsoft\Windows\CurrentVersion\App Paths\Telegram.exe";
        if let Some(raw) = settings::reg_read_string(root, key, "") {
            if let Some(exe) = telegram_candidate_from_value(&raw) {
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    // 2. Записи об установке в Uninstall (HKCU и HKLM).
    for root in roots {
        let base = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
        for name in settings::reg_enum_subkeys(root, base) {
            let key = format!("{base}\\{name}");
            let display = settings::reg_read_string(root, &key, "DisplayName").unwrap_or_default();
            if !display.to_ascii_lowercase().contains("telegram") {
                continue;
            }
            for value_name in ["DisplayIcon", "InstallLocation"] {
                if let Some(raw) = settings::reg_read_string(root, &key, value_name) {
                    if let Some(exe) = telegram_candidate_from_value(&raw) {
                        if exe.is_file() {
                            return Some(exe);
                        }
                    }
                }
            }
        }
    }
    // 3. Типичные пути установки.
    telegram_known_paths(|key| std::env::var(key).ok())
        .into_iter()
        .find(|path| path.is_file())
}

fn report_folder_for(path: &str) -> PathBuf {
    Path::new(path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(path))
}

fn open_folder_in_explorer(folder: &Path) -> Result<(), String> {
    if !folder.is_dir() {
        return Err(format!("папка не найдена: {}", folder.display()));
    }
    if shell_execute("explore", &folder.to_string_lossy()) {
        return Ok(());
    }
    std::process::Command::new("explorer.exe")
        .arg(folder)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("не удалось открыть проводник: {err}"))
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

    #[test]
    fn telegram_candidate_parsing_handles_quotes_and_icon_index() {
        assert_eq!(
            telegram_candidate_from_value(r#""C:\Program Files\Telegram Desktop\Telegram.exe",0"#),
            Some(PathBuf::from(
                r"C:\Program Files\Telegram Desktop\Telegram.exe"
            ))
        );
        assert_eq!(
            telegram_candidate_from_value(r#""C:\Apps\Telegram\Telegram.exe""#),
            Some(PathBuf::from(r"C:\Apps\Telegram\Telegram.exe"))
        );
        assert_eq!(
            telegram_candidate_from_value(r"C:\Apps\Telegram"),
            Some(PathBuf::from(r"C:\Apps\Telegram\Telegram.exe"))
        );
        assert_eq!(telegram_candidate_from_value("   "), None);
        assert_eq!(trim_icon_index("Telegram.exe, 12"), "Telegram.exe");
        assert_eq!(
            trim_icon_index("C:\\a,b\\Telegram.exe"),
            "C:\\a,b\\Telegram.exe"
        );
    }

    #[test]
    fn telegram_known_paths_include_appdata_and_program_files() {
        let paths = telegram_known_paths(|key| match key {
            "APPDATA" => Some(r"C:\Users\u\AppData\Roaming".to_owned()),
            "LOCALAPPDATA" => Some(r"C:\Users\u\AppData\Local".to_owned()),
            "ProgramFiles" => Some(r"C:\Program Files".to_owned()),
            _ => None,
        });
        assert!(paths.contains(&PathBuf::from(
            r"C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(
            r"C:\Users\u\AppData\Local\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(
            r"C:\Program Files\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(r"D:\Telegram Desktop\Telegram.exe")));
    }

    #[test]
    fn tg_handler_exe_parses_quoted_and_expanded_commands() {
        let env = |name: &str| match name {
            "LOCALAPPDATA" => Some(r"C:\Users\u\AppData\Local".to_owned()),
            _ => None,
        };
        assert_eq!(
            tg_handler_exe(r#""D:\Telegram Desktop\Telegram.exe" -- "%1""#, env),
            Some(PathBuf::from(r"D:\Telegram Desktop\Telegram.exe"))
        );
        assert_eq!(
            tg_handler_exe(
                r#""%LOCALAPPDATA%\Telegram Desktop\Telegram.exe" -- "%1""#,
                env
            ),
            Some(PathBuf::from(
                r"C:\Users\u\AppData\Local\Telegram Desktop\Telegram.exe"
            ))
        );
        assert_eq!(
            tg_handler_exe(r"C:\Program Files\Telegram\Telegram.exe %1", env),
            Some(PathBuf::from(r"C:\Program Files\Telegram\Telegram.exe"))
        );
        assert_eq!(tg_handler_exe("   ", env), None);
        assert_eq!(tg_handler_exe("\"unterminated", env), None);
        assert_eq!(
            expand_windows_env(r"%UNKNOWN%\x %LOCALAPPDATA%", env),
            r"%UNKNOWN%\x C:\Users\u\AppData\Local"
        );
    }

    #[test]
    fn report_folder_is_parent_of_zip() {
        assert_eq!(
            report_folder_for(r"C:\PD\Perehod\reports\report.zip"),
            PathBuf::from(r"C:\PD\Perehod\reports")
        );
        assert_eq!(report_folder_for("report.zip"), PathBuf::from("report.zip"));
    }

    #[test]
    fn toast_is_painted_near_top_right_and_does_not_drift() {
        let mut model = UiModel::new();
        model.push_notice(ToastLevel::Info, "Ссылка скопирована в буфер обмена");
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1343.0, 947.0),
            )),
            ..Default::default()
        };
        let mut positions = Vec::new();
        for _ in 0..6 {
            let mut output = ctx.run_ui(input.clone(), |ui| {
                egui::Panel::left("test_nav")
                    .exact_size(232.0)
                    .show(ui, |ui| {
                        ui.label("nav");
                    });
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.label("content");
                });
                let mut actions = Vec::new();
                toasts_ui(ui.ctx(), &model, &mut actions);
                assert!(actions.is_empty());
            });
            output.textures_delta.clear();
            for clipped in &output.shapes {
                if let egui::Shape::Text(text) = &clipped.shape {
                    if text.galley.text() == "Ссылка скопирована в буфер обмена"
                    {
                        positions.push(text.pos);
                    }
                }
            }
        }
        assert!(positions.len() >= 3, "toast not painted: {positions:?}");
        let first = positions[0];
        for pos in &positions {
            assert!(
                (pos.y - first.y).abs() < 0.5,
                "toast y drifted: {positions:?}"
            );
            assert!(
                pos.x > 900.0 && pos.y < 120.0,
                "toast not near top-right: {positions:?}"
            );
        }
    }
    fn telegram_scroll_model() -> UiModel {
        use perehod_common::{
            GetStateResult, HealthSummary, SubscriptionStatusView, TelegramClientStats,
            TelegramStatusView,
        };
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_state(GetStateResult {
            core_state: CoreState::Active,
            mode: Mode::Auto,
            services: Vec::new(),
            health: HealthSummary {
                healthy: true,
                last_check_at: None,
                last_failure: None,
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Running { pid: 1, port: 1443 },
                port: 1443,
                secret_configured: true,
                client_stats: Some(TelegramClientStats::default()),
                client_seen: true,
            },
            subscription: SubscriptionStatusView::default(),
            quic_policy: QuicPolicy::default(),
            pick: None,
        });
        model.telegram_link = Some(format!(
            "tg://proxy?server=127.0.0.1&port=1443&secret={}",
            "a".repeat(32)
        ));
        model
    }

    #[test]
    fn telegram_screen_scrolls_to_link_section() {
        let model = telegram_scroll_model();
        let ctx = egui::Context::default();
        theme::setup_style(&ctx, Theme::Dark);
        let base = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1074.0, 757.0),
            )),
            ..Default::default()
        };
        let mut time = 0.0_f64;
        let mut run_frames = |wheel: bool, frames: usize| -> Vec<(String, egui::Pos2)> {
            let mut texts: Vec<(String, egui::Pos2)> = Vec::new();
            for frame in 0..frames {
                time += 0.05;
                let mut input = base.clone();
                input.time = Some(time);
                input
                    .events
                    .push(egui::Event::PointerMoved(egui::pos2(700.0, 600.0)));
                if wheel && frame == 0 {
                    input.events.push(egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Line,
                        delta: egui::vec2(0.0, -100.0),
                        phase: egui::TouchPhase::Move,
                        source: egui::MouseWheelSource::Unknown,
                        modifiers: egui::Modifiers::default(),
                    });
                }
                let mut output = ctx.run_ui(input, |ui| {
                    egui::Panel::left("test_nav")
                        .exact_size(232.0)
                        .show(ui, |ui| {
                            ui.label("nav");
                        });
                    egui::CentralPanel::default()
                        .frame(Frame::new().inner_margin(Margin::same(0)))
                        .show(ui, |ui| {
                            ScrollArea::vertical()
                                .id_salt("telegram_scroll")
                                .auto_shrink(egui::Vec2b::new(false, false))
                                .show(ui, |ui| {
                                    Frame::new()
                                        .inner_margin(Margin {
                                            left: 28,
                                            right: 28,
                                            top: 4,
                                            bottom: 24,
                                        })
                                        .show(ui, |ui| {
                                            let mut confirm = None;
                                            let mut actions = Vec::new();
                                            telegram_tab(ui, &model, &mut confirm, &mut actions);
                                        });
                                });
                        });
                });
                output.textures_delta.clear();
                texts.clear();
                for clipped in &output.shapes {
                    if let egui::Shape::Text(text) = &clipped.shape {
                        let content = text.galley.text().to_owned();
                        if content == "Как подключить"
                            || content == "Открыть в Telegram"
                            || content == "Ссылка для Telegram Desktop"
                        {
                            texts.push((content, text.pos));
                        }
                    }
                }
            }
            texts
        };
        let before = run_frames(false, 4);
        let after = run_frames(true, 8);
        let y_of = |list: &[(String, egui::Pos2)], needle: &str| {
            list.iter()
                .find(|(text, _)| text == needle)
                .map(|(_, pos)| pos.y)
        };
        eprintln!("before={before:?}\nafter={after:?}");
        assert!(
            y_of(&after, "Как подключить").unwrap_or(f32::INFINITY)
                < y_of(&before, "Как подключить").unwrap_or(0.0) - 20.0,
            "telegram screen did not scroll: before={before:?} after={after:?}"
        );
        assert!(
            y_of(&after, "Открыть в Telegram").is_some(),
            "link buttons not reachable after scroll: after={after:?}"
        );
    }
}
