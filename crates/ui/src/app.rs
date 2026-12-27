//! Окно egui/eframe: экраны «Статус», «Сервисы», «Telegram», «Диагностика»,
//! «Настройки», сворачивание в трей и обработка действий пользователя.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use eframe::egui::{self, Align, Color32, Layout, RichText, ScrollArea, Ui};
use perehod_common::{
    CoreState, LogLevel, Mode, QuicPolicy, ServiceRoute, ServiceStateView, ToastLevel,
};

use crate::ipc_client::{classify_subscription_input, IpcClient, IpcClientConfig, IpcCommand};
use crate::model::{ConnectionState, UiModel};
use crate::tray::{TrayHandle, TraySignals};
use crate::view_model::{self, StatusColor, Tab};

/// Заголовок главного окна.
pub const WINDOW_TITLE: &str = "Perehod — Переход";

/// Действие пользователя в интерфейсе, применяемое после отрисовки кадра.
enum UiAction {
    SelectTab(Tab),
    Send(IpcCommand),
    Notice(String),
    DismissToast(u64),
    ClearToasts,
    OpenTelegramLink(String),
    ExitApp,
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
}

impl PerehodApp {
    /// Создаёт приложение: запускает IPC-клиент, создаёт трей и модель.
    ///
    /// Если трей не удалось создать, приложение продолжает работать без него
    /// (ошибка пишется в stderr, закрытие окна завершает процесс).
    pub fn new(cc: &eframe::CreationContext<'_>, mut config: IpcClientConfig) -> Self {
        setup_style(&cc.egui_ctx);
        let model = Arc::new(Mutex::new(UiModel::new()));
        let repaint_ctx = cc.egui_ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || repaint_ctx.request_repaint());
        // Ссылка tg:// доставляется колбэком (в модель не логируется, показывается
        // на экране Telegram по кнопке «Показать ссылку»).
        let link_model = Arc::clone(&model);
        let link_repaint = cc.egui_ctx.clone();
        config.on_telegram_link = Some(Arc::new(move |result| {
            if let Ok(mut model) = link_model.lock() {
                model.telegram_link = Some(result.link);
            }
            link_repaint.request_repaint();
        }));
        let client = IpcClient::start(config, model.clone(), Some(repaint.clone()));
        let signals = TraySignals::new();
        let tray = match TrayHandle::new(signals.clone(), client.sender(), repaint) {
            Ok(tray) => Some(tray),
            Err(err) => {
                eprintln!("perehod-ui: трей недоступен: {err}");
                None
            }
        };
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
        }
    }

    fn apply_actions(&mut self, ctx: &egui::Context, actions: Vec<UiAction>) {
        for action in actions {
            match action {
                UiAction::SelectTab(tab) => self.tab = tab,
                UiAction::Send(command) => {
                    match &command {
                        IpcCommand::ProxyImport(_) => self.subscription_input.clear(),
                        IpcCommand::TelegramDisconnect => {
                            lock_model(&self.model).telegram_link = None;
                        }
                        _ => {}
                    }
                    if let Err(err) = self.client.send(command) {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось отправить команду: {err}"),
                        );
                    }
                }
                UiAction::Notice(text) => {
                    lock_model(&self.model).push_notice(ToastLevel::Error, text)
                }
                UiAction::DismissToast(id) => lock_model(&self.model).dismiss_toast(id),
                UiAction::ClearToasts => lock_model(&self.model).clear_toasts(),
                UiAction::OpenTelegramLink(link) => {
                    // Открываем tg:// в пользовательской сессии через обработчик
                    // протокола Windows (ошибку показываем уведомлением).
                    let result = std::process::Command::new("rundll32.exe")
                        .args(["url.dll,FileProtocolHandler", &link])
                        .spawn();
                    if let Err(err) = result {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось открыть ссылку в Telegram: {err}"),
                        );
                    }
                }
                UiAction::ExitApp => {
                    self.exiting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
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
        if self.signals.take_open() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.signals.take_exit() {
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
        }
        self.update_tray();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let model = lock_model(&self.model).clone();
        let mut actions = Vec::new();
        egui::Panel::left("perehod_nav")
            .exact_size(196.0)
            .resizable(false)
            .show(ui, |ui| {
                nav_ui(ui, &model, self.tab, &mut actions);
            });
        egui::CentralPanel::default().show(ui, |ui| {
            toasts_ui(ui, &model, &mut actions);
            match self.tab {
                Tab::Status => status_tab(ui, &model, &mut actions),
                Tab::Services => {
                    ScrollArea::vertical()
                        .id_salt("services_scroll")
                        .auto_shrink(egui::Vec2b::new(false, false))
                        .show(ui, |ui| services_tab(ui, &model, &mut actions));
                }
                Tab::Telegram => telegram_tab(ui, &model, &mut actions),
                Tab::Diagnostics => diagnostics_tab(ui, &model, &mut actions),
                Tab::Settings => {
                    let subscription_input = &mut self.subscription_input;
                    ScrollArea::vertical()
                        .id_salt("settings_scroll")
                        .auto_shrink(egui::Vec2b::new(false, false))
                        .show(ui, |ui| {
                            settings_tab(ui, &model, subscription_input, &mut actions)
                        });
                }
            }
        });
        self.apply_actions(ui.ctx(), actions);
        if model.picking {
            // Анимация спиннера во время подбора стратегии.
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
    }
}

fn lock_model(model: &Arc<Mutex<UiModel>>) -> MutexGuard<'_, UiModel> {
    model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn setup_style(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_visuals(egui::Visuals::dark());
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
    });
}

fn color_for(color: StatusColor) -> Color32 {
    let [r, g, b] = color.rgb();
    Color32::from_rgb(r, g, b)
}

fn status_dot(ui: &mut Ui, color: StatusColor, diameter: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(diameter, diameter), egui::Sense::hover());
    let center = rect.center();
    let radius = diameter / 2.0;
    ui.painter().circle_filled(center, radius, color_for(color));
    ui.painter().circle_stroke(
        center,
        radius,
        egui::Stroke::new(1.0, Color32::from_black_alpha(140)),
    );
}

fn nav_ui(ui: &mut Ui, model: &UiModel, current: Tab, actions: &mut Vec<UiAction>) {
    ui.add_space(12.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new("Perehod").strong().size(24.0));
        ui.label(RichText::new("Переход").weak());
    });
    ui.add_space(16.0);
    for tab in Tab::ALL {
        let button = egui::Button::new(RichText::new(tab.title()).size(15.0))
            .selected(current == tab)
            .min_size(egui::vec2(ui.available_width(), 32.0));
        if ui.add(button).clicked() && current != tab {
            actions.push(UiAction::SelectTab(tab));
        }
    }
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            status_dot(ui, view_model::connection_color(&model.connection), 10.0);
            ui.label(view_model::connection_label(&model.connection));
        });
        if let Some(version) = &model.daemon_version {
            ui.label(RichText::new(format!("Служба {version}")).weak().small());
        }
    });
}

fn toasts_ui(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    if model.toasts.is_empty() {
        return;
    }
    for toast in &model.toasts {
        let color = view_model::toast_level_color(toast.level);
        egui::Frame::group(ui.style())
            .fill(color_for(color).gamma_multiply(0.18))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    status_dot(ui, color, 10.0);
                    ui.label(RichText::new(&toast.text).color(color_for(color)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Скрыть").clicked() {
                            actions.push(UiAction::DismissToast(toast.id));
                        }
                    });
                });
            });
    }
    if model.toasts.len() > 1 && ui.small_button("Скрыть все уведомления").clicked()
    {
        actions.push(UiAction::ClearToasts);
    }
    ui.add_space(6.0);
}

fn unavailable_block(ui: &mut Ui, connection: &ConnectionState) {
    match connection {
        ConnectionState::Disconnected { reason } => {
            ui.label(
                RichText::new(view_model::SERVICE_UNAVAILABLE_TEXT)
                    .strong()
                    .size(18.0),
            );
            ui.label(view_model::SERVICE_INSTALL_HINT);
            ui.label(RichText::new(format!("Причина: {reason}")).weak().small());
        }
        ConnectionState::Connecting => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Подключение к службе…");
            });
        }
        ConnectionState::Connected => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Ожидание состояния службы…");
            });
        }
    }
}

fn status_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let connected = model.connection.is_connected();
    let snapshot = model.snapshot.as_ref();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        status_dot(
            ui,
            view_model::tray_status_color(&model.connection, snapshot),
            14.0,
        );
        ui.label(
            RichText::new(view_model::status_headline(&model.connection, snapshot))
                .strong()
                .size(24.0),
        );
    });
    ui.add_space(4.0);

    if !connected || snapshot.is_none() {
        unavailable_block(ui, &model.connection);
        if matches!(model.connection, ConnectionState::Disconnected { .. }) {
            ui.add_space(6.0);
            ui.label("После запуска службы приложение подключится автоматически.");
        }
        return;
    }
    let Some(snapshot) = snapshot else {
        return;
    };

    ui.add_space(8.0);
    ui.label(RichText::new("Режим").strong());
    ui.horizontal(|ui| {
        for mode in [Mode::Auto, Mode::Dpi, Mode::Off] {
            let selected = snapshot.mode == mode;
            let button = egui::Button::new(view_model::mode_label(mode))
                .selected(selected)
                .min_size(egui::vec2(112.0, 32.0));
            if ui.add_enabled(connected, button).clicked() {
                actions.push(UiAction::Send(IpcCommand::SetMode(mode)));
            }
        }
    });

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let pick = egui::Button::new(RichText::new("Подобрать и включить").strong().size(17.0))
            .min_size(egui::vec2(230.0, 46.0));
        if ui.add_enabled(connected && !model.picking, pick).clicked() {
            actions.push(UiAction::Send(IpcCommand::PickStrategy { services: None }));
        }
        let stop = egui::Button::new(RichText::new("Стоп").strong().size(16.0))
            .min_size(egui::vec2(110.0, 46.0));
        if ui.add_enabled(connected, stop).clicked() {
            actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Off)));
        }
        if model.picking {
            ui.spinner();
            match &model.job_id {
                Some(job_id) => {
                    ui.label(format!("Подбор стратегии… ({job_id})"));
                }
                None => {
                    ui.label("Подбор стратегии…");
                }
            }
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);
    ui.label(RichText::new("Активные маршруты").strong().size(17.0));
    let active: Vec<&ServiceStateView> = snapshot
        .services
        .iter()
        .filter(|service| service.enabled)
        .collect();
    if active.is_empty() {
        ui.label(RichText::new("Нет включённых сервисов").weak());
    } else {
        for service in active {
            ui.horizontal(|ui| {
                status_dot(ui, view_model::service_status_color(service), 10.0);
                ui.label(view_model::service_summary(service));
            });
        }
    }

    ui.add_space(12.0);
    ui.label(RichText::new("Здоровье").strong().size(17.0));
    ui.horizontal(|ui| {
        status_dot(ui, view_model::health_color(&snapshot.health), 10.0);
        ui.label(view_model::health_summary(&snapshot.health));
    });

    ui.add_space(10.0);
    if let Some(version) = &model.daemon_version {
        ui.label(RichText::new(format!("Служба: {version}")).weak().small());
    }
}

fn services_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    if !model.connection.is_connected() || model.snapshot.is_none() {
        unavailable_block(ui, &model.connection);
        return;
    }
    let Some(snapshot) = &model.snapshot else {
        return;
    };
    if snapshot.services.is_empty() {
        ui.label(RichText::new("Служба не вернула список сервисов").weak());
        return;
    }
    for service in &snapshot.services {
        let runtime_color = view_model::runtime_color(&service.runtime);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(view_model::service_title(&service.id))
                            .strong()
                            .size(18.0),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status_dot(ui, view_model::service_status_color(service), 10.0);
                        ui.label(
                            RichText::new(view_model::runtime_label(&service.runtime))
                                .color(color_for(runtime_color)),
                        );
                    });
                });
                ui.horizontal(|ui| {
                    let mut enabled = service.enabled;
                    if ui.checkbox(&mut enabled, "Включён").changed() {
                        actions.push(UiAction::Send(IpcCommand::SetService {
                            id: service.id.clone(),
                            enabled: Some(enabled),
                            route: None,
                        }));
                    }
                    ui.separator();
                    ui.label("Маршрут:");
                    for route in [
                        ServiceRoute::Auto,
                        ServiceRoute::Dpi,
                        ServiceRoute::Vpn,
                        ServiceRoute::Direct,
                    ] {
                        let selected = service.route == route;
                        let button = egui::Button::new(view_model::route_label(route))
                            .selected(selected)
                            .min_size(egui::vec2(72.0, 28.0));
                        if ui.add(button).clicked() && !selected {
                            actions.push(UiAction::Send(IpcCommand::SetService {
                                id: service.id.clone(),
                                enabled: None,
                                route: Some(route),
                            }));
                        }
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Проверить").clicked() {
                        actions.push(UiAction::Send(IpcCommand::ProbeService {
                            id: service.id.clone(),
                        }));
                    }
                    match model.latest_probe_for(&service.id) {
                        Some(record) => {
                            status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                            ui.label(
                                RichText::new(format!(
                                    "Последняя проба: {}",
                                    view_model::probe_result_label(&record.result)
                                ))
                                .weak()
                                .small(),
                            );
                        }
                        None => {
                            ui.label(RichText::new("Проб ещё не было").weak().small());
                        }
                    }
                });
            });
        ui.add_space(8.0);
    }
}

fn telegram_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    use perehod_common::TelegramBridgeState;
    let connected = model.connection.is_connected();
    ui.label(RichText::new("Telegram").strong().size(22.0));
    ui.add_space(6.0);
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let bridge_state = match (&model.connection, &model.snapshot) {
                (ConnectionState::Connected, Some(snapshot)) => {
                    ui.horizontal(|ui| {
                        status_dot(
                            ui,
                            view_model::telegram_color(&snapshot.telegram.state),
                            10.0,
                        );
                        ui.label(
                            RichText::new(view_model::telegram_state_label(
                                &snapshot.telegram.state,
                            ))
                            .strong(),
                        );
                    });
                    ui.label(view_model::telegram_status_text(&snapshot.telegram));
                    Some(snapshot.telegram.state.clone())
                }
                (ConnectionState::Disconnected { .. }, _) => {
                    ui.label(view_model::SERVICE_UNAVAILABLE_TEXT);
                    None
                }
                _ => {
                    ui.label("Ожидание данных от службы…");
                    None
                }
            };
            ui.add_space(8.0);
            ui.label(
                "Локальный MTProto-прокси для Telegram Desktop (tg-ws-proxy) для текста и медиа. \
                 Нажмите «Подключить», затем «Показать ссылку» и «Открыть в Telegram» — \
                 Telegram Desktop подтвердит подключение прокси (звонки не поддерживаются).",
            );
            ui.add_space(8.0);
            let running = matches!(bridge_state, Some(TelegramBridgeState::Running { .. }));
            let failed = matches!(bridge_state, Some(TelegramBridgeState::Failed { .. }));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        connected && !running,
                        egui::Button::new("Подключить").min_size(egui::vec2(140.0, 32.0)),
                    )
                    .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::TelegramConnect));
                    actions.push(UiAction::Send(IpcCommand::GetState));
                }
                if ui
                    .add_enabled(
                        connected && (running || failed),
                        egui::Button::new("Отключить").min_size(egui::vec2(140.0, 32.0)),
                    )
                    .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::TelegramDisconnect));
                    actions.push(UiAction::Send(IpcCommand::GetState));
                }
                if ui
                    .add_enabled(
                        connected && running,
                        egui::Button::new("Показать ссылку").min_size(egui::vec2(150.0, 32.0)),
                    )
                    .on_disabled_hover_text("Ссылка доступна, когда мост запущен")
                    .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::TelegramGetLink));
                }
            });
            if let Some(link) = &model.telegram_link {
                ui.add_space(8.0);
                ui.label(RichText::new("Ссылка для Telegram Desktop:").weak().small());
                ui.add(egui::Label::new(RichText::new(link).monospace()).wrap());
                if ui
                    .add(egui::Button::new("Открыть в Telegram").min_size(egui::vec2(180.0, 30.0)))
                    .on_hover_text("Секрет ссылки не сохраняется в логах и отчётах")
                    .clicked()
                {
                    actions.push(UiAction::OpenTelegramLink(link.clone()));
                }
            }
        });
}

fn diagnostics_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let connected = model.connection.is_connected();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Диагностика").strong().size(22.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(connected, egui::Button::new("Обновить"))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::GetDiagnostics));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            if ui
                .add_enabled(connected, egui::Button::new("Собрать отчёт"))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ExportReport));
            }
        });
    });
    if !connected {
        ui.label(
            RichText::new(view_model::SERVICE_UNAVAILABLE_TEXT).color(color_for(StatusColor::Gray)),
        );
    }
    if let Some(path) = &model.report_path {
        ui.label(
            RichText::new(format!("Отчёт сохранён: {path}")).color(color_for(StatusColor::Green)),
        );
    }
    ui.add_space(8.0);

    ui.label(RichText::new("Движки").strong().size(16.0));
    for line in view_model::engine_status_lines(&model.engine_status) {
        ui.label(line);
    }
    if let Some(summary) = &model.netguard_summary {
        ui.label(RichText::new(format!("NetGuard: {summary}")).weak());
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label(
        RichText::new(format!("Последние пробы ({})", model.last_probes.len()))
            .strong()
            .size(16.0),
    );
    if model.last_probes.is_empty() {
        ui.label(RichText::new("Проб пока нет").weak());
    } else {
        ScrollArea::vertical()
            .id_salt("probes_scroll")
            .max_height(160.0)
            .auto_shrink(egui::Vec2b::new(false, false))
            .show(ui, |ui| {
                for record in &model.last_probes {
                    ui.horizontal(|ui| {
                        status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                        ui.label(view_model::format_probe_record(record));
                    });
                }
            });
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label(
        RichText::new(format!("Журнал ({})", model.logs.len()))
            .strong()
            .size(16.0),
    );
    if model.logs.is_empty() {
        ui.label(RichText::new("Журнал пуст").weak());
    } else {
        ScrollArea::vertical()
            .id_salt("log_scroll")
            .max_height(220.0)
            .auto_shrink(egui::Vec2b::new(false, false))
            .show(ui, |ui| {
                for entry in &model.logs {
                    let text = view_model::format_log_entry(entry);
                    match entry.level {
                        LogLevel::Error => {
                            ui.label(RichText::new(text).color(color_for(StatusColor::Red)));
                        }
                        LogLevel::Warn => {
                            ui.label(RichText::new(text).color(color_for(StatusColor::Yellow)));
                        }
                        _ => {
                            ui.label(RichText::new(text).weak());
                        }
                    }
                }
            });
    }
}

fn settings_tab(
    ui: &mut Ui,
    model: &UiModel,
    subscription_input: &mut String,
    actions: &mut Vec<UiAction>,
) {
    let connected = model.connection.is_connected();
    ui.label(RichText::new("Настройки").strong().size(22.0));
    ui.add_space(8.0);

    ui.label(RichText::new("Подписка").strong().size(16.0));
    let configured = match (&model.connection, &model.snapshot) {
        (ConnectionState::Connected, Some(snapshot)) => {
            ui.label(view_model::subscription_summary(&snapshot.subscription));
            snapshot.subscription.configured
        }
        (ConnectionState::Disconnected { .. }, _) => {
            ui.label(RichText::new(view_model::SERVICE_UNAVAILABLE_TEXT).weak());
            false
        }
        _ => {
            ui.label(RichText::new("Ожидание данных от службы…").weak());
            false
        }
    };
    ui.add_enabled_ui(connected, |ui| {
        ui.add(
            egui::TextEdit::singleline(subscription_input)
                .password(true)
                .hint_text("https://… , incy://crypt1/… , JSON sing-box или share-ссылки")
                .desired_width(f32::INFINITY),
        );
    });
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                connected && !subscription_input.trim().is_empty(),
                egui::Button::new("Импортировать подписку"),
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
        if ui
            .add_enabled(
                connected && configured,
                egui::Button::new("Обновить подписку"),
            )
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ProxyRefreshSubscription));
            actions.push(UiAction::Send(IpcCommand::GetState));
        }
        if ui
            .add_enabled(
                connected && configured,
                egui::Button::new("Удалить подписку"),
            )
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ProxyRemoveSubscription));
            actions.push(UiAction::Send(IpcCommand::GetState));
        }
    });
    ui.label(
        RichText::new(
            "Ключ/ссылка передаётся службе один раз и хранится только в DPAPI; в логах и \
             отчётах его нет.",
        )
        .weak()
        .small(),
    );

    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new("QUIC").strong().size(16.0));
    ui.add_enabled_ui(false, |ui| {
        let mut fake = true;
        let mut block = false;
        ui.radio_value(
            &mut fake,
            true,
            view_model::quic_policy_label(QuicPolicy::Fake),
        );
        ui.radio_value(
            &mut block,
            true,
            view_model::quic_policy_label(QuicPolicy::BlockUdp443),
        );
    });
    ui.label(
        RichText::new(
            "В M1 используется Fake QUIC (подмена); переключение политики и блокировка UDP/443 \
             появятся в следующих версиях.",
        )
        .weak()
        .small(),
    );

    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new("Пауза").strong().size(16.0));
    let paused = matches!(
        model.snapshot.as_ref().map(|snapshot| &snapshot.core_state),
        Some(CoreState::Paused { .. })
    );
    if let Some(CoreState::Paused { until, .. }) =
        model.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
    {
        ui.label(format!(
            "Действует пауза до {}",
            view_model::format_rfc3339_time(until)
        ));
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(connected, egui::Button::new("Пауза 30 мин"))
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::Pause { minutes: 30 }));
        }
        if ui
            .add_enabled(connected, egui::Button::new("Пауза 60 мин"))
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::Pause { minutes: 60 }));
        }
        if ui
            .add_enabled(connected && paused, egui::Button::new("Снять паузу"))
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::Pause { minutes: 0 }));
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new("Автозапуск").strong().size(16.0));
    ui.add_enabled_ui(false, |ui| {
        let mut autostart = false;
        ui.checkbox(&mut autostart, "Запускать Perehod при входе в Windows");
    });
    ui.label(
        RichText::new("Автозапуск UI будет доступен в следующих версиях.")
            .weak()
            .small(),
    );

    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new("Служба").strong().size(16.0));
    ui.horizontal(|ui| {
        if ui
            .add_enabled(connected, egui::Button::new("Остановить службу"))
            .on_hover_text("Остановит perehod-daemon; обход будет выключен")
            .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::StopDaemon));
        }
        if let Some(version) = &model.daemon_version {
            ui.label(
                RichText::new(format!("Версия службы: {version}"))
                    .weak()
                    .small(),
            );
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("Perehod UI {}", env!("CARGO_PKG_VERSION")))
                .weak()
                .small(),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let exit = egui::Button::new(RichText::new("Выход").strong())
                .min_size(egui::vec2(110.0, 34.0));
            if ui.add(exit).clicked() {
                actions.push(UiAction::ExitApp);
            }
        });
    });
}
