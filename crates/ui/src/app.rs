//! Окно egui/eframe: экраны «Статус», «Сервисы», «Telegram», «Диагностика»,
//! «Настройки», сворачивание в трей и обработка действий пользователя.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Layout, Margin,
    RichText, ScrollArea, Sense, Stroke, Ui, Vec2,
};
use perehod_common::{
    CoreState, LogLevel, Mode, PickProgressState, QuicPolicy, ServiceRoute, ServiceStateView,
    TelegramBridgeState, ToastLevel,
};

use crate::ipc_client::{classify_subscription_input, IpcClient, IpcClientConfig, IpcCommand};
use crate::model::{ConnectionState, UiModel};
use crate::single_instance::{ShowEvent, ShowWatcher, UI_SHOW_EVENT};
use crate::theme::{self, ButtonStyle};
use crate::tray::{TrayHandle, TraySignals};
use crate::view_model::{self, ServiceGroup, StatusColor, Tab};

/// Заголовок главного окна (включает авторскую подпись).
pub const WINDOW_TITLE: &str = "Perehod — Переход · by Lirege";

/// Действие пользователя в интерфейсе, применяемое после отрисовки кадра.
enum UiAction {
    SelectTab(Tab),
    Send(IpcCommand),
    Notice(String),
    DismissToast(u64),
    ClearToasts,
    OpenTelegramLink(String),
    RetryConnection,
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
    show_requested: Arc<AtomicBool>,
    _show_watcher: Option<ShowWatcher>,
    tray_hint_shown: bool,
    last_state_poll_at: Option<Instant>,
    pending_state_poll: Option<(u64, Instant)>,
}

impl PerehodApp {
    /// Создаёт приложение: запускает IPC-клиент, создаёт трей, событие показа
    /// окна и модель.
    ///
    /// Если трей не удалось создать, приложение продолжает работать без него
    /// (ошибка пишется в stderr, закрытие окна завершает процесс).
    pub fn new(cc: &eframe::CreationContext<'_>, mut config: IpcClientConfig) -> Self {
        theme::setup_style(&cc.egui_ctx);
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

    fn show_window(&self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    fn apply_actions(&mut self, ctx: &egui::Context, actions: Vec<UiAction>) {
        for action in actions {
            match action {
                UiAction::SelectTab(tab) => self.tab = tab,
                UiAction::Send(command) => {
                    let is_cancel_pick = matches!(command, IpcCommand::CancelPick);
                    match &command {
                        IpcCommand::ProxyImport(_) => self.subscription_input.clear(),
                        IpcCommand::TelegramDisconnect => {
                            lock_model(&self.model).telegram_link = None;
                        }
                        IpcCommand::CancelPick => {
                            // Сразу показываем «Отмена…», не дожидаясь ответа службы.
                            lock_model(&self.model).pick_cancel_requested = true;
                        }
                        _ => {}
                    }
                    if let Err(err) = self.client.send(command) {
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
                UiAction::RetryConnection => {
                    // Повторный запрос состояния: если служба уже поднялась,
                    // придёт свежий снимок; если нет — IPC-клиент сообщит об этом.
                    if let Err(err) = self.client.send(IpcCommand::GetState) {
                        lock_model(&self.model).push_notice(
                            ToastLevel::Error,
                            format!("Не удалось отправить команду: {err}"),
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
        self.poll_state(ctx);
        let show_from_second_instance = self.show_requested.swap(false, Ordering::SeqCst);
        if show_from_second_instance || self.signals.take_open() {
            self.show_window(ctx);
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
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let model = lock_model(&self.model).clone();
        let mut actions = Vec::new();
        egui::Panel::left("perehod_nav")
            .exact_size(232.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(theme::SIDEBAR)
                    .inner_margin(Margin::same(0)),
            )
            .show(ui, |ui| {
                nav_ui(ui, &model, self.tab, &mut actions);
            });
        egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::BG).inner_margin(Margin::same(0)))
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
                                Tab::Status => status_tab(ui, &model, &mut actions),
                                Tab::Services => services_tab(ui, &model, &mut actions),
                                Tab::Telegram => telegram_tab(ui, &model, &mut actions),
                                Tab::Diagnostics => diagnostics_tab(ui, &model, &mut actions),
                                Tab::Settings => settings_tab(
                                    ui,
                                    &model,
                                    &mut self.subscription_input,
                                    &mut actions,
                                ),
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
        Tab::Status => (
            "Статус",
            "Что сейчас происходит с трафиком и основные действия",
        ),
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
            "Состояние движков, последние пробы и журнал событий",
        ),
        Tab::Settings => ("Настройки", "Подписка, пауза и служебные параметры"),
    }
}

fn hero_dot(ui: &mut Ui, status: StatusColor) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        let color = theme::status_color(status);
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
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), theme::ACCENT);
    let center = rect.center();
    let stroke = Stroke::new(2.2, theme::ACCENT_DARK);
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

fn paint_nav_icon(painter: &egui::Painter, center: egui::Pos2, tab: Tab, color: Color32) {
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
                painter.circle_filled(egui::pos2(knob_x, center.y + dy), 2.0, theme::SIDEBAR);
                painter.circle_stroke(egui::pos2(knob_x, center.y + dy), 2.0, stroke);
            }
        }
    }
}

fn nav_item(ui: &mut Ui, tab: Tab, active: bool) -> egui::Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 42.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if active {
            theme::tint(theme::ACCENT, 0.14)
        } else if response.hovered() {
            theme::SURFACE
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
                .rect_filled(bar, CornerRadius::same(2), theme::ACCENT);
        }
        let icon_color = if active {
            theme::ACCENT
        } else if response.hovered() {
            theme::TEXT
        } else {
            theme::TEXT_MUTED
        };
        paint_nav_icon(
            ui.painter(),
            egui::pos2(rect.left() + 24.0, rect.center().y),
            tab,
            icon_color,
        );
        let text_color = if active {
            theme::TEXT
        } else if response.hovered() {
            theme::TEXT_SOFT
        } else {
            theme::TEXT_MUTED
        };
        ui.painter().text(
            egui::pos2(rect.left() + 44.0, rect.center().y),
            Align2::LEFT_CENTER,
            tab.title(),
            FontId::proportional(14.5),
            text_color,
        );
    }
    if active {
        response.on_hover_cursor(CursorIcon::Default)
    } else {
        response.on_hover_cursor(CursorIcon::PointingHand)
    }
}

fn nav_ui(ui: &mut Ui, model: &UiModel, current: Tab, actions: &mut Vec<UiAction>) {
    Frame::new()
        .inner_margin(Margin {
            left: 14,
            right: 14,
            top: 18,
            bottom: 16,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                paint_logo(ui);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new("Perehod").size(20.0).color(theme::TEXT));
                    ui.label(RichText::new("Переход").size(12.5).color(theme::TEXT_MUTED));
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(theme::tint(theme::ACCENT, 0.12))
                    .stroke(Stroke::new(1.0, theme::tint(theme::ACCENT, 0.32)))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(view_model::AUTHOR_CREDIT)
                                .size(11.5)
                                .color(theme::ACCENT),
                        );
                    });
            });
            ui.add_space(20.0);
            for tab in Tab::ALL {
                if nav_item(ui, tab, current == tab).clicked() && current != tab {
                    actions.push(UiAction::SelectTab(tab));
                }
                ui.add_space(4.0);
            }
        });

    // Нижняя часть панели: подключение, версия службы и авторская подпись.
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        Frame::new()
            .inner_margin(Margin {
                left: 14,
                right: 14,
                top: 10,
                bottom: 14,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(view_model::AUTHOR_CREDIT)
                        .size(11.5)
                        .color(theme::ACCENT),
                );
                ui.add_space(4.0);
                let version_text = match &model.daemon_version {
                    Some(version) => format!("Служба {version}"),
                    None => "Служба не найдена".to_owned(),
                };
                ui.label(
                    RichText::new(version_text)
                        .size(11.5)
                        .color(theme::TEXT_DIM),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    theme::status_dot(ui, view_model::connection_color(&model.connection), 9.0);
                    ui.label(
                        RichText::new(view_model::connection_label(&model.connection))
                            .size(12.5)
                            .color(theme::TEXT_SOFT),
                    );
                });
                ui.add_space(10.0);
                ui.separator();
            });
    });
}

fn header_ui(ui: &mut Ui, model: &UiModel, tab: Tab) {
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
                ui.label(RichText::new(title).size(24.0).color(theme::TEXT));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(subtitle).size(13.0).color(theme::TEXT_MUTED))
                        .wrap(),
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

fn toasts_ui(ctx: &egui::Context, model: &UiModel, actions: &mut Vec<UiAction>) {
    if model.toasts.is_empty() {
        return;
    }
    egui::Area::new(egui::Id::unique("perehod_toasts"))
        .order(egui::Order::Foreground)
        .anchor(Align2::RIGHT_TOP, egui::vec2(-18.0, 18.0))
        .interactable(true)
        .show(ctx, |ui| {
            ui.set_width(340.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
            });
            ui.add_space(4.0);
            for toast in &model.toasts {
                let color = view_model::toast_level_color(toast.level);
                let accent = theme::status_color(color);
                let level = view_model::toast_level_label(toast.level);
                Frame::new()
                    .fill(theme::CARD)
                    .stroke(Stroke::new(1.0, theme::tint(accent, 0.5)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            theme::status_dot(ui, color, 8.0);
                            ui.label(RichText::new(level).size(11.5).color(accent));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
                            });
                        });
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&toast.text).size(13.0).color(theme::TEXT),
                            )
                            .wrap(),
                        );
                    });
                ui.add_space(8.0);
            }
        });
}

fn unavailable_card(ui: &mut Ui, connection: &ConnectionState, actions: &mut Vec<UiAction>) {
    match connection {
        ConnectionState::Disconnected { reason } => {
            theme::accent_card(ui, theme::RED, |ui| {
                ui.horizontal_top(|ui| {
                    hero_dot(ui, StatusColor::Gray);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Служба недоступна")
                                .size(22.0)
                                .color(theme::TEXT),
                        );
                        ui.add_space(3.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Perehod UI запущен, но не может связаться со службой perehod-daemon. Пока связи нет, обход не работает — обычный интернет при этом доступен.",
                                )
                                .size(13.5)
                                .color(theme::TEXT_MUTED),
                            )
                            .wrap(),
                        );
                    });
                });
                ui.add_space(14.0);
                Frame::new()
                    .fill(theme::BG_DEEP)
                    .stroke(Stroke::new(1.0, theme::BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Как запустить службу")
                                .size(13.0)
                                .color(theme::TEXT_SOFT),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::SERVICE_INSTALL_HINT)
                                    .size(13.0)
                                    .color(theme::TEXT_MUTED),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Причина: {reason}"))
                                .size(12.0)
                                .color(theme::TEXT_DIM),
                        );
                    });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if theme::secondary_button(
                        ui,
                        "Повторить подключение",
                        true,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::RetryConnection);
                    }
                    ui.add_space(6.0);
                    theme::caption(
                        ui,
                        "Приложение переподключается само, как только служба запустится.",
                    );
                });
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
                            .color(theme::TEXT),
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
                            .color(theme::TEXT),
                    );
                });
                ui.add_space(4.0);
                theme::caption(ui, "Служба подключена, получаем первый снимок состояния.");
            });
        }
    }
}

fn pick_progress_card(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let connected = model.connection.is_connected();
    let cancel_requested = model.pick_cancel_requested;
    let running_pick = model
        .pick
        .as_ref()
        .filter(|pick| pick.state == PickProgressState::Running);
    theme::accent_card(ui, theme::ACCENT, |ui| {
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
                            .fill(theme::ACCENT)
                            .corner_radius(CornerRadius::same(7)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(percent).size(12.5).color(theme::TEXT_MUTED));
                    });
                });
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::pick_progress_line(pick))
                            .size(14.5)
                            .color(theme::TEXT),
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
                            .color(theme::TEXT),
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
                .color(theme::TEXT_MUTED),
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

fn status_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let connected = model.connection.is_connected();
    let snapshot = model.snapshot.as_ref();
    if !connected || snapshot.is_none() {
        ui.add_space(4.0);
        unavailable_card(ui, &model.connection, actions);
        return;
    }
    let Some(snapshot) = snapshot else {
        return;
    };

    let status = view_model::tray_status_color(&model.connection, Some(snapshot));
    let status_color = theme::status_color(status);
    let title = view_model::hero_title(&model.connection, Some(snapshot));
    let subtitle = view_model::hero_subtitle(&model.connection, Some(snapshot));
    let pick_running = model.pick_is_running();

    theme::accent_card(ui, status_color, |ui| {
        ui.horizontal_top(|ui| {
            hero_dot(ui, status);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(26.0).color(theme::TEXT));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(subtitle).size(13.5).color(theme::TEXT_MUTED))
                        .wrap(),
                );
            });
        });
        ui.add_space(16.0);

        let gap = 10.0;
        let metric_width = ((ui.available_width() - gap * 2.0) / 3.0 - 1.0).max(120.0);
        let health_value = view_model::health_headline(&snapshot.health);
        let health_hint = view_model::health_detail(&snapshot.health);
        let health_color = theme::status_color(view_model::health_color(&snapshot.health));
        let strategy = view_model::active_strategy_label(snapshot);
        let strategy_hint = view_model::active_services_hint(snapshot);
        let mode_value = view_model::mode_label(snapshot.mode);
        let mode_hint = view_model::mode_description(snapshot.mode);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            theme::metric_card(
                ui,
                metric_width,
                "Режим",
                mode_value,
                mode_hint,
                theme::TEXT,
            );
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
                theme::ACCENT,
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
        if let Some(index) = theme::segmented(ui, &labels, selected, connected) {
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
                .color(theme::TEXT_MUTED),
            )
            .wrap(),
        );
        ui.add_space(14.0);
        ui.separator();
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let pick = theme::primary_button(
                ui,
                "Подобрать и включить",
                connected && !pick_running,
                Vec2::new(0.0, 46.0),
            );
            if pick.clicked() {
                actions.push(UiAction::Send(IpcCommand::PickStrategy { services: None }));
            }
            ui.add_space(6.0);
            let stop = theme::danger_button(ui, "Стоп", connected, Vec2::new(96.0, 46.0));
            if stop.clicked() {
                actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Off)));
            }
        });
        if !pick_running {
            if let Some(pick) = model.pick.as_ref() {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    theme::status_dot(ui, view_model::pick_state_color(pick.state), 8.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(view_model::pick_completion_notice(pick).1)
                                .size(12.5)
                                .color(theme::TEXT_MUTED),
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
                theme::pill(ui, format!("{enabled} вкл."), theme::ACCENT);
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
                    .color(theme::TEXT_SOFT),
            );
            ui.add_space(2.0);
            theme::caption(ui, "Нет включённых сервисов — весь трафик идёт без обхода.");
            return;
        }
        let all_direct = view_model::all_routes_direct(snapshot);
        if all_direct {
            ui.label(
                RichText::new("Пока всё идёт напрямую")
                    .size(14.0)
                    .color(theme::TEXT_SOFT),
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
                theme::TEXT_MUTED
            } else {
                theme::ACCENT
            };
            Frame::new()
                .fill(theme::BG_DEEP)
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        theme::status_dot(ui, view_model::service_status_color(service), 9.0);
                        ui.label(
                            RichText::new(view_model::service_title(&service.id))
                                .size(14.0)
                                .color(theme::TEXT),
                        );
                        ui.add_space(4.0);
                        theme::pill(ui, view_model::route_label(service.route), route_color);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let runtime_color =
                                theme::status_color(view_model::runtime_color(&service.runtime));
                            ui.label(
                                RichText::new(view_model::runtime_label(&service.runtime))
                                    .size(12.5)
                                    .color(runtime_color),
                            );
                        });
                    });
                });
            if index + 1 < active.len() {
                ui.add_space(6.0);
            }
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
                    .color(theme::TEXT_SOFT),
            );
        });
        ui.add_space(8.0);
        if let Some(at) = snapshot.health.last_check_at.as_deref() {
            let time = view_model::format_rfc3339_time(at);
            if time != "—" {
                ui.label(
                    RichText::new(format!("Последняя проверка: {time}"))
                        .size(12.5)
                        .color(theme::TEXT_MUTED),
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
                .color(theme::YELLOW),
            );
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Perehod проверяет связь сам; при сбое обход отключается, чтобы интернет не пропал.",
        );
    });
}

fn services_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    if !model.connection.is_connected() || model.snapshot.is_none() {
        unavailable_card(ui, &model.connection, actions);
        return;
    }
    let Some(snapshot) = &model.snapshot else {
        return;
    };
    if snapshot.services.is_empty() {
        theme::card(ui, |ui| {
            ui.label(
                RichText::new("Служба не вернула список сервисов")
                    .size(14.0)
                    .color(theme::TEXT_SOFT),
            );
            ui.add_space(2.0);
            theme::caption(ui, "Попробуйте обновить состояние чуть позже.");
        });
        return;
    }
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
    ui.add_space(6.0);

    for group in [
        ServiceGroup::Main,
        ServiceGroup::Control,
        ServiceGroup::Catalog,
    ] {
        let services: Vec<&ServiceStateView> = snapshot
            .services
            .iter()
            .filter(|service| view_model::service_group(&service.id) == group)
            .collect();
        if services.is_empty() {
            continue;
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(view_model::service_group_title(group))
                    .size(17.0)
                    .color(theme::TEXT),
            );
            let group_enabled = services.iter().filter(|service| service.enabled).count();
            theme::pill(
                ui,
                format!("{group_enabled} из {}", services.len()),
                theme::TEXT_MUTED,
            );
        });
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::service_group_hint(group))
                    .size(12.0)
                    .color(theme::TEXT_MUTED),
            )
            .wrap(),
        );
        ui.add_space(8.0);
        for service in services {
            service_card(ui, service, model, actions);
            ui.add_space(8.0);
        }
    }
}

fn service_card(
    ui: &mut Ui,
    service: &ServiceStateView,
    model: &UiModel,
    actions: &mut Vec<UiAction>,
) {
    let is_control = view_model::service_group(&service.id) == ServiceGroup::Control;
    let status_color = view_model::service_status_color(service);
    let connected = model.connection.is_connected();
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::status_dot(ui, status_color, 10.0);
            ui.add_space(2.0);
            ui.label(
                RichText::new(view_model::service_title(&service.id))
                    .size(16.0)
                    .color(theme::TEXT),
            );
            ui.label(
                RichText::new(&service.id)
                    .size(11.5)
                    .color(theme::TEXT_DIM)
                    .monospace(),
            );
            if is_control {
                theme::pill(ui, "контрольный", theme::INDIGO);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let runtime_color = view_model::runtime_color(&service.runtime);
                let runtime_text = view_model::runtime_label(&service.runtime);
                theme::status_badge(ui, &runtime_text, runtime_color);
                ui.add_space(8.0);
                let mut enabled = service.enabled;
                if theme::toggle(ui, &mut enabled).changed() {
                    actions.push(UiAction::Send(IpcCommand::SetService {
                        id: service.id.clone(),
                        enabled: Some(enabled),
                        route: None,
                    }));
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if service.enabled {
                        "Вкл"
                    } else {
                        "Выкл"
                    })
                    .size(12.0)
                    .color(if service.enabled {
                        theme::TEXT_SOFT
                    } else {
                        theme::TEXT_DIM
                    }),
                );
            });
        });
        ui.add_space(10.0);
        if is_control {
            ui.label(
                RichText::new("Маршрут: всегда напрямую — контрольный сервис")
                    .size(13.0)
                    .color(theme::TEXT_MUTED),
            );
        } else {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Маршрут").size(12.5).color(theme::TEXT_MUTED));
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
                if let Some(index) = theme::segmented(ui, &labels, selected, connected) {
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
        ui.horizontal(|ui| {
            if theme::secondary_button(ui, "Проверить", connected, Vec2::new(0.0, 30.0)).clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProbeService {
                    id: service.id.clone(),
                }));
            }
            ui.add_space(8.0);
            match model.latest_probe_for(&service.id) {
                Some(record) => {
                    theme::status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                    let mut text = format!(
                        "{}: {}",
                        record.probe,
                        view_model::probe_result_label(&record.result)
                    );
                    if let Some(at) = record.at.as_deref() {
                        let time = view_model::format_rfc3339_time(at);
                        if time != "—" {
                            text.push_str(&format!(" · {time}"));
                        }
                    }
                    ui.label(RichText::new(text).size(12.5).color(theme::TEXT_MUTED));
                }
                None => {
                    ui.label(
                        RichText::new("Проб ещё не было")
                            .size(12.5)
                            .color(theme::TEXT_DIM),
                    );
                }
            }
        });
    });
}

fn step_row(ui: &mut Ui, number: u32, title: &str, hint: &str) {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
        if ui.is_rect_visible(rect) {
            ui.painter()
                .circle_filled(rect.center(), 12.0, theme::tint(theme::ACCENT, 0.16));
            ui.painter().circle_stroke(
                rect.center(),
                12.0,
                Stroke::new(1.0, theme::tint(theme::ACCENT, 0.5)),
            );
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                number.to_string(),
                FontId::proportional(12.5),
                theme::ACCENT,
            );
        }
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(14.0).color(theme::TEXT));
            ui.add(
                egui::Label::new(RichText::new(hint).size(12.5).color(theme::TEXT_MUTED)).wrap(),
            );
        });
    });
    ui.add_space(8.0);
}

fn telegram_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let connected = model.connection.is_connected();
    if !connected || model.snapshot.is_none() {
        unavailable_card(ui, &model.connection, actions);
        return;
    }
    let Some(snapshot) = &model.snapshot else {
        return;
    };
    let state = &snapshot.telegram.state;
    let status = view_model::telegram_color(state);
    let status_color = theme::status_color(status);
    let label = view_model::telegram_hero_label(state);
    let reason = view_model::telegram_reason(state);
    let failed = matches!(state, TelegramBridgeState::Failed { .. });

    theme::accent_card(ui, status_color, |ui| {
        ui.horizontal_top(|ui| {
            hero_dot(ui, status);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Мост для Telegram Desktop")
                        .size(21.0)
                        .color(theme::TEXT),
                );
                ui.add_space(3.0);
                ui.label(RichText::new(&label).size(15.0).color(status_color));
                if let Some(reason) = reason {
                    ui.add_space(3.0);
                    let reason_color = if failed {
                        theme::RED_SOFT
                    } else {
                        theme::TEXT_SOFT
                    };
                    ui.add(
                        egui::Label::new(RichText::new(reason).size(13.0).color(reason_color))
                            .wrap(),
                    );
                }
                ui.add_space(2.0);
                ui.label(
                    RichText::new(view_model::telegram_meta_line(&snapshot.telegram))
                        .size(12.0)
                        .color(theme::TEXT_MUTED),
                );
            });
        });
        ui.add_space(12.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Мост превращает трафик Telegram Desktop в WebSocket и помогает обойти блокировку. Работают только текст и медиа — звонки не поддерживаются.",
                )
                .size(13.5)
                .color(theme::TEXT_MUTED),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    let help: Option<(Color32, Color32, StatusColor, String)> = match state {
        TelegramBridgeState::Failed { reason } => Some((
            theme::RED,
            theme::RED_SOFT,
            StatusColor::Red,
            view_model::telegram_failure_help(reason),
        )),
        TelegramBridgeState::Degraded { .. } => Some((
            theme::YELLOW,
            theme::YELLOW,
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
            ui.add(
                egui::Label::new(RichText::new(text).size(13.0).color(theme::TEXT_MUTED)).wrap(),
            );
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
            "Появится ссылка tg://… — её можно открыть в один клик.",
        );
        step_row(
            ui,
            3,
            "Откройте в Telegram",
            "Telegram Desktop предложит подключить прокси — подтвердите.",
        );
    });
    ui.add_space(12.0);

    let running = matches!(state, TelegramBridgeState::Running { .. });
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "Подключить",
                connected && !running,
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
                connected && (running || failed),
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
                connected && running,
                Vec2::new(0.0, 38.0),
            );
            let show_link = if running {
                show_link
            } else {
                show_link.on_hover_text("Ссылка доступна, когда мост запущен")
            };
            if show_link.clicked() {
                actions.push(UiAction::Send(IpcCommand::TelegramGetLink));
            }
        });
        if !running {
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
                    .color(theme::TEXT_MUTED),
            );
            ui.add_space(4.0);
            Frame::new()
                .fill(theme::BG_DEEP)
                .stroke(Stroke::new(1.0, theme::BORDER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(link)
                                .monospace()
                                .size(12.5)
                                .color(theme::TEXT),
                        )
                        .wrap(),
                    );
                });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, "Открыть в Telegram", connected, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    actions.push(UiAction::OpenTelegramLink(link.clone()));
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
    let connected = model.connection.is_connected();
    ui.horizontal_wrapped(|ui| {
        if theme::secondary_button(ui, "Обновить", connected, Vec2::new(0.0, 34.0)).clicked()
        {
            actions.push(UiAction::Send(IpcCommand::GetDiagnostics));
            actions.push(UiAction::Send(IpcCommand::GetState));
        }
        if theme::primary_button(ui, "Собрать отчёт", connected, Vec2::new(0.0, 34.0)).clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ExportReport));
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Отчёт не содержит секретов: ключи, токены и ссылки вырезаются перед упаковкой.",
        );
    });
    ui.add_space(10.0);

    if let Some(path) = &model.report_path {
        theme::accent_card(ui, theme::GREEN, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Green, 10.0);
                ui.label(RichText::new("Отчёт готов").size(14.5).color(theme::GREEN));
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(path)
                        .monospace()
                        .size(12.5)
                        .color(theme::TEXT_SOFT),
                )
                .wrap(),
            );
        });
        ui.add_space(12.0);
    }

    if !connected {
        theme::accent_card(ui, theme::YELLOW, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 10.0);
                ui.label(
                    RichText::new("Служба недоступна — данные могут быть неполными")
                        .size(13.5)
                        .color(theme::TEXT_SOFT),
                );
            });
        });
        ui.add_space(12.0);
    }

    theme::card(ui, |ui| {
        theme::section_title(ui, "Движки");
        ui.add_space(8.0);
        for (name, detail, color) in view_model::engine_status_entries(&model.engine_status) {
            ui.horizontal(|ui| {
                theme::status_dot(ui, color, 9.0);
                ui.add_space(2.0);
                ui.label(RichText::new(&name).size(14.0).color(theme::TEXT));
                ui.label(RichText::new(&detail).size(13.0).color(theme::TEXT_MUTED));
            });
            ui.add_space(4.0);
        }
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        theme::section_title(ui, "Сеть и NetGuard");
        ui.add_space(6.0);
        match &model.netguard_summary {
            Some(summary) => ui.add(
                egui::Label::new(RichText::new(summary).size(13.5).color(theme::TEXT_SOFT)).wrap(),
            ),
            None => ui.label(
                RichText::new("Данных NetGuard пока нет — нажмите «Обновить».")
                    .size(13.5)
                    .color(theme::TEXT_MUTED),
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
            theme::pill(
                ui,
                format!("{}", model.last_probes.len()),
                theme::TEXT_MUTED,
            );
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
                        ui.horizontal(|ui| {
                            theme::status_dot(
                                ui,
                                view_model::probe_result_color(&record.result),
                                8.0,
                            );
                            ui.label(
                                RichText::new(view_model::format_probe_record(record))
                                    .size(13.0)
                                    .color(theme::TEXT_SOFT),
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
            theme::pill(ui, format!("{}", model.logs.len()), theme::TEXT_MUTED);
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
                            LogLevel::Error => theme::RED,
                            LogLevel::Warn => theme::YELLOW,
                            LogLevel::Info => theme::TEXT_MUTED,
                            LogLevel::Debug => theme::TEXT_DIM,
                        };
                        ui.label(
                            RichText::new(view_model::format_log_entry(entry))
                                .monospace()
                                .size(12.0)
                                .color(color),
                        );
                    }
                });
        }
        ui.add_space(6.0);
        theme::caption(ui, "Журнал уже очищен от секретов службой.");
    });
}

fn settings_tab(
    ui: &mut Ui,
    model: &UiModel,
    subscription_input: &mut String,
    actions: &mut Vec<UiAction>,
) {
    let connected = model.connection.is_connected();

    // Подписка.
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
                        .color(theme::TEXT_SOFT),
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
            connected,
            egui::TextEdit::singleline(subscription_input)
                .password(true)
                .hint_text("https://… , incy://crypt1/… , JSON sing-box или share-ссылки")
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 10))
                .font(FontId::proportional(13.5)),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "Импортировать",
                connected && !subscription_input.trim().is_empty(),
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
                "Обновить",
                connected && configured,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProxyRefreshSubscription));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            if theme::danger_button(ui, "Удалить", connected && configured, Vec2::new(0.0, 36.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProxyRemoveSubscription));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Ключ или ссылка передаётся службе один раз и хранится только в защищённом хранилище Windows (DPAPI). В логах и отчётах его нет. Поддерживаются https://, incy://crypt1/…, JSON sing-box и share-ссылки.",
                )
                .size(12.0)
                .color(theme::TEXT_MUTED),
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
                theme::pill(ui, view_model::service_title(id), theme::INDIGO);
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "OpenCode, GitHub, Яндекс, Госуслуги и Steam всегда идут напрямую и проверяются при любой стратегии. Это контроль: если они перестали открываться — значит, проблема не в обходе, а в самом интернете.",
                )
                .size(13.0)
                .color(theme::TEXT_MUTED),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // QUIC.
    theme::card(ui, |ui| {
        theme::section_title(ui, "QUIC");
        ui.add_space(6.0);
        ui.add_enabled_ui(false, |ui| {
            let mut policy = QuicPolicy::Fake;
            ui.radio_value(
                &mut policy,
                QuicPolicy::Fake,
                view_model::quic_policy_label(QuicPolicy::Fake),
            );
            ui.radio_value(
                &mut policy,
                QuicPolicy::BlockUdp443,
                view_model::quic_policy_label(QuicPolicy::BlockUdp443),
            );
        });
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Сейчас используется Fake QUIC (подмена). Переключение политики и блокировка UDP/443 появятся в следующих версиях.",
        );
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
                        .color(theme::TEXT_SOFT),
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

    // Автозапуск.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Автозапуск");
        ui.add_space(6.0);
        ui.add_enabled_ui(false, |ui| {
            let mut autostart = false;
            ui.checkbox(&mut autostart, "Запускать Perehod при входе в Windows");
        });
        ui.add_space(2.0);
        theme::caption(ui, "Автозапуск UI появится в следующих версиях.");
    });
    ui.add_space(12.0);

    // Служба.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Служба");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            theme::status_dot(ui, view_model::connection_color(&model.connection), 9.0);
            ui.label(
                RichText::new(view_model::connection_label(&model.connection))
                    .size(13.5)
                    .color(theme::TEXT_SOFT),
            );
            if let Some(version) = &model.daemon_version {
                ui.label(
                    RichText::new(format!("версия {version}"))
                        .size(12.5)
                        .color(theme::TEXT_MUTED),
                );
            }
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if theme::danger_button(ui, "Остановить службу", connected, Vec2::new(0.0, 36.0))
                .on_hover_text("Остановит perehod-daemon; обход будет выключен")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::StopDaemon));
            }
            if theme::secondary_button(ui, "Выход из Perehod", true, Vec2::new(0.0, 36.0))
                .on_hover_text("Полностью закрыть приложение и иконку в трее")
                .clicked()
            {
                actions.push(UiAction::ExitApp);
            }
        });
        ui.add_space(6.0);
        theme::caption(
            ui,
            "«Остановить службу» выключает обход и perehod-daemon. «Выход из Perehod» полностью закрывает приложение и иконку в трее.",
        );
    });
    ui.add_space(12.0);

    // О программе.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "О программе");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::pill(ui, view_model::AUTHOR_CREDIT, theme::ACCENT);
            });
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(view_model::PRODUCT_NAME)
                .size(16.0)
                .color(theme::TEXT),
        );
        ui.add_space(2.0);
        ui.label(
            RichText::new(format!("Автор: Lirege ({})", view_model::AUTHOR_CREDIT))
                .size(13.0)
                .color(theme::TEXT_SOFT),
        );
        ui.label(
            RichText::new(format!("Версия {}", view_model::UI_VERSION))
                .size(13.0)
                .color(theme::TEXT_MUTED),
        );
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Инструкция по установке и удалению — docs/INSTALL.md. Приложение работает без прав администратора.",
        );
    });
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
