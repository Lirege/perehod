//! Экран «Главная» (`Tab::Status`): hero-карточка защиты, сценарии, чипы
//! сервисов, «Проверка сайтов», последние события и модальные карточки.

use eframe::egui::{
    self, Align, CornerRadius, CursorIcon, FontId, Frame, Id, Layout, Margin, Modal, RichText,
    Sense, Stroke, StrokeKind, Ui, Vec2,
};
use perehod_common::{
    MetricsSuite, Mode, PickProgressState, ScenarioPreview, ServiceStateView, ToastLevel,
};

use crate::actions::UiAction;
use crate::home_model::HOME_EVENTS_SHOWN;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::settings::ServiceAction;
use crate::theme::{self, ButtonStyle, Palette};
use crate::view_model::{self, HeroAction, StatusColor};
use crate::widgets::cards::{hero_dot, unavailable_card};

/// Подписи проб для строк «Проверки сайтов».
const YOUTUBE_SUB: &str = "web · video";
const DISCORD_SUB: &str = "gateway · cdn · voice";
const TWITCH_SUB: &str = "web";
const TELEGRAM_SUB: &str = "мост / клиент";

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

/// Крупная кнопка-тумблер hero-карточки (44–56 px).
fn hero_toggle_button(ui: &mut Ui, label: &str, stop_style: bool, enabled: bool) -> egui::Response {
    let p = theme::palette(ui.ctx());
    let (bg, hover_bg, active_bg, text_color, border) = if stop_style {
        if enabled {
            (
                theme::tint(p.red, 0.10),
                theme::tint(p.red, 0.20),
                theme::tint(p.red, 0.28),
                p.red_soft,
                Some(Stroke::new(1.5, theme::tint(p.red, 0.6))),
            )
        } else {
            (
                p.card_alt,
                p.card_alt,
                p.card_alt,
                p.text_dim,
                Some(Stroke::new(1.0, theme::tint(p.border, 0.6))),
            )
        }
    } else if enabled {
        (
            p.accent,
            p.accent_hover,
            p.accent_active,
            p.accent_dark,
            None,
        )
    } else {
        (
            theme::tint(p.accent, 0.18),
            theme::tint(p.accent, 0.18),
            theme::tint(p.accent, 0.18),
            p.text_dim,
            None,
        )
    };
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), FontId::proportional(16.0), text_color);
    let desired = Vec2::new(
        (galley.size().x + 44.0).max(220.0),
        (galley.size().y + 26.0).clamp(46.0, 56.0),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label.to_owned()));
    if ui.is_rect_visible(rect) {
        let fill = if !enabled {
            bg
        } else if response.is_pointer_button_down_on() {
            active_bg
        } else if response.hovered() {
            hover_bg
        } else {
            bg
        };
        ui.painter().rect_filled(rect, CornerRadius::same(12), fill);
        if let Some(stroke) = border {
            ui.painter()
                .rect_stroke(rect, CornerRadius::same(12), stroke, StrokeKind::Inside);
        }
        if response.has_focus() {
            let focus_color = if !stop_style && enabled {
                p.accent_dark
            } else {
                p.accent
            };
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(12),
                Stroke::new(2.0, focus_color),
                StrokeKind::Inside,
            );
        }
        let pos = egui::pos2(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        );
        ui.painter().galley(pos, galley, text_color);
    }
    response
}

#[derive(Clone, Copy)]
enum ChipGlyph {
    Ok,
    Warn,
    Error,
    Off,
}

fn glyph_for(color: StatusColor) -> ChipGlyph {
    match color {
        StatusColor::Green => ChipGlyph::Ok,
        StatusColor::Yellow => ChipGlyph::Warn,
        StatusColor::Red => ChipGlyph::Error,
        StatusColor::Gray => ChipGlyph::Off,
    }
}

/// Кнопка-чип сценария (сегмент).
fn scenario_chip(ui: &mut Ui, label: &str, selected: bool, enabled: bool) -> egui::Response {
    let p = theme::palette(ui.ctx());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(13.5), p.text);
    let desired = Vec2::new(galley.size().x + 28.0, (galley.size().y + 18.0).max(36.0));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, label.to_owned())
    });
    if ui.is_rect_visible(rect) {
        let fill = if selected {
            theme::tint(p.accent, 0.18)
        } else if enabled && response.hovered() {
            p.surface_hover
        } else {
            p.surface
        };
        ui.painter().rect_filled(rect, CornerRadius::same(18), fill);
        let border = if selected {
            Stroke::new(1.5, p.accent)
        } else {
            Stroke::new(1.0, p.border)
        };
        ui.painter()
            .rect_stroke(rect, CornerRadius::same(18), border, StrokeKind::Inside);
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(18),
                Stroke::new(2.0, p.accent),
                StrokeKind::Inside,
            );
        }
        let text_color = if selected {
            p.accent
        } else if enabled {
            p.text_soft
        } else {
            p.text_dim
        };
        let galley =
            ui.painter()
                .layout_no_wrap(label.to_owned(), FontId::proportional(13.5), text_color);
        let pos = egui::pos2(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        );
        ui.painter().galley(pos, galley, text_color);
    }
    response
}

/// Кликабельный чип сервиса на Главной: иконка + «Имя · статус».
fn service_chip(
    ui: &mut Ui,
    title: &str,
    status_text: &str,
    color: StatusColor,
    enabled: bool,
) -> egui::Response {
    let p = theme::palette(ui.ctx());
    let text = format!("{title} · {status_text}");
    let font = FontId::proportional(13.0);
    let text_color = if enabled { p.text_soft } else { p.text_dim };
    let galley = ui.painter().layout_no_wrap(text.clone(), font, text_color);
    let desired = Vec2::new(galley.size().x + 48.0, (galley.size().y + 16.0).max(34.0));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, text.clone()));
    if ui.is_rect_visible(rect) {
        let chip_color = p.status_color(color);
        let fill = theme::tint(chip_color, if enabled { 0.12 } else { 0.05 });
        ui.painter().rect_filled(rect, CornerRadius::same(17), fill);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(17),
            Stroke::new(1.0, theme::tint(chip_color, 0.42)),
            StrokeKind::Inside,
        );
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(17),
                Stroke::new(2.0, p.accent),
                StrokeKind::Inside,
            );
        }
        let center_y = rect.center().y;
        let icon_center = egui::pos2(rect.left() + 16.0, center_y);
        let stroke = Stroke::new(1.8, chip_color);
        match glyph_for(color) {
            ChipGlyph::Ok => {
                ui.painter().line_segment(
                    [
                        egui::pos2(icon_center.x - 5.0, icon_center.y),
                        egui::pos2(icon_center.x - 1.5, icon_center.y + 3.5),
                    ],
                    stroke,
                );
                ui.painter().line_segment(
                    [
                        egui::pos2(icon_center.x - 1.5, icon_center.y + 3.5),
                        egui::pos2(icon_center.x + 5.0, icon_center.y - 3.5),
                    ],
                    stroke,
                );
            }
            ChipGlyph::Warn => {
                ui.painter().circle_stroke(icon_center, 5.5, stroke);
                ui.painter().circle_filled(icon_center, 1.6, chip_color);
            }
            ChipGlyph::Error => {
                ui.painter().line_segment(
                    [
                        egui::pos2(icon_center.x, icon_center.y - 5.0),
                        egui::pos2(icon_center.x, icon_center.y + 1.0),
                    ],
                    stroke,
                );
                ui.painter().circle_filled(
                    egui::pos2(icon_center.x, icon_center.y + 4.0),
                    1.2,
                    chip_color,
                );
            }
            ChipGlyph::Off => {
                ui.painter().line_segment(
                    [
                        egui::pos2(icon_center.x - 4.5, icon_center.y),
                        egui::pos2(icon_center.x + 4.5, icon_center.y),
                    ],
                    stroke,
                );
            }
        }
        let pos = egui::pos2(rect.left() + 30.0, center_y - galley.size().y / 2.0);
        ui.painter().galley(pos, galley, text_color);
    }
    response
}

fn modal_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(20))
}

fn hero_card(
    ui: &mut Ui,
    model: &UiModel,
    snapshot: &perehod_common::GetStateResult,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pick_running = model.pick_is_running();
    let hero = view_model::home_hero(
        &model.connection,
        Some(snapshot),
        model.pick.as_ref(),
        pick_running,
        model.pick_cancel_requested,
    );
    let latest = model.optimize.latest.as_ref();
    let quality = model.optimize.effective_quality();
    let metrics_running = model.optimize.run_active();
    theme::accent_card(ui, p.status_color(hero.color), |ui| {
        ui.horizontal_top(|ui| {
            hero_dot(ui, hero.color);
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(&hero.title).size(24.0).color(p.text));
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(&hero.subtitle).size(13.5).color(p.text_muted))
                        .wrap(),
                );
            });
        });
        ui.add_space(12.0);

        // Метрики последнего замера + «Проверить связь».
        match latest {
            Some(run) => {
                let gap = 8.0;
                let width = ((ui.available_width() - gap * 2.0) / 3.0 - 1.0).max(110.0);
                let ping = view_model::hero_ping_p50(run).map(view_model::format_ms);
                let down =
                    view_model::hero_speed_down(run).map(|value| format!("{value:.1} Мбит/с"));
                let score = quality.map(|q| format!("{:.1}/10", q.total));
                let img = p.bg_deep;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    theme::metric_card(
                        ui,
                        width,
                        "Ping p50 YouTube",
                        ping.as_deref().unwrap_or("—"),
                        if ping.is_some() {
                            ""
                        } else {
                            "нет данных"
                        },
                        img,
                    );
                    theme::metric_card(
                        ui,
                        width,
                        "Скорость",
                        down.as_deref().unwrap_or("—"),
                        if down.is_some() {
                            "скачивание"
                        } else {
                            "нет данных"
                        },
                        img,
                    );
                    theme::metric_card(
                        ui,
                        width,
                        "Оценка связи",
                        score.as_deref().unwrap_or("—"),
                        if score.is_some() {
                            "из 10"
                        } else {
                            "нет данных"
                        },
                        p.accent,
                    );
                });
            }
            None => {
                Frame::new()
                    .fill(p.bg_deep)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(view_model::HOME_NO_MEASUREMENTS)
                                .size(14.0)
                                .color(p.text_soft),
                        );
                        ui.add_space(2.0);
                        theme::caption(
                            ui,
                            "Нажмите «Проверить связь» — измерим пинг, скорость и оценку качества.",
                        );
                    });
            }
        }
        ui.add_space(12.0);

        ui.horizontal_wrapped(|ui| {
            let stop_style = hero.action == HeroAction::Stop;
            let enabled = !matches!(hero.action, HeroAction::None) && connected;
            if hero_toggle_button(ui, &hero.action_label, stop_style, enabled).clicked() {
                match hero.action {
                    HeroAction::Stop => {
                        actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Off)))
                    }
                    HeroAction::Start => {
                        actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Auto)))
                    }
                    HeroAction::ResumePause => {
                        actions.push(UiAction::Send(IpcCommand::Pause { minutes: 0 }))
                    }
                    HeroAction::CancelPick => actions.push(UiAction::Send(IpcCommand::CancelPick)),
                    HeroAction::None => {}
                }
            }
            if hero.why_visible {
                ui.add_space(4.0);
                if theme::secondary_button(ui, "Почему?", true, Vec2::new(0.0, 46.0))
                    .on_hover_text("Открыть Диагностику и посмотреть, что случилось")
                    .clicked()
                {
                    actions.push(UiAction::SelectTab(crate::view_model::Tab::Diagnostics));
                    actions.push(UiAction::Send(IpcCommand::GetDiagnostics));
                }
            }
            ui.add_space(4.0);
            let check_label = if metrics_running {
                "Проверяем связь…"
            } else {
                "Проверить связь"
            };
            if theme::secondary_button(
                ui,
                check_label,
                connected && !metrics_running,
                Vec2::new(0.0, 46.0),
            )
            .on_hover_text("Быстрый замер: пинг, DNS, MTU и маршрут (без скорости)")
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Quick,
                    targets: None,
                    samples: None,
                }));
            }
            if metrics_running {
                ui.spinner();
            }
            if theme::button(
                ui,
                "Оптимизация →",
                ButtonStyle::Ghost,
                true,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                actions.push(UiAction::SelectTab(crate::view_model::Tab::Optimize));
            }
        });
        if metrics_running {
            let percent = model
                .optimize
                .progress
                .as_ref()
                .map(|progress| progress.percent)
                .or_else(|| {
                    model
                        .optimize
                        .metrics_job
                        .as_ref()
                        .filter(|job| job.state == perehod_common::MetricsJobState::Running)
                        .map(|job| job.percent)
                });
            let text = match percent {
                Some(percent) => format!("Проверяем связь… {percent}%"),
                None => "Проверяем связь…".to_owned(),
            };
            ui.add_space(6.0);
            ui.add(
                egui::ProgressBar::new(f32::from(percent.unwrap_or(0).min(100)) / 100.0)
                    .desired_height(10.0)
                    .fill(p.accent)
                    .corner_radius(CornerRadius::same(5)),
            );
            ui.add_space(4.0);
            ui.label(RichText::new(text).size(12.5).color(p.text_muted));
        }
        if let Some(error) = model.optimize.run_error.as_deref() {
            if !metrics_running {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Проверка связи не удалась: {error}"))
                            .size(12.0)
                            .color(p.yellow),
                    )
                    .wrap(),
                );
            }
        }
        ui.add_space(10.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::HOME_HONESTY_LINE)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });
}

fn scenarios_card(
    ui: &mut Ui,
    model: &UiModel,
    snapshot: &perehod_common::GetStateResult,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let home = &model.home;
    let pick_running = model.pick_is_running();
    let current = home
        .current_scenario
        .as_deref()
        .unwrap_or(snapshot.scenario.as_str());
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Сценарий");
            if home.apply_pending.is_some() {
                ui.spinner();
                theme::caption(ui, "Применяем…");
            } else if home.preview_loading_id.is_some() {
                ui.spinner();
                theme::caption(ui, "Готовим предпросмотр…");
            }
        });
        ui.add_space(8.0);
        if let Some(error) = &home.scenarios_error {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Не удалось загрузить сценарии: {error}"))
                        .size(12.5)
                        .color(p.yellow),
                );
                if theme::button(
                    ui,
                    "Повторить",
                    ButtonStyle::Secondary,
                    connected,
                    Vec2::new(0.0, 30.0),
                )
                .clicked()
                {
                    actions.push(UiAction::ScenarioReload);
                }
            });
        }
        let disabled =
            !connected || home.apply_pending.is_some() || pick_running || home.scenarios_loading;
        ui.horizontal_wrapped(|ui| {
            let main_scenarios: Vec<&perehod_common::ScenarioView> = home
                .scenarios
                .iter()
                .filter(|scenario| !scenario.is_direct)
                .collect();
            if main_scenarios.is_empty() && home.scenarios_loading {
                ui.spinner();
                theme::caption(ui, "Загружаем сценарии…");
            }
            for scenario in main_scenarios {
                let selected = current == scenario.id;
                let response = scenario_chip(ui, &scenario.name, selected, !disabled);
                let response = if scenario.description.trim().is_empty() {
                    response
                } else {
                    response.on_hover_text(&scenario.description)
                };
                if response.clicked() {
                    actions.push(UiAction::ScenarioPreview(scenario.id.clone()));
                }
            }
            ui.add_space(6.0);
            let direct_selected = current == "direct";
            let direct_enabled = !disabled;
            let direct_label = if direct_selected {
                "Напрямую · активно"
            } else {
                "Напрямую"
            };
            if theme::button(
                ui,
                direct_label,
                if direct_selected {
                    ButtonStyle::Primary
                } else {
                    ButtonStyle::Secondary
                },
                direct_enabled,
                Vec2::new(0.0, 36.0),
            )
            .on_hover_text("Остановить обход и перевести весь трафик напрямую")
            .clicked()
                && !direct_selected
            {
                actions.push(UiAction::ScenarioPreview("direct".to_owned()));
            }
        });
        // Описание активного сценария.
        if let Some(scenario) = home
            .scenarios
            .iter()
            .find(|scenario| scenario.id == current)
        {
            if !scenario.description.trim().is_empty() {
                ui.add_space(6.0);
                theme::caption(ui, &scenario.description);
            }
        }
        if current == "direct" {
            if let Some(previous) = home.previous_scenario.as_deref() {
                ui.add_space(8.0);
                let label = view_model::scenario_return_label(previous, &home.scenarios);
                if theme::secondary_button(
                    ui,
                    &label,
                    connected && home.apply_pending.is_none(),
                    Vec2::new(0.0, 34.0),
                )
                .on_hover_text("Вернуть сценарий, который был до «Напрямую»")
                .clicked()
                {
                    actions.push(UiAction::ScenarioReturn(previous.to_owned()));
                }
            }
        }
        if let Some(error) = &home.preview_error {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Предпросмотр недоступен: {error}"))
                        .size(12.5)
                        .color(p.yellow),
                )
                .wrap(),
            );
        }
        if let Some(error) = &home.apply_error {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Не удалось применить сценарий: {error}"))
                        .size(12.5)
                        .color(p.yellow),
                )
                .wrap(),
            );
        }
        ui.add_space(6.0);
        theme::caption(
            ui,
            "Сценарий меняет сервисы, режим, QUIC и Telegram; свои сайты, подписка и секреты не изменятся.",
        );
    });
}

fn service_chips_card(
    ui: &mut Ui,
    model: &UiModel,
    snapshot: &perehod_common::GetStateResult,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let enabled: Vec<&ServiceStateView> = snapshot
        .services
        .iter()
        .filter(|service| {
            service.enabled
                && view_model::service_group(&service.id) != view_model::ServiceGroup::Control
        })
        .collect();
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Что работает сейчас");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::pill(ui, format!("{} вкл.", enabled.len()), p.accent);
            });
        });
        ui.add_space(8.0);
        if enabled.is_empty() {
            ui.label(
                RichText::new("Пока всё идёт напрямую")
                    .size(14.0)
                    .color(p.text_soft),
            );
            ui.add_space(2.0);
            theme::caption(ui, "Нет включённых сервисов — весь трафик идёт без обхода.");
        } else {
            ui.horizontal_wrapped(|ui| {
                for service in &enabled {
                    let (status_text, color) = view_model::service_chip_status(service);
                    let title = view_model::service_title(&service.id);
                    let route = view_model::route_label(service.route);
                    let response = service_chip(ui, &title, &status_text, color, true);
                    if response
                        .on_hover_text(format!(
                            "{title}: {} · маршрут {route}. Нажмите, чтобы проверить или настроить.",
                            view_model::runtime_label(&service.runtime)
                        ))
                        .clicked()
                    {
                        actions.push(UiAction::ServiceChipOpen(service.id.clone()));
                    }
                }
            });
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, StatusColor::Green, 8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::control_services_line(snapshot))
                        .size(12.5)
                        .color(p.text_muted),
                )
                .wrap(),
            );
        });
        if model
            .snapshot
            .as_ref()
            .is_some_and(|state| !state.services.is_empty() && view_model::all_routes_direct(state))
        {
            ui.add_space(4.0);
            theme::caption(
                ui,
                "Сервисы включены, но обход к ним пока не применяется — нажмите «Подобрать и включить».",
            );
        }
        ui.add_space(8.0);
        if theme::secondary_button(
            ui,
            "＋ Добавить свой сайт",
            model.connection.is_connected(),
            Vec2::new(0.0, 32.0),
        )
        .on_hover_text("Открыть «Сервисы → Мои сайты и приложения»")
        .clicked()
        {
            actions.push(UiAction::SelectTab(crate::view_model::Tab::Services));
        }
    });
}

fn site_check_row(
    ui: &mut Ui,
    name: &str,
    subtitle: &str,
    state: &crate::home_model::SiteCheckState,
    checked_at: Option<std::time::Instant>,
    now: std::time::Instant,
) {
    let p = theme::palette(ui.ctx());
    let (label, color) = view_model::site_check_state_label(state);
    let freshness = view_model::freshness_label(
        checked_at.map(|at| now.saturating_duration_since(at).as_secs()),
    );
    ui.horizontal_wrapped(|ui| {
        theme::status_dot(ui, color, 9.0);
        ui.label(RichText::new(name).size(13.5).color(p.text));
        ui.label(RichText::new(subtitle).size(11.5).color(p.text_dim));
        if matches!(state, crate::home_model::SiteCheckState::Checking) {
            ui.spinner();
        }
        ui.add_space(4.0);
        ui.label(RichText::new(label).size(12.5).color(p.status_color(color)));
        if checked_at.is_some() && !matches!(state, crate::home_model::SiteCheckState::Checking) {
            ui.label(
                RichText::new(format!("· {freshness}"))
                    .size(11.5)
                    .color(p.text_dim),
            );
        }
    });
}

pub(crate) fn site_check_section(
    ui: &mut Ui,
    model: &UiModel,
    snapshot: &perehod_common::GetStateResult,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let check = &model.home.site_check;
    let now = std::time::Instant::now();
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Проверка сайтов");
            if check.running {
                ui.spinner();
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let start_label = if check.running {
                    "Проверяем…"
                } else {
                    "Проверить все"
                };
                if theme::primary_button(
                    ui,
                    start_label,
                    connected && !check.running,
                    Vec2::new(0.0, 32.0),
                )
                .on_hover_text(
                    "По очереди проверить YouTube, Discord, Twitch, Telegram и свои сайты",
                )
                .clicked()
                {
                    actions.push(UiAction::SiteCheckStart);
                }
                ui.add_space(6.0);
                let toggle_label = if model.home.site_check_open {
                    "Свернуть"
                } else {
                    "Развернуть"
                };
                if theme::button(
                    ui,
                    toggle_label,
                    ButtonStyle::Ghost,
                    true,
                    Vec2::new(0.0, 30.0),
                )
                .clicked()
                {
                    actions.push(UiAction::SiteCheckToggle);
                }
            });
        });
        if !model.home.site_check_open {
            ui.add_space(4.0);
            theme::caption(
                ui,
                "Свернуто — нажмите «Развернуть», чтобы увидеть статусы сайтов.",
            );
            return;
        }
        ui.add_space(8.0);
        let service_row = |ui: &mut Ui, id: &str, subtitle: &str| {
            let Some(service) = model.service(id) else {
                return;
            };
            if !service.enabled {
                site_check_row(
                    ui,
                    &view_model::service_title(id),
                    subtitle,
                    &crate::home_model::SiteCheckState::Disabled,
                    None,
                    now,
                );
                return;
            }
            let key = format!("svc:{id}");
            let entry = check.entry(&key);
            let state = entry.map(|entry| entry.state.clone()).unwrap_or_default();
            site_check_row(
                ui,
                &view_model::service_title(id),
                subtitle,
                &state,
                entry.and_then(|entry| entry.checked_at),
                now,
            );
        };
        service_row(ui, "youtube", YOUTUBE_SUB);
        ui.add_space(4.0);
        service_row(ui, "discord", DISCORD_SUB);
        ui.add_space(4.0);
        service_row(ui, "twitch", TWITCH_SUB);
        ui.add_space(4.0);
        // Telegram: статус моста/клиента из get_state.telegram.
        let (telegram_text, telegram_color) = view_model::telegram_site_check_line(snapshot);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, telegram_color, 9.0);
            ui.label(RichText::new("Telegram").size(13.5).color(p.text));
            ui.label(RichText::new(TELEGRAM_SUB).size(11.5).color(p.text_dim));
            ui.label(
                RichText::new(telegram_text)
                    .size(12.5)
                    .color(p.status_color(telegram_color)),
            );
        });
        for site in model.custom_sites.iter().filter(|site| site.enabled) {
            ui.add_space(4.0);
            let key = format!("site:{}", site.id);
            let entry = check.entry(&key);
            let state = entry.map(|entry| entry.state.clone()).unwrap_or_default();
            let subtitle = view_model::custom_site_domains_summary(&site.domains);
            site_check_row(
                ui,
                &site.name,
                &subtitle,
                &state,
                entry.and_then(|entry| entry.checked_at),
                now,
            );
        }
        ui.add_space(8.0);
        theme::caption(
            ui,
            "Проверка идёт по очереди и не блокирует окно; выключенные сервисы пропускаются.",
        );
    });
}

fn events_card(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    theme::card(ui, |ui| {
        theme::section_title(ui, "Последнее");
        ui.add_space(6.0);
        if model.home.events.is_empty() {
            theme::caption(ui, "Пока без событий — здесь появятся важные изменения.");
        } else {
            for event in model.home.events.iter().take(HOME_EVENTS_SHOWN) {
                let color = match event.level {
                    ToastLevel::Info => p.green,
                    ToastLevel::Warn => p.yellow,
                    ToastLevel::Error => p.red,
                };
                ui.horizontal_wrapped(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 4.0, color);
                    let response = ui.add(
                        egui::Label::new(RichText::new(&event.text).size(13.0).color(p.text_soft))
                            .sense(Sense::click()),
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Button, true, event.text.clone())
                    });
                    if response
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text("Открыть Диагностику и журнал")
                        .clicked()
                    {
                        actions.push(UiAction::SelectTab(crate::view_model::Tab::Diagnostics));
                    }
                });
                ui.add_space(4.0);
            }
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if theme::secondary_button(ui, "Центр диагностики →", true, Vec2::new(0.0, 32.0))
                .clicked()
            {
                actions.push(UiAction::SelectTab(crate::view_model::Tab::Diagnostics));
            }
            let network_label = model.home.network_label.as_deref();
            let network_text = match network_label {
                Some(label) if !label.trim().is_empty() => {
                    format!("История сети · {label} →")
                }
                _ => "История сети →".to_owned(),
            };
            if theme::secondary_button(ui, &network_text, true, Vec2::new(0.0, 32.0))
                .on_hover_text("Сетевые профили и NetGuard — на вкладке Диагностика")
                .clicked()
            {
                actions.push(UiAction::SelectTab(crate::view_model::Tab::Diagnostics));
            }
        });
    });
}

fn scenario_preview_modal(
    ctx: &egui::Context,
    model: &UiModel,
    preview: &ScenarioPreview,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ctx);
    let home = &model.home;
    let summary = view_model::scenario_preview_summary(preview);
    let mut close = false;
    let response = Modal::new(Id::unique("home_scenario_preview"))
        .frame(modal_frame(&p))
        .show(ctx, |ui| {
            ui.set_max_width(480.0);
            ui.label(
                RichText::new(format!("Сценарий «{}»", preview.scenario.name))
                    .size(18.0)
                    .color(p.text),
            );
            if !preview.scenario.description.trim().is_empty() {
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(&preview.scenario.description)
                            .size(12.5)
                            .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
            ui.add_space(10.0);
            let bullet = |ui: &mut Ui, title: &str, value: String| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(title).size(13.0).color(p.text_muted));
                    ui.add(
                        egui::Label::new(RichText::new(value).size(13.0).color(p.text_soft)).wrap(),
                    );
                });
            };
            let enable = if summary.enable.is_empty() {
                "—".to_owned()
            } else {
                summary.enable.join(", ")
            };
            let disable = if summary.disable.is_empty() {
                "—".to_owned()
            } else {
                summary.disable.join(", ")
            };
            bullet(ui, "Будут включены:", enable);
            bullet(ui, "Будут выключены:", disable);
            bullet(ui, "Режим:", summary.mode);
            bullet(ui, "Telegram:", summary.telegram);
            bullet(ui, "QUIC:", summary.quic);
            if let Some(app_filter) = &summary.app_filter {
                bullet(ui, "Фильтр приложений:", app_filter.clone());
            }
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&preview.preserved_note)
                        .size(12.5)
                        .color(p.green),
                )
                .wrap(),
            );
            if !preview.notes.is_empty() {
                ui.add_space(8.0);
                theme::caption(ui, "Примечания:");
                for note in &preview.notes {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("• {note}"))
                                .size(12.5)
                                .color(p.text_soft),
                        )
                        .wrap(),
                    );
                }
            }
            if !preview.recommendations.is_empty() {
                ui.add_space(8.0);
                theme::caption(ui, "Рекомендации:");
                for note in &preview.recommendations {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("• {note}"))
                                .size(12.5)
                                .color(p.text_muted),
                        )
                        .wrap(),
                    );
                }
            }
            if let Some(error) = &home.apply_error {
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Не удалось применить: {error}"))
                            .size(12.5)
                            .color(p.yellow),
                    )
                    .wrap(),
                );
            }
            let applying = home.apply_pending.is_some();
            ui.add_space(14.0);
            ui.horizontal_wrapped(|ui| {
                if theme::button(
                    ui,
                    "Отмена",
                    ButtonStyle::Secondary,
                    !applying,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    close = true;
                }
                let apply_label = if applying {
                    "Применяем…"
                } else {
                    "Применить"
                };
                if theme::primary_button(
                    ui,
                    apply_label,
                    model.connection.is_connected() && !applying,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::ScenarioApply(preview.scenario.id.clone()));
                }
                if applying {
                    ui.spinner();
                }
            });
        });
    if close || (response.backdrop_response.clicked() && home.apply_pending.is_none()) {
        actions.push(UiAction::ScenarioClosePreview);
    }
}

fn service_popover_modal(
    ctx: &egui::Context,
    model: &UiModel,
    service_id: &str,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ctx);
    let snapshot = model.snapshot.as_ref();
    let service = snapshot.and_then(|snapshot| {
        snapshot
            .services
            .iter()
            .find(|service| service.id == service_id)
    });
    let mut close = false;
    let response = Modal::new(Id::unique("home_service_popover"))
        .frame(modal_frame(&p))
        .show(ctx, |ui| {
            ui.set_max_width(400.0);
            let title = view_model::service_title(service_id);
            ui.label(RichText::new(&title).size(18.0).color(p.text));
            match service {
                Some(service) => {
                    let (status_text, color) = view_model::service_chip_status(service);
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        theme::status_badge(ui, &status_text, color);
                        theme::pill(
                            ui,
                            format!("маршрут: {}", view_model::route_label(service.route)),
                            p.indigo,
                        );
                    });
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Состояние: {}",
                                view_model::runtime_label(&service.runtime)
                            ))
                            .size(12.5)
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                }
                None => {
                    ui.add_space(4.0);
                    theme::caption(ui, "Сервис не найден в текущем состоянии службы.");
                }
            }
            ui.add_space(8.0);
            match model.latest_probe_for(service_id) {
                Some(record) => {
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
                        egui::Label::new(RichText::new(text).size(12.5).color(p.text_soft)).wrap(),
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
            if let Some(diagnosis) = model.home.service_diagnoses.get(service_id) {
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, view_model::blocker_class_color(diagnosis.verdict), 9.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&diagnosis.verdict_text_ru)
                                .size(12.5)
                                .color(p.text_soft),
                        )
                        .wrap(),
                    );
                });
            }
            let connected = model.connection.is_connected();
            let probing = model.service_probing.as_deref() == Some(service_id);
            let diagnosing = model.home.service_diagnose_pending.as_deref() == Some(service_id);
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let probe_label = if probing {
                    "Проверяем…"
                } else {
                    "Проверить"
                };
                if theme::secondary_button(
                    ui,
                    probe_label,
                    connected && !probing,
                    Vec2::new(0.0, 34.0),
                )
                .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::ProbeService {
                        id: service_id.to_owned(),
                    }));
                }
                if probing {
                    ui.spinner();
                }
                let diag_label = if diagnosing {
                    "Диагностика…"
                } else {
                    "Почему не работает?"
                };
                if theme::secondary_button(
                    ui,
                    diag_label,
                    connected && !diagnosing,
                    Vec2::new(0.0, 34.0),
                )
                .clicked()
                {
                    actions.push(UiAction::ServiceDiagnose(service_id.to_owned()));
                }
                if diagnosing {
                    ui.spinner();
                }
                if theme::secondary_button(ui, "Настроить", connected, Vec2::new(0.0, 34.0))
                    .clicked()
                {
                    close = true;
                    actions.push(UiAction::SelectTab(crate::view_model::Tab::Services));
                }
            });
            ui.add_space(10.0);
            if theme::button(
                ui,
                "Закрыть",
                ButtonStyle::Ghost,
                true,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                close = true;
            }
        });
    if close || response.backdrop_response.clicked() {
        actions.push(UiAction::ServiceChipClose);
    }
}

/// Рисует экран «Главная».
pub(crate) fn status_tab(
    ui: &mut Ui,
    model: &UiModel,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let connected = model.connection.is_connected();
    if !connected || model.snapshot.is_none() {
        ui.add_space(4.0);
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    let Some(snapshot) = model.snapshot.as_ref() else {
        return;
    };
    hero_card(ui, model, snapshot, actions);
    ui.add_space(12.0);
    if model.pick_is_running() {
        pick_progress_card(ui, model, actions);
    }
    scenarios_card(ui, model, snapshot, actions);
    ui.add_space(12.0);
    service_chips_card(ui, model, snapshot, actions);
    ui.add_space(12.0);
    site_check_section(ui, model, snapshot, actions);
    ui.add_space(12.0);
    events_card(ui, model, actions);

    if let Some(preview) = &model.home.scenario_preview {
        scenario_preview_modal(ui.ctx(), model, preview, actions);
    }
    if let Some(service_id) = &model.home.service_popover {
        service_popover_modal(ui.ctx(), model, service_id, actions);
    }
}

/// Цели для «Проверить все»: включённые встроенные сервисы (YouTube, Discord,
/// Twitch) и включённые свои сайты. Telegram проверяется по `get_state.telegram`.
pub(crate) fn site_check_targets(model: &UiModel) -> Vec<crate::home_model::SiteCheckTarget> {
    use crate::home_model::SiteCheckTarget;
    let mut targets = Vec::new();
    if let Some(snapshot) = &model.snapshot {
        for id in ["youtube", "discord", "twitch"] {
            if snapshot
                .services
                .iter()
                .any(|service| service.id == id && service.enabled)
            {
                targets.push(SiteCheckTarget::Service(id.to_owned()));
            }
        }
    }
    for site in model.custom_sites.iter().filter(|site| site.enabled) {
        targets.push(SiteCheckTarget::CustomSite(site.id.clone()));
    }
    targets
}

/// Модальное подтверждение экспорта профиля для телефона (с предупреждением о секретах).
pub(crate) fn mobile_export_modal(
    ctx: &egui::Context,
    model: &UiModel,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ctx);
    let mut close = false;
    let response = Modal::new(Id::unique("mobile_export_confirm"))
        .frame(modal_frame(&p))
        .show(ctx, |ui| {
            ui.set_max_width(440.0);
            ui.label(
                RichText::new("Экспорт для телефона")
                    .size(18.0)
                    .color(p.text),
            );
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(crate::mobile_export::MOBILE_EXPORT_WARNING)
                        .size(13.0)
                        .color(p.yellow),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Профиль будет сохранён в «Документы\\perehod-mobile.json». Если файл уже есть, он будет перезаписан.",
                    )
                    .size(12.5)
                    .color(p.text_muted),
                )
                .wrap(),
            );
            ui.add_space(14.0);
            ui.horizontal_wrapped(|ui| {
                if theme::button(
                    ui,
                    "Отмена",
                    ButtonStyle::Secondary,
                    true,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    close = true;
                }
                if theme::primary_button(
                    ui,
                    "Экспортировать",
                    model.connection.is_connected() && !model.mobile_export.pending,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::MobileExportConfirm);
                }
            });
        });
    if close || response.backdrop_response.clicked() {
        actions.push(UiAction::MobileExportCancel);
    }
}
