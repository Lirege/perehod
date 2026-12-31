//! Боковая навигация и заголовок экрана: логотип, иконки вкладок, меню и шапка.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Layout, Margin,
    RichText, Sense, Stroke, Ui, Vec2,
};

use crate::actions::UiAction;
use crate::model::UiModel;
use crate::theme;
use crate::view_model::{self, Tab};

fn tab_header(tab: Tab) -> (&'static str, &'static str) {
    match tab {
        Tab::Status => (view_model::HOME_TITLE, view_model::HOME_SUBTITLE),
        Tab::Optimize => (view_model::OPTIMIZE_TITLE, view_model::OPTIMIZE_SUBTITLE),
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
        Tab::Optimize => {
            // Восходящий график со стрелкой — «замеры и улучшение».
            let points = [
                egui::pos2(center.x - 6.5, center.y + 5.0),
                egui::pos2(center.x - 2.0, center.y - 0.5),
                egui::pos2(center.x + 1.5, center.y + 2.5),
                egui::pos2(center.x + 6.5, center.y - 5.0),
            ];
            for pair in points.windows(2) {
                painter.line_segment([pair[0], pair[1]], stroke);
            }
            let tip = points[3];
            painter.line_segment([tip, egui::pos2(tip.x - 4.5, tip.y)], stroke);
            painter.line_segment([tip, egui::pos2(tip.x, tip.y + 4.5)], stroke);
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

/// Боковая панель навигации: логотип, вкладки и индикатор подключения.
pub(crate) fn nav_ui(
    ui: &mut Ui,
    model: &UiModel,
    current: Tab,
    compact: bool,
    actions: &mut Vec<UiAction>,
) {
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

/// Шапка экрана: заголовок с подзаголовком, переключатель компактного вида и статус-пилюля.
pub(crate) fn header_ui(ui: &mut Ui, model: &UiModel, tab: Tab, actions: &mut Vec<UiAction>) {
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
            if tab == Tab::Optimize && model.connection.is_connected() {
                let (label, status) = model.optimize.header_pill();
                theme::status_pill(ui, &label, status);
            } else {
                let status =
                    view_model::tray_status_color(&model.connection, model.snapshot.as_ref());
                let label =
                    view_model::header_status_label(&model.connection, model.snapshot.as_ref());
                theme::status_pill(ui, &label, status);
            }
            ui.add_space(8.0);
            if theme::button(
                ui,
                "Компактный вид",
                theme::ButtonStyle::Ghost,
                true,
                Vec2::new(0.0, 28.0),
            )
            .on_hover_text("Свернуть окно в компактную панель 360×132 поверх других окон")
            .clicked()
            {
                actions.push(UiAction::CompactToggle(true));
            }
        });
    });
}
