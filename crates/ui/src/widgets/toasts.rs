//! Всплывающие уведомления (тосты) в правом верхнем углу окна.

use eframe::egui::{
    self, Align, Align2, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Vec2,
};

use crate::actions::UiAction;
use crate::model::UiModel;
use crate::theme::{self, ButtonStyle};
use crate::view_model;

/// Рисует стек всплывающих уведомлений в правом верхнем углу окна.
pub(crate) fn toasts_ui(ctx: &egui::Context, model: &UiModel, actions: &mut Vec<UiAction>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::ToastLevel;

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
}
