//! Крупные виджеты-карточки: индикатор статуса и карточка недоступности службы.

use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Sense, Stroke, Ui, Vec2};

use crate::actions::UiAction;
use crate::model::{ConnectionState, UiModel};
use crate::settings::ServiceAction;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor};

/// Крупный цветной индикатор статуса (кружок с ореолом).
pub(crate) fn hero_dot(ui: &mut Ui, status: StatusColor) -> egui::Response {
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

/// Карточка состояния, когда служба недоступна или ещё нет снимка состояния.
pub(crate) fn unavailable_card(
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
