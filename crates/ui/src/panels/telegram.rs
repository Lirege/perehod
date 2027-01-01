//! Экран «Telegram»: статус моста, подключение и ссылка `tg://` для Telegram Desktop.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Frame, Margin, RichText, Sense, Stroke, Ui, Vec2,
};
use perehod_common::TelegramBridgeState;

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::settings::ServiceAction;
use crate::theme;
use crate::view_model::{self, StatusColor};
use crate::widgets::cards::{hero_dot, unavailable_card};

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

/// Рисует экран «Telegram».
pub(crate) fn telegram_tab(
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

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{self, Frame, Margin, ScrollArea};
    use perehod_common::{CoreState, Mode, QuicPolicy};

    use crate::model::ConnectionState;
    use crate::theme::Theme;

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
                ..HealthSummary::default()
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
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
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
