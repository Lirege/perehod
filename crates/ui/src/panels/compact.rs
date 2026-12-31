//! Компактный вид окна (360×132): тот же процесс и модель, мини-панель со
//! статусом, метриками/спарклайном пинга, тумблером и кнопкой «Развернуть».

use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Ui, Vec2};
use perehod_common::Mode;

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, HeroAction};
use crate::widgets::chart;

/// Рисует компактную панель вместо полного окна.
pub(crate) fn compact_view(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let snapshot = model.snapshot.as_ref();
    let pick_running = model.pick_is_running();
    let (title, color) = view_model::compact_hero_text(&model.connection, snapshot, pick_running);
    let metrics = view_model::compact_metrics(
        model.optimize.latest.as_ref(),
        model.optimize.effective_quality(),
    );
    let toggle = view_model::compact_toggle_action(&model.connection, snapshot, pick_running);
    Frame::new()
        .fill(p.bg)
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::status_dot(ui, color, 10.0);
                ui.add(egui::Label::new(RichText::new(&title).size(14.0).color(p.text)).truncate());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::button(
                        ui,
                        "Развернуть",
                        ButtonStyle::Ghost,
                        true,
                        Vec2::new(0.0, 24.0),
                    )
                    .on_hover_text("Вернуть полное окно")
                    .clicked()
                    {
                        actions.push(UiAction::CompactToggle(false));
                    }
                });
            });
            ui.add_space(1.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&metrics.summary)
                            .size(11.5)
                            .color(p.text_muted),
                    )
                    .truncate(),
                );
            });
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                if !metrics.sparkline_heights.is_empty() {
                    chart::histogram(
                        ui,
                        &metrics.sparkline_heights,
                        p.accent,
                        96.0,
                        24.0,
                        &format!("Пинг за последний замер: {}", metrics.summary),
                    );
                } else {
                    ui.label(
                        RichText::new(view_model::HOME_NO_MEASUREMENTS)
                            .size(11.0)
                            .color(p.text_dim),
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (label, stop_style) = match toggle {
                        HeroAction::Stop => ("Остановить", true),
                        HeroAction::Start => ("Включить", false),
                        HeroAction::ResumePause => ("Снять паузу", false),
                        HeroAction::CancelPick | HeroAction::None => ("Недоступно", false),
                    };
                    let enabled = toggle != HeroAction::None && connected;
                    let style = if stop_style {
                        ButtonStyle::Danger
                    } else {
                        ButtonStyle::Primary
                    };
                    if theme::button(ui, label, style, enabled, Vec2::new(0.0, 28.0)).clicked() {
                        match toggle {
                            HeroAction::Stop => {
                                actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Off)))
                            }
                            HeroAction::Start => {
                                actions.push(UiAction::Send(IpcCommand::SetMode(Mode::Auto)))
                            }
                            HeroAction::ResumePause => {
                                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 0 }))
                            }
                            HeroAction::CancelPick | HeroAction::None => {}
                        }
                    }
                    if pick_running {
                        ui.spinner();
                    }
                });
            });
        });
}
