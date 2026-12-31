//! Экран «Статус»: крупный статус, режим работы, активные маршруты и здоровье.

use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, Ui, Vec2};
use perehod_common::{CoreState, Mode, PickProgressState, ServiceRoute, ServiceStateView};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::settings::ServiceAction;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor, Tab};
use crate::widgets::cards::{hero_dot, unavailable_card};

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

/// Рисует экран «Статус».
pub(crate) fn status_tab(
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
