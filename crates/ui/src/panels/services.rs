//! Экран «Сервисы»: группы сервисов и карточки с маршрутом, тумблером и пробой.

use eframe::egui::{self, Align, Layout, RichText, Ui, Vec2};
use perehod_common::{ServiceRoute, ServiceStateView};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::panels::custom_sites::{custom_sites_section, SiteFormState};
use crate::settings::ServiceAction;
use crate::theme;
use crate::view_model::{self, ServiceGroup};
use crate::widgets::cards::unavailable_card;

/// Рисует экран «Сервисы».
pub(crate) fn services_tab(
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
