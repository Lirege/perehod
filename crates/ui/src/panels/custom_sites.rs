//! Секция «Мои сайты и приложения»: форма добавления, список и карточки.

use eframe::egui::{self, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Ui, Vec2};
use perehod_common::{CoreState, CustomSiteKind, CustomSiteView};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor};

/// Локальное состояние формы добавления своего сайта/приложения.
#[derive(Debug, Clone, Default)]
pub(crate) struct SiteFormState {
    pub(crate) open: bool,
    pub(crate) name: String,
    pub(crate) kind: CustomSiteKind,
    pub(crate) domains: String,
}

impl SiteFormState {
    pub(crate) fn reset(&mut self) {
        self.open = false;
        self.name.clear();
        self.domains.clear();
        self.kind = CustomSiteKind::Site;
    }
}

fn domain_chip(ui: &mut Ui, domain: &str) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .fill(p.bg_deep)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(domain)
                        .monospace()
                        .size(11.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
        });
}

/// Секция «Мои сайты и приложения»: заголовок, форма добавления и список.
pub(crate) fn custom_sites_section(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    confirm_delete: &mut Option<String>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let enabled_count = model
        .custom_sites
        .iter()
        .filter(|site| site.enabled)
        .count();

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(view_model::CUSTOM_SITES_GROUP_TITLE)
                .size(17.0)
                .color(p.text),
        );
        theme::pill(
            ui,
            view_model::custom_sites_counter_label(enabled_count, model.custom_sites.len()),
            p.accent,
        );
    });
    ui.add_space(2.0);
    ui.add(
        egui::Label::new(
            RichText::new(view_model::CUSTOM_SITES_GROUP_HINT)
                .size(12.0)
                .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(8.0);

    if !site_form.open {
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "+ Добавить сайт или приложение",
                connected && !model.custom_site_add_pending,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                site_form.open = true;
                actions.push(UiAction::ClearSiteFormError);
                ui.ctx().request_repaint();
            }
            if !connected {
                theme::caption(ui, "Служба недоступна — добавление сейчас недоступно.");
            }
        });
        ui.add_space(8.0);
    } else {
        custom_site_form(ui, model, site_form, actions);
        ui.add_space(8.0);
    }

    let loading = model.custom_sites_loading
        || (!model.custom_sites_loaded && model.custom_sites_error.is_none());
    if let Some(error) = model.custom_sites_error.as_deref() {
        Frame::new()
            .fill(theme::tint(p.red, 0.08))
            .stroke(Stroke::new(1.0, theme::tint(p.red, 0.6)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Не удалось загрузить список своих сайтов: {error}"
                            ))
                            .size(12.5)
                            .color(p.red_soft),
                        )
                        .wrap(),
                    );
                    if theme::secondary_button(
                        ui,
                        "Повторить",
                        connected && !model.custom_sites_loading,
                        Vec2::new(0.0, 28.0),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::Send(IpcCommand::CustomSitesList));
                    }
                });
            });
        ui.add_space(8.0);
    }

    if model.custom_sites.is_empty() {
        if loading {
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Загружаем список своих сайтов…")
                            .size(13.5)
                            .color(p.text_soft),
                    );
                });
            });
        } else if model.custom_sites_error.is_none() {
            theme::card(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::CUSTOM_SITES_EMPTY_TEXT)
                            .size(14.0)
                            .color(p.text_soft),
                    )
                    .wrap(),
                );
            });
        }
    } else {
        for site in &model.custom_sites {
            custom_site_card(ui, site, model, confirm_delete, actions);
            ui.add_space(8.0);
        }
    }
}

fn custom_site_form(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pending = model.custom_site_add_pending;
    let editable = connected && !pending;
    theme::accent_card(ui, p.accent, |ui| {
        theme::section_title(ui, "Новый сайт или приложение");
        ui.add_space(8.0);
        let labels = ["Сайт", "Приложение"];
        let selected = match site_form.kind {
            CustomSiteKind::Site => 0,
            CustomSiteKind::App => 1,
        };
        if let Some(index) = theme::segmented(ui, &labels, selected, editable) {
            site_form.kind = if index == 0 {
                CustomSiteKind::Site
            } else {
                CustomSiteKind::App
            };
            ui.ctx().request_repaint();
        }
        ui.add_space(10.0);
        ui.label(RichText::new("Название").size(12.5).color(p.text_muted));
        ui.add_space(4.0);
        let name_hint = match site_form.kind {
            CustomSiteKind::Site => "Например, Мой рабочий сайт",
            CustomSiteKind::App => "Например, Notion",
        };
        ui.add_enabled(
            editable,
            egui::TextEdit::singleline(&mut site_form.name)
                .hint_text(name_hint)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(13.5)),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new("Домены или ссылки")
                .size(12.5)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        ui.add_enabled(
            editable,
            egui::TextEdit::multiline(&mut site_form.domains)
                .hint_text("example.com, https://app.example.org, cdn.example.net")
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(13.5)),
        );
        if let Some(error) = model.custom_site_add_error.as_deref() {
            ui.add_space(8.0);
            Frame::new()
                .fill(theme::tint(p.red, 0.08))
                .stroke(Stroke::new(1.0, theme::tint(p.red, 0.65)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(RichText::new(error).size(12.5).color(p.red_soft)).wrap(),
                    );
                });
        }
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::CUSTOM_SITE_DOMAINS_HELPER)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(12.0);
        let can_save =
            editable && !site_form.name.trim().is_empty() && !site_form.domains.trim().is_empty();
        ui.horizontal_wrapped(|ui| {
            let save_label = if pending {
                "Сохранение…"
            } else {
                "Сохранить"
            };
            if theme::primary_button(ui, save_label, can_save, Vec2::new(0.0, 36.0)).clicked() {
                actions.push(UiAction::Send(IpcCommand::CustomSiteAdd {
                    name: site_form.name.trim().to_owned(),
                    kind: site_form.kind,
                    domains: site_form.domains.trim().to_owned(),
                }));
            }
            if pending {
                ui.spinner();
            }
            if theme::secondary_button(ui, "Отмена", !pending, Vec2::new(0.0, 36.0)).clicked()
            {
                site_form.reset();
                actions.push(UiAction::ClearSiteFormError);
            }
            if !connected {
                theme::caption(ui, "Служба недоступна — сохранение сейчас недоступно.");
            }
        });
    });
}

fn custom_site_card(
    ui: &mut Ui,
    site: &CustomSiteView,
    model: &UiModel,
    confirm_delete: &mut Option<String>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let probing_this = model.custom_site_probing.as_deref() == Some(site.id.as_str());
    let any_probing = model.custom_site_probing.is_some();
    let toggling_this = model.custom_site_toggling.as_deref() == Some(site.id.as_str());
    let removing_this = model.custom_site_removing.as_deref() == Some(site.id.as_str());
    let confirming = confirm_delete.as_deref() == Some(site.id.as_str());
    let badge_color = match site.kind {
        CustomSiteKind::Site => p.accent,
        CustomSiteKind::App => p.indigo,
    };
    let dpi_active = model
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| matches!(snapshot.core_state, CoreState::Active));
    let (status_label, status_color) = if !site.enabled {
        ("Выключено", StatusColor::Gray)
    } else if dpi_active {
        ("В обходе", StatusColor::Green)
    } else {
        ("Включится с обходом", StatusColor::Yellow)
    };

    theme::card(ui, |ui| {
        // Название/бейдж/тумблер переносятся на новую строку, если не помещаются.
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(
                ui,
                if site.enabled {
                    StatusColor::Green
                } else {
                    StatusColor::Gray
                },
                10.0,
            );
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(&site.name).size(16.0).color(p.text)).wrap());
            theme::pill(
                ui,
                view_model::custom_site_kind_badge(site.kind),
                badge_color,
            );
            ui.add_space(4.0);
            let mut enabled = site.enabled;
            if theme::toggle_with_enabled(ui, &mut enabled, connected && !toggling_this).changed()
                && !toggling_this
            {
                actions.push(UiAction::Send(IpcCommand::CustomSiteSetEnabled {
                    id: site.id.clone(),
                    enabled,
                }));
            }
            ui.label(
                RichText::new(if site.enabled { "Вкл" } else { "Выкл" })
                    .size(12.0)
                    .color(if site.enabled {
                        p.text_soft
                    } else {
                        p.text_dim
                    }),
            );
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_badge(ui, status_label, status_color);
        });
        ui.add_space(8.0);
        if site.domains.is_empty() {
            ui.label(
                RichText::new("Домены не указаны")
                    .size(12.5)
                    .color(p.text_dim),
            );
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                for domain in &site.domains {
                    domain_chip(ui, domain);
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
                actions.push(UiAction::Send(IpcCommand::CustomSiteProbe {
                    id: site.id.clone(),
                }));
            }
            if probing_this {
                ui.spinner();
            }
            ui.add_space(4.0);
            if confirming {
                let remove_label = if removing_this {
                    "Удаляем…"
                } else {
                    "Точно удалить?"
                };
                if theme::danger_button(
                    ui,
                    remove_label,
                    connected && !removing_this,
                    Vec2::new(0.0, 30.0),
                )
                .clicked()
                {
                    *confirm_delete = None;
                    actions.push(UiAction::Send(IpcCommand::CustomSiteRemove {
                        id: site.id.clone(),
                    }));
                    ui.ctx().request_repaint();
                }
                if theme::button(ui, "Отмена", ButtonStyle::Ghost, true, Vec2::new(0.0, 30.0))
                    .clicked()
                {
                    *confirm_delete = None;
                    ui.ctx().request_repaint();
                }
            } else if theme::danger_button(
                ui,
                "Удалить",
                connected && !toggling_this && !removing_this,
                Vec2::new(0.0, 30.0),
            )
            .clicked()
            {
                *confirm_delete = Some(site.id.clone());
                ui.ctx().request_repaint();
            }
            if removing_this {
                ui.spinner();
            }
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| match model.latest_custom_site_probe(&site.id) {
            Some(record) => {
                theme::status_dot(ui, view_model::probe_result_color(&record.result), 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Последняя проба: {}",
                            view_model::custom_site_probe_summary(record)
                        ))
                        .size(12.5)
                        .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
            None => {
                ui.label(
                    RichText::new("Проб ещё не было")
                        .size(12.5)
                        .color(p.text_dim),
                );
            }
        });
    });
}
