//! Секция «Мои сайты и приложения»: форма добавления/редактирования, импорт и
//! экспорт, пресеты, список и карточки с пробой и подсказкой по блокировке.

use eframe::egui::{self, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Ui, Vec2};
use perehod_common::{BlockerClass, CoreState, CustomSiteKind, CustomSiteView};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor};

/// Формат отображаемого результата экспорта.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ExportFormat {
    /// JSON (`custom-sites.json`-совместимый).
    #[default]
    Json,
    /// Человекочитаемый текст (`Название: domain1, domain2`).
    Text,
}

/// Локальное состояние формы редактирования существующей записи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SiteEditForm {
    /// Идентификатор изменяемой записи.
    pub(crate) id: String,
    /// Название.
    pub(crate) name: String,
    /// Тип (сайт/приложение).
    pub(crate) kind: CustomSiteKind,
    /// Домены строкой.
    pub(crate) domains: String,
}

impl SiteEditForm {
    /// Предзаполняет форму значениями записи.
    pub(crate) fn from_site(site: &CustomSiteView) -> Self {
        Self {
            id: site.id.clone(),
            name: site.name.clone(),
            kind: site.kind,
            domains: site.domains.join(", "),
        }
    }
}

/// Локальное состояние формы добавления, редактирования, импорта/экспорта и пресетов.
#[derive(Debug, Clone, Default)]
pub(crate) struct SiteFormState {
    pub(crate) open: bool,
    pub(crate) name: String,
    pub(crate) kind: CustomSiteKind,
    pub(crate) domains: String,
    /// Открытая форма редактирования (одна запись за раз).
    pub(crate) editing: Option<SiteEditForm>,
    /// Раскрыта ли секция импорта.
    pub(crate) import_open: bool,
    /// Введённые данные импорта (JSON или текст).
    pub(crate) import_data: String,
    /// Признак ожидания импорта в предыдущем кадре (для очистки поля после успеха).
    pub(crate) import_was_pending: bool,
    /// Показывать ли блок результата экспорта.
    pub(crate) export_visible: bool,
    /// Выбранный формат отображения экспорта.
    pub(crate) export_format: ExportFormat,
    /// Предупреждение последнего выбранного пресета (например, про IP-блок).
    pub(crate) preset_warning: Option<String>,
}

impl SiteFormState {
    pub(crate) fn reset(&mut self) {
        self.open = false;
        self.name.clear();
        self.domains.clear();
        self.kind = CustomSiteKind::Site;
    }

    /// Начинает редактирование записи (предзаполняет форму).
    pub(crate) fn begin_edit(&mut self, site: &CustomSiteView) {
        self.editing = Some(SiteEditForm::from_site(site));
    }

    /// Закрывает форму редактирования без сохранения.
    pub(crate) fn cancel_edit(&mut self) {
        self.editing = None;
    }

    /// Идёт ли редактирование записи с указанным id.
    pub(crate) fn is_editing(&self, id: &str) -> bool {
        self.editing.as_ref().is_some_and(|edit| edit.id == id)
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

/// Секция «Мои сайты и приложения»: заголовок, действия, формы и список.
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

    // Панель действий: добавить / импорт / экспорт.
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
            if theme::secondary_button(
                ui,
                if site_form.import_open {
                    "Импорт ▴"
                } else {
                    "Импорт…"
                },
                true,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                site_form.import_open = !site_form.import_open;
                if site_form.import_open {
                    actions.push(UiAction::ClearSiteImportError);
                }
                ui.ctx().request_repaint();
            }
            if theme::secondary_button(
                ui,
                "Экспорт JSON",
                connected && !model.custom_site_export_pending,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                site_form.export_format = ExportFormat::Json;
                site_form.export_visible = true;
                actions.push(UiAction::Send(IpcCommand::CustomSitesExport));
                ui.ctx().request_repaint();
            }
            if theme::secondary_button(
                ui,
                "Экспорт текстом",
                connected && !model.custom_site_export_pending,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                site_form.export_format = ExportFormat::Text;
                site_form.export_visible = true;
                actions.push(UiAction::Send(IpcCommand::CustomSitesExport));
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

    if site_form.import_open {
        custom_sites_import_panel(ui, model, site_form, actions);
        ui.add_space(8.0);
    }
    if model.custom_site_import_report.is_some() {
        custom_sites_import_report(ui, model);
        ui.add_space(8.0);
    }
    if site_form.export_visible {
        custom_sites_export_panel(ui, model, site_form, actions);
        ui.add_space(8.0);
    }
    custom_sites_presets(ui, model, site_form, actions);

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
            if site_form.is_editing(&site.id) {
                let mut cancel = false;
                if let Some(edit) = site_form.editing.as_mut() {
                    cancel = custom_site_edit_card(ui, site, model, edit, actions);
                }
                if cancel {
                    site_form.cancel_edit();
                }
            } else {
                custom_site_card(ui, site, model, site_form, confirm_delete, actions);
            }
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
        custom_site_kind_caption(ui, p.text_muted, site_form.kind);
        if let Some(error) = model.custom_site_add_error.as_deref() {
            ui.add_space(8.0);
            form_error_banner(ui, error);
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

fn custom_site_kind_caption(ui: &mut Ui, color: egui::Color32, kind: CustomSiteKind) {
    if kind == CustomSiteKind::App {
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Приложение: укажите домены, которые использует программа — они пойдут в обход DPI по имени (SNI).",
                )
                .size(12.0)
                .color(color),
            )
            .wrap(),
        );
    }
}

fn form_error_banner(ui: &mut Ui, error: &str) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .fill(theme::tint(p.red, 0.08))
        .stroke(Stroke::new(1.0, theme::tint(p.red, 0.65)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(error).size(12.5).color(p.red_soft)).wrap());
        });
}

fn custom_site_edit_card(
    ui: &mut Ui,
    site: &CustomSiteView,
    model: &UiModel,
    edit: &mut SiteEditForm,
    actions: &mut Vec<UiAction>,
) -> bool {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pending = model.custom_site_update_pending.as_deref() == Some(site.id.as_str());
    let editable = connected && !pending;
    let mut cancel_clicked = false;
    theme::accent_card(ui, p.accent, |ui| {
        theme::section_title(ui, "Изменение записи");
        ui.add_space(8.0);
        let labels = ["Сайт", "Приложение"];
        let selected = match edit.kind {
            CustomSiteKind::Site => 0,
            CustomSiteKind::App => 1,
        };
        if let Some(index) = theme::segmented(ui, &labels, selected, editable) {
            edit.kind = if index == 0 {
                CustomSiteKind::Site
            } else {
                CustomSiteKind::App
            };
            ui.ctx().request_repaint();
        }
        ui.add_space(10.0);
        ui.label(RichText::new("Название").size(12.5).color(p.text_muted));
        ui.add_space(4.0);
        let name_hint = match edit.kind {
            CustomSiteKind::Site => "Например, Мой рабочий сайт",
            CustomSiteKind::App => "Например, Notion",
        };
        ui.add_enabled(
            editable,
            egui::TextEdit::singleline(&mut edit.name)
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
            egui::TextEdit::multiline(&mut edit.domains)
                .hint_text("example.com, https://app.example.org, cdn.example.net")
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(13.5)),
        );
        custom_site_kind_caption(ui, p.text_muted, edit.kind);
        if let Some(error) = model.custom_site_update_error.as_deref() {
            ui.add_space(8.0);
            form_error_banner(ui, error);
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
        let can_save = editable && !edit.name.trim().is_empty() && !edit.domains.trim().is_empty();
        ui.horizontal_wrapped(|ui| {
            let save_label = if pending {
                "Сохранение…"
            } else {
                "Сохранить"
            };
            if theme::primary_button(ui, save_label, can_save, Vec2::new(0.0, 36.0)).clicked() {
                actions.push(UiAction::Send(IpcCommand::CustomSiteUpdate {
                    id: edit.id.clone(),
                    name: Some(edit.name.trim().to_owned()),
                    kind: Some(edit.kind),
                    domains: Some(edit.domains.trim().to_owned()),
                    enabled: None,
                }));
            }
            if pending {
                ui.spinner();
            }
            if theme::secondary_button(ui, "Отмена", !pending, Vec2::new(0.0, 36.0)).clicked()
            {
                cancel_clicked = true;
                actions.push(UiAction::ClearSiteUpdateError);
            }
            if !connected {
                theme::caption(ui, "Служба недоступна — сохранение сейчас недоступно.");
            }
        });
    });
    cancel_clicked
}

fn custom_sites_import_panel(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pending = model.custom_site_import_pending;
    // После успешного импорта очищаем поле ввода (если ошибки нет).
    if site_form.import_was_pending
        && !pending
        && model.custom_site_import_error.is_none()
        && model.custom_site_import_report.is_some()
    {
        site_form.import_data.clear();
    }
    site_form.import_was_pending = pending;
    theme::card(ui, |ui| {
        theme::section_title(ui, "Импорт своих сайтов");
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Вставьте JSON ({\"schema_version\":1,\"sites\":[...]}) или текст: по строке «Название: domain1, domain2» либо просто домены через запятую/пробел. Дубликаты и невалидные записи пропускаются с причиной.",
                )
                .size(12.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(8.0);
        ui.add_enabled(
            connected && !pending,
            egui::TextEdit::multiline(&mut site_form.import_data)
                .hint_text("Patreon: patreon.com, patreonusercontent.com\nили {\"schema_version\":1,\"sites\":[...]}")
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 9))
                .font(FontId::proportional(12.5)),
        );
        if let Some(error) = model.custom_site_import_error.as_deref() {
            ui.add_space(8.0);
            form_error_banner(ui, error);
        }
        ui.add_space(8.0);
        let can_import = connected && !pending && !site_form.import_data.trim().is_empty();
        ui.horizontal_wrapped(|ui| {
            let label = if pending {
                "Импортируем…"
            } else {
                "Импортировать"
            };
            if theme::primary_button(ui, label, can_import, Vec2::new(0.0, 34.0)).clicked() {
                actions.push(UiAction::Send(IpcCommand::CustomSiteImport {
                    data: site_form.import_data.trim().to_owned(),
                }));
            }
            if pending {
                ui.spinner();
            }
            if theme::secondary_button(ui, "Закрыть", !pending, Vec2::new(0.0, 34.0)).clicked()
            {
                site_form.import_open = false;
                actions.push(UiAction::ClearSiteImportError);
            }
        });
    });
}

fn custom_sites_import_report(ui: &mut Ui, model: &UiModel) {
    let Some(report) = model.custom_site_import_report.as_ref() else {
        return;
    };
    let p = theme::palette(ui.ctx());
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Результат импорта:")
                    .size(13.0)
                    .color(p.text_soft),
            );
            ui.label(
                RichText::new(view_model::custom_site_import_report_summary(
                    report.added,
                    report.skipped,
                ))
                .size(13.0)
                .color(p.text),
            );
        });
        if report.reasons.is_empty() {
            return;
        }
        ui.add_space(6.0);
        let draw_reasons = |ui: &mut Ui, reasons: &[perehod_common::CustomSiteImportSkip]| {
            for skip in reasons {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("• {} — {}", skip.entry, skip.reason))
                            .size(12.0)
                            .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
        };
        if report.reasons.len() <= 3 {
            draw_reasons(ui, &report.reasons);
        } else {
            egui::CollapsingHeader::new(format!("Причины пропусков ({})", report.reasons.len()))
                .default_open(false)
                .show(ui, |ui| draw_reasons(ui, &report.reasons));
        }
    });
}

fn custom_sites_export_panel(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let title = match site_form.export_format {
        ExportFormat::Json => "Экспорт JSON",
        ExportFormat::Text => "Экспорт текстом",
    };
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::section_title(ui, title);
            if model.custom_site_export_pending {
                ui.spinner();
            }
        });
        if let Some(error) = model.custom_site_export_error.as_deref() {
            ui.add_space(6.0);
            form_error_banner(ui, error);
        } else if model.custom_site_export_pending && model.custom_site_export.is_none() {
            ui.add_space(6.0);
            theme::caption(ui, "Готовим экспорт…");
        } else if let Some(export) = model.custom_site_export.as_ref() {
            let text = match site_form.export_format {
                ExportFormat::Json => &export.json,
                ExportFormat::Text => &export.text,
            };
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Записей: {}", export.count))
                    .size(12.0)
                    .color(p.text_muted),
            );
            ui.add_space(6.0);
            Frame::new()
                .fill(p.bg_deep)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .id_salt("custom_sites_export_preview")
                        .show(ui, |ui| {
                            let preview = if text.trim().is_empty() {
                                "— пусто —"
                            } else {
                                text.as_str()
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(preview)
                                        .monospace()
                                        .size(11.5)
                                        .color(p.text_soft),
                                )
                                .wrap(),
                            );
                        });
                });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(ui, "Скопировать", true, Vec2::new(0.0, 32.0)).clicked()
                {
                    ui.ctx().copy_text(text.clone());
                    actions.push(UiAction::Info(
                        "Экспорт скопирован в буфер обмена".to_owned(),
                    ));
                }
            });
        }
        ui.add_space(4.0);
        if theme::button(ui, "Скрыть", ButtonStyle::Ghost, true, Vec2::new(0.0, 30.0)).clicked()
        {
            site_form.export_visible = false;
        }
    });
}

fn custom_sites_presets(
    ui: &mut Ui,
    model: &UiModel,
    site_form: &mut SiteFormState,
    actions: &mut Vec<UiAction>,
) {
    let connected = model.connection.is_connected();
    if !connected {
        return;
    }
    // Ленивая загрузка пресетов при открытии панели (один раз на подключение).
    if !model.custom_site_presets_loaded
        && !model.custom_site_presets_loading
        && model.custom_site_presets_error.is_none()
    {
        actions.push(UiAction::Send(IpcCommand::CustomSitePresets));
        ui.ctx().request_repaint();
    }
    if model.custom_site_presets_error.is_some()
        || model.custom_site_presets_loading
        || !model.custom_site_presets.is_empty()
    {
        let p = theme::palette(ui.ctx());
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Быстро добавить:")
                        .size(12.5)
                        .color(p.text_muted),
                );
                if model.custom_site_presets_loading {
                    ui.spinner();
                }
                if let Some(error) = model.custom_site_presets_error.as_deref() {
                    ui.label(
                        RichText::new(format!("Не удалось загрузить пресеты: {error}"))
                            .size(12.0)
                            .color(p.red_soft),
                    );
                    if theme::secondary_button(
                        ui,
                        "Повторить",
                        connected && !model.custom_site_presets_loading,
                        Vec2::new(0.0, 28.0),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::Send(IpcCommand::CustomSitePresets));
                    }
                }
                for preset in &model.custom_site_presets {
                    let enabled = connected && !model.custom_site_import_pending;
                    let response =
                        theme::secondary_button(ui, &preset.name, enabled, Vec2::new(0.0, 30.0))
                            .on_hover_text(&preset.description);
                    if response.clicked() {
                        site_form.preset_warning = preset.warning.clone();
                        actions.push(UiAction::Send(IpcCommand::CustomSiteImport {
                            data: view_model::custom_site_preset_import_json(preset),
                        }));
                        ui.ctx().request_repaint();
                    }
                }
            });
            if let Some(warning) = site_form.preset_warning.as_deref() {
                ui.add_space(6.0);
                Frame::new()
                    .fill(theme::tint(p.accent, 0.10))
                    .stroke(Stroke::new(1.0, theme::tint(p.accent, 0.5)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("Важно: {warning}"))
                                    .size(12.0)
                                    .color(p.text),
                            )
                            .wrap(),
                        );
                    });
            }
        });
        ui.add_space(8.0);
    }
}

fn custom_site_card(
    ui: &mut Ui,
    site: &CustomSiteView,
    model: &UiModel,
    site_form: &mut SiteFormState,
    confirm_delete: &mut Option<String>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let probing_this = model.custom_site_probing.as_deref() == Some(site.id.as_str());
    let any_probing = model.custom_site_probing.is_some();
    let toggling_this = model.custom_site_toggling.as_deref() == Some(site.id.as_str());
    let removing_this = model.custom_site_removing.as_deref() == Some(site.id.as_str());
    let updating_any = model.custom_site_update_pending.is_some();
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
            let can_edit = connected
                && !updating_any
                && !toggling_this
                && !removing_this
                && site_form.editing.is_none();
            if theme::secondary_button(ui, "Изменить", can_edit, Vec2::new(0.0, 30.0)).clicked()
            {
                site_form.begin_edit(site);
                actions.push(UiAction::ClearSiteUpdateError);
                ui.ctx().request_repaint();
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
        // Подсказка после провала пробы: уточняем причину (IP-блок/SNI/…) и
        // показываем понятный пользователю вердикт.
        if model.custom_site_diagnosing.as_deref() == Some(site.id.as_str()) {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Уточняем причину…")
                        .size(12.0)
                        .color(p.text_muted),
                );
            });
        } else if let Some(verdict) = model.custom_site_verdict(&site.id) {
            if let Some(hint) = view_model::custom_site_block_hint(verdict) {
                let color = match verdict {
                    BlockerClass::IpBlocked => p.red,
                    BlockerClass::SniReset | BlockerClass::SniTimeout => p.accent,
                    _ => p.text_muted,
                };
                ui.add_space(6.0);
                Frame::new()
                    .fill(theme::tint(color, 0.10))
                    .stroke(Stroke::new(1.0, theme::tint(color, 0.55)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(RichText::new(hint).size(12.5).color(p.text)).wrap(),
                        );
                    });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_site() -> CustomSiteView {
        CustomSiteView {
            id: "custom-1".to_owned(),
            name: "Patreon".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec![
                "patreon.com".to_owned(),
                "patreonusercontent.com".to_owned(),
            ],
            enabled: true,
        }
    }

    #[test]
    fn edit_form_prefills_and_resets() {
        let site = sample_site();
        let mut state = SiteFormState::default();
        assert!(!state.is_editing("custom-1"));
        state.begin_edit(&site);
        assert!(state.is_editing("custom-1"));
        let edit = state.editing.as_ref().expect("форма редактирования");
        assert_eq!(edit.name, "Patreon");
        assert_eq!(edit.kind, CustomSiteKind::Site);
        assert_eq!(edit.domains, "patreon.com, patreonusercontent.com");
        state.cancel_edit();
        assert!(state.editing.is_none());
        assert!(!state.is_editing("custom-1"));
    }

    #[test]
    fn add_form_reset_does_not_close_edit_or_import_state() {
        let site = sample_site();
        let mut state = SiteFormState {
            open: true,
            name: "New".to_owned(),
            kind: CustomSiteKind::App,
            domains: "app.example.com".to_owned(),
            import_open: true,
            export_visible: true,
            ..SiteFormState::default()
        };
        state.begin_edit(&site);
        state.reset();
        assert!(!state.open);
        assert!(state.name.is_empty());
        assert!(state.domains.is_empty());
        assert_eq!(state.kind, CustomSiteKind::Site);
        assert!(state.is_editing("custom-1"));
        assert!(state.import_open);
        assert!(state.export_visible);
    }
}
