//! Экран «Диагностика»: движки, сеть/NetGuard, последние пробы, журнал и отчёт.

use eframe::egui::{self, RichText, ScrollArea, Ui, Vec2};
use perehod_common::LogLevel;

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::theme;
use crate::view_model::{self, StatusColor};

/// Рисует экран «Диагностика».
pub(crate) fn diagnostics_tab(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    ui.horizontal_wrapped(|ui| {
        let refresh_label = if model.diagnostics_loading {
            "Обновляем…"
        } else {
            "Обновить"
        };
        if theme::secondary_button(
            ui,
            refresh_label,
            connected && !model.diagnostics_loading,
            Vec2::new(0.0, 34.0),
        )
        .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::GetDiagnostics));
            actions.push(UiAction::Send(IpcCommand::GetState));
        }
        if model.diagnostics_loading {
            ui.spinner();
        }
        let report_label = if model.report_loading {
            "Собираем отчёт…"
        } else {
            "Собрать отчёт"
        };
        if theme::primary_button(
            ui,
            report_label,
            connected && !model.report_loading,
            Vec2::new(0.0, 34.0),
        )
        .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ExportReport));
        }
        if model.report_loading {
            ui.spinner();
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Отчёт не содержит секретов: ключи, токены и ссылки вырезаются перед упаковкой.",
        );
    });
    ui.add_space(10.0);

    if let Some(path) = &model.report_path {
        theme::accent_card(ui, p.green, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Green, 10.0);
                ui.label(RichText::new("Отчёт готов").size(14.5).color(p.green));
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(path)
                        .monospace()
                        .size(12.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(ui, "Открыть папку отчёта", true, Vec2::new(0.0, 32.0))
                    .clicked()
                {
                    actions.push(UiAction::OpenReportFolder(path.clone()));
                }
                if theme::secondary_button(ui, "Скопировать путь", true, Vec2::new(0.0, 32.0))
                    .clicked()
                {
                    ui.ctx().copy_text(path.clone());
                    actions.push(UiAction::Info("Путь к отчёту скопирован".to_owned()));
                }
            });
        });
        ui.add_space(12.0);
    }

    if !connected {
        theme::accent_card(ui, p.yellow, |ui| {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 10.0);
                ui.label(
                    RichText::new("Служба недоступна — данные могут быть неполными")
                        .size(13.5)
                        .color(p.text_soft),
                );
            });
        });
        ui.add_space(12.0);
    }

    if let Some(snapshot) = &model.snapshot {
        crate::panels::status::site_check_section(ui, model, snapshot, actions);
        ui.add_space(12.0);
    }

    theme::card(ui, |ui| {
        theme::section_title(ui, "Движки");
        ui.add_space(8.0);
        for (name, detail, color) in view_model::engine_status_entries(&model.engine_status) {
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, color, 9.0);
                ui.add_space(2.0);
                ui.label(RichText::new(&name).size(14.0).color(p.text));
                ui.label(RichText::new(&detail).size(13.0).color(p.text_muted));
            });
            ui.add_space(4.0);
        }
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        theme::section_title(ui, "Сеть и NetGuard");
        ui.add_space(6.0);
        match &model.netguard_summary {
            Some(summary) => ui
                .add(egui::Label::new(RichText::new(summary).size(13.5).color(p.text_soft)).wrap()),
            None => ui.label(
                RichText::new("Данных NetGuard пока нет — нажмите «Обновить».")
                    .size(13.5)
                    .color(p.text_muted),
            ),
        };
        ui.add_space(4.0);
        theme::caption(
            ui,
            "NetGuard следит за DNS и сетевыми настройками. При сбое обход отключается, а обычный интернет продолжает работать.",
        );
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Последние пробы");
            theme::pill(ui, format!("{}", model.last_probes.len()), p.text_muted);
        });
        ui.add_space(8.0);
        if model.last_probes.is_empty() {
            theme::caption(ui, "Проб пока нет.");
        } else {
            ScrollArea::vertical()
                .id_salt("probes_scroll")
                .max_height(170.0)
                .auto_shrink(egui::Vec2b::new(false, false))
                .show(ui, |ui| {
                    for record in &model.last_probes {
                        ui.horizontal_wrapped(|ui| {
                            theme::status_dot(
                                ui,
                                view_model::probe_result_color(&record.result),
                                8.0,
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(view_model::format_probe_record(record))
                                        .size(13.0)
                                        .color(p.text_soft),
                                )
                                .wrap(),
                            );
                        });
                        ui.add_space(3.0);
                    }
                });
        }
    });
    ui.add_space(12.0);

    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Журнал");
            theme::pill(ui, format!("{}", model.logs.len()), p.text_muted);
        });
        ui.add_space(8.0);
        if model.logs.is_empty() {
            theme::caption(ui, "Журнал пуст.");
        } else {
            ScrollArea::vertical()
                .id_salt("log_scroll")
                .max_height(230.0)
                .auto_shrink(egui::Vec2b::new(false, false))
                .show(ui, |ui| {
                    for entry in &model.logs {
                        let color = match entry.level {
                            LogLevel::Error => p.red,
                            LogLevel::Warn => p.yellow,
                            LogLevel::Info => p.text_muted,
                            LogLevel::Debug => p.text_dim,
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::format_log_entry(entry))
                                    .monospace()
                                    .size(12.0)
                                    .color(color),
                            )
                            .wrap(),
                        );
                    }
                });
        }
        ui.add_space(6.0);
        theme::caption(ui, "Журнал уже очищен от секретов службой.");
    });
}
