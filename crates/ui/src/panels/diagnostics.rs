//! Экран «Диагностика»: движки, сеть/NetGuard, последние пробы, журнал и отчёт.

use eframe::egui::{self, RichText, ScrollArea, Ui, Vec2};
use perehod_common::{Ipv6Mode, LogLevel, PassportExportFormat};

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
            actions.push(UiAction::Send(IpcCommand::Ipv6Status));
            actions.push(UiAction::Send(IpcCommand::DnsStatus));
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

    passport_section(ui, model, actions);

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

    ipv6_section(ui, model, actions);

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

/// Секция «IPv6» (M6.2): статус IPv6 в сети, применённая политика, переключатель
/// Авто/Системный/Prefer IPv4 и подсказка про DNS-щит для AAAA-политики.
fn ipv6_section(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::section_title(ui, "IPv6");
            let (pill, color) = view_model::ipv6_status_pill(model.ipv6_status.as_ref());
            theme::status_pill(ui, &pill, color);
            if model.ipv6_loading || model.ipv6_pending {
                ui.spinner();
            }
        });
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::ipv6_status_line(model.ipv6_status.as_ref()))
                    .size(13.5)
                    .color(p.text_soft),
            )
            .wrap(),
        );
        if let Some(status) = &model.ipv6_status {
            ui.add_space(8.0);
            let labels = [
                view_model::ipv6_mode_label(Ipv6Mode::Auto),
                view_model::ipv6_mode_label(Ipv6Mode::System),
                view_model::ipv6_mode_label(Ipv6Mode::PreferIpv4),
            ];
            let selected = match status.mode {
                Ipv6Mode::Auto => 0,
                Ipv6Mode::System => 1,
                Ipv6Mode::PreferIpv4 => 2,
            };
            let available = connected && !model.ipv6_pending && !model.ipv6_loading;
            let disabled_hint = if !connected {
                "Служба недоступна — смена IPv6-политики недоступна"
            } else if model.ipv6_pending {
                "Применяется политика IPv6…"
            } else {
                "Дождитесь данных IPv6"
            };
            let disabled: Vec<(usize, &str)> = if available {
                Vec::new()
            } else {
                (0..labels.len())
                    .map(|index| (index, disabled_hint))
                    .collect()
            };
            if let Some(index) =
                theme::segmented_with_disabled(ui, &labels, selected, available, &disabled)
            {
                let mode = match index {
                    0 => Ipv6Mode::Auto,
                    1 => Ipv6Mode::System,
                    _ => Ipv6Mode::PreferIpv4,
                };
                if mode != status.mode {
                    actions.push(UiAction::Send(IpcCommand::Ipv6SetPolicy {
                        mode,
                        domains: None,
                    }));
                    ui.ctx().request_repaint();
                }
            }
            if model.ipv6_pending {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    theme::caption(ui, "Применяем политику IPv6…");
                });
            }
            if let Some(hint) = view_model::ipv6_hint_line(status) {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, StatusColor::Yellow, 8.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("⚠ {hint}"))
                                .size(12.5)
                                .color(p.yellow),
                        )
                        .wrap(),
                    );
                });
            }
            if !status.prefer_ipv4_domains.is_empty() {
                ui.add_space(4.0);
                theme::caption(
                    ui,
                    &format!(
                        "Домены AAAA-политики: {}",
                        status.prefer_ipv4_domains.join(", ")
                    ),
                );
            }
        } else {
            ui.add_space(4.0);
            theme::caption(ui, "Статус IPv6 ещё не получен — нажмите «Обновить».");
        }
        if let Some(error) = &model.ipv6_error {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.label(
                    RichText::new(format!("Ошибка IPv6-политики: {error}"))
                        .size(13.0)
                        .color(p.red),
                );
            });
        }
        ui.add_space(6.0);
        theme::caption(
            ui,
            "prefer_ipv4 отдаёт пустые AAAA-ответы только для выбранных доменов через DNS-щит; глобальный IPv6 и IPv4 не отключаются. Экспериментальные IPv6-фрагменты подключаются только при рабочем IPv6.",
        );
    });
    ui.add_space(12.0);
}

/// Секция «Паспорт сети» (M6.2): карточка сети, кнопки сканирования/экспорта,
/// сводка, таблица целей, рекомендации и честная подпись об охвате.
fn passport_section(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let passport = &model.passport;
    let scanning = passport.is_scanning();
    let has_report = passport.report.is_some();
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::section_title(ui, "Паспорт сети");
            if let Some(report) = &passport.report {
                theme::pill(
                    ui,
                    if report.fast {
                        "быстрый"
                    } else {
                        "полный"
                    },
                    p.text_muted,
                );
            }
            if scanning {
                ui.spinner();
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "Сеть: {}",
                    view_model::passport_network_line(passport)
                ))
                .size(13.5)
                .color(p.text),
            );
            if let Some(report) = &passport.report {
                ui.label(
                    RichText::new(format!(
                        "· Сканирование: {}",
                        view_model::passport_date_ru(&report.generated_at)
                    ))
                    .size(13.0)
                    .color(p.text_muted),
                );
            }
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let refresh_label = if scanning || passport.scan_pending {
                "Проверяем…"
            } else {
                "Обновить паспорт"
            };
            if theme::primary_button(
                ui,
                refresh_label,
                connected && !scanning,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::PassportScan {
                    fast: false,
                    include_custom: true,
                });
            }
            if theme::secondary_button(
                ui,
                "Быстрый паспорт",
                connected && !scanning,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::PassportScan {
                    fast: true,
                    include_custom: false,
                });
            }
            let export_enabled = connected && has_report && passport.export_pending.is_none();
            let txt_label = if passport.export_pending == Some(PassportExportFormat::Txt) {
                "Экспортируем…"
            } else {
                "Экспортировать (txt)"
            };
            if theme::secondary_button(ui, txt_label, export_enabled, Vec2::new(0.0, 32.0))
                .clicked()
            {
                actions.push(UiAction::PassportExport(PassportExportFormat::Txt));
            }
            let json_label = if passport.export_pending == Some(PassportExportFormat::Json) {
                "Экспортируем…"
            } else {
                "Экспортировать (json)"
            };
            if theme::secondary_button(ui, json_label, export_enabled, Vec2::new(0.0, 32.0))
                .clicked()
            {
                actions.push(UiAction::PassportExport(PassportExportFormat::Json));
            }
        });
        if let Some(text) = view_model::passport_progress_text(passport) {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(text).size(13.0).color(p.text_soft));
            });
        }
        if let Some(error) = &passport.error {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.label(
                    RichText::new(format!("Не удалось получить паспорт: {error}"))
                        .size(13.0)
                        .color(p.red),
                );
                if !has_report
                    && connected
                    && !passport.loading
                    && theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 28.0))
                        .clicked()
                {
                    actions.push(UiAction::PassportRetryLoad);
                }
            });
        }
        if passport.loading && !has_report {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Загружаем паспорт…");
            });
        } else if !has_report && !scanning && !passport.loading && passport.error.is_none() {
            theme::caption(
                ui,
                "Паспорт ещё не строился для этой сети. «Быстрый паспорт» проверит ключевые цели за несколько секунд.",
            );
        }
        if let Some(report) = &passport.report {
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::passport_summary_line(report))
                        .size(13.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            if passport.history.len() > 1 {
                ui.label(
                    RichText::new(format!(
                        "История этой сети: {} отчётов · предыдущий: {}",
                        passport.history.len(),
                        view_model::passport_date_ru(&passport.history[1].generated_at)
                    ))
                    .size(12.5)
                    .color(p.text_muted),
                );
            } else {
                theme::caption(
                    ui,
                    "История: это первый отчёт для этой сети (кэш других сетей ведётся отдельно).",
                );
            }
            ui.add_space(8.0);
            ScrollArea::vertical()
                .id_salt("passport_targets_scroll")
                .max_height(280.0)
                .auto_shrink(egui::Vec2b::new(false, false))
                .show(ui, |ui| {
                    egui::Grid::new("passport_targets_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            for header in ["Цель", "Класс / вердикт", "Заметка", "Задержка"]
                            {
                                ui.label(
                                    RichText::new(header)
                                        .strong()
                                        .size(12.5)
                                        .color(p.text_muted),
                                );
                            }
                            ui.end_row();
                            for target in &report.targets {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&target.name).size(13.0).color(p.text));
                                    ui.label(
                                        RichText::new(&target.target)
                                            .monospace()
                                            .size(11.0)
                                            .color(p.text_muted),
                                    );
                                });
                                let color = view_model::passport_verdict_color(target.verdict);
                                ui.horizontal(|ui| {
                                    theme::status_dot(ui, color, 8.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{} {}",
                                                view_model::passport_verdict_icon(target.verdict),
                                                view_model::passport_verdict_text(
                                                    target.blocker,
                                                    target.verdict
                                                )
                                            ))
                                            .size(12.5)
                                            .color(p.text_soft),
                                        )
                                        .wrap(),
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&target.note_ru)
                                            .size(12.5)
                                            .color(p.text_soft),
                                    )
                                    .wrap(),
                                );
                                ui.label(
                                    RichText::new(view_model::passport_latency_text(
                                        target.latency_ms,
                                    ))
                                    .size(12.5)
                                    .color(p.text_muted),
                                );
                                ui.end_row();
                            }
                        });
                });
            if !report.recommendations.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Рекомендации")
                        .strong()
                        .size(13.0)
                        .color(p.text),
                );
                for item in &report.recommendations {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("• {item}"))
                                .size(13.0)
                                .color(p.text_soft),
                        )
                        .wrap(),
                    );
                }
            }
            if !report.notes.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Примечания")
                        .strong()
                        .size(13.0)
                        .color(p.text_muted),
                );
                for item in &report.notes {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("• {item}"))
                                .size(12.5)
                                .color(p.text_muted),
                        )
                        .wrap(),
                    );
                }
            }
        }
        ui.add_space(8.0);
        theme::caption(ui, view_model::PASSPORT_DISCLAIMER);
    });
    ui.add_space(12.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ConnectionState, PassportUi};
    use perehod_common::{
        BlockerClass, PassportHistoryEntry, PassportReport, PassportSummary, PassportTargetReport,
        PassportVerdict,
    };

    fn sample_report() -> PassportReport {
        let target = PassportTargetReport {
            id: "instagram-web".to_owned(),
            name: "Instagram".to_owned(),
            service_id: Some("instagram".to_owned()),
            custom: false,
            target: "www.instagram.com".to_owned(),
            blocker: BlockerClass::IpBlocked,
            verdict: PassportVerdict::IpBlocked,
            note_ru: "Сервер недоступен по IP — DPI не поможет".to_owned(),
            latency_ms: None,
            evidence_short: None,
        };
        PassportReport {
            schema_version: 1,
            id: "passport-1".to_owned(),
            generated_at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-1".to_owned(),
            network_label: Some("Wi-Fi Home".to_owned()),
            fast: false,
            summary: PassportSummary {
                direct_ok: 1,
                blocked_ip: 1,
                total: 2,
                ..PassportSummary::default()
            },
            targets: vec![target],
            recommendations: vec!["Нужен резервный туннель (WARP/подписка VPN).".to_owned()],
            notes: vec!["VPN-подписка не настроена.".to_owned()],
        }
    }

    fn painted_text(output: &egui::FullOutput) -> Vec<String> {
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    fn test_input() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 1800.0),
            )),
            ..Default::default()
        }
    }

    #[test]
    fn passport_section_renders_headless_summary_table_and_disclaimer() {
        let mut model = UiModel::new();
        model.connection = ConnectionState::Connected;
        let report = sample_report();
        model.passport = PassportUi {
            network_id: Some("np-1".to_owned()),
            network_label: Some("Wi-Fi Home".to_owned()),
            network_kind: Some(perehod_common::NetworkKind::Wifi),
            report: Some(report.clone()),
            history: vec![report.history_entry()],
            loaded: true,
            ..PassportUi::default()
        };
        let ctx = egui::Context::default();
        let input = test_input();
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut actions);
            });
        });
        output.textures_delta.clear();
        let texts = painted_text(&output);
        let joined = texts.join("\n");
        assert!(joined.contains("Паспорт сети"), "{joined}");
        assert!(joined.contains("Сеть: Wi-Fi Home · Wi-Fi"), "{joined}");
        assert!(joined.contains("2026-12-31 10:00 UTC"), "{joined}");
        assert!(joined.contains("Работает напрямую: 1"), "{joined}");
        assert!(joined.contains("Требует резерв: Instagram"), "{joined}");
        assert!(joined.contains("Instagram"), "{joined}");
        assert!(joined.contains("www.instagram.com"), "{joined}");
        assert!(joined.contains("Заблокировано по IP"), "{joined}");
        assert!(joined.contains("Нужен резервный туннель"), "{joined}");
        assert!(
            joined.contains("Паспорт — проверка выбранных целей"),
            "{joined}"
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn passport_section_renders_scanning_progress_and_error_retry() {
        let mut model = UiModel::new();
        model.connection = ConnectionState::Connected;
        model.passport = PassportUi {
            network_label: Some("Ethernet".to_owned()),
            network_kind: Some(perehod_common::NetworkKind::Ethernet),
            scan_pending: true,
            progress: Some(perehod_common::PassportProgressEvent {
                job_id: "passport-1-1".to_owned(),
                stage: "classify".to_owned(),
                done: 3,
                total: 7,
                percent: 42,
            }),
            ..PassportUi::default()
        };
        let ctx = egui::Context::default();
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("Проверяем 3/7…"), "{joined}");
        assert!(joined.contains("Проверяем…"), "{joined}");
        assert!(joined.contains("Паспорт сети"), "{joined}");

        model.passport = PassportUi {
            network_label: Some("Ethernet".to_owned()),
            loaded: true,
            error: Some("служба недоступна".to_owned()),
            ..PassportUi::default()
        };
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(
            joined.contains("Не удалось получить паспорт: служба недоступна"),
            "{joined}"
        );
        assert!(joined.contains("Повторить"), "{joined}");
        let _ = PassportHistoryEntry::default();
    }

    #[test]
    fn ipv6_section_renders_status_switch_and_dns_shield_hint_headless() {
        use perehod_common::{Ipv6EffectiveMode, Ipv6Mode, Ipv6StatusView};
        let mut model = UiModel::new();
        model.connection = ConnectionState::Connected;
        model.ipv6_status = Some(Ipv6StatusView {
            global: true,
            working: Some(false),
            mode: Ipv6Mode::Auto,
            effective_mode: Ipv6EffectiveMode::PreferIpv4,
            prefer_ipv4_domains: vec!["youtube.com".to_owned(), "discord.com".to_owned()],
            dns_shield_enabled: false,
            hint: Some(perehod_common::IPV6_DNS_SHIELD_HINT.to_owned()),
        });
        let ctx = egui::Context::default();
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("IPv6"), "{joined}");
        assert!(
            joined.contains("сломан (Teredo/global без связи)"),
            "{joined}"
        );
        assert!(joined.contains("политика: prefer_ipv4"), "{joined}");
        assert!(joined.contains("через DNS-щит: выкл"), "{joined}");
        assert!(joined.contains("домены: 2"), "{joined}");
        assert!(joined.contains("Авто"), "{joined}");
        assert!(joined.contains("Системный"), "{joined}");
        assert!(joined.contains("Prefer IPv4"), "{joined}");
        assert!(
            joined.contains("включите DNS-щит для AAAA-политики"),
            "{joined}"
        );
        assert!(joined.contains("youtube.com, discord.com"), "{joined}");
        assert!(actions.is_empty(), "без кликов действий быть не должно");

        // С включённым DNS-щитом подсказка исчезает, статус «работает» + ✓.
        model.ipv6_status = Some(Ipv6StatusView {
            working: Some(true),
            effective_mode: Ipv6EffectiveMode::System,
            prefer_ipv4_domains: Vec::new(),
            dns_shield_enabled: true,
            hint: None,
            ..model.ipv6_status.clone().unwrap()
        });
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("✓ работает"), "{joined}");
        assert!(joined.contains("через DNS-щит: вкл"), "{joined}");
        assert!(
            !joined.contains("включите DNS-щит для AAAA-политики"),
            "{joined}"
        );
        assert!(actions.is_empty());
    }
}
