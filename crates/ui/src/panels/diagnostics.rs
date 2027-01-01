//! Экран «Диагностика» (Центр диагностики, M6.2): «Почему не работает?»,
//! «Проверка сайтов», «Паспорт сети», IPv6, сворачиваемые технические блоки
//! (движки, сеть/NetGuard, пробы, журнал, инциденты, обновления, отчёт).

use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use perehod_common::{Ipv6Mode, LogLevel, PassportExportFormat};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::{DiagnosticsTargetKind, UiModel};
use crate::theme;
use crate::view_model::{self, DiagnosisActionButton, StatusColor};

/// Локальное состояние Центра диагностики (выбор цели и поле URL).
#[derive(Debug, Clone)]
pub(crate) struct DiagnosticsPanelState {
    /// Вид цели «Почему не работает?».
    pub target_kind: DiagnosticsTargetKind,
    /// Выбранный сервис каталога.
    pub service_id: String,
    /// Выбранный свой сайт.
    pub custom_site_id: Option<String>,
    /// Введённый URL.
    pub url_input: String,
    /// Ошибка валидации URL/цели.
    pub url_error: Option<String>,
}

impl Default for DiagnosticsPanelState {
    fn default() -> Self {
        Self {
            target_kind: DiagnosticsTargetKind::Service,
            service_id: "youtube".to_owned(),
            custom_site_id: None,
            url_input: String::new(),
            url_error: None,
        }
    }
}

/// Рисует экран «Диагностика» (Центр диагностики).
pub(crate) fn diagnostics_tab(
    ui: &mut Ui,
    model: &UiModel,
    state: &mut DiagnosticsPanelState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let passport_scanning = model.passport.is_scanning();
    ui.horizontal_wrapped(|ui| {
        let check_all_label = if passport_scanning || model.passport.scan_pending {
            "Проверяем всё…"
        } else {
            "Проверить всё"
        };
        if theme::primary_button(
            ui,
            check_all_label,
            connected && !passport_scanning,
            Vec2::new(0.0, 36.0),
        )
        .on_hover_text("Быстрый паспорт сети + проверка своих сайтов")
        .clicked()
        {
            actions.push(UiAction::PassportScan {
                fast: true,
                include_custom: true,
            });
        }
        if passport_scanning {
            ui.spinner();
        }
        let report_label = if model.report_loading {
            "Собираем отчёт…"
        } else {
            "Собрать отчёт"
        };
        if theme::secondary_button(
            ui,
            report_label,
            connected && !model.report_loading,
            Vec2::new(0.0, 36.0),
        )
        .clicked()
        {
            actions.push(UiAction::Send(IpcCommand::ExportReport));
        }
        if model.report_loading {
            ui.spinner();
        }
        let refresh_label = if model.diagnostics_loading {
            "Обновляем…"
        } else {
            "Обновить"
        };
        if theme::secondary_button(
            ui,
            refresh_label,
            connected && !model.diagnostics_loading,
            Vec2::new(0.0, 36.0),
        )
        .clicked()
        {
            actions.push(UiAction::DiagnosticsRefresh);
        }
        if model.diagnostics_loading {
            ui.spinner();
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Отчёт не содержит секретов: ключи, токены и ссылки вырезаются перед упаковкой.",
        );
    });
    if let Some(progress) = view_model::passport_progress_text(&model.passport) {
        if passport_scanning {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(progress).size(12.5).color(p.text_soft));
            });
        }
    }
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

    if let Some(error) = &model.diagnostics.diagnostics_error {
        theme::accent_card(ui, p.red, |ui| {
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 10.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Не удалось загрузить диагностику: {error}"))
                            .size(13.5)
                            .color(p.text_soft),
                    )
                    .wrap(),
                );
                if connected
                    && !model.diagnostics_loading
                    && theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 30.0))
                        .clicked()
                {
                    actions.push(UiAction::DiagnosticsRefresh);
                }
            });
        });
        ui.add_space(12.0);
    }

    why_not_working_card(ui, model, state, actions);

    passport_section(ui, model, actions);

    if let Some(snapshot) = &model.snapshot {
        crate::panels::status::site_check_section(ui, model, snapshot, actions);
        ui.add_space(12.0);
    }

    ipv6_section(ui, model, actions);

    technical_blocks(ui, model, actions);
}

/// Сворачиваемый технический блок с заголовком и карточкой.
fn technical_block(
    ui: &mut Ui,
    id: &str,
    title: &str,
    default_open: bool,
    add_contents: impl FnOnce(&mut Ui),
) {
    let p = theme::palette(ui.ctx());
    theme::card(ui, |ui| {
        egui::CollapsingHeader::new(RichText::new(title).size(15.0).color(p.text))
            .id_salt(id)
            .default_open(default_open)
            .show(ui, |ui| {
                ui.add_space(6.0);
                add_contents(ui);
            });
    });
    ui.add_space(8.0);
}

/// Технические блоки Центра диагностики: движки, сеть/NetGuard, пробы,
/// журнал, инциденты, обновления (M7), отчёт.
fn technical_blocks(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();

    technical_block(
        ui,
        "diag_engines",
        "Движки и версии",
        false,
        |ui| {
            for (name, detail, color) in view_model::engine_status_entries(&model.engine_status) {
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, color, 9.0);
                    ui.add_space(2.0);
                    ui.label(RichText::new(&name).size(13.5).color(p.text));
                    ui.label(RichText::new(&detail).size(12.5).color(p.text_muted));
                });
                ui.add_space(3.0);
            }
        },
    );

    technical_block(ui, "diag_netguard", "Сеть и NetGuard", true, |ui| {
        match &model.netguard_summary {
            Some(summary) => {
                ui.add(
                    egui::Label::new(RichText::new(summary).size(13.0).color(p.text_soft)).wrap(),
                );
            }
            None => {
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::NETGUARD_EMPTY_TEXT)
                            .size(13.0)
                            .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
        }
        if !model.diagnostics.preflight_warnings.is_empty() {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Предупреждения проверки конфликтов")
                    .strong()
                    .size(12.5)
                    .color(p.yellow),
            );
            for warning in &model.diagnostics.preflight_warnings {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("⚠ {warning}"))
                            .size(12.5)
                            .color(p.yellow),
                    )
                    .wrap(),
                );
            }
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "NetGuard следит за DNS и сетевыми настройками. При сбое обход отключается, а обычный интернет продолжает работать.",
        );
    });

    technical_block(
        ui,
        "diag_probes",
        "Последние пробы",
        false,
        |ui| {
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
        },
    );

    technical_block(ui, "diag_journal", "Журнал", false, |ui| {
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

    technical_block(ui, "diag_incidents", "Инциденты", true, |ui| {
        if model.diagnostics.incidents_recent.is_empty() {
            theme::caption(ui, "Инцидентов пока нет.");
        } else {
            for incident in model.diagnostics.incidents_recent.iter().take(5) {
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, StatusColor::Yellow, 8.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(view_model::format_incident_summary(incident))
                                .size(12.5)
                                .color(p.text_soft),
                        )
                        .wrap(),
                    );
                });
                ui.add_space(3.0);
            }
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "«Чёрный ящик»: последние 5 событий без секретов и хвоста лога.",
        );
    });

    technical_block(ui, "diag_updates", "Обновления", true, |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(view_model::UPDATES_PLACEHOLDER_TEXT)
                    .size(13.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });

    technical_block(ui, "diag_report", "Отчёт", false, |ui| {
        ui.horizontal_wrapped(|ui| {
            if theme::secondary_button(
                ui,
                "Собрать отчёт",
                connected && !model.report_loading,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ExportReport));
            }
            if model.report_loading {
                ui.spinner();
            }
        });
        if let Some(path) = &model.report_path {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(path)
                        .monospace()
                        .size(12.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(ui, "Открыть папку отчёта", true, Vec2::new(0.0, 30.0))
                    .clicked()
                {
                    actions.push(UiAction::OpenReportFolder(path.clone()));
                }
                if theme::secondary_button(ui, "Скопировать путь", true, Vec2::new(0.0, 30.0))
                    .clicked()
                {
                    ui.ctx().copy_text(path.clone());
                    actions.push(UiAction::Info("Путь к отчёту скопирован".to_owned()));
                }
            });
        }
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Отчёт не содержит секретов: ключи, токены и ссылки вырезаются перед упаковкой.",
        );
    });
}

/// Карточка «Почему не работает?»: выбор цели, запуск `diagnose`, результат
/// с вердиктом, шагами, действиями и кнопками поддержки.
fn why_not_working_card(
    ui: &mut Ui,
    model: &UiModel,
    state: &mut DiagnosticsPanelState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let diag = &model.diagnostics;
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::section_title(ui, view_model::WHY_NOT_WORKING_TITLE);
            if diag.running {
                ui.spinner();
            }
        });
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Выберите сервис, свой сайт, ссылку или Telegram — проверим DNS, соединение, TLS, IPv6 и маршрут и объясним, что делать.",
                )
                .size(12.5)
                .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(8.0);

        let kinds = [
            DiagnosticsTargetKind::Service,
            DiagnosticsTargetKind::CustomSite,
            DiagnosticsTargetKind::Url,
            DiagnosticsTargetKind::Telegram,
        ];
        let labels: Vec<&str> = kinds.iter().map(|kind| kind.label_ru()).collect();
        let selected = kinds
            .iter()
            .position(|kind| *kind == state.target_kind)
            .unwrap_or(0);
        if let Some(index) = theme::segmented(ui, &labels, selected, connected && !diag.running) {
            if kinds[index] != state.target_kind {
                state.target_kind = kinds[index];
                state.url_error = None;
            }
        }
        ui.add_space(8.0);

        match state.target_kind {
            DiagnosticsTargetKind::Service => {
                let services: Vec<(String, String)> = model
                    .snapshot
                    .as_ref()
                    .map(|snapshot| {
                        snapshot
                            .services
                            .iter()
                            .map(|service| {
                                (service.id.clone(), view_model::service_title(&service.id))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let selected_title = services
                    .iter()
                    .find(|(id, _)| *id == state.service_id)
                    .map(|(_, title)| title.clone())
                    .unwrap_or_else(|| view_model::service_title(&state.service_id));
                egui::ComboBox::from_id_salt("diag_service")
                    .selected_text(selected_title)
                    .show_ui(ui, |ui| {
                        for (id, title) in &services {
                            ui.selectable_value(&mut state.service_id, id.clone(), title);
                        }
                    });
            }
            DiagnosticsTargetKind::CustomSite => {
                if model.custom_sites.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Своих сайтов пока нет — добавьте их на вкладке «Сервисы» → «Мои сайты и приложения».",
                            )
                            .size(12.5)
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                } else {
                    if state
                        .custom_site_id
                        .as_deref()
                        .is_none_or(|id| model.custom_site(id).is_none())
                    {
                        state.custom_site_id =
                            model.custom_sites.first().map(|site| site.id.clone());
                    }
                    let selected_title = state
                        .custom_site_id
                        .as_deref()
                        .and_then(|id| model.custom_site(id))
                        .map(|site| site.name.clone())
                        .unwrap_or_else(|| "Выберите сайт".to_owned());
                    egui::ComboBox::from_id_salt("diag_custom_site")
                        .selected_text(selected_title)
                        .show_ui(ui, |ui| {
                            for site in &model.custom_sites {
                                ui.selectable_value(
                                    &mut state.custom_site_id,
                                    Some(site.id.clone()),
                                    format!(
                                        "{} ({})",
                                        site.name,
                                        view_model::custom_site_domains_summary(&site.domains)
                                    ),
                                );
                            }
                        });
                }
            }
            DiagnosticsTargetKind::Url => {
                let input = ui.add(
                    egui::TextEdit::singleline(&mut state.url_input)
                        .hint_text("https://example.com/")
                        .desired_width(ui.available_width().min(460.0)),
                );
                if input.changed() {
                    state.url_error = None;
                }
            }
            DiagnosticsTargetKind::Telegram => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Проверим доступ к Telegram из каталога сервисов и подскажем, что делать, если он не открывается.",
                        )
                        .size(12.5)
                        .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
        }
        if let Some(error) = &state.url_error {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Проверьте адрес: {error}"))
                            .size(12.5)
                            .color(p.red),
                    )
                    .wrap(),
                );
            });
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let check_label = if diag.running {
                "Проверяем…"
            } else {
                "Проверить"
            };
            if theme::primary_button(
                ui,
                check_label,
                connected && !diag.running,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                run_diagnose_from_state(model, state, actions);
            }
            if diag.running {
                ui.spinner();
                theme::caption(ui, "DNS → TCP → TLS → HTTP → IPv6 → маршрут…");
            }
        });

        if let Some(error) = &diag.error {
            ui.add_space(10.0);
            theme::accent_card(ui, p.red, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, StatusColor::Red, 10.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Не удалось выполнить диагностику: {error}"))
                                .size(13.0)
                                .color(p.text_soft),
                        )
                        .wrap(),
                    );
                    if connected
                        && !diag.running
                        && diag.last_request.is_some()
                        && theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 30.0))
                            .clicked()
                    {
                        actions.push(UiAction::DiagnosticsRetry);
                    }
                });
            });
        }

        if let Some(report) = &diag.report {
            ui.add_space(10.0);
            let verdict_color = p.status_color(view_model::blocker_class_color(report.verdict));
            let icon = match view_model::blocker_class_color(report.verdict) {
                StatusColor::Green => "✓",
                StatusColor::Yellow => "!",
                _ => "✕",
            };
            Frame::new()
                .fill(theme::blend(p.card, verdict_color, 0.06))
                .stroke(Stroke::new(1.0, theme::tint(verdict_color, 0.55)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "{icon} {}",
                            report.verdict.title_ru()
                        ))
                        .size(20.0)
                        .color(verdict_color),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&report.verdict_text_ru)
                                .size(13.5)
                                .color(p.text),
                        )
                        .wrap(),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(format!(
                            "Цель: {} · проверено {}",
                            report.target,
                            report.checked_at
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );
                    if !report.actions.is_empty() {
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("Что сделать")
                                .strong()
                                .size(13.0)
                                .color(p.text),
                        );
                        for action in &report.actions {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("• {}", action.title))
                                        .size(12.5)
                                        .color(p.text_soft),
                                )
                                .wrap(),
                            );
                            match view_model::diagnosis_action_button(
                                action,
                                &report.target_kind,
                                &report.target,
                            ) {
                                DiagnosisActionButton::EnableDnsShield => {
                                    let dns_enabled = model
                                        .optimize
                                        .dns_status
                                        .as_ref()
                                        .is_some_and(|status| status.enabled);
                                    if dns_enabled {
                                        theme::caption(ui, "DNS-щит уже включён.");
                                    } else if theme::secondary_button(
                                        ui,
                                        "Включить DNS-щит",
                                        connected && !model.optimize.dns_pending,
                                        Vec2::new(0.0, 32.0),
                                    )
                                    .on_hover_text(
                                        "Откроет подтверждение на вкладке «Оптимизация» (системный DNS меняется только по согласию)",
                                    )
                                    .clicked()
                                    {
                                        actions.push(UiAction::DiagnosticsEnableDnsShield);
                                    }
                                }
                                DiagnosisActionButton::PickRule { service } => {
                                    let label = view_model::diagnosis_pick_label(service.as_deref());
                                    if theme::secondary_button(
                                        ui,
                                        &label,
                                        connected && !model.picking,
                                        Vec2::new(0.0, 32.0),
                                    )
                                    .clicked()
                                    {
                                        actions.push(UiAction::DiagnosticsPickRule { service });
                                    }
                                }
                                DiagnosisActionButton::Retry => {
                                    if theme::secondary_button(
                                        ui,
                                        "Повторить",
                                        connected && !diag.running,
                                        Vec2::new(0.0, 32.0),
                                    )
                                    .clicked()
                                    {
                                        actions.push(UiAction::DiagnosticsRetry);
                                    }
                                }
                                DiagnosisActionButton::None => {}
                            }
                        }
                    }
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        let details_label = if diag.details_open {
                            "Скрыть подробности"
                        } else {
                            "Подробности"
                        };
                        if theme::secondary_button(
                            ui,
                            details_label,
                            true,
                            Vec2::new(0.0, 32.0),
                        )
                        .clicked()
                        {
                            actions.push(UiAction::DiagnosticsToggleDetails);
                        }
                        if theme::secondary_button(
                            ui,
                            "Скопировать для поддержки",
                            true,
                            Vec2::new(0.0, 32.0),
                        )
                        .on_hover_text("Текст диагностики без секретов — можно вставить в чат поддержки")
                        .clicked()
                        {
                            let text = view_model::diagnosis_support_text(report);
                            ui.ctx().copy_text(text);
                            actions.push(UiAction::Info(
                                "Текст диагностики скопирован (без секретов)".to_owned(),
                            ));
                        }
                        if theme::secondary_button(
                            ui,
                            "Показать в отчёте",
                            connected && !model.report_loading,
                            Vec2::new(0.0, 32.0),
                        )
                        .clicked()
                        {
                            actions.push(UiAction::Send(IpcCommand::ExportReport));
                        }
                    });
                    if diag.details_open {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(8.0);
                        if report.steps.is_empty() {
                            theme::caption(ui, "Шаги не записаны.");
                        } else {
                            for step in &report.steps {
                                let color = p.status_color(view_model::diagnosis_step_color(step.status));
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(view_model::diagnosis_step_icon(step.status))
                                            .size(13.0)
                                            .color(color),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(view_model::diagnosis_step_line(step))
                                                .size(12.5)
                                                .color(p.text_soft),
                                        )
                                        .wrap(),
                                    );
                                    ui.label(
                                        RichText::new(view_model::diagnosis_step_status_label(
                                            step.status,
                                        ))
                                        .size(11.0)
                                        .color(p.text_muted),
                                    );
                                });
                                ui.add_space(2.0);
                            }
                        }
                        if !report.evidence.is_empty() {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("Доказательства")
                                    .strong()
                                    .size(12.5)
                                    .color(p.text_muted),
                            );
                            for item in &report.evidence {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{}: {}", item.label, item.value))
                                            .size(12.0)
                                            .color(p.text_soft),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                    }
                });
        } else if !diag.running && diag.error.is_none() {
            ui.add_space(8.0);
            theme::caption(
                ui,
                "Выберите цель и нажмите «Проверить» — покажем причину и что сделать.",
            );
        }
    });
    ui.add_space(12.0);
}

/// Запускает `diagnose` по выбранной в панели цели (с валидацией URL/домена).
fn run_diagnose_from_state(
    model: &UiModel,
    state: &mut DiagnosticsPanelState,
    actions: &mut Vec<UiAction>,
) {
    let (service, url) = match state.target_kind {
        DiagnosticsTargetKind::Service => (Some(state.service_id.clone()), None),
        DiagnosticsTargetKind::Telegram => (Some("telegram".to_owned()), None),
        DiagnosticsTargetKind::CustomSite => {
            let Some(site) = state
                .custom_site_id
                .as_deref()
                .and_then(|id| model.custom_site(id))
            else {
                state.url_error = Some("Выберите свой сайт из списка".to_owned());
                return;
            };
            let Some(url) = view_model::custom_site_diagnose_url(&site.domains) else {
                state.url_error = Some("У выбранного сайта нет домена".to_owned());
                return;
            };
            (None, Some(url))
        }
        DiagnosticsTargetKind::Url => match view_model::validate_diagnose_url(&state.url_input) {
            Ok(url) => (None, Some(url)),
            Err(error) => {
                state.url_error = Some(error);
                return;
            }
        },
    };
    state.url_error = None;
    actions.push(UiAction::DiagnosticsRun { service, url });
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
    use crate::model::{ConnectionState, DiagnoseRequest, PassportUi};
    use perehod_common::{
        BlockerClass, DiagnosticsResult, EngineStatus, PassportHistoryEntry, PassportReport,
        PassportSummary, PassportTargetReport, PassportVerdict,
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
                diagnostics_tab(
                    ui,
                    &model,
                    &mut DiagnosticsPanelState::default(),
                    &mut actions,
                );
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
                diagnostics_tab(
                    ui,
                    &model,
                    &mut DiagnosticsPanelState::default(),
                    &mut actions,
                );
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
                diagnostics_tab(
                    ui,
                    &model,
                    &mut DiagnosticsPanelState::default(),
                    &mut actions,
                );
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
                diagnostics_tab(
                    ui,
                    &model,
                    &mut DiagnosticsPanelState::default(),
                    &mut actions,
                );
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
                diagnostics_tab(
                    ui,
                    &model,
                    &mut DiagnosticsPanelState::default(),
                    &mut actions,
                );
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

    fn center_model() -> UiModel {
        let mut model = UiModel::new();
        model.connection = ConnectionState::Connected;
        model
    }

    fn center_report(with_dns_action: bool) -> perehod_common::DiagnosisReport {
        use perehod_common::{
            BlockerClass, DiagnosisReport, DiagnosisStep, RouteSnapshot, StepStatus,
            SuggestedAction,
        };
        let actions = if with_dns_action {
            vec![
                SuggestedAction {
                    id: "dns".to_owned(),
                    title: "Включите DNS-щит (DoH) и повторите проверку.".to_owned(),
                    kind: "enable_dns_guard".to_owned(),
                    payload: None,
                },
                SuggestedAction {
                    id: "pick".to_owned(),
                    title: "Запустите подбор DPI-стратегии для сервиса.".to_owned(),
                    kind: "pick_for_service".to_owned(),
                    payload: None,
                },
            ]
        } else {
            BlockerClass::SniReset.suggested_actions()
        };
        let mut report = DiagnosisReport::from_verdict(
            "diag-1",
            "service:youtube",
            "service",
            Some("2026-12-31T10:00:00Z".to_owned()),
            "2026-12-31T10:00:04Z",
            RouteSnapshot::default(),
            vec![
                DiagnosisStep {
                    id: "l0_link".to_owned(),
                    title: "Локальная сеть".to_owned(),
                    status: StepStatus::Pass,
                    class: None,
                    detail: "интерфейс поднят".to_owned(),
                    latency_ms: Some(2),
                },
                DiagnosisStep {
                    id: "l4_tls".to_owned(),
                    title: "TLS/SNI-рукопожатие".to_owned(),
                    status: StepStatus::Fail,
                    class: Some(BlockerClass::SniReset),
                    detail: "соединение сброшено".to_owned(),
                    latency_ms: Some(35),
                },
            ],
            BlockerClass::SniReset,
            Vec::new(),
            None,
        );
        report.actions = actions;
        report
    }

    #[test]
    fn diagnostics_center_renders_top_row_why_not_and_technical_blocks() {
        let mut model = center_model();
        model.apply_diagnostics(DiagnosticsResult {
            last_probes: Vec::new(),
            engine_status: EngineStatus::default(),
            netguard_snapshot_summary: None,
            preflight_warnings: vec!["сторонний VPN-адаптер".to_owned()],
            incidents_recent: vec![perehod_common::IncidentSummaryView {
                id: "incident-20261231T100000Z.json".to_owned(),
                at: "2026-12-31T10:00:00Z".to_owned(),
                action: perehod_common::IncidentAction::CanaryFailure,
                outcome: perehod_common::IncidentOutcome::SwitchedStandby,
                active_strategy: Some("general".to_owned()),
                candidate: None,
                network_id: None,
            }],
        });
        let state = DiagnosticsPanelState::default();
        let ctx = egui::Context::default();
        let mut actions = Vec::new();
        let mut state = state;
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("Проверить всё"), "{joined}");
        assert!(joined.contains("Собрать отчёт"), "{joined}");
        assert!(joined.contains("Обновить"), "{joined}");
        assert!(joined.contains("Почему не работает?"), "{joined}");
        assert!(joined.contains("Проверить"), "{joined}");
        assert!(joined.contains("Паспорт сети"), "{joined}");
        assert!(joined.contains("Движки и версии"), "{joined}");
        assert!(joined.contains("Сеть и NetGuard"), "{joined}");
        assert!(
            joined.contains("Снимков пока нет — они появятся при включении обхода или оптимизации"),
            "{joined}"
        );
        assert!(joined.contains("сторонний VPN-адаптер"), "{joined}");
        assert!(joined.contains("Последние пробы"), "{joined}");
        assert!(joined.contains("Журнал"), "{joined}");
        assert!(joined.contains("Инциденты"), "{joined}");
        assert!(joined.contains("Провал канарейки"), "{joined}");
        assert!(joined.contains("Обновления"), "{joined}");
        assert!(joined.contains("Обновления появятся в M7"), "{joined}");
        assert!(joined.contains("Отчёт"), "{joined}");
        assert!(actions.is_empty());

        // Ошибка get_diagnostics с кнопкой «Повторить».
        model.apply_diagnostics_error("служба недоступна");
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(
            joined.contains("Не удалось загрузить диагностику: служба недоступна"),
            "{joined}"
        );
        assert!(joined.contains("Повторить"), "{joined}");
    }

    #[test]
    fn diagnostics_report_details_collapsing_and_action_buttons() {
        let mut model = center_model();
        model.mark_diagnose_sent(DiagnoseRequest::Service("youtube".to_owned()));
        model.apply_diagnose_report(center_report(true));
        let mut state = DiagnosticsPanelState::default();
        let ctx = egui::Context::default();

        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("Сброс TLS (SNI)"), "{joined}");
        assert!(
            joined.contains("Соединение сбрасывается при TLS-рукопожатии"),
            "{joined}"
        );
        assert!(joined.contains("Включить DNS-щит"), "{joined}");
        assert!(joined.contains("Подобрать правило для YouTube"), "{joined}");
        // Включить DNS-щит → корректная кнопка (нет статуса щита = выключен).
        assert!(joined.contains("Скопировать для поддержки"), "{joined}");
        assert!(joined.contains("Показать в отчёте"), "{joined}");
        assert!(joined.contains("Подробности"), "{joined}");
        // Свёрнуто: строки шагов не отрисованы.
        assert!(
            !joined.contains("✓ Локальная сеть — интерфейс поднят · 2 мс"),
            "{joined}"
        );
        assert!(actions.is_empty());

        // Раскрытые подробности показывают шаги и статусы.
        model.diagnostics.details_open = true;
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(
            joined.contains("✓ Локальная сеть — интерфейс поднят · 2 мс"),
            "{joined}"
        );
        assert!(
            joined.contains("✕ TLS/SNI-рукопожатие — соединение сброшено · 35 мс"),
            "{joined}"
        );
        assert!(joined.contains("Скрыть подробности"), "{joined}");

        // Ошибка diagnose с «Повторить» и сохранённым last_request.
        model.diagnostics.details_open = false;
        model.apply_diagnose_error("таймаут 20 с");
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(
            joined.contains("Не удалось выполнить диагностику: таймаут 20 с"),
            "{joined}"
        );
        assert!(joined.contains("Повторить"), "{joined}");
    }

    #[test]
    fn diagnostics_target_selection_validates_url_and_custom_site() {
        let mut model = center_model();
        model.custom_sites = vec![perehod_common::CustomSiteView {
            id: "custom-1".to_owned(),
            name: "Instagram".to_owned(),
            kind: perehod_common::CustomSiteKind::Site,
            domains: vec!["instagram.com".to_owned()],
            enabled: true,
        }];

        let mut state = DiagnosticsPanelState {
            target_kind: DiagnosticsTargetKind::Url,
            url_input: "example.com".to_owned(),
            ..DiagnosticsPanelState::default()
        };
        let mut actions = Vec::new();
        run_diagnose_from_state(&model, &mut state, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(
            state.url_error.as_deref(),
            Some("Адрес должен начинаться с http:// или https://")
        );

        state.url_input = "https://example.com/".to_owned();
        run_diagnose_from_state(&model, &mut state, &mut actions);
        assert!(state.url_error.is_none());
        assert!(matches!(
            actions.as_slice(),
            [UiAction::DiagnosticsRun {
                service: None,
                url: Some(url)
            }] if url == "https://example.com/"
        ));

        actions.clear();
        state.target_kind = DiagnosticsTargetKind::CustomSite;
        state.custom_site_id = Some("custom-1".to_owned());
        run_diagnose_from_state(&model, &mut state, &mut actions);
        assert!(matches!(
            actions.as_slice(),
            [UiAction::DiagnosticsRun {
                service: None,
                url: Some(url)
            }] if url == "https://instagram.com/"
        ));

        actions.clear();
        state.target_kind = DiagnosticsTargetKind::Telegram;
        run_diagnose_from_state(&model, &mut state, &mut actions);
        assert!(matches!(
            actions.as_slice(),
            [UiAction::DiagnosticsRun {
                service: Some(service),
                url: None
            }] if service == "telegram"
        ));

        // Загрузка диагностики: спиннер/текст этапов.
        let mut model = center_model();
        model.mark_diagnose_sent(DiagnoseRequest::Service("youtube".to_owned()));
        let mut state = DiagnosticsPanelState {
            target_kind: DiagnosticsTargetKind::Service,
            ..DiagnosticsPanelState::default()
        };
        let ctx = egui::Context::default();
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(test_input(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                diagnostics_tab(ui, &model, &mut state, &mut actions);
            });
        });
        output.textures_delta.clear();
        let joined = painted_text(&output).join("\n");
        assert!(joined.contains("Проверяем…"), "{joined}");
        assert!(
            joined.contains("DNS → TCP → TLS → HTTP → IPv6 → маршрут…"),
            "{joined}"
        );
    }
}
