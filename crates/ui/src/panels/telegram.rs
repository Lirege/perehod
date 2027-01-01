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

/// Подтверждение смены пользовательского CF-домена (модалка).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CfDomainConfirm {
    /// Установить домен.
    Set(String),
    /// Сбросить на домен по умолчанию.
    Reset,
}

/// Локальное состояние панели Telegram (поле домена, подтверждение).
#[derive(Debug)]
pub(crate) struct TelegramPanelState {
    /// Текст поля «Свой домен Cloudflare».
    pub cf_input: String,
    /// Пользователь редактировал поле (не перезатирать синхронизацией).
    pub cf_input_edited: bool,
    /// Ошибка валидации домена под полем.
    pub cf_input_error: Option<String>,
    /// Открытое подтверждение смены домена.
    pub confirm_cf: Option<CfDomainConfirm>,
    /// Развёрнута секция «Дополнительно».
    pub advanced_open: bool,
    /// Последний синхронизированный домен из статуса сервера.
    synced_domain: Option<Option<String>>,
}

impl Default for TelegramPanelState {
    fn default() -> Self {
        Self {
            cf_input: String::new(),
            cf_input_edited: false,
            cf_input_error: None,
            confirm_cf: None,
            advanced_open: true,
            synced_domain: None,
        }
    }
}

impl TelegramPanelState {
    /// Синхронизирует поле домена с серверным статусом, если пользователь
    /// ещё не редактировал его (или подтвердил изменение).
    pub(crate) fn sync_from_status(
        &mut self,
        status: Option<&perehod_common::TelegramSmartStatus>,
    ) {
        let Some(status) = status else {
            return;
        };
        let server_domain = status.cf_user_domain.clone();
        if self.synced_domain.as_ref() == Some(&server_domain) || self.cf_input_edited {
            return;
        }
        self.cf_input = server_domain.clone().unwrap_or_default();
        self.cf_input_error = None;
        self.synced_domain = Some(server_domain);
    }

    /// Сбрасывает локальные ошибки/модалку при уходе/перезагрузке.
    pub(crate) fn reset_modal(&mut self) {
        self.confirm_cf = None;
    }
}

/// Проверяет ввод домена перед подтверждением сохранения.
pub(crate) fn validate_cf_input(input: &str) -> Result<CfDomainConfirm, String> {
    perehod_common::validate_cf_domain(input).map(CfDomainConfirm::Set)
}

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
    panel_state: &mut TelegramPanelState,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    if !connected || model.snapshot.is_none() {
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    panel_state.sync_from_status(model.telegram_smart.status.as_ref());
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
                if let Some(smart) = &model.telegram_smart.status {
                    let smart_color = view_model::telegram_smart_color(smart);
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&smart.summary)
                                .size(14.0)
                                .color(p.status_color(smart_color)),
                        )
                        .wrap(),
                    );
                    for problem in &smart.problems {
                        ui.add_space(3.0);
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new("⚠").size(12.5).color(p.yellow));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(problem).size(12.5).color(p.text_soft),
                                )
                                .wrap(),
                            );
                        });
                    }
                    for hint in &smart.hints {
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("• {hint}"))
                                    .size(12.5)
                                    .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        let cf_color =
                            view_model::telegram_cf_verdict_color(smart.cf_health.verdict);
                        theme::status_dot(ui, cf_color, 8.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::telegram_cf_health_line(
                                    &smart.cf_health,
                                ))
                                .size(12.5)
                                .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    });
                }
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
            let can_open_link = model
                .telegram_smart
                .status
                .as_ref()
                .map(|smart| smart.can_open_link)
                .unwrap_or(true);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(
                    ui,
                    "Открыть в Telegram",
                    can_open_link,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::OpenTelegramLink(link.clone()));
                }
                if theme::secondary_button(
                    ui,
                    "Скопировать ссылку",
                    can_open_link,
                    Vec2::new(0.0, 36.0),
                )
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
            if !can_open_link {
                ui.add_space(6.0);
                theme::caption(
                    ui,
                    "Мост сейчас не запущен — сначала нажмите «Подключить», затем откройте ссылку заново.",
                );
            }
        }
    });
    ui.add_space(12.0);

    telegram_advanced_section(ui, model, panel_state, actions);
}

/// Секция «Дополнительно»: свой домен Cloudflare, проверка CF-фронтов и
/// подтверждение перезапуска моста.
fn telegram_advanced_section(
    ui: &mut Ui,
    model: &UiModel,
    state: &mut TelegramPanelState,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let pending = model.telegram_pending;
    let smart = model.telegram_smart.status.as_ref();
    let cf_enabled = smart.is_some_and(|status| status.cf_domain_enabled);
    let current_domain = smart.and_then(|status| status.cf_user_domain.clone());
    theme::card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::section_title(ui, "Дополнительно");
            let toggle_label = if state.advanced_open {
                "Скрыть"
            } else {
                "Показать"
            };
            if theme::button(
                ui,
                toggle_label,
                theme::ButtonStyle::Ghost,
                true,
                Vec2::new(0.0, 28.0),
            )
            .clicked()
            {
                state.advanced_open = !state.advanced_open;
            }
        });
        if !state.advanced_open {
            ui.add_space(2.0);
            theme::caption(
                ui,
                "Свой домен Cloudflare и проверка CF-фронтов — нажмите «Показать».",
            );
            return;
        }
        ui.add_space(6.0);
        ui.label(
            RichText::new("Свой домен Cloudflare")
                .strong()
                .size(13.5)
                .color(p.text),
        );
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Домен должен быть в зоне, доступной через DPI (сейчас работает .co.uk). Укажите домен без схемы, пути и порта — например, example.com.",
                )
                .size(12.5)
                .color(p.yellow),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new(match (&current_domain, cf_enabled) {
                (Some(domain), true) => format!("Сейчас используется: {domain}"),
                _ => "Сейчас используется домен по умолчанию (.co.uk)".to_owned(),
            })
            .size(12.5)
            .color(p.text_muted),
        );
        ui.add_space(4.0);
        let input = ui.add(
            egui::TextEdit::singleline(&mut state.cf_input)
                .hint_text("example.com")
                .desired_width(ui.available_width().min(380.0)),
        );
        if input.changed() {
            state.cf_input_edited = true;
            state.cf_input_error = None;
        }
        if let Some(error) = &state.cf_input_error {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Ошибка домена: {error}"))
                            .size(12.5)
                            .color(p.red),
                    )
                    .wrap(),
                );
            });
        }
        if let Some(error) = &model.telegram_smart.cf_error {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Не удалось сохранить домен: {error}"))
                            .size(12.5)
                            .color(p.red),
                    )
                    .wrap(),
                );
            });
        }
        if let Some(error) = &model.telegram_smart.error {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Статус Telegram устарел: {error}"))
                            .size(12.5)
                            .color(p.red),
                    )
                    .wrap(),
                );
                if connected
                    && !model.telegram_smart.loading
                    && theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 26.0))
                        .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::TelegramSmartStatus));
                }
            });
        }
        ui.add_space(8.0);
        let cf_pending = model.telegram_smart.cf_pending;
        let health_pending = model.telegram_smart.health_pending;
        ui.horizontal_wrapped(|ui| {
            let save_enabled = connected
                && !pending
                && !cf_pending
                && !health_pending
                && !state.cf_input.trim().is_empty();
            if theme::primary_button(
                ui,
                if cf_pending {
                    "Сохраняем…"
                } else {
                    "Сохранить домен"
                },
                save_enabled,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                match validate_cf_input(&state.cf_input) {
                    Ok(confirm) => {
                        state.cf_input_error = None;
                        state.confirm_cf = Some(confirm);
                    }
                    Err(error) => state.cf_input_error = Some(error),
                }
            }
            let reset_enabled = connected
                && !pending
                && !cf_pending
                && !health_pending
                && (cf_enabled || !state.cf_input.trim().is_empty());
            if theme::secondary_button(
                ui,
                "Сбросить на домен по умолчанию",
                reset_enabled,
                Vec2::new(0.0, 34.0),
            )
            .clicked()
            {
                state.cf_input_error = None;
                state.confirm_cf = Some(CfDomainConfirm::Reset);
            }
            let check_label = if health_pending {
                "Проверяем домены…"
            } else {
                "Проверить домены"
            };
            if theme::secondary_button(
                ui,
                check_label,
                connected && !pending && !health_pending,
                Vec2::new(0.0, 34.0),
            )
            .on_hover_text("Проверить доступность 2–3 CF-фронтов (TLS/HTTP, без секретов)")
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::TelegramHealthCheck));
            }
            if cf_pending || health_pending {
                ui.spinner();
            }
        });
        ui.add_space(8.0);
        if let Some(smart) = smart {
            let cf_color = view_model::telegram_cf_verdict_color(smart.cf_health.verdict);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, cf_color, 8.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::telegram_cf_health_line(&smart.cf_health))
                            .size(13.0)
                            .color(p.status_color(cf_color)),
                    )
                    .wrap(),
                );
            });
            if !smart.cf_health.hosts.is_empty() {
                ui.add_space(4.0);
                for host in &smart.cf_health.hosts {
                    let color = if host.ok {
                        StatusColor::Green
                    } else {
                        StatusColor::Red
                    };
                    ui.horizontal_wrapped(|ui| {
                        theme::status_dot(ui, color, 8.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(view_model::telegram_cf_host_line(host))
                                    .monospace()
                                    .size(12.0)
                                    .color(p.status_color(color)),
                            )
                            .wrap(),
                        );
                    });
                }
            }
        } else {
            theme::caption(
                ui,
                "CF-фронты ещё не проверялись — нажмите «Проверить домены».",
            );
        }
        ui.add_space(8.0);
        theme::caption(
            ui,
            "После сохранения домена мост перезапустится с тем же секретом и ссылкой. «Проверить домены» не меняет настройки.",
        );
    });

    if let Some(confirm) = state.confirm_cf.clone() {
        let p = theme::palette(ui.ctx());
        let (title, description, confirm_label) = match &confirm {
            CfDomainConfirm::Set(domain) => (
                "Перезапустить мост с новым доменом?",
                format!(
                    "Домен {domain} будет сохранён в конфигурации моста. Если мост запущен, он перезапустится с тем же секретом и ссылкой — ссылку в Telegram менять не нужно."
                ),
                "Сохранить и перезапустить",
            ),
            CfDomainConfirm::Reset => (
                "Вернуть домен Cloudflare по умолчанию?",
                "Пользовательский домен будет удалён из конфигурации моста. Если мост запущен, он перезапустится с тем же секретом и ссылкой.".to_owned(),
                "Сбросить и перезапустить",
            ),
        };
        let mut close = false;
        let mut apply = false;
        let response = egui::Modal::new(egui::Id::unique("telegram_cf_confirm"))
            .backdrop_color(egui::Color32::from_black_alpha(150))
            .frame(
                Frame::new()
                    .fill(p.card)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(18)),
            )
            .show(ui.ctx(), |ui| {
                ui.set_width(420.0);
                ui.label(RichText::new(title).size(17.0).color(p.text));
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(RichText::new(description).size(13.0).color(p.text_soft))
                        .wrap(),
                );
                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::primary_button(
                        ui,
                        confirm_label,
                        connected && !model.telegram_smart.cf_pending && !model.telegram_pending,
                        Vec2::new(0.0, 34.0),
                    )
                    .clicked()
                    {
                        apply = true;
                    }
                    if theme::secondary_button(ui, "Отмена", true, Vec2::new(0.0, 34.0)).clicked()
                    {
                        close = true;
                    }
                });
            });
        if close || response.backdrop_response.clicked() {
            state.confirm_cf = None;
        }
        if apply {
            let domain = match confirm {
                CfDomainConfirm::Set(domain) => Some(domain),
                CfDomainConfirm::Reset => None,
            };
            state.confirm_cf = None;
            state.cf_input_edited = false;
            state.cf_input_error = None;
            actions.push(UiAction::Send(IpcCommand::TelegramSetCfDomain { domain }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{self, Frame, Margin, ScrollArea};
    use perehod_common::{CoreState, Mode, QuicPolicy, TelegramClientStats};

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
                                            let mut state = TelegramPanelState::default();
                                            telegram_tab(
                                                ui,
                                                &model,
                                                &mut state,
                                                &mut confirm,
                                                &mut actions,
                                            );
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
            y_of(&after, "Ссылка для Telegram Desktop").unwrap_or(f32::INFINITY)
                < y_of(&before, "Ссылка для Telegram Desktop").unwrap_or(0.0) - 20.0,
            "telegram screen did not scroll: before={before:?} after={after:?}"
        );
        assert!(
            y_of(&after, "Открыть в Telegram").is_some(),
            "link buttons not reachable after scroll: after={after:?}"
        );
    }

    fn headless_telegram_texts(model: &UiModel, state: &mut TelegramPanelState) -> Vec<String> {
        let ctx = egui::Context::default();
        theme::setup_style(&ctx, Theme::Dark);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 1600.0),
            )),
            ..Default::default()
        };
        let mut texts = Vec::new();
        for frame in 0..2 {
            let mut input = input.clone();
            input.time = Some(frame as f64 * 0.1);
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let mut confirm = None;
                    telegram_tab(ui, model, state, &mut confirm, &mut actions);
                });
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        texts
    }

    fn smart_model(
        state: TelegramBridgeState,
        stats: Option<TelegramClientStats>,
        seen: bool,
    ) -> UiModel {
        let mut model = telegram_scroll_model();
        if let Some(snapshot) = &mut model.snapshot {
            snapshot.telegram.state = state.clone();
            snapshot.telegram.client_stats = stats.clone();
            snapshot.telegram.client_seen = seen;
        }
        if !matches!(state, TelegramBridgeState::Running { .. }) {
            model.telegram_link = None;
        }
        model
    }

    #[test]
    fn telegram_advanced_section_renders_domain_warning_and_health_hosts() {
        use perehod_common::{TelegramCfHealth, TelegramCfHostCheck};
        let mut model = smart_model(
            TelegramBridgeState::Running { pid: 1, port: 1443 },
            Some(TelegramClientStats {
                total: 3,
                active: 2,
                cf: 2,
                ..TelegramClientStats::default()
            }),
            true,
        );
        let health = TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![
                TelegramCfHostCheck {
                    host: "kws2.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(88),
                    error: None,
                },
                TelegramCfHostCheck {
                    host: "kws4.example.com".to_owned(),
                    ok: false,
                    latency_ms: Some(3000),
                    error: Some("таймаут".to_owned()),
                },
            ],
        );
        let status = perehod_common::build_telegram_smart_status(
            &model.snapshot.as_ref().unwrap().telegram,
            Some(&health),
            Some("example.com".to_owned()),
            true,
        );
        model.apply_telegram_smart(status);
        let mut state = TelegramPanelState {
            advanced_open: true,
            ..TelegramPanelState::default()
        };
        let texts = headless_telegram_texts(&model, &mut state);
        let joined = texts.join("\n");
        assert!(joined.contains("Дополнительно"), "{joined}");
        assert!(joined.contains("Свой домен Cloudflare"), "{joined}");
        assert!(joined.contains("доступной через DPI"), "{joined}");
        assert!(joined.contains(".co.uk"), "{joined}");
        assert!(
            joined.contains("Сейчас используется: example.com"),
            "{joined}"
        );
        assert!(joined.contains("Проверить домены"), "{joined}");
        assert!(joined.contains("Сохранить домен"), "{joined}");
        assert!(
            joined.contains("Сбросить на домен по умолчанию"),
            "{joined}"
        );
        assert!(joined.contains("CF-фронты: 1 из 2 доступны"), "{joined}");
        assert!(joined.contains("✓ kws2.example.com · 88 мс"), "{joined}");
        assert!(joined.contains("✕ kws4.example.com · таймаут"), "{joined}");
        assert!(
            joined.contains("Telegram подключён · 2 соединений · через Cloudflare 2"),
            "{joined}"
        );
        assert_eq!(state.cf_input, "example.com");
    }

    #[test]
    fn telegram_cf_input_validation_and_confirm_modal_headless() {
        assert_eq!(
            validate_cf_input(" Example.COM ").unwrap(),
            CfDomainConfirm::Set("example.com".to_owned())
        );
        assert!(validate_cf_input("https://example.com/path").is_err());
        assert!(validate_cf_input("").is_err());
        assert!(validate_cf_input("localhost").is_err());

        let model = smart_model(
            TelegramBridgeState::Running { pid: 1, port: 1443 },
            None,
            false,
        );
        let mut state = TelegramPanelState {
            cf_input: "https://bad/path".to_owned(),
            cf_input_edited: true,
            cf_input_error: Some("Домен указывается без схемы, пути и порта".to_owned()),
            advanced_open: true,
            ..TelegramPanelState::default()
        };
        let texts = headless_telegram_texts(&model, &mut state);
        let joined = texts.join("\n");
        assert!(
            joined.contains("Ошибка домена: Домен указывается без схемы"),
            "{joined}"
        );

        state.cf_input_error = None;
        state.confirm_cf = Some(CfDomainConfirm::Set("example.com".to_owned()));
        let texts = headless_telegram_texts(&model, &mut state);
        let joined = texts.join("\n");
        assert!(
            joined.contains("Перезапустить мост с новым доменом?"),
            "{joined}"
        );
        assert!(joined.contains("Сохранить и перезапустить"), "{joined}");
        assert!(joined.contains("Отмена"), "{joined}");
        assert!(state.confirm_cf.is_some());

        state.confirm_cf = Some(CfDomainConfirm::Reset);
        let texts = headless_telegram_texts(&model, &mut state);
        let joined = texts.join("\n");
        assert!(
            joined.contains("Вернуть домен Cloudflare по умолчанию?"),
            "{joined}"
        );
        assert!(joined.contains("Сбросить и перезапустить"), "{joined}");
    }

    #[test]
    fn telegram_smart_status_shows_bad_secret_cf_down_and_session_wait() {
        let mut model = smart_model(
            TelegramBridgeState::Running { pid: 1, port: 1443 },
            Some(TelegramClientStats {
                total: 4,
                bad: 2,
                err: 5,
                ..TelegramClientStats::default()
            }),
            false,
        );
        let health = perehod_common::TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![perehod_common::TelegramCfHostCheck {
                host: "kws2.pclead.co.uk".to_owned(),
                ok: false,
                latency_ms: Some(3000),
                error: Some("таймаут".to_owned()),
            }],
        );
        let status = perehod_common::build_telegram_smart_status(
            &model.snapshot.as_ref().unwrap().telegram,
            Some(&health),
            None,
            false,
        );
        model.apply_telegram_smart(status);
        let mut state = TelegramPanelState::default();
        let joined = headless_telegram_texts(&model, &mut state).join("\n");
        assert!(joined.contains("старый прокси"), "{joined}");
        assert!(joined.contains("CF-фронты недоступны"), "{joined}");
        assert!(joined.contains("CF 0, ошибок 5"), "{joined}");

        // SessionUnavailable на Failed.
        let mut failed = smart_model(
            TelegramBridgeState::Failed {
                reason: "Нет активной сессии пользователя — войдите в Windows".to_owned(),
            },
            None,
            false,
        );
        let status = perehod_common::build_telegram_smart_status(
            &failed.snapshot.as_ref().unwrap().telegram,
            None,
            None,
            false,
        );
        failed.apply_telegram_smart(status);
        let joined = headless_telegram_texts(&failed, &mut state).join("\n");
        assert!(joined.contains("Ждём входа в Windows"), "{joined}");
    }
}
