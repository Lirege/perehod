//! Экран «Настройки»: подписка, контрольные сервисы, QUIC, пауза, оформление,
//! автозапуск, служба и информация о программе.

use eframe::egui::{self, Align, FontId, Layout, Margin, RichText, Ui, Vec2};
use perehod_common::{CoreState, QuicPolicy};

use crate::actions::UiAction;
use crate::ipc_client::{classify_subscription_input, IpcCommand};
use crate::model::{ConnectionState, UiModel};
use crate::settings::{Accent, AutostartStatus, ServiceAction, ThemeMode};
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor};

/// Контекст экрана «Настройки»: тема, акцент, автозапуск и поля ввода/подтверждений.
pub(crate) struct SettingsTabContext<'a> {
    pub(crate) theme_mode: ThemeMode,
    pub(crate) accent: Accent,
    pub(crate) system_is_light: bool,
    pub(crate) autostart_status: &'a AutostartStatus,
    pub(crate) subscription_input: &'a mut String,
    pub(crate) confirm_remove_subscription: &'a mut bool,
    pub(crate) confirm_service_action: &'a mut Option<ServiceAction>,
}

/// Рисует экран «Настройки».
pub(crate) fn settings_tab(
    ui: &mut Ui,
    model: &UiModel,
    ctx: &mut SettingsTabContext<'_>,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let theme_mode = ctx.theme_mode;
    let accent = ctx.accent;
    let system_is_light = ctx.system_is_light;
    let autostart_status = ctx.autostart_status;
    let subscription_input = &mut *ctx.subscription_input;
    let confirm_remove_subscription = &mut *ctx.confirm_remove_subscription;
    let confirm_service_action = &mut *ctx.confirm_service_action;
    let service_pending = model.service_action_pending;

    // Подписка.
    let subscription_pending = model.subscription_pending;
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Подписка");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let configured = matches!(
                    (&model.connection, &model.snapshot),
                    (ConnectionState::Connected, Some(snapshot))
                        if snapshot.subscription.configured
                );
                theme::status_badge(
                    ui,
                    if configured {
                        "Настроена"
                    } else {
                        "Не настроена"
                    },
                    if configured {
                        StatusColor::Green
                    } else {
                        StatusColor::Gray
                    },
                );
            });
        });
        ui.add_space(8.0);
        let configured = match (&model.connection, &model.snapshot) {
            (ConnectionState::Connected, Some(snapshot)) => {
                ui.label(
                    RichText::new(view_model::subscription_summary(&snapshot.subscription))
                        .size(13.5)
                        .color(p.text_soft),
                );
                snapshot.subscription.configured
            }
            (ConnectionState::Disconnected { .. }, _) => {
                theme::caption(ui, view_model::SERVICE_UNAVAILABLE_TEXT);
                false
            }
            _ => {
                theme::caption(ui, "Ожидание данных от службы…");
                false
            }
        };
        ui.add_space(10.0);
        ui.add_enabled(
            connected && !subscription_pending,
            egui::TextEdit::singleline(subscription_input)
                .password(true)
                .hint_text("https://… , incy://crypt1/… , JSON sing-box или share-ссылки")
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(12, 10))
                .font(FontId::proportional(13.5)),
        );
        ui.add_space(10.0);
        if !configured {
            *confirm_remove_subscription = false;
        }
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(
                ui,
                "Импортировать",
                connected && !subscription_pending && !subscription_input.trim().is_empty(),
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                match classify_subscription_input(subscription_input) {
                    Ok(input) => {
                        actions.push(UiAction::Send(IpcCommand::ProxyImport(input)));
                        actions.push(UiAction::Send(IpcCommand::GetState));
                    }
                    Err(message) => actions.push(UiAction::Notice(message)),
                }
            }
            if theme::secondary_button(
                ui,
                "Обновить подписку",
                connected && !subscription_pending && configured,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::ProxyRefreshSubscription));
                actions.push(UiAction::Send(IpcCommand::GetState));
            }
            if *confirm_remove_subscription {
                if theme::danger_button(
                    ui,
                    "Точно удалить подписку?",
                    connected && !subscription_pending && configured,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    *confirm_remove_subscription = false;
                    actions.push(UiAction::Send(IpcCommand::ProxyRemoveSubscription));
                    actions.push(UiAction::Send(IpcCommand::GetState));
                    ui.ctx().request_repaint();
                }
                if theme::button(ui, "Отмена", ButtonStyle::Ghost, true, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    *confirm_remove_subscription = false;
                    ui.ctx().request_repaint();
                }
            } else if theme::danger_button(
                ui,
                "Удалить",
                connected && !subscription_pending && configured,
                Vec2::new(0.0, 36.0),
            )
            .clicked()
            {
                *confirm_remove_subscription = true;
                ui.ctx().request_repaint();
            }
            if subscription_pending {
                ui.spinner();
                theme::caption(ui, "Выполняется…");
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Ключ или ссылка передаётся службе один раз и хранится только в защищённом хранилище Windows (DPAPI). В логах и отчётах его нет. Поддерживаются https://, incy://crypt1/…, JSON sing-box и share-ссылки.",
                )
                .size(12.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // Контрольные сервисы.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Контрольные сервисы");
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for id in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
                theme::pill(ui, view_model::service_title(id), p.indigo);
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "OpenCode, GitHub, Яндекс, Госуслуги и Steam всегда идут напрямую и проверяются при любой стратегии. Это контроль: если они перестали открываться — значит, проблема не в обходе, а в самом интернете.",
                )
                .size(13.0)
                .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // QUIC: рабочее переключение политики (значение из снимка состояния).
    theme::card(ui, |ui| {
        theme::section_title(ui, "QUIC");
        ui.add_space(8.0);
        let policy = model.snapshot.as_ref().map(|snapshot| snapshot.quic_policy);
        let pending = model.quic_pending;
        let available = connected && policy.is_some() && !pending;
        let current = policy.unwrap_or(QuicPolicy::Fake);
        let labels = [
            view_model::quic_policy_label(QuicPolicy::Fake),
            view_model::quic_policy_label(QuicPolicy::BlockUdp443),
        ];
        let selected = match current {
            QuicPolicy::Fake => 0,
            QuicPolicy::BlockUdp443 => 1,
        };
        let disabled_hint = if !connected {
            "Служба недоступна — смена политики QUIC недоступна"
        } else if pending {
            "Применяется политика QUIC…"
        } else {
            "Дождитесь данных службы"
        };
        let disabled: Vec<(usize, &str)> = if available {
            Vec::new()
        } else {
            vec![(0, disabled_hint), (1, disabled_hint)]
        };
        if let Some(index) =
            theme::segmented_with_disabled(ui, &labels, selected, available, &disabled)
        {
            let new_policy = if index == 0 {
                QuicPolicy::Fake
            } else {
                QuicPolicy::BlockUdp443
            };
            if new_policy != current {
                actions.push(UiAction::Send(IpcCommand::SetQuicPolicy(new_policy)));
                ui.ctx().request_repaint();
            }
        }
        if pending {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Применяем политику QUIC…");
            });
        }
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::QUIC_POLICY_HELP)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        if !connected {
            ui.add_space(4.0);
            theme::caption(ui, "Служба недоступна — смена политики QUIC недоступна.");
        } else if policy.is_none() {
            ui.add_space(4.0);
            theme::caption(ui, "Ожидание данных о политике QUIC от службы…");
        }
    });
    ui.add_space(12.0);

    // Пауза.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Пауза");
            if let Some(CoreState::Paused { until, .. }) =
                model.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
            {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    theme::status_badge(
                        ui,
                        &format!("до {}", view_model::format_rfc3339_time(until)),
                        StatusColor::Yellow,
                    );
                });
            }
        });
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Временная пауза выключает обход: интернет работает напрямую, а затем защита включится сама.",
        );
        ui.add_space(8.0);
        let paused = matches!(
            model.snapshot.as_ref().map(|snapshot| &snapshot.core_state),
            Some(CoreState::Paused { .. })
        );
        if paused {
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 9.0);
                if let Some(CoreState::Paused { until, .. }) =
                    model.snapshot.as_ref().map(|snapshot| &snapshot.core_state)
                {
                    ui.label(
                        RichText::new(format!(
                            "Действует пауза до {}",
                            view_model::format_rfc3339_time(until)
                        ))
                        .size(13.0)
                        .color(p.text_soft),
                    );
                }
            });
            ui.add_space(6.0);
        }
        ui.horizontal_wrapped(|ui| {
            if theme::secondary_button(ui, "Пауза 30 мин", connected, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 30 }));
            }
            if theme::secondary_button(ui, "Пауза 60 мин", connected, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 60 }));
            }
            if theme::secondary_button(ui, "Снять паузу", connected && paused, Vec2::new(0.0, 34.0))
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::Pause { minutes: 0 }));
            }
        });
    });
    ui.add_space(12.0);

    // Оформление.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Оформление");
        ui.add_space(6.0);
        let labels: Vec<&str> = ThemeMode::ALL
            .iter()
            .map(|mode| view_model::theme_mode_label(*mode))
            .collect();
        let selected = ThemeMode::ALL
            .iter()
            .position(|mode| *mode == theme_mode)
            .unwrap_or(0);
        if let Some(index) = theme::segmented(ui, &labels, selected, true) {
            let new_mode = ThemeMode::ALL[index];
            if new_mode != theme_mode {
                actions.push(UiAction::SetThemeMode(new_mode));
            }
        }
        ui.add_space(8.0);
        theme::caption(
            ui,
            &view_model::theme_mode_description(theme_mode, system_is_light),
        );
        ui.add_space(10.0);
        ui.label(RichText::new("Акцент").size(13.0).color(p.text_soft));
        ui.add_space(4.0);
        let accent_labels: Vec<&str> = Accent::ALL.iter().map(|item| item.label_ru()).collect();
        let accent_selected = Accent::ALL
            .iter()
            .position(|item| *item == accent)
            .unwrap_or(0);
        if let Some(index) = theme::segmented(ui, &accent_labels, accent_selected, true) {
            let new_accent = Accent::ALL[index];
            if new_accent != accent {
                actions.push(UiAction::SetAccent(new_accent));
            }
        }
        ui.add_space(8.0);
        theme::caption(
            ui,
            "Тема и акцент применяются сразу и запоминаются на этом компьютере.",
        );
    });
    ui.add_space(12.0);

    // Мастер настройки (онбординг).
    theme::card(ui, |ui| {
        theme::section_title(ui, "Мастер настройки");
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Пройдите знакомство и проверку сети ещё раз: мастер подскажет сценарий и поможет включить защиту. Шаги можно пропустить.",
                )
                .size(12.5)
                .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(8.0);
        if theme::secondary_button(ui, "Открыть мастер настройки", true, Vec2::new(0.0, 36.0))
            .clicked()
        {
            actions.push(UiAction::OnboardingReopen);
        }
    });
    ui.add_space(12.0);

    // Экспорт для телефона (Phase 0).
    theme::card(ui, |ui| {
        theme::section_title(ui, "Экспорт для телефона");
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Соберёт профиль sing-box для Android/iOS из вашей подписки, включённых сервисов и «Моих сайтов». Файл содержит секреты подписки — не пересылайте его третьим лицам.",
                )
                .size(12.5)
                .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let label = if model.mobile_export.pending {
                "Готовим профиль…"
            } else {
                "Экспортировать профиль для телефона…"
            };
            if theme::secondary_button(
                ui,
                label,
                connected && !model.mobile_export.pending,
                Vec2::new(0.0, 36.0),
            )
            .on_hover_text("Потребуется подтверждение: файл содержит секреты подписки")
            .clicked()
            {
                actions.push(UiAction::MobileExportOpenConfirm);
            }
            if model.mobile_export.pending {
                ui.spinner();
            }
        });
        if let Some(error) = &model.mobile_export.error {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Не удалось экспортировать: {error}"))
                        .size(12.5)
                        .color(p.yellow),
                )
                .wrap(),
            );
        }
        if let Some(result) = &model.mobile_export.result {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Green, 9.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Профиль сохранён: {}", result.path))
                            .size(12.5)
                            .color(p.text_soft),
                    )
                    .wrap(),
                );
            });
            ui.add_space(2.0);
            theme::caption(
                ui,
                &format!(
                    "Серверов: {} · proxy-доменов: {}. {}",
                    result.servers_count,
                    result.proxy_domains_count,
                    crate::mobile_export::MOBILE_EXPORT_INSTRUCTION
                ),
            );
        }
    });
    ui.add_space(12.0);

    // Автозапуск.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Автозапуск");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let mut autostart = matches!(autostart_status, AutostartStatus::Enabled);
            if theme::toggle(ui, &mut autostart).changed() {
                actions.push(UiAction::SetAutostart(autostart));
            }
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Запускать Perehod при входе в Windows (в трей)")
                        .size(13.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
        });
        if let AutostartStatus::Other(value) = autostart_status {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::status_dot(ui, StatusColor::Yellow, 9.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Автозапуск настроен на другую копию Perehod — переключите тумблер, чтобы исправить.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
            });
            ui.add_space(2.0);
            theme::caption(ui, &format!("Сейчас в автозапуске: {value}"));
        }
        ui.add_space(6.0);
        theme::caption(ui, view_model::AUTOSTART_CAPTION);
    });
    ui.add_space(12.0);

    // Служба.
    theme::card(ui, |ui| {
        theme::section_title(ui, "Служба");
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, view_model::connection_color(&model.connection), 9.0);
            ui.label(
                RichText::new(view_model::connection_label(&model.connection))
                    .size(13.5)
                    .color(p.text_soft),
            );
            if let Some(version) = &model.daemon_version {
                ui.label(
                    RichText::new(format!("версия {version}"))
                        .size(12.5)
                        .color(p.text_muted),
                );
            }
        });
        ui.add_space(10.0);
        match *confirm_service_action {
            Some(ServiceAction::Restart) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Перезапустить службу? Обход и Telegram прервутся на несколько секунд и запустятся заново.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::secondary_button(
                        ui,
                        "Перезапустить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Restart));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            Some(ServiceAction::Stop) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Остановить службу? Обход, VPN и Telegram-мост перестанут работать, интернет пойдёт напрямую. Запустить снова можно кнопкой „Запустить службу“ или перезагрузкой/ярлыком.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::danger_button(
                        ui,
                        "Остановить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Stop));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            Some(ServiceAction::Start) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Запустить службу Perehod? Потребуются права администратора (запрос UAC). После запуска обход и Telegram заработают автоматически.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::primary_button(
                        ui,
                        "Запустить службу",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        actions.push(UiAction::ControlService(ServiceAction::Start));
                        ui.ctx().request_repaint();
                    }
                    if theme::button(
                        ui,
                        "Отмена",
                        ButtonStyle::Ghost,
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = None;
                        ui.ctx().request_repaint();
                    }
                });
            }
            None => {
                ui.horizontal_wrapped(|ui| {
                    if !connected {
                        if theme::primary_button(
                            ui,
                            "Запустить службу…",
                            !service_pending,
                            Vec2::new(0.0, 36.0),
                        )
                        .clicked()
                        {
                            *confirm_service_action = Some(ServiceAction::Start);
                            ui.ctx().request_repaint();
                        }
                        ui.add_space(4.0);
                    }
                    if theme::secondary_button(
                        ui,
                        "Перезапустить службу…",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = Some(ServiceAction::Restart);
                        ui.ctx().request_repaint();
                    }
                    if theme::danger_button(
                        ui,
                        "Остановить службу…",
                        !service_pending,
                        Vec2::new(0.0, 36.0),
                    )
                    .clicked()
                    {
                        *confirm_service_action = Some(ServiceAction::Stop);
                        ui.ctx().request_repaint();
                    }
                });
            }
        }
        if service_pending {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Отправляем команду…");
            });
        }
        ui.add_space(10.0);
        if theme::secondary_button(ui, "Выйти из приложения", true, Vec2::new(0.0, 36.0))
            .on_hover_text("Закрыть окно и иконку трея. Служба и обход продолжат работать.")
            .clicked()
        {
            actions.push(UiAction::ExitApp);
        }
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::SERVICE_BACKGROUND_NOTE)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });
    ui.add_space(12.0);

    // О программе.
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "О программе");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::pill(ui, view_model::AUTHOR_CREDIT, p.accent);
            });
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(view_model::PRODUCT_NAME)
                .size(16.0)
                .color(p.text),
        );
        ui.add_space(2.0);
        ui.label(
            RichText::new(format!("Автор: Lirege ({})", view_model::AUTHOR_CREDIT))
                .size(13.0)
                .color(p.text_soft),
        );
        ui.label(
            RichText::new(format!("Версия {}", view_model::UI_VERSION))
                .size(13.0)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        theme::caption(
            ui,
            "Лёгкое нативное приложение для Windows: обход DPI, VPN-фолбэк и мост для Telegram. Работает без прав администратора.",
        );
    });
}
