//! Мастер первого запуска (онбординг, §6.4): модальное окно с шагами
//! «Знакомство → Проверка сети → Сценарий → Что будет включено → Запуск → Telegram».

use eframe::egui::{self, CornerRadius, Frame, Id, Margin, Modal, RichText, Stroke, Ui, Vec2};
use perehod_common::{PickProgressState, ScenarioView};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::UiModel;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor};

fn step_number(model: &UiModel) -> (u8, &'static str) {
    use crate::home_model::OnboardingStep as Step;
    match model.onboarding.step {
        Step::Intro => (1, "Знакомство"),
        Step::Checking => (2, "Проверка сети"),
        Step::Recommendation => (3, "Сценарий"),
        Step::Summary => (4, "Что будет включено"),
        Step::FirstRun => (5, "Первый запуск"),
        Step::Telegram => (6, "Telegram"),
    }
}

fn step_dot(ui: &mut Ui, color: StatusColor) {
    theme::status_dot(ui, color, 9.0);
}

fn scenario_services(model: &UiModel, scenario_id: &str) -> Vec<String> {
    if let Some(scenario) = model
        .home
        .scenarios
        .iter()
        .find(|scenario| scenario.id == scenario_id)
    {
        return scenario
            .enabled_services
            .iter()
            .map(|id| view_model::service_title(id))
            .collect();
    }
    let ids: &[&str] = match scenario_id {
        "auto" => &["youtube", "discord"],
        "streaming" => &["youtube", "twitch", "spotify"],
        "games" => &["discord"],
        "telegram" => &["telegram"],
        "work" => &["openai", "anthropic", "linkedin"],
        _ => &[],
    };
    ids.iter().map(|id| view_model::service_title(id)).collect()
}

fn scenario_view<'a>(model: &'a UiModel, id: &str) -> Option<&'a ScenarioView> {
    model
        .home
        .scenarios
        .iter()
        .find(|scenario| scenario.id == id)
}

fn intro_step(ui: &mut Ui, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    ui.label(
        RichText::new("Добро пожаловать в Perehod")
            .size(20.0)
            .color(p.text),
    );
    ui.add_space(8.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                "Perehod помогает сайтам и сервисам работать, когда провайдер их замедляет или блокирует. Обычный интернет при этом не ломается.",
            )
            .size(14.0)
            .color(p.text_soft),
        )
        .wrap(),
    );
    ui.add_space(6.0);
    ui.add(
        egui::Label::new(
            RichText::new(view_model::HOME_HONESTY_LINE)
                .size(12.0)
                .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(16.0);
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, "Начать", true, Vec2::new(140.0, 40.0)).clicked() {
            actions.push(UiAction::OnboardingStart);
        }
        if theme::button(
            ui,
            "Пропустить",
            ButtonStyle::Ghost,
            true,
            Vec2::new(0.0, 40.0),
        )
        .clicked()
        {
            actions.push(UiAction::OnboardingSkip);
        }
    });
}

fn checking_step(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let onboarding = &model.onboarding;
    ui.label(RichText::new("Проверяем сеть").size(20.0).color(p.text));
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(
            RichText::new("Последовательно проверяем YouTube, Discord, Telegram и Instagram — обычно это занимает 10–20 секунд.")
                .size(13.0)
                .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(10.0);
    let total = onboarding.checks_total().max(1);
    let fraction = onboarding.checks_done_count() as f32 / total as f32;
    ui.horizontal(|ui| {
        ui.add(
            egui::ProgressBar::new(fraction.clamp(0.0, 1.0))
                .desired_width((ui.available_width() - 56.0).max(80.0))
                .desired_height(12.0)
                .fill(p.accent)
                .corner_radius(CornerRadius::same(6)),
        );
        ui.label(
            RichText::new(format!(
                "{}/{}",
                onboarding.checks_done_count(),
                onboarding.checks_total()
            ))
            .size(12.5)
            .color(p.text_muted),
        );
    });
    if !onboarding.checks_finished() {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spinner();
            theme::caption(ui, "Идёт проверка…");
        });
    }
    ui.add_space(10.0);
    for (service, status) in &onboarding.checks {
        let (line, color) = view_model::onboarding_check_line(service, status);
        ui.horizontal_wrapped(|ui| {
            if matches!(status, crate::home_model::CheckStatus::Running) {
                ui.spinner();
            } else {
                step_dot(ui, color);
            }
            ui.label(RichText::new(line).size(13.0).color(p.status_color(color)));
        });
        ui.add_space(3.0);
    }
    ui.add_space(10.0);
    let reports = onboarding.reports();
    let failed = onboarding.failed_check_count();
    if !reports.is_empty() || failed > 0 {
        let lines = [
            view_model::onboarding_internet_status(&reports, failed),
            view_model::onboarding_dns_status(&reports),
            view_model::onboarding_ipv6_status(&reports),
        ];
        Frame::new()
            .fill(p.bg_deep)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (line, color) in &lines {
                    ui.horizontal_wrapped(|ui| {
                        step_dot(ui, *color);
                        ui.label(RichText::new(line).size(13.0).color(p.status_color(*color)));
                    });
                    ui.add_space(3.0);
                }
            });
    }
    if reports.is_empty() && failed > 0 && onboarding.checks_finished() {
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Не удалось проверить сеть. Проверьте Wi-Fi/кабель и нажмите «Повторить».",
                )
                .size(13.0)
                .color(p.yellow),
            )
            .wrap(),
        );
    }
    ui.add_space(14.0);
    ui.horizontal_wrapped(|ui| {
        if theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 38.0)).clicked() {
            actions.push(UiAction::OnboardingRetryChecks);
        }
        if theme::primary_button(
            ui,
            "Далее",
            onboarding.checks_finished(),
            Vec2::new(120.0, 38.0),
        )
        .clicked()
        {
            actions.push(UiAction::OnboardingNextStep);
        }
        if !onboarding.checks_finished() {
            theme::caption(ui, "Дождитесь окончания проверки или нажмите «Пропустить».");
        }
    });
}

fn recommendation_step(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let onboarding = &model.onboarding;
    ui.label(
        RichText::new("Какой сценарий вам подойдёт?")
            .size(20.0)
            .color(p.text),
    );
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                "Выберите сценарий — его можно поменять позже на Главной в любой момент.",
            )
            .size(13.0)
            .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(12.0);
    ui.horizontal_wrapped(|ui| {
        for id in crate::home_model::ONBOARDING_SCENARIO_IDS {
            let name = view_model::scenario_display_name(id, &model.home.scenarios);
            let selected = onboarding.selected_scenario == id;
            let style = if selected {
                ButtonStyle::Primary
            } else {
                ButtonStyle::Secondary
            };
            let mut response = theme::button(ui, &name, style, true, Vec2::new(0.0, 36.0));
            if let Some(scenario) = scenario_view(model, id) {
                if !scenario.description.trim().is_empty() {
                    response = response.on_hover_text(&scenario.description);
                }
            }
            if response.clicked() && !selected {
                actions.push(UiAction::OnboardingSelectScenario(id.to_owned()));
            }
        }
    });
    ui.add_space(8.0);
    if let Some(scenario) = scenario_view(model, &onboarding.selected_scenario) {
        ui.add(
            egui::Label::new(
                RichText::new(format!("{}: {}", scenario.name, scenario.description))
                    .size(13.0)
                    .color(p.text_soft),
            )
            .wrap(),
        );
        if !scenario.recommendations.is_empty() {
            ui.add_space(4.0);
            for line in &scenario.recommendations {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("• {line}"))
                            .size(12.0)
                            .color(p.text_muted),
                    )
                    .wrap(),
                );
            }
        }
    } else {
        theme::caption(ui, "Список сценариев загружается — можно выбрать «Авто».");
    }
    ui.add_space(14.0);
    ui.horizontal_wrapped(|ui| {
        if theme::secondary_button(ui, "Назад", true, Vec2::new(0.0, 38.0)).clicked() {
            actions.push(UiAction::OnboardingRetryChecks);
        }
        if theme::primary_button(ui, "Далее", true, Vec2::new(120.0, 38.0)).clicked() {
            actions.push(UiAction::OnboardingConfirmScenario);
        }
    });
}

fn summary_step(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let onboarding = &model.onboarding;
    let selected = onboarding.selected_scenario.as_str();
    let name = view_model::scenario_display_name(selected, &model.home.scenarios);
    ui.label(RichText::new("Что будет включено").size(20.0).color(p.text));
    ui.add_space(4.0);
    ui.label(
        RichText::new(format!("Сценарий «{name}»"))
            .size(14.5)
            .color(p.accent),
    );
    ui.add_space(8.0);
    let services = scenario_services(model, selected);
    ui.label(
        RichText::new(if services.is_empty() {
            "Дополнительные сервисы не включаются.".to_owned()
        } else {
            format!("Обход для: {}.", services.join(", "))
        })
        .size(13.0)
        .color(p.text_soft),
    );
    if let Some(scenario) = scenario_view(model, selected) {
        if scenario.telegram_enabled {
            ui.label(
                RichText::new("Telegram: мост включится (подключите Telegram на последнем шаге).")
                    .size(13.0)
                    .color(p.text_soft),
            );
        }
        ui.label(
            RichText::new(format!(
                "QUIC: {}",
                view_model::quic_policy_label(scenario.quic_policy)
            ))
            .size(12.5)
            .color(p.text_muted),
        );
    }
    ui.add(
        egui::Label::new(
            RichText::new(
                "Контрольные сервисы (OpenCode, GitHub, Яндекс, Госуслуги, Steam) всегда идут напрямую.",
            )
            .size(12.5)
            .color(p.text_muted),
        )
        .wrap(),
    );
    ui.add_space(6.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                "Мастер не меняет системные настройки (DNS, MTU, QoS) — только сценарий, режим и сервисы. Ваши сайты, подписка и секреты не изменятся.",
            )
            .size(12.0)
            .color(p.text_muted),
        )
        .wrap(),
    );
    let instagram = onboarding.verdict_for("instagram");
    let facebook = onboarding.verdict_for("facebook");
    let warnings = view_model::onboarding_ip_block_warnings(&[
        ("instagram", instagram),
        ("facebook", facebook),
    ]);
    if !warnings.is_empty() {
        ui.add_space(8.0);
        for warning in warnings {
            ui.horizontal_wrapped(|ui| {
                step_dot(ui, StatusColor::Yellow);
                ui.add(egui::Label::new(RichText::new(warning).size(12.5).color(p.yellow)).wrap());
            });
        }
    }
    ui.add_space(14.0);
    ui.horizontal_wrapped(|ui| {
        if theme::secondary_button(ui, "Назад", true, Vec2::new(0.0, 38.0)).clicked() {
            actions.push(UiAction::OnboardingBack);
        }
        if theme::primary_button(ui, "Включить защиту", true, Vec2::new(200.0, 42.0)).clicked()
        {
            actions.push(UiAction::OnboardingStartRun);
        }
    });
}

fn first_run_step(ui: &mut Ui, model: &UiModel, actions: &mut Vec<UiAction>) {
    use crate::home_model::OnboardingRunStage as Stage;
    let p = theme::palette(ui.ctx());
    let onboarding = &model.onboarding;
    ui.label(RichText::new("Включаем защиту").size(20.0).color(p.text));
    ui.add_space(8.0);
    match onboarding.run_stage {
        Stage::Idle => {
            theme::caption(
                ui,
                "Нажмите «Включить защиту», чтобы применить сценарий и запустить обход.",
            );
            ui.add_space(12.0);
            if theme::primary_button(ui, "Включить защиту", true, Vec2::new(200.0, 42.0)).clicked()
            {
                actions.push(UiAction::OnboardingStartRun);
            }
        }
        Stage::ApplyingScenario | Stage::EnablingMode => {
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(
                    ui,
                    if onboarding.run_stage == Stage::ApplyingScenario {
                        "Применяем выбранный сценарий…"
                    } else {
                        "Включаем режим защиты…"
                    },
                );
            });
        }
        Stage::WaitingPick => {
            let pick_running = model.pick_is_running();
            let running_pick = model
                .pick
                .as_ref()
                .filter(|pick| pick.state == PickProgressState::Running);
            if pick_running {
                let fraction = running_pick
                    .map(view_model::pick_progress_fraction)
                    .unwrap_or(0.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::ProgressBar::new(fraction.clamp(0.0, 1.0))
                            .desired_width((ui.available_width() - 60.0).max(80.0))
                            .desired_height(12.0)
                            .fill(p.accent)
                            .corner_radius(CornerRadius::same(6)),
                    );
                    ui.label(
                        RichText::new(format!("{:.0}%", fraction * 100.0))
                            .size(12.5)
                            .color(p.text_muted),
                    );
                });
                ui.add_space(6.0);
                let line = match &model.pick {
                    Some(pick) if pick.state == PickProgressState::Running => {
                        view_model::pick_progress_line(pick)
                    }
                    _ => "Подбираем правило…".to_owned(),
                };
                ui.add(egui::Label::new(RichText::new(line).size(13.0).color(p.text_soft)).wrap());
                ui.add_space(10.0);
                let cancel_requested = model.pick_cancel_requested;
                if theme::danger_button(
                    ui,
                    if cancel_requested {
                        "Отмена…"
                    } else {
                        "Отменить подбор"
                    },
                    !cancel_requested,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::CancelPick));
                }
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    theme::caption(ui, "Запускаем обход…");
                });
            }
        }
        Stage::Probing => {
            ui.horizontal(|ui| {
                ui.spinner();
                theme::caption(ui, "Проверяем, что сервисы работают…");
            });
            ui.add_space(6.0);
            for entry in &onboarding.probed {
                let (line, color) = view_model::onboarding_probe_line(entry);
                ui.horizontal_wrapped(|ui| {
                    step_dot(ui, color);
                    ui.label(RichText::new(line).size(13.0).color(p.status_color(color)));
                });
            }
        }
        Stage::Done => {
            let (line, color) = view_model::onboarding_result_line(&onboarding.probed);
            ui.horizontal_wrapped(|ui| {
                step_dot(ui, color);
                ui.label(RichText::new(line).size(15.0).color(p.status_color(color)));
            });
            ui.add_space(8.0);
            for entry in &onboarding.probed {
                let (line, line_color) = view_model::onboarding_probe_line(entry);
                ui.horizontal_wrapped(|ui| {
                    step_dot(ui, line_color);
                    ui.label(
                        RichText::new(line)
                            .size(13.0)
                            .color(p.status_color(line_color)),
                    );
                });
                ui.add_space(3.0);
            }
            let has_failures = !onboarding.failing_services().is_empty();
            if has_failures {
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Часть сервисов не прошла проверку — это честный результат: посмотрите причину в Диагностике.",
                        )
                        .size(12.5)
                        .color(p.yellow),
                    )
                    .wrap(),
                );
            }
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                if has_failures
                    && theme::secondary_button(
                        ui,
                        "Почему не работает?",
                        true,
                        Vec2::new(0.0, 38.0),
                    )
                    .clicked()
                {
                    actions.push(UiAction::OnboardingOpenDiagnostics);
                }
                if model.onboarding_scenario_telegram_enabled() {
                    if theme::primary_button(ui, "Далее", true, Vec2::new(140.0, 38.0)).clicked()
                    {
                        actions.push(UiAction::OnboardingGoTelegram);
                    }
                } else if theme::primary_button(ui, "Готово", true, Vec2::new(140.0, 38.0))
                    .clicked()
                {
                    actions.push(UiAction::OnboardingFinishTelegramLater);
                }
            });
        }
        Stage::Failed => {
            ui.horizontal_wrapped(|ui| {
                step_dot(ui, StatusColor::Red);
                ui.add(
                    egui::Label::new(
                        RichText::new("Не удалось включить защиту")
                            .size(15.0)
                            .color(p.red),
                    )
                    .wrap(),
                );
            });
            ui.add_space(4.0);
            if let Some(error) = &onboarding.run_error {
                ui.add(egui::Label::new(RichText::new(error).size(13.0).color(p.text_soft)).wrap());
            }
            ui.add_space(4.0);
            theme::caption(
                ui,
                "Обычный интернет при этом работает напрямую. Можно повторить или посмотреть причину в Диагностике.",
            );
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(ui, "Почему не работает?", true, Vec2::new(0.0, 38.0))
                    .clicked()
                {
                    actions.push(UiAction::OnboardingOpenDiagnostics);
                }
                if theme::primary_button(ui, "Повторить", true, Vec2::new(140.0, 38.0)).clicked()
                {
                    actions.push(UiAction::OnboardingRetryRun);
                }
            });
        }
    }
    // Мягкая заметка (например, сценарий не применился, но включаем защиту).
    if let Some(note) = onboarding.run_error.as_deref() {
        if onboarding.run_stage != Stage::Failed {
            ui.add_space(10.0);
            ui.add(egui::Label::new(RichText::new(note).size(12.5).color(p.yellow)).wrap());
        }
    }
}

fn telegram_step(ui: &mut Ui, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    ui.label(RichText::new("Telegram").size(20.0).color(p.text));
    ui.add_space(6.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                "Сценарий включает Telegram-мост. Подключите Telegram сейчас — или сделайте это позже на вкладке «Telegram».",
            )
            .size(13.5)
            .color(p.text_soft),
        )
        .wrap(),
    );
    ui.add_space(4.0);
    theme::caption(
        ui,
        "Звонки и голос через мост не поддерживаются — только текст и медиа.",
    );
    ui.add_space(14.0);
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, "Подключить Telegram", true, Vec2::new(0.0, 40.0)).clicked()
        {
            actions.push(UiAction::OnboardingConnectTelegram);
        }
        if theme::secondary_button(ui, "Позже", true, Vec2::new(0.0, 40.0)).clicked() {
            actions.push(UiAction::OnboardingFinishTelegramLater);
        }
    });
}

/// Рисует модальное окно мастера первого запуска.
pub(crate) fn onboarding_modal(ctx: &egui::Context, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ctx);
    let onboarding = &model.onboarding;
    if !onboarding.open {
        return;
    }
    let (number, title) = step_number(model);
    let mut skip = false;
    Modal::new(Id::unique("perehod_onboarding"))
        .backdrop_color(egui::Color32::from_black_alpha(150))
        .frame(
            Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(520.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Мастер настройки · шаг {number} из 6 · {title}"))
                        .size(12.0)
                        .color(p.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if onboarding.step != crate::home_model::OnboardingStep::Telegram
                        && theme::button(
                            ui,
                            "Пропустить",
                            ButtonStyle::Ghost,
                            true,
                            Vec2::new(0.0, 28.0),
                        )
                        .clicked()
                    {
                        skip = true;
                    }
                });
            });
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(10.0);
            match onboarding.step {
                crate::home_model::OnboardingStep::Intro => intro_step(ui, actions),
                crate::home_model::OnboardingStep::Checking => checking_step(ui, model, actions),
                crate::home_model::OnboardingStep::Recommendation => {
                    recommendation_step(ui, model, actions)
                }
                crate::home_model::OnboardingStep::Summary => summary_step(ui, model, actions),
                crate::home_model::OnboardingStep::FirstRun => first_run_step(ui, model, actions),
                crate::home_model::OnboardingStep::Telegram => telegram_step(ui, actions),
            }
        });
    if skip {
        actions.push(UiAction::OnboardingSkip);
    }
}
