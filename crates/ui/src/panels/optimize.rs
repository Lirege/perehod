//! Экран «Оптимизация»: сводка, пинг, скорость, DNS, стратегия, резерв,
//! рекомендации и история замеров (M6.1).
//!
//! Все данные приходят через IPC (`metrics.*`, `optimize.*`), действия
//! пользователя возвращаются в `app.rs` через [`UiAction`]. Живые графики
//! рисуются на `egui::Painter` (`widgets::chart`) по чистым функциям из
//! `view_model`; у каждого графика есть текстовая альтернатива.

use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Frame, Grid, Layout, Margin, RichText, ScrollArea,
    Stroke, Ui, Vec2,
};
use perehod_common::{
    AppFilterMode, AppFilterSetParams, BufferbloatGrade, DnsBenchEntry, GetStateResult,
    MetricsSuite, OptimizeProposal, OptimizeRecord, PingSeries, SpeedResult,
};

use crate::actions::UiAction;
use crate::ipc_client::IpcCommand;
use crate::model::{CompareSlot, OptimizeUi, UiModel};
use crate::settings::ServiceAction;
use crate::theme::{self, ButtonStyle};
use crate::view_model::{self, StatusColor, Tab};
use crate::widgets::cards::unavailable_card;
use crate::widgets::chart;

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Ячейки строки таблицы пинга: имя, RTT avg/p95, джиттер, потери, флаг
/// проблемы и текстовая альтернатива спарклайну.
pub(crate) fn ping_row_cells(
    series: &PingSeries,
    custom_targets: &[String],
) -> (String, String, String, String, Option<&'static str>, String) {
    let name = view_model::target_display_name(&series.target, custom_targets);
    let rtt = format!(
        "{} / {}",
        view_model::format_ms(series.rtt_ms.avg),
        view_model::format_ms(series.rtt_ms.p95)
    );
    let jitter = view_model::format_ms(series.jitter_ms);
    let loss = view_model::format_loss(series.loss_pct, series.sent);
    let flag = view_model::ping_quality_flag(series);
    let alt = if series.buckets_ms.is_empty() {
        format!("{name}: RTT {rtt}, джиттер {jitter}, потери {loss}; гистограммы нет")
    } else {
        format!(
            "{name}: RTT {rtt}, джиттер {jitter}, потери {loss}; {}",
            view_model::sparkline_summary(&series.buckets_ms)
        )
    };
    (name, rtt, jitter, loss, flag, alt)
}

/// Подпись и текстовая альтернатива живого графика монитора.
pub(crate) fn monitor_chart_summary(points: &[f32], last_rtt: Option<f32>) -> (String, String) {
    let finite: Vec<f32> = points
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .collect();
    if finite.is_empty() {
        return (
            "Точек пока нет — ждём первый ответ…".to_owned(),
            "Живой график RTT: точек пока нет".to_owned(),
        );
    }
    let min = finite.iter().copied().fold(f32::INFINITY, f32::min);
    let max = finite.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let current = last_rtt
        .filter(|value| value.is_finite())
        .unwrap_or(*finite.last().unwrap_or(&min));
    let text = format!(
        "Текущий RTT: {} · точек: {} · мин {} / макс {}",
        view_model::format_ms(f64::from(current)),
        finite.len(),
        view_model::format_ms(f64::from(min)),
        view_model::format_ms(f64::from(max))
    );
    let alt = format!(
        "Живой график RTT до цели: точек {}, текущий {}, минимальный {}, максимальный {}",
        finite.len(),
        view_model::format_ms(f64::from(current)),
        view_model::format_ms(f64::from(min)),
        view_model::format_ms(f64::from(max))
    );
    (text, alt)
}

/// Мелкая строка метаданных замера скорости (эндпоинт, трафик, длительность).
pub(crate) fn speed_meta_line(speed: &SpeedResult) -> String {
    format!(
        "Эндпоинт: {} · трафик: {} · длительность: {}",
        speed.endpoint,
        view_model::format_bytes(speed.bytes),
        view_model::format_speed_duration(speed.duration_ms)
    )
}

/// Подпись выбора замеров для сравнения.
pub(crate) fn compare_selection_hint(a: Option<&str>, b: Option<&str>) -> String {
    match (a, b) {
        (Some(a), Some(b)) => format!("Сравнение: A — {a}, B — {b}."),
        (Some(a), None) => format!("Сравнение: A — {a}, B — не выбран."),
        (None, Some(b)) => format!("Сравнение: A — не выбран, B — {b}."),
        (None, None) => "Сравнение: выберите два замера (A — «до», B — «после»).".to_owned(),
    }
}

fn error_panel(ui: &mut Ui, title: &str, message: &str) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .fill(theme::tint(p.red, 0.08))
        .stroke(Stroke::new(1.0, theme::tint(p.red, 0.5)))
        .corner_radius(9)
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Red, 8.0);
                ui.label(RichText::new(title).size(13.5).color(p.red_soft));
            });
            ui.add_space(3.0);
            ui.add(egui::Label::new(RichText::new(message).size(12.5).color(p.text_soft)).wrap());
        });
}

fn good_panel(ui: &mut Ui, message: &str) {
    let p = theme::palette(ui.ctx());
    Frame::new()
        .fill(theme::tint(p.green, 0.08))
        .stroke(Stroke::new(1.0, theme::tint(p.green, 0.45)))
        .corner_radius(9)
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::status_dot(ui, StatusColor::Green, 9.0);
                ui.add(
                    egui::Label::new(RichText::new(message).size(13.5).color(p.text_soft)).wrap(),
                );
            });
        });
}

fn grade_color(p: &theme::Palette, grade: Option<BufferbloatGrade>) -> Color32 {
    match grade {
        Some(BufferbloatGrade::A | BufferbloatGrade::B) => p.green,
        Some(BufferbloatGrade::C) => p.yellow,
        Some(BufferbloatGrade::D | BufferbloatGrade::E | BufferbloatGrade::F) => p.red,
        None => p.text_muted,
    }
}

/// Рисует экран «Оптимизация».
pub(crate) fn optimize_tab(
    ui: &mut Ui,
    model: &UiModel,
    target_input: &mut String,
    app_filter_input: &mut String,
    confirm_service: &mut Option<ServiceAction>,
    actions: &mut Vec<UiAction>,
) {
    let connected = model.connection.is_connected();
    let Some(snapshot) = model.snapshot.as_ref() else {
        unavailable_card(ui, model, confirm_service, actions);
        return;
    };
    if !connected {
        unavailable_card(ui, model, confirm_service, actions);
        return;
    }
    let opt = &model.optimize;
    let run_active = opt.run_active();
    let monitor_active = opt.monitor.active;
    let can_run = !run_active && !monitor_active;
    let can_apply_base = can_run && !model.pick_is_running();
    let now_secs = now_epoch_secs();

    hero_block(ui, opt, can_run, run_active, actions);
    if let Some(error) = &opt.metrics_error {
        ui.add_space(10.0);
        error_panel(ui, "Не удалось загрузить последние замеры", error);
        ui.add_space(8.0);
        if theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 32.0)).clicked() {
            actions.push(UiAction::OptimizeRetryLoad);
        }
    }
    ui.add_space(12.0);

    ping_block(ui, opt, can_run, run_active, target_input, actions);
    ui.add_space(12.0);

    speed_block(ui, opt, can_run, actions);
    ui.add_space(12.0);

    dns_block(ui, opt, can_run, actions);
    ui.add_space(12.0);

    strategy_block(ui, opt, snapshot, model, can_apply_base, actions);
    ui.add_space(12.0);

    reserve_block(ui, snapshot, actions);
    ui.add_space(12.0);

    game_block(ui, opt, model, app_filter_input, actions);
    ui.add_space(12.0);

    recommendations_block(ui, opt, model, can_run, now_secs, actions);
    ui.add_space(12.0);

    history_block(ui, opt, model, actions);

    if opt.speed_confirm {
        speed_confirm_modal(ui, opt, can_run, actions);
    }
    if let Some(proposal_id) = &opt.confirm_apply {
        if let Some(proposal) = opt.proposal_by_id(proposal_id) {
            risk_confirm_modal(ui, opt, proposal, actions);
        }
    }
    if let Some(choice) = &opt.auto_modal {
        auto_optimize_modal(ui, opt, choice, actions);
    }
    if opt.candidates_open {
        candidates_modal(ui, snapshot, actions);
    }
    if opt.strategy_builder.open {
        strategy_builder_modal(ui, opt, snapshot, model, actions);
    }
    if opt.dns_confirm_open {
        dns_confirm_modal(ui, opt, actions);
    }
}

fn dns_confirm_modal(ui: &mut Ui, opt: &OptimizeUi, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let entries: &[DnsBenchEntry] = opt
        .latest
        .as_ref()
        .map(|run| run.dns.as_slice())
        .unwrap_or(&[]);
    egui::Window::new(view_model::OPTIMIZE_DNS_CONFIRM_TITLE)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(460.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::OPTIMIZE_DNS_SHIELD_WARNING)
                        .size(13.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            if let Some(hint) = view_model::best_dns_hint(entries) {
                ui.add_space(4.0);
                theme::caption(ui, &hint);
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(
                    ui,
                    view_model::OPTIMIZE_DNS_CONFIRM_ACTION,
                    !opt.dns_pending,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::DnsEnableConfirm);
                }
                if theme::button(
                    ui,
                    view_model::OPTIMIZE_DNS_CONFIRM_CANCEL,
                    ButtonStyle::Secondary,
                    true,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::DnsCancelEnableConfirm);
                }
            });
        });
}

/// Строки окна «Сравнить кандидатов» по последнему подбору (`PickProgress`).
pub(crate) fn candidate_details_lines(
    pick: &perehod_common::PickProgress,
) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    lines.push((
        "Кандидатов проверено".to_owned(),
        format!(
            "{} из {}",
            pick.candidate_index.min(pick.candidate_total),
            pick.candidate_total
        ),
    ));
    lines.push((
        "Прогонов у кандидата".to_owned(),
        format!("{} из {}", pick.run, pick.runs_total),
    ));
    lines.push((
        "Старая оценка (score)".to_owned(),
        pick.score
            .filter(|value| value.is_finite())
            .map(|value| format!("{value:.2}"))
            .unwrap_or_else(|| "—".to_owned()),
    ));
    lines.push((
        "score_v2".to_owned(),
        pick.score_v2
            .filter(|value| value.is_finite())
            .map(|value| format!("{value:.2}"))
            .unwrap_or_else(|| "—".to_owned()),
    ));
    lines.push((
        "Длительность".to_owned(),
        view_model::pick_duration_text(pick)
            .unwrap_or_else(|| "подбор ещё идёт или время не указано".to_owned()),
    ));
    if let Some(message) = pick
        .message
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        lines.push(("Итог подбора".to_owned(), message.to_owned()));
    }
    lines
}

fn candidates_modal(ui: &mut Ui, snapshot: &GetStateResult, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    egui::Window::new("Сравнить кандидатов")
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(420.0);
            match snapshot.pick.as_ref() {
                Some(pick) => {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Данные последнего подбора стратегии: реально измеренные оценки кандидатов.",
                            )
                            .size(12.5)
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    Grid::new("optimize_candidates_grid")
                        .striped(true)
                        .num_columns(2)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            for (label, value) in candidate_details_lines(pick) {
                                ui.label(
                                    RichText::new(label).size(12.5).color(p.text_muted),
                                );
                                ui.label(RichText::new(value).size(12.5).color(p.text_soft));
                                ui.end_row();
                            }
                        });
                }
                None => {
                    theme::caption(ui, view_model::OPTIMIZE_NO_CANDIDATES);
                }
            }
            ui.add_space(8.0);
            if theme::button(
                ui,
                "Закрыть",
                ButtonStyle::Secondary,
                true,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::OptimizeCloseCandidates);
            }
        });
}

fn hero_block(
    ui: &mut Ui,
    opt: &OptimizeUi,
    can_run: bool,
    run_active: bool,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    theme::accent_card(ui, p.accent, |ui| {
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(185.0);
                ui.label(
                    RichText::new("Оценка качества соединения")
                        .size(12.0)
                        .color(p.text_muted),
                );
                ui.add_space(2.0);
                if opt.latest.is_some() {
                    let quality = view_model::quality_score_label(opt.effective_quality());
                    ui.label(RichText::new(quality).size(32.0).color(p.text));
                    theme::caption(
                        ui,
                        "0–10: пинг, джиттер, скорость и стабильность",
                    );
                } else if opt.metrics_loading && !opt.metrics_loaded {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Загружаем последние замеры…")
                                .size(14.0)
                                .color(p.text_soft),
                        );
                    });
                } else {
                    ui.label(RichText::new("Пока не измеряли").size(20.0).color(p.text_soft));
                    theme::caption(
                        ui,
                        "Нажмите «Измерить всё» — проверим пинг, скорость, DNS и маршрут.",
                    );
                }
            });
            ui.add_space(14.0);
            ui.vertical(|ui| {
                let width = ui.available_width();
                if let Some(run) = &opt.latest {
                    let gap = 10.0;
                    let metric_width = ((width - gap * 2.0) / 3.0 - 1.0).max(100.0);
                    let ping = view_model::hero_ping_p50(run)
                        .map(view_model::format_ms)
                        .unwrap_or_else(|| "—".to_owned());
                    let speed = view_model::hero_speed_down(run)
                        .map(view_model::format_speed_mbps)
                        .unwrap_or_else(|| "—".to_owned());
                    let dns = view_model::hero_dns_p50(run)
                        .map(view_model::format_ms)
                        .unwrap_or_else(|| "—".to_owned());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        theme::metric_card(
                            ui,
                            metric_width,
                            "Пинг до YouTube",
                            &ping,
                            "p50, мс",
                            p.text,
                        );
                        theme::metric_card(
                            ui,
                            metric_width,
                            "Скорость",
                            &speed,
                            "скачивание",
                            p.text,
                        );
                        theme::metric_card(
                            ui,
                            metric_width,
                            "DNS",
                            &dns,
                            "лучший/системный p50",
                            p.text,
                        );
                    });
                } else {
                    ui.label(
                        RichText::new(
                            "Здесь появится оценка связи и главные цифры: пинг, скорость и DNS. Замер идёт через текущий маршрут и ничего не меняет.",
                        )
                        .size(13.0)
                        .color(p.text_muted),
                    );
                }
            });
        });
        ui.add_space(14.0);
        ui.horizontal_wrapped(|ui| {
            let measure = theme::primary_button(ui, "Измерить всё", can_run, Vec2::new(0.0, 44.0));
            let measure = if !can_run {
                measure.on_hover_text("Идёт измерение или монитор — дождитесь завершения")
            } else {
                measure.on_hover_text("Пинг, скорость, DNS, MTU и маршрут — до 60 секунд")
            };
            if measure.clicked() {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Full,
                    targets: None,
                    samples: None,
                }));
            }
            ui.add_space(6.0);
            let quick =
                theme::secondary_button(ui, "Быстрая проверка", can_run, Vec2::new(0.0, 44.0));
            if quick
                .on_hover_text("Пинг, DNS и маршрут без замера скорости — около 15 секунд")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Quick,
                    targets: None,
                    samples: None,
                }));
            }
            ui.add_space(6.0);
            let auto = theme::secondary_button(
                ui,
                "Оптимизировать автоматически",
                can_run,
                Vec2::new(0.0, 44.0),
            );
            if auto.on_hover_text(view_model::OPTIMIZE_AUTO_NOTE).clicked() {
                actions.push(UiAction::OptimizeAutoRequest);
            }
            ui.add_space(6.0);
            if theme::secondary_button(ui, "Сравнить с прошлым", true, Vec2::new(0.0, 44.0))
                .on_hover_text("Открыть историю и сравнить два замера")
                .clicked()
            {
                actions.push(UiAction::OptimizeCompareWithPast);
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::OPTIMIZE_HERO_CAPTION)
                    .size(12.0)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        if run_active {
            ui.add_space(10.0);
            let job = opt.metrics_job.as_ref();
            let suite = opt.run_suite.or_else(|| job.map(|job| job.suite));
            let stage = opt
                .progress
                .as_ref()
                .map(|progress| progress.stage.as_str())
                .or_else(|| job.and_then(|job| job.stage.as_deref()));
            let percent = opt
                .progress
                .as_ref()
                .map(|progress| progress.percent)
                .or_else(|| job.map(|job| job.percent))
                .unwrap_or(0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.add_space(4.0);
                ui.label(
                    RichText::new(view_model::metrics_progress_line(suite, stage, percent))
                        .size(13.5)
                        .color(p.text),
                );
            });
            ui.add_space(4.0);
            let fraction = f32::from(percent.min(100)) / 100.0;
            let bar_width = (ui.available_width() - 8.0).max(80.0);
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_width(bar_width)
                    .desired_height(12.0)
                    .fill(p.accent)
                    .corner_radius(CornerRadius::same(6)),
            );
            theme::caption(ui, "Можно свернуть окно в трей — замер продолжится в фоне.");
        }
        if let Some(error) = &opt.run_error {
            ui.add_space(10.0);
            error_panel(ui, "Не удалось выполнить измерение", error);
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let has_request = opt.retry_request().is_some();
                let retry = theme::secondary_button(
                    ui,
                    "Повторить",
                    has_request && !opt.run_active() && !opt.monitor.active,
                    Vec2::new(0.0, 34.0),
                );
                if retry.clicked() {
                    actions.push(UiAction::OptimizeRetryRun);
                }
            });
        }
    });
}

fn ping_block(
    ui: &mut Ui,
    opt: &OptimizeUi,
    can_run: bool,
    run_active: bool,
    target_input: &mut String,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let monitor_active = opt.monitor.active;
    let monitor_targets = view_model::monitor_targets(opt.latest.as_ref(), &opt.custom_targets);
    let selected_monitor = monitor_targets
        .iter()
        .find(|(id, _)| opt.monitor_target.as_deref() == Some(id.as_str()))
        .or_else(|| monitor_targets.first())
        .cloned()
        .unwrap_or_else(|| ("youtube".to_owned(), "YouTube".to_owned()));

    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Пинг и стабильность");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(run) = &opt.latest {
                    theme::pill(
                        ui,
                        format!(
                            "Маршрут: {}",
                            view_model::route_snapshot_label(&run.route_snapshot)
                        ),
                        p.accent,
                    );
                }
            });
        });
        ui.add_space(8.0);

        match opt.latest.as_ref() {
            Some(run) if !run.ping.is_empty() => {
                Grid::new("optimize_ping_grid")
                    .striped(true)
                    .num_columns(6)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for header in [
                            "Цель",
                            "RTT avg / p95",
                            "Джиттер",
                            "Потери",
                            "Семейство / транспорт",
                            "RTT по замерам",
                        ] {
                            ui.label(RichText::new(header).size(11.5).color(p.text_muted));
                        }
                        ui.end_row();
                        for series in &run.ping {
                            let (name, rtt, jitter, loss, flag, alt) =
                                ping_row_cells(series, &opt.custom_targets);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(name).size(13.0).color(p.text));
                                if let Some(flag) = flag {
                                    let color = if flag == "нет ответа" || flag == "потери"
                                    {
                                        p.red
                                    } else {
                                        p.yellow
                                    };
                                    ui.label(
                                        RichText::new(format!("⚠ {flag}")).size(11.0).color(color),
                                    );
                                }
                            });
                            ui.label(RichText::new(rtt).size(12.5).color(p.text_soft));
                            ui.label(RichText::new(jitter).size(12.5).color(p.text_soft));
                            let loss_color = if series.sent >= 4 && series.loss_pct >= 5.0 {
                                p.red
                            } else {
                                p.text_soft
                            };
                            ui.label(RichText::new(loss).size(12.5).color(loss_color));
                            ui.horizontal(|ui| {
                                theme::pill(
                                    ui,
                                    view_model::family_label(series.family),
                                    p.text_muted,
                                );
                                theme::pill(
                                    ui,
                                    view_model::transport_label(series.kind.as_deref()),
                                    p.accent,
                                );
                            });
                            let heights = view_model::sparkline_heights(&series.buckets_ms, 24.0);
                            if heights.is_empty() {
                                ui.label(RichText::new("—").size(12.0).color(p.text_dim));
                            } else {
                                let color = if view_model::ping_quality_flag(series).is_some() {
                                    p.yellow
                                } else {
                                    p.accent
                                };
                                chart::histogram(ui, &heights, color, 96.0, 24.0, &alt)
                                    .on_hover_text(&alt);
                            }
                            ui.end_row();
                        }
                    });
            }
            _ => {
                theme::caption(
                    ui,
                    "Пока нет данных пинга — нажмите «Проверить снова» или «Измерить всё».",
                );
            }
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let ping_targets = if opt.custom_targets.is_empty() {
                None
            } else {
                Some(opt.custom_targets.clone())
            };
            let ping_label = if run_active && opt.run_suite == Some(MetricsSuite::Ping) {
                "Проверяем…"
            } else {
                "Проверить снова"
            };
            let ping_btn = theme::secondary_button(ui, ping_label, can_run, Vec2::new(0.0, 34.0));
            if ping_btn
                .on_hover_text("Пинг всех целей (включая свои) — 8–10 секунд")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Ping,
                    targets: ping_targets,
                    samples: None,
                }));
            }
            ui.add_space(4.0);
            if monitor_active {
                if theme::danger_button(ui, "Стоп", true, Vec2::new(0.0, 34.0))
                    .on_hover_text("Остановить монитор")
                    .clicked()
                {
                    actions.push(UiAction::OptimizeStopMonitor);
                }
            } else {
                let monitor_btn =
                    theme::secondary_button(ui, "Монитор 60 с", can_run, Vec2::new(0.0, 34.0));
                if monitor_btn
                    .on_hover_text("Живой график пинга до выбранной цели в течение 60 секунд")
                    .clicked()
                {
                    if let Some(host) =
                        view_model::target_monitor_host(&selected_monitor.0, &opt.custom_targets)
                    {
                        actions.push(UiAction::OptimizeStartMonitor {
                            host,
                            label: selected_monitor.1.clone(),
                        });
                    }
                }
            }
            ui.add_space(4.0);
            let route_label = if run_active && opt.run_suite == Some(MetricsSuite::Route) {
                "Трассируем…"
            } else {
                "Трассировка"
            };
            if theme::secondary_button(ui, route_label, can_run, Vec2::new(0.0, 34.0))
                .on_hover_text("Маршрут до цели: TTL, адреса, задержка и потери по хопам")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Route,
                    targets: None,
                    samples: None,
                }));
            }
        });

        if !monitor_active {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::caption(ui, "Цель монитора:");
                for (id, name) in &monitor_targets {
                    let selected = selected_monitor.0 == *id;
                    let style = if selected {
                        ButtonStyle::Secondary
                    } else {
                        ButtonStyle::Ghost
                    };
                    let label = if selected {
                        format!("● {name}")
                    } else {
                        name.clone()
                    };
                    if theme::button(ui, &label, style, can_run, Vec2::new(0.0, 26.0)).clicked() {
                        actions.push(UiAction::OptimizeSetMonitorTarget(id.clone()));
                    }
                }
            });
        }

        if monitor_active {
            ui.add_space(8.0);
            let monitor = &opt.monitor;
            let remaining = monitor.remaining_secs(std::time::Instant::now());
            Frame::new()
                .fill(theme::tint(p.accent, 0.07))
                .stroke(Stroke::new(1.0, theme::tint(p.accent, 0.45)))
                .corner_radius(10)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Монитор пинга · {}", monitor.label))
                                .size(14.0)
                                .color(p.text),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            theme::pill(ui, format!("осталось {remaining} с"), p.accent);
                        });
                    });
                    if let Some(note) = &monitor.note {
                        ui.label(
                            RichText::new(format!("⚠ {note}"))
                                .size(12.0)
                                .color(p.yellow),
                        );
                    }
                    let points: Vec<f32> = monitor.points.iter().copied().collect();
                    let (summary, alt) = monitor_chart_summary(&points, monitor.last_rtt_ms);
                    let chart_width = (ui.available_width() - 4.0).max(120.0);
                    chart::line_chart(ui, &points, p.accent, chart_width, 112.0, &alt)
                        .on_hover_text(&alt);
                    ui.add_space(4.0);
                    ui.label(RichText::new(summary).size(12.5).color(p.text_soft));
                    theme::caption(
                        ui,
                        "Каждый тик — отдельный замер пинга; он сохраняется в историю. Обновление примерно раз в 1.3 с, не чаще 4 Гц.",
                    );
                });
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Добавить цель").size(13.0).color(p.text_soft));
            let response = ui.add(
                egui::TextEdit::singleline(target_input)
                    .hint_text("example.com, example.com:443 или https://example.com/")
                    .desired_width(300.0),
            );
            let entered =
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if theme::secondary_button(ui, "Добавить", true, Vec2::new(0.0, 30.0))
                .on_hover_text("Добавить свою цель в пинг-проверку (до 10 целей)")
                .clicked()
                || entered
            {
                actions.push(UiAction::OptimizeAddTarget);
            }
        });
        if let Some(error) = &opt.target_error {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("⚠ {error}"))
                        .size(12.0)
                        .color(p.red_soft),
                )
                .wrap(),
            );
        }
        if !opt.custom_targets.is_empty() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (index, target) in opt.custom_targets.iter().enumerate() {
                    Frame::new()
                        .fill(p.bg_deep)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(8)
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(target).size(12.5).color(p.text_soft));
                                if theme::button(
                                    ui,
                                    "Убрать",
                                    ButtonStyle::Ghost,
                                    true,
                                    Vec2::new(0.0, 22.0),
                                )
                                .clicked()
                                {
                                    actions.push(UiAction::OptimizeRemoveTarget(index));
                                }
                            });
                        });
                }
            });
        }
        theme::caption(
            ui,
            &format!(
                "Своих целей: {} из {}. Они добавляются к пингу при «Проверить снова» и «Измерить всё»; неверный адрес отклонит служба.",
                opt.custom_targets.len(),
                view_model::OPTIMIZE_MAX_CUSTOM_TARGETS
            ),
        );

        if opt.trace_open {
            ui.add_space(8.0);
            Frame::new()
                .fill(p.bg_deep)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(9)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Трассировка маршрута")
                                .size(14.0)
                                .color(p.text),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::button(
                                ui,
                                "Скрыть",
                                ButtonStyle::Ghost,
                                true,
                                Vec2::new(0.0, 24.0),
                            )
                            .clicked()
                            {
                                actions.push(UiAction::OptimizeHideTrace);
                            }
                        });
                    });
                    if run_active && opt.run_suite == Some(MetricsSuite::Route) {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Выполняем трассировку маршрута…")
                                    .size(13.0)
                                    .color(p.text_soft),
                            );
                        });
                    } else if let Some(trace) =
                        opt.latest.as_ref().and_then(|run| run.trace.as_ref())
                    {
                        ui.label(
                            RichText::new(format!("Цель: {}", trace.target))
                                .size(12.5)
                                .color(p.text_muted),
                        );
                        if trace.hops.is_empty() {
                            theme::caption(ui, "Хопы не получены — сеть может ограничивать ICMP.");
                        } else {
                            Grid::new("optimize_trace_grid")
                                .striped(true)
                                .num_columns(4)
                                .spacing([14.0, 4.0])
                                .show(ui, |ui| {
                                    for header in ["TTL", "Адрес", "RTT", "Потери"] {
                                        ui.label(
                                            RichText::new(header).size(11.5).color(p.text_muted),
                                        );
                                    }
                                    ui.end_row();
                                    for hop in &trace.hops {
                                        let (ttl, addr, rtt, loss) = view_model::trace_row(hop);
                                        ui.label(RichText::new(ttl).size(12.5).color(p.text_soft));
                                        ui.label(RichText::new(addr).size(12.5).color(p.text_soft));
                                        ui.label(RichText::new(rtt).size(12.5).color(p.text_soft));
                                        ui.label(RichText::new(loss).size(12.5).color(p.text_soft));
                                        ui.end_row();
                                    }
                                });
                        }
                        if let Some(note) = &trace.note {
                            theme::caption(ui, note);
                        }
                    } else {
                        theme::caption(
                            ui,
                            "Трассировка ещё не выполнялась — нажмите «Трассировка».",
                        );
                    }
                });
        }

        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::OPTIMIZE_PING_FOOTNOTE)
                    .size(11.5)
                    .color(p.text_dim),
            )
            .wrap(),
        );
    });
}

fn speed_block(ui: &mut Ui, opt: &OptimizeUi, can_run: bool, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let speed = opt.latest.as_ref().and_then(|run| run.speed.as_ref());
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Скорость интернета");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(speed) = speed {
                    theme::pill(
                        ui,
                        format!("Bufferbloat {}", view_model::format_grade(speed.grade)),
                        grade_color(&p, speed.grade),
                    );
                }
            });
        });
        ui.add_space(8.0);
        match speed {
            Some(speed) => {
                let gap = 10.0;
                let width = ui.available_width();
                let metric_width = ((width - gap * 2.0) / 3.0 - 1.0).max(100.0);
                let upload = speed
                    .up_mbps
                    .map(view_model::format_speed_mbps)
                    .unwrap_or_else(|| "—".to_owned());
                let idle = speed
                    .idle_rtt_ms
                    .map(view_model::format_ms)
                    .unwrap_or_else(|| "—".to_owned());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    theme::metric_card(
                        ui,
                        metric_width,
                        "Download",
                        &view_model::format_speed_mbps(speed.down_mbps),
                        "скачивание",
                        p.accent,
                    );
                    theme::metric_card(ui, metric_width, "Upload", &upload, "отдача", p.indigo);
                    theme::metric_card(
                        ui,
                        metric_width,
                        "Задержка без нагрузки",
                        &idle,
                        "idle RTT",
                        p.text,
                    );
                });
                ui.add_space(8.0);
                let bloat_color = grade_color(&p, speed.grade);
                ui.label(
                    RichText::new(view_model::bufferbloat_line(speed))
                        .size(13.5)
                        .color(bloat_color),
                );
                ui.add_space(6.0);
                let bars_width = (ui.available_width() * 0.56).max(140.0);
                let scale_width = (ui.available_width() - bars_width - 16.0).max(120.0);
                let bars_alt = format!(
                    "Скорость: скачивание {}, отдача {}",
                    view_model::format_speed_mbps(speed.down_mbps),
                    upload
                );
                let scale_alt = format!(
                    "Шкала bufferbloat A–F; оценка: {}, {}",
                    view_model::format_grade(speed.grade),
                    view_model::bufferbloat_line(speed)
                );
                ui.horizontal(|ui| {
                    chart::speed_bars(ui, speed.down_mbps, speed.up_mbps, bars_width, &bars_alt)
                        .on_hover_text(&bars_alt);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        theme::caption(ui, "Bufferbloat (прибавка задержки под нагрузкой)");
                        chart::grade_scale(ui, speed.grade, scale_width, &scale_alt)
                            .on_hover_text(&scale_alt);
                    });
                });
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(speed_meta_line(speed))
                            .size(11.5)
                            .color(p.text_muted),
                    )
                    .wrap(),
                );
                theme::caption(ui, view_model::OPTIMIZE_SPEED_CHART_NOTE);
            }
            None => {
                ui.label(
                    RichText::new("Не измерялось — нажмите «Проверить скорость»")
                        .size(14.0)
                        .color(p.text_soft),
                );
                theme::caption(
                    ui,
                    "Замер скачает около 10 МБ и отправит около 2.5 МБ — перед запуском спросим подтверждение.",
                );
            }
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let busy = opt.run_active() && opt.run_suite == Some(MetricsSuite::Speed);
            let label = if busy {
                "Проверяем скорость…"
            } else {
                "Проверить скорость"
            };
            if theme::secondary_button(ui, label, can_run, Vec2::new(0.0, 34.0))
                .on_hover_text("Замер скорости и задержки под нагрузкой (около 10–15 секунд)")
                .clicked()
            {
                actions.push(UiAction::OptimizeSpeedConfirm(true));
            }
            if busy {
                ui.spinner();
            }
            ui.add_space(6.0);
            theme::caption(ui, view_model::OPTIMIZE_SPEED_FOOTNOTE);
        });
    });
}

fn dns_block(ui: &mut Ui, opt: &OptimizeUi, can_run: bool, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let entries: &[DnsBenchEntry] = opt
        .latest
        .as_ref()
        .map(|run| run.dns.as_slice())
        .unwrap_or(&[]);
    let status = opt.dns_status.as_ref();
    let shield_enabled = status.is_some_and(|status| status.enabled);
    let dns_pending = opt.dns_pending || opt.dns_loading;
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "DNS");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (pill, color) = view_model::dns_shield_pill(status);
                theme::status_pill(ui, &pill, color);
            });
        });
        let state_color = status
            .map(|status| view_model::dns_state_color(status.state))
            .unwrap_or(StatusColor::Gray);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, state_color, 8.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::dns_shield_status_line(status))
                        .size(12.5)
                        .color(p.text_soft),
                )
                .wrap(),
            );
        });
        if let Some(status) = status {
            theme::caption(ui, &view_model::dns_cache_line(status));
        }
        if let Some(poison) = status.and_then(|status| status.poison.as_ref()) {
            let (text, color) = view_model::dns_poison_line(poison);
            ui.horizontal(|ui| {
                theme::status_dot(ui, color, 8.0);
                ui.add(
                    egui::Label::new(RichText::new(text).size(12.5).color(p.status_color(color)))
                        .wrap(),
                );
            });
        }
        if let Some(error) = opt
            .dns_error
            .as_deref()
            .map(str::trim)
            .filter(|error| !error.is_empty())
        {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Ошибка DNS-щита: {error}"))
                        .size(12.5)
                        .color(p.red_soft),
                )
                .wrap(),
            );
        }
        ui.add_space(4.0);
        theme::caption(ui, view_model::OPTIMIZE_DNS_SHIELD_WARNING);
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if shield_enabled {
                if theme::secondary_button(ui, "Выключить", !dns_pending, Vec2::new(0.0, 34.0))
                    .on_hover_text("Остановить DNS-щит и вернуть прежние DNS")
                    .clicked()
                {
                    actions.push(UiAction::DnsDisable);
                }
            } else if theme::primary_button(
                ui,
                "Включить DNS-щит с лучшим сервером",
                !dns_pending,
                Vec2::new(0.0, 34.0),
            )
            .on_hover_text(
                "Локальный DoH-резолвер 127.0.0.1: сменит системный DNS с авто-возвратом при выключении или сбое",
            )
            .clicked()
            {
                actions.push(UiAction::DnsOpenEnableConfirm);
            }
            if theme::secondary_button(ui, "Проверить подмену", !dns_pending, Vec2::new(0.0, 34.0))
                .on_hover_text("Сравнить ответы системного DNS и DoH по контрольным доменам")
                .clicked()
            {
                actions.push(UiAction::DnsPoisonCheck);
            }
            if theme::secondary_button(
                ui,
                "Очистить кэш",
                !dns_pending && shield_enabled,
                Vec2::new(0.0, 34.0),
            )
            .on_hover_text("Очистить кэш ответов DNS-щита")
            .clicked()
            {
                actions.push(UiAction::DnsFlushCache);
            }
            if dns_pending {
                ui.spinner();
            }
        });
        ui.add_space(10.0);
        if entries.is_empty() {
            theme::caption(ui, "DNS ещё не проверялся — нажмите «Проверить DNS».");
        } else {
            Grid::new("optimize_dns_grid")
                .striped(true)
                .num_columns(6)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    for header in ["Провайдер", "Тип", "p50", "Успех", "Ответы", "Вердикт"]
                    {
                        ui.label(RichText::new(header).size(11.5).color(p.text_muted));
                    }
                    ui.end_row();
                    for entry in entries {
                        ui.label(
                            RichText::new(view_model::dns_resolver_name(&entry.resolver))
                                .size(13.0)
                                .color(p.text),
                        );
                        ui.label(
                            RichText::new(view_model::dns_kind_label(entry.kind))
                                .size(12.5)
                                .color(p.text_soft),
                        );
                        ui.label(
                            RichText::new(view_model::dns_p50_label(entry))
                                .size(12.5)
                                .color(p.text_soft),
                        );
                        let success_color = if entry.ok { p.green } else { p.red };
                        ui.label(
                            RichText::new(view_model::dns_success_label(entry))
                                .size(12.5)
                                .color(success_color),
                        );
                        ui.label(
                            RichText::new(view_model::dns_match_label(entry))
                                .size(12.5)
                                .color(p.status_color(view_model::dns_match_color(entry))),
                        );
                        ui.label(
                            RichText::new(view_model::dns_verdict_text(entry))
                                .size(12.5)
                                .color(p.status_color(view_model::dns_verdict_color(entry))),
                        );
                        ui.end_row();
                    }
                });
            ui.add_space(8.0);
            if let Some((text, color)) = view_model::dns_spoof_verdict(entries) {
                ui.horizontal(|ui| {
                    theme::status_dot(ui, color, 9.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(text).size(13.0).color(p.status_color(color)),
                        )
                        .wrap(),
                    );
                });
            } else {
                theme::caption(
                    ui,
                    "Проверка подмены DNS: нужны ответы системного DNS и хотя бы одного DoH-резолвера.",
                );
            }
            if let Some(hint) = view_model::best_dns_hint(entries) {
                ui.add_space(4.0);
                theme::caption(ui, &hint);
            }
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let busy = opt.run_active() && opt.run_suite == Some(MetricsSuite::Dns);
            let label = if busy {
                "Проверяем DNS…"
            } else {
                "Проверить DNS"
            };
            if theme::secondary_button(ui, label, can_run, Vec2::new(0.0, 34.0))
                .on_hover_text("Системный DNS и DoH-резолверы: задержка, успех и проверка подмены")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Dns,
                    targets: None,
                    samples: None,
                }));
            }
            if busy {
                ui.spinner();
            }
            ui.add_space(6.0);
            theme::caption(
                ui,
                "Проверка DoH идёт через текущий маршрут; системный DNS проверяется напрямую.",
            );
        });
    });
}

fn strategy_block(
    ui: &mut Ui,
    opt: &OptimizeUi,
    snapshot: &GetStateResult,
    model: &UiModel,
    can_apply_base: bool,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let summary = view_model::strategy_summary(Some(snapshot));
    let pick_running = model.pick_is_running();
    let strategy_proposal = opt.proposals.iter().any(|proposal| {
        proposal.kind == perehod_common::OptimizeProposalKind::Strategy
            && !opt.dismissed.contains(&proposal.id)
    });
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Стратегия обхода");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if pick_running {
                    theme::status_pill(ui, "Идёт подбор", StatusColor::Yellow);
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Активная стратегия:")
                    .size(13.0)
                    .color(p.text_muted),
            );
            let strategy_text = summary
                .strategy
                .as_deref()
                .unwrap_or("не активна (обход выключен или идёт напрямую)");
            ui.label(RichText::new(strategy_text).size(14.0).color(p.text));
        });
        ui.label(
            RichText::new(format!(
                "Пройдено сервисов: {} из {}",
                summary.dpi_services, summary.enabled_services
            ))
            .size(13.0)
            .color(p.text_soft),
        );
        theme::caption(
            ui,
            "Столько включённых сервисов сейчас идут через DPI-обход.",
        );
        if let Some(composition) = snapshot.strategy_composition.as_ref() {
            if !composition.fragments.is_empty() || composition.recipe_id.is_some() {
                ui.add_space(6.0);
                if let Some(strategy_id) = composition.strategy_id.as_deref() {
                    ui.label(
                        RichText::new(format!("Состав стратегии {strategy_id}:"))
                            .size(13.0)
                            .color(p.text_soft),
                    );
                }
                let lines =
                    view_model::composition_fragment_lines(composition, &opt.strategy_fragments);
                if lines.is_empty() {
                    theme::caption(ui, "Фрагменты не указаны.");
                } else {
                    for line in &lines {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("• {line}")).size(12.5).color(p.text),
                            )
                            .wrap(),
                        );
                    }
                }
                if let Some(recipe_id) = composition.recipe_id.as_deref() {
                    theme::caption(ui, &format!("Рецепт: {recipe_id}"));
                }
                for warning in &composition.warnings {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Предупреждение: {warning}"))
                                .size(12.0)
                                .color(p.yellow),
                        )
                        .wrap(),
                    );
                }
            }
        }
        ui.add_space(6.0);
        match summary.score_v2 {
            Some(score) => {
                ui.label(
                    RichText::new(format!("score_v2: {score:.2}"))
                        .size(13.5)
                        .color(p.text_soft),
                );
                theme::caption(ui, "Оценка качества стратегии (0–1) из последнего подбора.");
            }
            None => {
                theme::caption(ui, view_model::OPTIMIZE_NO_SCORE_V2);
            }
        }
        match (summary.pick_running, &summary.pick_duration) {
            (true, _) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    theme::caption(
                        ui,
                        "Подбор стратегии идёт — прогресс виден на экране «Статус».",
                    );
                });
                if let Some(pick) = model.pick.as_ref() {
                    ui.label(
                        RichText::new(view_model::pick_progress_line(pick))
                            .size(12.5)
                            .color(p.text_soft),
                    );
                    let fraction = view_model::pick_progress_fraction(pick);
                    let bar_width = (ui.available_width() - 8.0).max(80.0);
                    ui.add(
                        egui::ProgressBar::new(fraction)
                            .desired_width(bar_width)
                            .desired_height(10.0)
                            .fill(p.accent)
                            .corner_radius(CornerRadius::same(5)),
                    );
                }
            }
            (false, Some(duration)) => {
                ui.label(
                    RichText::new(format!("Время последнего подбора: {duration}"))
                        .size(12.5)
                        .color(p.text_soft),
                );
            }
            (false, None) => {
                theme::caption(ui, "Время подбора появится после завершения подбора.");
            }
        }
        ui.add_space(6.0);
        match &summary.candidates_line {
            Some(line) => {
                ui.label(RichText::new(line).size(12.5).color(p.text_soft));
                ui.add_space(4.0);
                if theme::secondary_button(ui, "Сравнить кандидатов", true, Vec2::new(0.0, 30.0))
                    .on_hover_text("Показать измеренные оценки кандидатов последнего подбора")
                    .clicked()
                {
                    actions.push(UiAction::OptimizeOpenCandidates);
                }
            }
            None => {
                theme::caption(ui, view_model::OPTIMIZE_NO_CANDIDATES);
            }
        }
        if strategy_proposal {
            ui.add_space(4.0);
            theme::caption(
                ui,
                "Для стратегии есть предложение — смотрите блок «Рекомендации».",
            );
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let enabled = !pick_running && can_apply_base;
            let label = if pick_running {
                "Идёт подбор…"
            } else {
                "Улучшить стратегию"
            };
            if theme::secondary_button(ui, label, enabled, Vec2::new(0.0, 34.0))
                .on_hover_text("Запустить подбор стратегии (как на экране «Статус»)")
                .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::PickStrategy { services: None }));
            }
            if theme::secondary_button(ui, "Собрать стратегию", !pick_running, Vec2::new(0.0, 34.0))
                .on_hover_text(
                    "Конструктор: выбрать сервисы и фрагменты, предпросмотр и пересборка",
                )
                .clicked()
            {
                actions.push(UiAction::StrategyOpenBuilder);
            }
            if theme::secondary_button(
                ui,
                "Пересобрать из фрагментов",
                enabled,
                Vec2::new(0.0, 34.0),
            )
            .on_hover_text("Пересобрать стратегию из библиотеки фрагментов для текущих целей")
            .clicked()
            {
                actions.push(UiAction::Send(IpcCommand::StrategyRecompose {
                    targets: None,
                }));
            }
            if pick_running {
                ui.spinner();
            }
        });
        if let Some(error) = opt.strategy_fragments_error.as_deref() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Фрагменты стратегий не загружены: {error}"))
                    .size(12.0)
                    .color(p.yellow),
            );
        }
    });
}

fn strategy_builder_modal(
    ui: &mut Ui,
    opt: &OptimizeUi,
    snapshot: &GetStateResult,
    model: &UiModel,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let builder = &opt.strategy_builder;
    let pick_running = model.pick_is_running();
    egui::Window::new("Конструктор стратегии")
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(600.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Выберите целевые сервисы и фрагменты правил. Предпросмотр соберёт и проверит профиль без применения.",
                    )
                    .size(12.5)
                    .color(p.text_muted),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ScrollArea::vertical()
                .id_salt("strategy_builder_scroll")
                .max_height(380.0)
                .show(ui, |ui| {
                    if opt.strategy_fragments_loading && opt.strategy_fragments.is_empty() {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Загружаем фрагменты…")
                                    .size(13.0)
                                    .color(p.text_soft),
                            );
                        });
                    } else if let Some(error) = opt.strategy_fragments_error.as_deref() {
                        error_panel(ui, "Не удалось загрузить фрагменты", error);
                        ui.add_space(4.0);
                        if theme::secondary_button(ui, "Повторить", true, Vec2::new(0.0, 30.0))
                            .clicked()
                        {
                            actions.push(UiAction::StrategyFragmentsRetry);
                        }
                    } else {
                        ui.label(
                            RichText::new("Целевые сервисы:")
                                .size(13.0)
                                .color(p.text_soft),
                        );
                        let service_ids = view_model::builder_service_ids(snapshot);
                        if service_ids.is_empty() {
                            theme::caption(ui, "В снимке состояния нет доступных сервисов.");
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                for service in &service_ids {
                                    let mut checked =
                                        builder.services.iter().any(|item| item == service);
                                    if ui
                                        .checkbox(
                                            &mut checked,
                                            RichText::new(view_model::service_title(service))
                                                .size(12.5)
                                                .color(p.text),
                                        )
                                        .changed()
                                    {
                                        actions.push(UiAction::StrategyToggleService(
                                            service.clone(),
                                        ));
                                    }
                                }
                            });
                        }
                        if builder.services.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Выберите хотя бы один сервис.")
                                    .size(12.5)
                                    .color(p.yellow),
                            );
                        }
                        for service in &builder.services {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!(
                                    "Фрагменты для «{}»:",
                                    view_model::service_title(service)
                                ))
                                .size(13.0)
                                .color(p.text_soft),
                            );
                            let fragments =
                                view_model::fragments_for_service(&opt.strategy_fragments, service);
                            if fragments.is_empty() {
                                theme::caption(ui, "Подходящих фрагментов нет.");
                            }
                            let selected = opt.builder_selected_for(service);
                            for fragment in fragments {
                                let mut checked =
                                    selected.iter().any(|id| id == &fragment.id);
                                let label = format!(
                                    "[{}] {} — {}",
                                    view_model::fragment_priority_label(fragment.priority),
                                    fragment.title,
                                    fragment.id
                                );
                                let response = ui
                                    .checkbox(
                                        &mut checked,
                                        RichText::new(label).size(12.5).color(p.text),
                                    )
                                    .on_hover_text(format!(
                                        "{}\nТеги: {}\nСервисы: {}\nИсточник: {}",
                                        fragment.description,
                                        fragment.tags.join(", "),
                                        fragment.for_services.join(", "),
                                        fragment.provenance
                                    ));
                                if response.changed() {
                                    actions.push(UiAction::StrategyToggleFragment {
                                        service: service.clone(),
                                        fragment_id: fragment.id.clone(),
                                    });
                                }
                            }
                        }
                    }
                });
            ui.add_space(6.0);
            if builder.preview_loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Собираем предпросмотр…")
                            .size(12.5)
                            .color(p.text_soft),
                    );
                });
            }
            if let Some(error) = builder.preview_error.as_deref() {
                ui.add_space(4.0);
                error_panel(ui, "Предпросмотр не удался", error);
            }
            if let Some(preview) = builder.preview.as_ref() {
                ui.add_space(6.0);
                Frame::new()
                    .fill(theme::tint(p.accent, 0.06))
                    .stroke(Stroke::new(1.0, theme::tint(p.accent, 0.35)))
                    .corner_radius(8)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(view_model::strategy_preview_summary(preview))
                                .size(12.5)
                                .color(p.text),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} · фильтров: {}",
                                preview.profile.title,
                                preview.profile.filters.len()
                            ))
                            .size(12.5)
                            .color(p.text_soft),
                        );
                        if !preview.fragment_ids.is_empty() {
                            let names: Vec<String> = preview
                                .fragment_ids
                                .iter()
                                .map(|id| model.optimize.strategy_fragment_title(id))
                                .collect();
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("Фрагменты: {}", names.join("; ")))
                                        .size(12.0)
                                        .color(p.text_soft),
                                )
                                .wrap(),
                            );
                        }
                        for warning in &preview.warnings {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("Предупреждение: {warning}"))
                                        .size(12.0)
                                        .color(p.yellow),
                                )
                                .wrap(),
                            );
                        }
                        let lines = view_model::preview_argv_preview(&preview.argv, 8);
                        if !lines.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Аргументы winws2 (показаны {} из {}):",
                                    lines.len(),
                                    preview.argv.len()
                                ))
                                .size(12.0)
                                .color(p.text_muted),
                            );
                            for line in lines {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(line)
                                            .monospace()
                                            .size(11.0)
                                            .color(p.text_soft),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                    });
            }
            if let Some(error) = builder.apply_error.as_deref() {
                ui.add_space(4.0);
                error_panel(ui, "Пересборка не запущена", error);
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if theme::secondary_button(
                    ui,
                    if builder.preview_loading {
                        "Предпросмотр…"
                    } else {
                        "Предпросмотр"
                    },
                    !builder.preview_loading && !builder.apply_pending,
                    Vec2::new(0.0, 34.0),
                )
                .clicked()
                {
                    actions.push(UiAction::StrategyPreviewRequest);
                }
                if theme::primary_button(
                    ui,
                    if builder.apply_pending {
                        "Запускаем…"
                    } else {
                        "Пересобрать"
                    },
                    !builder.apply_pending && !pick_running,
                    Vec2::new(0.0, 34.0),
                )
                .on_hover_text("Запустить пересборку стратегии для выбранных сервисов")
                .clicked()
                {
                    actions.push(UiAction::StrategyRecomposeRequest);
                }
                if theme::button(
                    ui,
                    "Закрыть",
                    ButtonStyle::Secondary,
                    !builder.apply_pending,
                    Vec2::new(0.0, 34.0),
                )
                .clicked()
                {
                    actions.push(UiAction::StrategyCloseBuilder);
                }
                if builder.apply_pending || pick_running {
                    ui.spinner();
                }
            });
            theme::caption(
                ui,
                "Пересборка подберёт и проверит лучшие фрагменты для выбранных сервисов; предпросмотр показывает выбранный вами состав.",
            );
        });
}

fn reserve_block(ui: &mut Ui, snapshot: &GetStateResult, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    theme::card(ui, |ui| {
        theme::section_title(ui, "Резервный туннель и серверы");
        ui.add_space(8.0);
        let configured = snapshot.subscription.configured;
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(
                ui,
                if configured {
                    StatusColor::Green
                } else {
                    StatusColor::Gray
                },
                9.0,
            );
            ui.label(
                RichText::new(view_model::subscription_status_line(&snapshot.subscription))
                    .size(13.5)
                    .color(p.text_soft),
            );
            ui.add_space(4.0);
            if theme::secondary_button(ui, "Настроить подписку", true, Vec2::new(0.0, 30.0))
                .on_hover_text("Открыть настройки подписки (VPN-фолбэк)")
                .clicked()
            {
                actions.push(UiAction::SelectTab(Tab::Settings));
            }
        });
        theme::caption(
            ui,
            "Подписка INCY даёт VPN-фолбэк для сервисов, которые не обходятся DPI; настраивается в «Настройках».",
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, StatusColor::Gray, 9.0);
            ui.label(
                RichText::new(view_model::OPTIMIZE_WARP_NOTE)
                    .size(13.0)
                    .color(p.text_muted),
            );
        });
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::OPTIMIZE_IP_BLOCK_NOTE)
                    .size(12.5)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });
}

fn game_block(
    ui: &mut Ui,
    opt: &OptimizeUi,
    model: &UiModel,
    custom_input: &mut String,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    let current_scenario = model
        .snapshot
        .as_ref()
        .map(|snapshot| snapshot.scenario.as_str())
        .unwrap_or("");
    theme::card(ui, |ui| {
        theme::section_title(ui, view_model::GAME_BLOCK_TITLE);
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::GAME_SCENARIO_HINT)
                    .size(12.5)
                    .color(p.text_muted),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if current_scenario == "games" {
                theme::status_dot(ui, StatusColor::Green, 9.0);
                ui.label(
                    RichText::new("Сценарий «Игры» активен")
                        .size(13.0)
                        .color(p.green),
                );
            } else if theme::secondary_button(
                ui,
                view_model::GAME_SCENARIO_BUTTON,
                connected && !opt.app_filter_pending,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::ScenarioPreview("games".to_owned()));
            }
        });
        ui.add_space(6.0);

        let pending = opt.app_filter_pending;
        match &opt.app_filter {
            None => {
                if opt.app_filter_loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Загрузка статуса фильтра приложений…")
                                .size(12.5)
                                .color(p.text_muted),
                        );
                    });
                } else {
                    theme::caption(ui, &view_model::app_filter_status_line(None));
                }
                if let Some(error) = &opt.app_filter_error {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Ошибка фильтра приложений: {error}"))
                                .size(12.5)
                                .color(p.yellow),
                        )
                        .wrap(),
                    );
                }
            }
            Some(status) if !status.supported => {
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(ui, StatusColor::Gray, 9.0);
                    ui.label(
                        RichText::new(view_model::app_filter_status_line(Some(status)))
                            .size(13.0)
                            .color(p.text_soft),
                    );
                });
                ui.add(
                    egui::Label::new(
                        RichText::new(view_model::APP_FILTER_UNSUPPORTED_NOTE)
                            .size(12.5)
                            .color(p.yellow),
                    )
                    .wrap(),
                );
                // Честные неактивные контролы: фича не применяется на старом движке.
                let mut disabled_enabled = status.enabled;
                ui.add_enabled(
                    false,
                    egui::Checkbox::new(
                        &mut disabled_enabled,
                        RichText::new(view_model::APP_FILTER_GAMES_TOGGLE).size(13.0),
                    ),
                );
                let labels: Vec<&str> = status.presets.iter().map(|p| p.name.as_str()).collect();
                if !labels.is_empty() {
                    let _ = theme::segmented(ui, &labels, usize::MAX, false);
                }
            }
            Some(status) => {
                ui.horizontal_wrapped(|ui| {
                    theme::status_dot(
                        ui,
                        if status.enabled {
                            StatusColor::Green
                        } else {
                            StatusColor::Gray
                        },
                        9.0,
                    );
                    ui.label(
                        RichText::new(view_model::app_filter_status_line(Some(status)))
                            .size(13.0)
                            .color(p.text_soft),
                    );
                });
                if let Some(error) = &opt.app_filter_error {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Ошибка фильтра приложений: {error}"))
                                .size(12.5)
                                .color(p.yellow),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(4.0);
                let mut enabled = status.enabled;
                let toggle = ui.add_enabled(
                    !pending,
                    egui::Checkbox::new(
                        &mut enabled,
                        RichText::new(view_model::APP_FILTER_GAMES_TOGGLE).size(13.0),
                    ),
                );
                if toggle.changed() {
                    if enabled && status.processes.is_empty() {
                        actions.push(UiAction::AppFilterSet(AppFilterSetParams {
                            enabled: Some(true),
                            mode: Some(AppFilterMode::Exclude),
                            processes: None,
                            preset_id: Some("games".to_owned()),
                        }));
                    } else {
                        actions.push(UiAction::AppFilterSet(AppFilterSetParams {
                            enabled: Some(enabled),
                            mode: None,
                            processes: None,
                            preset_id: None,
                        }));
                    }
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Режим:").size(12.5).color(p.text_muted));
                    let labels = ["Исключить выбранные из DPI", "Только выбранные приложения"];
                    let selected = match status.mode {
                        AppFilterMode::Exclude => 0,
                        AppFilterMode::Only => 1,
                    };
                    if let Some(index) = theme::segmented(ui, &labels, selected, !pending) {
                        let new_mode = if index == 0 {
                            AppFilterMode::Exclude
                        } else {
                            AppFilterMode::Only
                        };
                        if new_mode != status.mode {
                            actions.push(UiAction::AppFilterSet(AppFilterSetParams {
                                enabled: Some(status.enabled),
                                mode: Some(new_mode),
                                processes: None,
                                preset_id: None,
                            }));
                        }
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Пресеты:").size(12.5).color(p.text_muted));
                    let labels: Vec<&str> =
                        status.presets.iter().map(|p| p.name.as_str()).collect();
                    let selected = status
                        .presets
                        .iter()
                        .position(|p| !p.processes.is_empty() && p.processes == status.processes)
                        .unwrap_or(usize::MAX);
                    if !labels.is_empty() {
                        if let Some(index) = theme::segmented(ui, &labels, selected, !pending) {
                            if let Some(preset) = status.presets.get(index) {
                                actions.push(UiAction::AppFilterSet(AppFilterSetParams {
                                    enabled: Some(true),
                                    mode: None,
                                    processes: None,
                                    preset_id: Some(preset.id.clone()),
                                }));
                            }
                        }
                    }
                });
                if !status.processes.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Процессы: {}",
                                view_model::app_filter_processes_text(status)
                            ))
                            .size(12.0)
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(4.0);
                theme::caption(ui, view_model::APP_FILTER_CUSTOM_LABEL);
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled(
                        !pending,
                        egui::TextEdit::singleline(custom_input)
                            .desired_width(300.0)
                            .hint_text("cs2.exe, dota2.exe"),
                    );
                    if ui
                        .add_enabled(
                            !pending,
                            egui::Button::new(view_model::APP_FILTER_APPLY_CUSTOM),
                        )
                        .clicked()
                    {
                        let processes: Vec<String> = custom_input
                            .split(',')
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(str::to_owned)
                            .collect();
                        if processes.is_empty() {
                            actions.push(UiAction::Notice(
                                view_model::APP_FILTER_EMPTY_CUSTOM.to_owned(),
                            ));
                        } else {
                            actions.push(UiAction::AppFilterSet(AppFilterSetParams {
                                enabled: Some(true),
                                mode: Some(status.mode),
                                processes: Some(processes),
                                preset_id: None,
                            }));
                            custom_input.clear();
                        }
                    }
                    if pending {
                        ui.spinner();
                    }
                });
            }
        }

        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::GAME_ANTICHEAT_NOTE)
                    .size(12.5)
                    .color(p.text_soft),
            )
            .wrap(),
        );
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            theme::status_dot(ui, StatusColor::Gray, 8.0);
            ui.label(
                RichText::new(view_model::GAME_QOS_NOTE)
                    .size(12.5)
                    .color(p.text_muted),
            );
        });
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::GAME_PING_HINT)
                    .size(12.5)
                    .color(p.text_muted),
            )
            .wrap(),
        );
    });
}

fn recommendations_block(
    ui: &mut Ui,
    opt: &OptimizeUi,
    model: &UiModel,
    can_run: bool,
    now_secs: i64,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let visible: Vec<&OptimizeProposal> = opt.visible_proposals();
    let connected = model.connection.is_connected();
    let pick_running = model.pick_is_running();
    let can_apply = can_run && !pick_running && !opt.plan_loading;
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "Рекомендации");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let refresh = theme::button(
                    ui,
                    if opt.plan_loading {
                        "Обновляем…"
                    } else {
                        "Проверить заново"
                    },
                    ButtonStyle::Ghost,
                    connected && !opt.plan_loading && can_run,
                    Vec2::new(0.0, 26.0),
                );
                if refresh
                    .on_hover_text("Пересчитать рекомендации по последнему замеру")
                    .clicked()
                {
                    let run_id = opt
                        .latest
                        .as_ref()
                        .map(|run| run.id.clone())
                        .filter(|id| !id.is_empty());
                    actions.push(UiAction::Send(IpcCommand::OptimizePlan { run_id }));
                }
                if !visible.is_empty() {
                    theme::pill(ui, format!("{}", visible.len()), p.accent);
                }
            });
        });
        ui.add_space(8.0);

        if let Some(record) = opt.display_record() {
            record_card(ui, opt, record, now_secs, actions);
            ui.add_space(8.0);
        }
        if let Some(error) = &opt.optimize_error {
            error_panel(ui, "Не удалось выполнить действие оптимизации", error);
            ui.add_space(6.0);
            if theme::button(ui, "Скрыть", ButtonStyle::Ghost, true, Vec2::new(0.0, 26.0)).clicked()
            {
                actions.push(UiAction::OptimizeDismissRecord);
            }
            ui.add_space(8.0);
        }
        if opt.plan_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Подбираем рекомендации по последнему замеру…")
                        .size(13.0)
                        .color(p.text_soft),
                );
            });
            ui.add_space(6.0);
        }
        if let Some(error) = &opt.plan_error {
            error_panel(ui, "Не удалось подобрать рекомендации", error);
            ui.add_space(6.0);
            if theme::secondary_button(
                ui,
                "Повторить",
                connected && !opt.plan_loading && !pick_running,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::OptimizeRetryPlan);
            }
            ui.add_space(8.0);
        }
        if let Some(note) = &opt.auto_note {
            good_panel(ui, &format!("✓ {note}"));
            ui.add_space(8.0);
        }
        if !visible.is_empty() {
            for (index, proposal) in visible.iter().enumerate() {
                proposal_card(ui, proposal, opt, can_apply, actions);
                if index + 1 < visible.len() {
                    ui.add_space(8.0);
                }
            }
        } else if opt.plan_loaded
            && !opt.plan_loading
            && opt.plan_error.is_none()
            && opt.auto_note.is_none()
        {
            good_panel(ui, view_model::OPTIMIZE_ALL_GOOD);
        } else if !opt.plan_loaded
            && !opt.plan_loading
            && opt.plan_error.is_none()
            && opt.auto_note.is_none()
        {
            theme::caption(
                ui,
                "Рекомендации появятся после первого замера — нажмите «Измерить всё» или «Быстрая проверка».",
            );
        }
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(view_model::OPTIMIZE_AUTO_NOTE)
                    .size(11.5)
                    .color(p.text_dim),
            )
            .wrap(),
        );
    });
}

fn record_card(
    ui: &mut Ui,
    opt: &OptimizeUi,
    record: &OptimizeRecord,
    now_secs: i64,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let view = view_model::optimize_record_view(record, now_secs);
    let accent = p.status_color(view.tone);
    Frame::new()
        .fill(theme::blend(p.card_alt, accent, 0.06))
        .stroke(Stroke::new(1.0, theme::tint(accent, 0.5)))
        .corner_radius(10)
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if view.spinner {
                    ui.spinner();
                } else {
                    theme::status_dot(ui, view.tone, 9.0);
                }
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(&record.proposal.title)
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.label(RichText::new(&view.title).size(15.0).color(accent));
                });
                if !record.state.is_pending() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::button(
                            ui,
                            "Скрыть",
                            ButtonStyle::Ghost,
                            true,
                            Vec2::new(0.0, 24.0),
                        )
                        .clicked()
                        {
                            actions.push(UiAction::OptimizeDismissRecord);
                        }
                    });
                }
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(RichText::new(&view.detail).size(13.0).color(p.text_soft)).wrap(),
            );
            if record.state == perehod_common::OptimizeState::RollbackFailed {
                if let Some(error) = record.error.as_deref() {
                    ui.add_space(4.0);
                    theme::caption(ui, &format!("Причина: {error}"));
                }
            }
            if view.show_actions {
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let busy = opt.keep_pending || opt.rollback_pending;
                    let keep_label = if opt.keep_pending {
                        "Оставляем…"
                    } else {
                        "Оставить"
                    };
                    let keep = theme::primary_button(
                        ui,
                        keep_label,
                        !busy && !view.rollback_expired,
                        Vec2::new(0.0, 36.0),
                    );
                    if keep.clicked() {
                        actions.push(UiAction::Send(IpcCommand::OptimizeKeep {
                            record_id: record.id.clone(),
                        }));
                    }
                    if let Some(label) = &view.rollback_label {
                        let rollback_label = if opt.rollback_pending {
                            "Возвращаем…"
                        } else {
                            label.as_str()
                        };
                        if theme::danger_button(ui, rollback_label, !busy, Vec2::new(0.0, 36.0))
                            .clicked()
                        {
                            actions.push(UiAction::Send(IpcCommand::OptimizeRollback {
                                record_id: record.id.clone(),
                            }));
                        }
                    }
                    if busy {
                        ui.spinner();
                    }
                });
                if view.rollback_expired {
                    theme::caption(
                        ui,
                        "Время на «Оставить» истекло — изменение скоро откатится автоматически.",
                    );
                }
            }
        });
}

fn proposal_card(
    ui: &mut Ui,
    proposal: &OptimizeProposal,
    opt: &OptimizeUi,
    can_apply_base: bool,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let risk_color = p.status_color(view_model::proposal_risk_color(proposal.risk));
    let supported = view_model::proposal_supported(proposal);
    let applying = opt.apply_pending.as_deref() == Some(proposal.id.as_str());
    let busy_pending = opt.pending.is_some() || opt.apply_pending.is_some();
    let can_apply =
        can_apply_base && supported && !busy_pending && !opt.keep_pending && !opt.rollback_pending;
    Frame::new()
        .fill(p.bg_deep)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(9)
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&proposal.title).size(14.5).color(p.text));
                theme::pill(ui, view_model::proposal_kind_label(proposal.kind), p.accent);
                theme::pill(
                    ui,
                    view_model::proposal_risk_label(proposal.risk),
                    risk_color,
                );
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&proposal.reason)
                        .size(13.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Ожидаемый эффект: {}", proposal.expected_effect))
                        .size(12.5)
                        .color(p.text_muted),
                )
                .wrap(),
            );
            ui.label(
                RichText::new(format!(
                    "Обратимость: {}",
                    view_model::proposal_reversible_label(proposal.reversible)
                ))
                .size(11.5)
                .color(p.text_dim),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let label = if applying { "Применяем…" } else { "Применить" };
                let apply = theme::primary_button(ui, label, can_apply, Vec2::new(0.0, 34.0));
                let apply = if !supported {
                    apply.on_hover_text("Это действие пока недоступно в этой версии")
                } else if busy_pending {
                    apply.on_hover_text(
                        "Сначала завершите текущую оптимизацию: оставьте изменение или верните как было",
                    )
                } else {
                    apply
                };
                if apply.clicked() {
                    if view_model::proposal_needs_modal(proposal) {
                        actions.push(UiAction::OptimizeOpenRiskConfirm(proposal.id.clone()));
                    } else {
                        actions.push(UiAction::Send(IpcCommand::OptimizeApply {
                            proposal_id: proposal.id.clone(),
                            confirm: true,
                        }));
                    }
                }
                if applying {
                    ui.spinner();
                }
                if theme::button(
                    ui,
                    "Отклонить",
                    ButtonStyle::Ghost,
                    !applying,
                    Vec2::new(0.0, 34.0),
                )
                .on_hover_text("Скрыть рекомендацию до следующего замера")
                .clicked()
                {
                    actions.push(UiAction::OptimizeDismissProposal(proposal.id.clone()));
                }
            });
            if !supported {
                theme::caption(
                    ui,
                    "Действие пока недоступно в этой версии — применить его нельзя.",
                );
            }
        });
}

fn history_block(ui: &mut Ui, opt: &OptimizeUi, model: &UiModel, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    let connected = model.connection.is_connected();
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            theme::section_title(ui, "История");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let report_label = if model.report_loading {
                    "Собираем отчёт…"
                } else {
                    "Отчёт"
                };
                if theme::secondary_button(
                    ui,
                    report_label,
                    connected && !model.report_loading,
                    Vec2::new(0.0, 30.0),
                )
                .on_hover_text("Собрать zip-отчёт: замеры и история оптимизации, без секретов")
                .clicked()
                {
                    actions.push(UiAction::Send(IpcCommand::ExportReport));
                }
                if model.report_loading {
                    ui.spinner();
                }
                ui.add_space(6.0);
                let can_compare = opt.compare_a.is_some()
                    && opt.compare_b.is_some()
                    && opt.compare_a != opt.compare_b
                    && !opt.compare_loading;
                let compare_label = if opt.compare_loading {
                    "Сравниваем…"
                } else {
                    "Сравнить"
                };
                if theme::secondary_button(ui, compare_label, can_compare, Vec2::new(0.0, 30.0))
                    .on_hover_text("Сравнить выбранные замеры A и B")
                    .clicked()
                {
                    if let (Some(a), Some(b)) = (opt.compare_a.clone(), opt.compare_b.clone()) {
                        actions.push(UiAction::Send(IpcCommand::MetricsCompare { a, b }));
                    }
                }
                if opt.compare_loading {
                    ui.spinner();
                }
            });
        });
        if opt.compare_open
            || opt.compare_a.is_some()
            || opt.compare_b.is_some()
            || opt.compare.is_some()
        {
            ui.add_space(4.0);
            theme::caption(
                ui,
                &compare_selection_hint(opt.compare_a.as_deref(), opt.compare_b.as_deref()),
            );
            theme::caption(
                ui,
                "Отметьте «A» (до) и «B» (после) в списке ниже и нажмите «Сравнить».",
            );
        }
        ui.add_space(8.0);

        if let Some(error) = &opt.history_error {
            error_panel(ui, "Не удалось загрузить историю замеров", error);
            ui.add_space(6.0);
            if theme::secondary_button(
                ui,
                "Повторить",
                connected && !opt.history_loading,
                Vec2::new(0.0, 32.0),
            )
            .clicked()
            {
                actions.push(UiAction::OptimizeRetryHistory);
            }
        } else if opt.history_loading && opt.history.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Загружаем историю замеров…")
                        .size(13.0)
                        .color(p.text_soft),
                );
            });
        } else if opt.history.is_empty() {
            theme::caption(ui, "Замеров пока нет — нажмите «Измерить всё».");
        } else {
            ScrollArea::vertical()
                .id_salt("optimize_history_scroll")
                .max_height(320.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for run in &opt.history {
                        let a_selected = opt.compare_a.as_deref() == Some(run.id.as_str());
                        let b_selected = opt.compare_b.as_deref() == Some(run.id.as_str());
                        Frame::new()
                            .fill(p.bg_deep)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(8)
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let a_style = if a_selected {
                                        ButtonStyle::Primary
                                    } else {
                                        ButtonStyle::Ghost
                                    };
                                    if theme::button(ui, "A", a_style, true, Vec2::new(24.0, 24.0))
                                        .on_hover_text("Выбрать этот замер как A (до)")
                                        .clicked()
                                    {
                                        actions.push(UiAction::OptimizeSelectCompare(
                                            CompareSlot::A,
                                            run.id.clone(),
                                        ));
                                    }
                                    let b_style = if b_selected {
                                        ButtonStyle::Primary
                                    } else {
                                        ButtonStyle::Ghost
                                    };
                                    if theme::button(ui, "B", b_style, true, Vec2::new(24.0, 24.0))
                                        .on_hover_text("Выбрать этот замер как B (после)")
                                        .clicked()
                                    {
                                        actions.push(UiAction::OptimizeSelectCompare(
                                            CompareSlot::B,
                                            run.id.clone(),
                                        ));
                                    }
                                    ui.label(
                                        RichText::new(view_model::format_rfc3339_datetime(&run.at))
                                            .size(12.5)
                                            .color(p.text_soft),
                                    );
                                    theme::pill(
                                        ui,
                                        view_model::history_kind_label(run.kind),
                                        p.text_muted,
                                    );
                                    theme::pill(
                                        ui,
                                        view_model::route_snapshot_label(&run.route_snapshot),
                                        p.accent,
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Пинг {}",
                                            view_model::history_ping_label(run)
                                        ))
                                        .size(12.5)
                                        .color(p.text_soft),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Скорость {}",
                                            view_model::history_speed_label(run)
                                        ))
                                        .size(12.5)
                                        .color(p.text_soft),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Оценка {}",
                                            view_model::history_quality_label(run)
                                        ))
                                        .size(12.5)
                                        .color(p.text_soft),
                                    );
                                });
                            });
                        ui.add_space(4.0);
                    }
                });
        }

        if let Some(error) = &opt.compare_error {
            ui.add_space(8.0);
            error_panel(ui, "Не удалось сравнить замеры", error);
            ui.add_space(6.0);
            if theme::button(ui, "Скрыть", ButtonStyle::Ghost, true, Vec2::new(0.0, 26.0)).clicked()
            {
                actions.push(UiAction::OptimizeClearCompareError);
            }
        }
        if let Some(result) = &opt.compare {
            ui.add_space(10.0);
            let accent = p.status_color(view_model::compare_verdict_color(result.verdict));
            Frame::new()
                .fill(theme::blend(p.card_alt, accent, 0.06))
                .stroke(Stroke::new(1.0, theme::tint(accent, 0.5)))
                .corner_radius(10)
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Сравнение замеров: {}",
                                view_model::compare_verdict_title(result.verdict)
                            ))
                            .size(15.0)
                            .color(accent),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::button(
                                ui,
                                "Закрыть",
                                ButtonStyle::Ghost,
                                true,
                                Vec2::new(0.0, 26.0),
                            )
                            .clicked()
                            {
                                actions.push(UiAction::OptimizeCloseCompare);
                            }
                        });
                    });
                    if let Some((a, b)) = &opt.compare_pair {
                        theme::caption(ui, &format!("A: {a} → B: {b}"));
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(&result.summary).size(13.0).color(p.text_soft),
                        )
                        .wrap(),
                    );
                    let lines = view_model::compare_delta_lines(&result.delta);
                    if !lines.is_empty() {
                        ui.add_space(6.0);
                        Grid::new("optimize_compare_grid")
                            .striped(true)
                            .num_columns(2)
                            .spacing([18.0, 4.0])
                            .show(ui, |ui| {
                                for line in lines {
                                    ui.label(
                                        RichText::new(line.label).size(12.5).color(p.text_muted),
                                    );
                                    ui.label(
                                        RichText::new(line.value)
                                            .size(12.5)
                                            .color(p.status_color(line.color)),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                });
        }
    });
}

fn speed_confirm_modal(ui: &mut Ui, _opt: &OptimizeUi, can_run: bool, actions: &mut Vec<UiAction>) {
    let p = theme::palette(ui.ctx());
    egui::Window::new("Проверить скорость интернета")
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(440.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::OPTIMIZE_SPEED_WARNING)
                        .size(13.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, "Проверить скорость", can_run, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    actions.push(UiAction::OptimizeSpeedConfirm(false));
                    actions.push(UiAction::Send(IpcCommand::MetricsRun {
                        suite: MetricsSuite::Speed,
                        targets: None,
                        samples: None,
                    }));
                }
                if theme::button(
                    ui,
                    "Отмена",
                    ButtonStyle::Secondary,
                    true,
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::OptimizeSpeedConfirm(false));
                }
            });
        });
}

fn risk_confirm_modal(
    ui: &mut Ui,
    opt: &OptimizeUi,
    proposal: &OptimizeProposal,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    let risk_color = p.status_color(view_model::proposal_risk_color(proposal.risk));
    egui::Window::new("Подтвердите изменение")
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(460.0);
            ui.label(RichText::new(&proposal.title).size(15.5).color(p.text));
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&proposal.reason)
                        .size(12.5)
                        .color(p.text_muted),
                )
                .wrap(),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Ожидаемый эффект: {}", proposal.expected_effect))
                        .size(13.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                theme::pill(ui, view_model::proposal_risk_label(proposal.risk), risk_color);
                theme::pill(
                    ui,
                    view_model::proposal_reversible_label(proposal.reversible),
                    p.text_muted,
                );
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Изменение затронет системные настройки. Если эффект не подтвердится или вы не нажмёте «Оставить», всё вернётся автоматически.",
                    )
                    .size(12.5)
                    .color(p.yellow),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let mut acknowledged = opt.confirm_risk_ack;
            if ui
                .checkbox(
                    &mut acknowledged,
                    RichText::new("Понимаю риск").size(13.0).color(p.text),
                )
                .changed()
            {
                actions.push(UiAction::OptimizeRiskAck(acknowledged));
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let apply = theme::primary_button(
                    ui,
                    "Применить",
                    acknowledged && opt.apply_pending.is_none(),
                    Vec2::new(0.0, 36.0),
                );
                if apply.clicked() {
                    actions.push(UiAction::OptimizeSubmitRiskConfirm);
                }
                if theme::button(
                    ui,
                    "Отмена",
                    ButtonStyle::Secondary,
                    opt.apply_pending.is_none(),
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::OptimizeCancelRiskConfirm);
                }
            });
        });
}

fn auto_optimize_modal(
    ui: &mut Ui,
    opt: &OptimizeUi,
    choice: &crate::model::AutoOptimizeChoice,
    actions: &mut Vec<UiAction>,
) {
    let p = theme::palette(ui.ctx());
    egui::Window::new("Оптимизировать автоматически")
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .order(egui::Order::Foreground)
        .show(ui.ctx(), |ui| {
            ui.set_max_width(480.0);
            ui.add(
                egui::Label::new(
                    RichText::new(view_model::OPTIMIZE_AUTO_NOTE)
                        .size(13.0)
                        .color(p.text_soft),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            for id in &choice.proposal_ids {
                let Some(proposal) = opt.proposal_by_id(id) else {
                    continue;
                };
                let selected = choice.selected.as_deref() == Some(id.as_str());
                let mut checked = selected;
                if ui
                    .checkbox(
                        &mut checked,
                        RichText::new(format!("{} — {}", proposal.title, proposal.expected_effect))
                            .size(13.0)
                            .color(p.text),
                    )
                    .changed()
                    && checked
                {
                    actions.push(UiAction::OptimizeAutoSelect(id.clone()));
                }
                ui.add_space(2.0);
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let can_apply = choice.selected.is_some() && opt.apply_pending.is_none();
                if theme::primary_button(ui, "Применить выбранное", can_apply, Vec2::new(0.0, 36.0))
                    .clicked()
                {
                    actions.push(UiAction::OptimizeAutoSubmit);
                }
                if theme::button(
                    ui,
                    "Отмена",
                    ButtonStyle::Secondary,
                    opt.apply_pending.is_none(),
                    Vec2::new(0.0, 36.0),
                )
                .clicked()
                {
                    actions.push(UiAction::OptimizeAutoCancel);
                }
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{PingRtt, ProbeFamily, PING_BUCKET_COUNT};

    fn sample_series() -> PingSeries {
        PingSeries {
            target: "youtube".to_owned(),
            kind: Some("tcp".to_owned()),
            family: ProbeFamily::V4,
            sent: 10,
            recv: 10,
            loss_pct: 0.0,
            rtt_ms: PingRtt {
                min: 30.0,
                avg: 38.0,
                p50: 38.0,
                p95: 45.0,
                max: 50.0,
            },
            jitter_ms: 2.5,
            buckets_ms: vec![1; PING_BUCKET_COUNT],
        }
    }

    #[test]
    fn ping_rows_have_textual_alternatives_and_names() {
        let mut series = sample_series();
        let custom = vec!["example.com:443".to_owned()];
        let (name, rtt, jitter, loss, flag, alt) = ping_row_cells(&series, &custom);
        assert_eq!(name, "YouTube");
        assert_eq!(rtt, "38 мс / 45 мс");
        assert_eq!(jitter, "2.5 мс");
        assert_eq!(loss, "0%");
        assert_eq!(flag, None);
        assert!(alt.contains("YouTube"), "{alt}");
        assert!(alt.contains("Гистограмма RTT"), "{alt}");

        series.target = "custom-1".to_owned();
        series.loss_pct = 20.0;
        series.sent = 10;
        series.recv = 8;
        let (name, _, _, loss, flag, alt) = ping_row_cells(&series, &custom);
        assert_eq!(name, "Своя цель 1 (example.com:443)");
        assert_eq!(loss, "20%");
        assert_eq!(flag, Some("потери"));
        assert!(alt.contains("Своя цель 1"), "{alt}");

        let mut no_buckets = sample_series();
        no_buckets.buckets_ms.clear();
        let (_, _, _, _, _, alt) = ping_row_cells(&no_buckets, &[]);
        assert!(alt.contains("гистограммы нет"), "{alt}");
        // Экстремальные значения не паникуют.
        let mut wild = sample_series();
        wild.rtt_ms.avg = f64::NAN;
        wild.rtt_ms.p95 = f64::INFINITY;
        wild.jitter_ms = f64::NAN;
        wild.loss_pct = 999.0;
        let (_, rtt, jitter, loss, flag, alt) = ping_row_cells(&wild, &[]);
        assert_eq!(rtt, "— / —");
        assert_eq!(jitter, "—");
        assert_eq!(loss, "100%");
        assert!(flag.is_some());
        assert!(!alt.is_empty());
    }

    #[test]
    fn monitor_summary_handles_empty_and_values() {
        let (text, alt) = monitor_chart_summary(&[], None);
        assert!(text.contains("Точек пока нет"));
        assert!(alt.contains("Живой график"));
        let points = [30.0_f32, 45.0, 40.0];
        let (text, alt) = monitor_chart_summary(&points, Some(40.0));
        assert!(text.contains("Текущий RTT: 40 мс"), "{text}");
        assert!(text.contains("точек: 3"), "{text}");
        assert!(text.contains("мин 30 мс"), "{text}");
        assert!(text.contains("макс 45 мс"), "{text}");
        assert!(alt.contains("Живой график RTT"), "{alt}");
        let dirty = [f32::NAN, 10.0, f32::INFINITY];
        let (text, _) = monitor_chart_summary(&dirty, None);
        assert!(text.contains("точек: 1"), "{text}");
    }

    #[test]
    fn speed_meta_and_compare_hint() {
        let speed = SpeedResult {
            down_mbps: 62.5,
            up_mbps: Some(12.0),
            endpoint: "speed.cloudflare.com".to_owned(),
            bytes: 12_500_000,
            duration_ms: 11_400,
            ..SpeedResult::default()
        };
        let line = speed_meta_line(&speed);
        assert!(line.contains("speed.cloudflare.com"), "{line}");
        assert!(line.contains("11.9 MB"), "{line}");
        assert!(line.contains("11.4 с"), "{line}");
        assert_eq!(
            compare_selection_hint(Some("run-1"), Some("run-2")),
            "Сравнение: A — run-1, B — run-2."
        );
        assert!(compare_selection_hint(Some("run-1"), None).contains("B — не выбран"));
        assert!(compare_selection_hint(None, Some("run-2")).contains("A — не выбран"));
        assert!(compare_selection_hint(None, None).contains("выберите два замера"));
    }

    #[test]
    fn optimize_texts_follow_tone_rules() {
        assert!(view_model::OPTIMIZE_TITLE.contains("Оптимизация"));
        assert!(view_model::OPTIMIZE_SUBTITLE.contains("Замеряем честно"));
        assert!(
            view_model::OPTIMIZE_HERO_CAPTION.contains("Ничего не меняем без вашего подтверждения")
        );
        assert!(view_model::OPTIMIZE_SPEED_WARNING.contains("10 МБ"));
        assert!(view_model::OPTIMIZE_SPEED_WARNING.contains("2.5 МБ"));
        assert!(view_model::OPTIMIZE_DNS_GUARD_HINT.contains("DNS-щит"));
        assert!(!view_model::OPTIMIZE_DNS_GUARD_HINT.contains("следующем обновлении"));
        assert!(view_model::OPTIMIZE_DNS_SHIELD_WARNING.contains("127.0.0.1"));
        assert!(view_model::OPTIMIZE_DNS_SHIELD_WARNING.contains("NetGuard"));
        assert!(view_model::OPTIMIZE_ALL_GOOD.contains("Всё в порядке"));
        assert!(view_model::OPTIMIZE_WARP_NOTE.contains("M6.3"));
        assert!(view_model::OPTIMIZE_IP_BLOCK_NOTE.contains("Instagram"));
        assert!(view_model::OPTIMIZE_AUTO_NOTE.contains("низким риском"));
        assert!(view_model::OPTIMIZE_NO_CANDIDATES.contains("Пока нет данных"));
        // Нет обещаний «ускорить в N раз» и неработающих кнопок.
        for text in [
            view_model::OPTIMIZE_SUBTITLE,
            view_model::OPTIMIZE_SPEED_FOOTNOTE,
            view_model::OPTIMIZE_SPEED_CHART_NOTE,
            view_model::OPTIMIZE_AUTO_NOTE,
        ] {
            assert!(!text.contains("ускорим"));
            assert!(!text.contains("+300%"));
        }
        // Run-запрос для повтора: структура доступна и сравнима.
        let request = crate::model::MetricsRunRequest {
            suite: MetricsSuite::Ping,
            targets: Some(vec!["example.com".to_owned()]),
            samples: Some(1),
        };
        assert_eq!(request.suite, MetricsSuite::Ping);
    }

    #[test]
    fn candidate_details_show_measured_pick_data() {
        let pick = perehod_common::PickProgress {
            job_id: "pick-1".to_owned(),
            state: perehod_common::PickProgressState::Done,
            candidate_total: 3,
            candidate_index: 3,
            run: 2,
            runs_total: 2,
            score: Some(0.91),
            score_v2: Some(0.87),
            started_at: "2026-12-31T10:00:00Z".to_owned(),
            finished_at: Some("2026-12-31T10:00:09Z".to_owned()),
            message: Some("выбрана стратегия general-mixed".to_owned()),
            ..perehod_common::PickProgress::default()
        };
        let lines = candidate_details_lines(&pick);
        let get = |label: &str| {
            lines
                .iter()
                .find(|(key, _)| key == label)
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        assert_eq!(get("Кандидатов проверено"), "3 из 3");
        assert_eq!(get("Прогонов у кандидата"), "2 из 2");
        assert_eq!(get("Старая оценка (score)"), "0.91");
        assert_eq!(get("score_v2"), "0.87");
        assert_eq!(get("Длительность"), "9 с");
        assert!(get("Итог подбора").contains("general-mixed"));

        let empty = perehod_common::PickProgress::default();
        let lines = candidate_details_lines(&empty);
        let get = |label: &str| {
            lines
                .iter()
                .find(|(key, _)| key == label)
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        assert_eq!(get("score_v2"), "—");
        assert!(get("Длительность").contains("не указано") || get("Длительность").contains("идёт"));
        assert!(lines.iter().all(|(_, value)| !value.contains("NaN")));
    }

    fn strategy_ui_fragment(id: &str, title: &str) -> perehod_common::FragmentView {
        perehod_common::FragmentView {
            id: id.to_owned(),
            title: title.to_owned(),
            description: "Описание фрагмента".to_owned(),
            priority: perehod_common::FragmentPriority::High,
            tags: vec!["youtube".to_owned(), "general".to_owned()],
            for_services: vec!["youtube".to_owned()],
            provenance: "seed".to_owned(),
        }
    }

    fn strategy_ui_preview() -> perehod_common::StrategyPreviewResult {
        let profile = perehod_common::StrategyProfile {
            id: "composed-12345678".to_owned(),
            engine: "winws2".to_owned(),
            title: "Композиция: youtube".to_owned(),
            for_services: vec!["youtube".to_owned()],
            isp_hints: Vec::new(),
            capture: perehod_common::CaptureSpec {
                tcp_out: vec![perehod_common::PortSpec::Port(443)],
                udp_out: Vec::new(),
            },
            filters: Vec::new(),
            raw_args: None,
            schema_version: 2,
            app_filter: None,
        };
        perehod_common::StrategyPreviewResult {
            profile_id: profile.id.clone(),
            profile,
            fragment_ids: vec!["youtube-frag".to_owned()],
            warnings: vec!["конфликт фильтров tcp/443".to_owned()],
            argv: vec![
                r"C:\ProgramData\Perehod\engines\zapret\2.0.0\winws2.exe".to_owned(),
                "--wf-tcp-out=443".to_owned(),
                "--lua-init=@blobs.lua".to_owned(),
            ],
            best_score_v2: Some(0.87),
        }
    }

    fn strategy_ui_model(with_preview: bool) -> UiModel {
        use crate::model::ConnectionState;
        use perehod_common::{
            CoreState, GetStateResult, HealthSummary, Mode, QuicPolicy, ServiceRoute,
            ServiceRuntime, ServiceStateView, StrategyCompositionView, StrategyFragmentsResult,
            TelegramBridgeState, TelegramStatusView,
        };
        let mut model = UiModel::new();
        model.set_connection(ConnectionState::Connected);
        model.apply_state(GetStateResult {
            core_state: CoreState::Active,
            mode: Mode::Auto,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "composed-12345678".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "discord".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "composed-12345678".to_owned(),
                    },
                },
            ],
            health: HealthSummary {
                healthy: true,
                last_check_at: None,
                last_failure: None,
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: Default::default(),
            quic_policy: QuicPolicy::Fake,
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
            strategy_composition: Some(StrategyCompositionView {
                strategy_id: Some("composed-12345678".to_owned()),
                fragments: vec!["youtube-frag".to_owned()],
                recipe_id: Some("composed-12345678".to_owned()),
                warnings: vec!["конфликт фильтров tcp/443".to_owned()],
            }),
        });
        model.apply_strategy_fragments(StrategyFragmentsResult {
            fragments: vec![strategy_ui_fragment("youtube-frag", "YouTube правило")],
        });
        if with_preview {
            model
                .optimize
                .open_strategy_builder(vec!["youtube".to_owned()]);
            model
                .optimize
                .toggle_builder_fragment("youtube", "youtube-frag");
            model.optimize.apply_strategy_preview(strategy_ui_preview());
        }
        model
    }

    fn render_optimize_texts(model: &UiModel) -> Vec<String> {
        let ctx = egui::Context::default();
        crate::theme::setup_style(&ctx, crate::theme::Theme::Dark);
        let base = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 1000.0),
            )),
            ..Default::default()
        };
        let mut time = 0.0_f64;
        let mut texts = Vec::new();
        for _ in 0..3 {
            time += 0.05;
            let mut input = base.clone();
            input.time = Some(time);
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default()
                    .frame(Frame::new().inner_margin(Margin::same(0)))
                    .show(ui, |ui| {
                        let opt = &model.optimize;
                        let snapshot = model.snapshot.as_ref().expect("снимок");
                        ScrollArea::vertical()
                            .id_salt("optimize_test_scroll")
                            .auto_shrink(egui::Vec2b::new(false, false))
                            .show(ui, |ui| {
                                strategy_block(ui, opt, snapshot, model, true, &mut actions);
                                if opt.strategy_builder.open {
                                    strategy_builder_modal(ui, opt, snapshot, model, &mut actions);
                                }
                            });
                    });
            });
            output.textures_delta.clear();
            assert!(actions.is_empty(), "без кликов действий быть не должно");
            texts.clear();
            for clipped in &output.shapes {
                if let egui::Shape::Text(text) = &clipped.shape {
                    texts.push(text.galley.text().to_owned());
                }
            }
        }
        texts
    }

    #[test]
    fn strategy_composition_and_builder_modal_render_headless() {
        // Закрытая модалка: блок 5 показывает состав активной стратегии и предупреждения.
        let model = strategy_ui_model(false);
        let texts = render_optimize_texts(&model);
        let all = texts.join("\n");
        assert!(all.contains("Стратегия обхода"), "{all}");
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Состав стратегии composed-12345678:")),
            "{all}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("YouTube правило (youtube-frag)")),
            "{all}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Рецепт: composed-12345678")),
            "{all}"
        );
        assert!(
            texts.iter().any(|text| text.contains("конфликт фильтров")),
            "{all}"
        );
        assert!(
            texts.iter().any(|text| text.contains("Собрать стратегию")),
            "{all}"
        );

        // Открытая модалка с предпросмотром: профиль, фрагменты, предупреждения, argv.
        let model = strategy_ui_model(true);
        let texts = render_optimize_texts(&model);
        let all = texts.join("\n");
        assert!(all.contains("Конструктор стратегии"), "{all}");
        assert!(all.contains("Целевые сервисы:"), "{all}");
        assert!(all.contains("Фрагменты для «YouTube»:"), "{all}");
        assert!(
            all.contains("[high] YouTube правило — youtube-frag"),
            "{all}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Профиль: composed-12345678")),
            "{all}"
        );
        assert!(all.contains("--wf-tcp-out=443"), "{all}");
        assert!(
            all.contains("Предупреждение: конфликт фильтров tcp/443"),
            "{all}"
        );
        assert!(all.contains("Предпросмотр"), "{all}");
        assert!(all.contains("Пересобрать"), "{all}");
    }

    #[test]
    fn strategy_builder_modal_renders_validation_and_load_errors_headless() {
        let mut model = strategy_ui_model(true);
        model.optimize.strategy_builder.preview = None;
        model.optimize.strategy_builder.preview_error =
            Some("Выберите хотя бы один сервис для стратегии".to_owned());
        model.optimize.strategy_builder.apply_error =
            Some("подбор стратегии уже выполняется".to_owned());
        let texts = render_optimize_texts(&model);
        let all = texts.join("\n");
        assert!(all.contains("Предпросмотр не удался"), "{all}");
        assert!(
            all.contains("Выберите хотя бы один сервис для стратегии"),
            "{all}"
        );
        assert!(all.contains("Пересборка не запущена"), "{all}");
        assert!(all.contains("подбор стратегии уже выполняется"), "{all}");

        // Ошибка загрузки фрагментов: карточка с кнопкой «Повторить».
        let mut model = strategy_ui_model(true);
        model.optimize.strategy_fragments.clear();
        model.optimize.strategy_fragments_loaded = true;
        model.optimize.strategy_fragments_error = Some("таймаут службы".to_owned());
        model.optimize.strategy_builder.preview = None;
        model.optimize.strategy_builder.preview_error = None;
        let texts = render_optimize_texts(&model);
        let all = texts.join("\n");
        assert!(
            all.contains("Не удалось загрузить фрагменты"),
            "ожидалась ошибка загрузки фрагментов: {all}"
        );
        assert!(all.contains("таймаут службы"), "{all}");
        assert!(texts.iter().any(|text| text.contains("Повторить")), "{all}");
    }

    fn render_game_block_texts(model: &UiModel) -> Vec<String> {
        let ctx = egui::Context::default();
        crate::theme::setup_style(&ctx, crate::theme::Theme::Dark);
        let base = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 1400.0),
            )),
            ..Default::default()
        };
        let mut time = 0.0_f64;
        let mut texts = Vec::new();
        let mut input_text = String::new();
        for _ in 0..3 {
            time += 0.05;
            let mut input = base.clone();
            input.time = Some(time);
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default()
                    .frame(Frame::new().inner_margin(Margin::same(0)))
                    .show(ui, |ui| {
                        ScrollArea::vertical()
                            .id_salt("game_test_scroll")
                            .show(ui, |ui| {
                                game_block(
                                    ui,
                                    &model.optimize,
                                    model,
                                    &mut input_text,
                                    &mut actions,
                                );
                            });
                    });
            });
            output.textures_delta.clear();
            assert!(actions.is_empty(), "без кликов действий быть не должно");
            texts.clear();
            for clipped in &output.shapes {
                if let egui::Shape::Text(text) = &clipped.shape {
                    texts.push(text.galley.text().to_owned());
                }
            }
        }
        texts
    }

    #[test]
    fn game_block_renders_supported_controls_and_qos_no_go_text() {
        use perehod_common::{AppFilterMode, AppFilterPresetView, AppFilterStatusResult};
        let mut model = strategy_ui_model(false);
        model.optimize.app_filter = Some(AppFilterStatusResult {
            supported: true,
            engine_version: Some("1.0.9".to_owned()),
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()],
            presets: vec![
                AppFilterPresetView {
                    id: "games".to_owned(),
                    name: "Игры".to_owned(),
                    processes: vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()],
                },
                AppFilterPresetView {
                    id: "browsers".to_owned(),
                    name: "Браузеры".to_owned(),
                    processes: vec!["firefox.exe".to_owned()],
                },
            ],
        });
        let texts = render_game_block_texts(&model);
        let all = texts.join("\n");
        assert!(all.contains(view_model::GAME_BLOCK_TITLE), "{all}");
        assert!(all.contains("Не трогать игры"), "{all}");
        assert!(all.contains("Фильтр приложений: включён"), "{all}");
        assert!(all.contains("Исключить выбранные из DPI"), "{all}");
        assert!(all.contains("Только выбранные приложения"), "{all}");
        assert!(all.contains("Пресеты:"), "{all}");
        assert!(all.contains("Игры") && all.contains("Браузеры"), "{all}");
        assert!(all.contains("Процессы: cs2.exe, dota2.exe"), "{all}");
        assert!(all.contains("Применить список"), "{all}");
        assert!(all.contains(view_model::GAME_ANTICHEAT_NOTE), "{all}");
        assert!(all.contains(view_model::GAME_QOS_NOTE), "{all}");
        assert!(all.contains(view_model::GAME_PING_HINT), "{all}");
        // QoS-тумблера нет — только честная пометка S5 No-Go.
        assert!(
            !all.to_lowercase().contains("qos/dscp (экспериментально)"),
            "{all}"
        );
        assert!(
            !texts
                .iter()
                .any(|text| text.contains("QoS/DSCP (экспериментально)")),
            "{all}"
        );

        // Если активен не сценарий «Игры» — доступна кнопка его применения.
        assert!(all.contains(view_model::GAME_SCENARIO_BUTTON), "{all}");
    }

    #[test]
    fn game_block_renders_unsupported_engine_explanation_and_disabled_controls() {
        use perehod_common::{AppFilterMode, AppFilterPresetView, AppFilterStatusResult};
        let mut model = strategy_ui_model(false);
        model.snapshot.as_mut().unwrap().scenario = "games".to_owned();
        model.optimize.app_filter = Some(AppFilterStatusResult {
            supported: false,
            engine_version: Some("1.0.7".to_owned()),
            enabled: false,
            mode: AppFilterMode::Exclude,
            processes: Vec::new(),
            presets: vec![AppFilterPresetView {
                id: "games".to_owned(),
                name: "Игры".to_owned(),
                processes: vec!["cs2.exe".to_owned()],
            }],
        });
        let texts = render_game_block_texts(&model);
        let all = texts.join("\n");
        assert!(all.contains("не поддерживается"), "{all}");
        assert!(all.contains("обновите движки"), "{all}");
        assert!(
            all.contains(view_model::APP_FILTER_UNSUPPORTED_NOTE),
            "{all}"
        );
        // Неактивные контролы всё ещё подписаны (честно, без ложных обещаний).
        assert!(all.contains("Не трогать игры"), "{all}");
        assert!(all.contains("Игры"), "{all}");
        assert!(all.contains("Сценарий «Игры» активен"), "{all}");
        assert!(all.contains(view_model::GAME_QOS_NOTE), "{all}");
    }
}
