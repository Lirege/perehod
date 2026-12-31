//! Scoring кандидатов-стратегий и проверка прохождения проб.
//!
//! Формула оценки из `docs/formats.md` §4:
//! `score = 0.5·pass_rate + 0.3·min(1, mbps/10) + 0.2·(1 − min(1, latency_ms/1000))`.
//!
//! Кандидат оценивается по `SCORING_RUNS` (2) прогонам; в каждом прогоне выполняются
//! целевые пробы и контрольные пробы protected-сервисов. Допуск — все пробы зелёные
//! во всех прогонах; «моргающий» кандидат (провал в части прогонов) не выигрывает.
//! Итоговый score — среднее арифметическое score всех прогонов (включая провальные
//! прогоны, которые дают меньший `pass_rate`/`mbps`), поэтому нестабильный кандидат
//! получает заниженную оценку и дополнительно отсекается флагом `flaky`.
//!
//! Для прошедшего pass-гейт кандидата дополнительно считается `score_v2` (0..1)
//! через [`crate::metrics::score_v2`] (M6.1, T6.1.6):
//! - `p50_ms` — медиана R-7 задержек успешных **целевых** проб обоих прогонов
//!   (контрольные пробы исключены, как и в оценке качества сервисов);
//! - `jitter_ms` — среднее абсолютное отклонение от медианы
//!   `mean(|latency_i − p50_ms|)` по тем же пробам (0, если успешных проб < 2);
//! - `max_mbps` — максимум `mbps` среди успешных целевых проб (0, если замеров нет);
//! - `stability` — доля полностью зелёных прогонов (`green_runs / runs`), у
//!   прошедшего pass-гейт кандидата всегда `1.0`.
//!
//! `score_v2` заполняется только для `passed && !flaky`; ранжирование прошедших
//! кандидатов — по убыванию `score_v2`, при равенстве/отсутствии — по старому
//! `score`, затем по меньшей средней задержке, затем по порядку seed.

use std::cmp::Ordering;

use crate::metrics::{score_v2, ScoreV2, ScoreV2Input};
use perehod_common::{ProbeClass, ProbeDef, ProbeResult};

/// Число прогонов кандидата в штатном автоподборе (1-й зелёный → 2-й подтверждающий).
pub const SCORING_RUNS: usize = 2;

/// Сколько провалов подряд на цели переводят стратегию в «плохие для этой сети».
pub const BAD_AFTER_FAILURES: u32 = 2;

/// Оценка кандидата по формуле `0.5·pass_rate + 0.3·min(1, mbps/10) + 0.2·(1 − min(1, latency_ms/1000))`.
///
/// Входы защищены от NaN/бесконечностей и клампятся в допустимые диапазоны:
/// - `pass_rate` ∈ `[0, 1]` (NaN → 0);
/// - `mbps` ≥ 0 (NaN/отрицательное → 0);
/// - `latency_ms` ≥ 0 (NaN → 1000, т.е. худшая задержка; отрицательное → 0).
///
/// Результат всегда конечен и лежит в `[0, 1]`.
pub fn score(pass_rate: f64, mbps: f64, latency_ms: f64) -> f64 {
    let pass_rate = finite_or(pass_rate, 0.0).clamp(0.0, 1.0);
    let mbps = finite_or(mbps, 0.0).max(0.0);
    let latency_ms = finite_or(latency_ms, 1000.0).max(0.0);
    let speed_part = (mbps / 10.0).min(1.0);
    let latency_part = 1.0 - (latency_ms / 1000.0).min(1.0);
    0.5 * pass_rate + 0.3 * speed_part + 0.2 * latency_part
}

fn finite_or(value: f64, fallback: f64) -> f64 {
    if value.is_nan() {
        fallback
    } else {
        value
    }
}

/// Прошла ли проба с учётом вида результата и порога `min_mbps`.
///
/// Правила:
/// - `ProbeResult::Ok` с `mbps: Some(v)` и заданным `probe.min_mbps` проходит только при
///   конечном `v >= min_mbps` (защита от пробы, вернувшей `Ok` ниже порога);
/// - `ProbeResult::Ok` без `min_mbps` (или без замера скорости) — успех;
/// - `ProbeResult::Fail { class: Throttled }` и любой другой `Fail` — провал;
/// - `ProbeResult::Unknown` — не подтверждённый успех (провал).
pub fn probe_pass(probe: &ProbeDef, result: &ProbeResult) -> bool {
    match result {
        ProbeResult::Ok { mbps, .. } => match probe.min_mbps {
            Some(min_mbps) => match mbps {
                Some(value) => value.is_finite() && *value >= min_mbps,
                None => true,
            },
            None => true,
        },
        ProbeResult::Fail { .. } | ProbeResult::Unknown => false,
    }
}

/// Результат одной пробы в прогоне кандидата (уже проверенный через [`probe_pass`]).
#[derive(Debug, Clone, PartialEq)]
pub struct RunProbe {
    /// Идентификатор сервиса.
    pub service_id: String,
    /// Имя пробы внутри сервиса.
    pub probe: String,
    /// Прошла ли проба.
    pub passed: bool,
    /// Задержка в миллисекундах (если есть).
    pub latency_ms: Option<u32>,
    /// Измеренная скорость, Мбит/с (если есть).
    pub mbps: Option<f32>,
    /// Класс сбоя (только для провала `Fail`).
    pub class: Option<ProbeClass>,
    /// Результат пробы — `ProbeResult::Unknown` (недоступна/устарела; не штрафует историю).
    pub unknown: bool,
}

impl RunProbe {
    /// Создаёт результат пробы из `ProbeDef` и `ProbeResult` (с учётом `min_mbps`).
    pub fn from_result(
        service_id: impl Into<String>,
        probe: &ProbeDef,
        result: &ProbeResult,
    ) -> Self {
        Self {
            service_id: service_id.into(),
            probe: probe.name.clone(),
            passed: probe_pass(probe, result),
            latency_ms: result.latency(),
            mbps: result.mbps(),
            class: result.class(),
            unknown: matches!(result, ProbeResult::Unknown),
        }
    }

    /// Успешная проба (удобно для тестов и mock-сценариев).
    pub fn ok(
        service_id: impl Into<String>,
        probe: impl Into<String>,
        latency_ms: u32,
        mbps: Option<f32>,
    ) -> Self {
        Self {
            service_id: service_id.into(),
            probe: probe.into(),
            passed: true,
            latency_ms: Some(latency_ms),
            mbps,
            class: None,
            unknown: false,
        }
    }

    /// Проваленная проба с классом сбоя.
    pub fn fail(
        service_id: impl Into<String>,
        probe: impl Into<String>,
        class: ProbeClass,
        latency_ms: u32,
    ) -> Self {
        Self {
            service_id: service_id.into(),
            probe: probe.into(),
            passed: false,
            latency_ms: Some(latency_ms),
            mbps: None,
            class: Some(class),
            unknown: false,
        }
    }
}

/// Результаты целевых и контрольных проб за один прогон кандидата.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CandidateRun {
    /// Целевые пробы (сервисы, которые обходим).
    pub targets: Vec<RunProbe>,
    /// Контрольные пробы protected-сервисов (должны быть зелёными всегда).
    pub controls: Vec<RunProbe>,
}

impl CandidateRun {
    /// Все целевые и все контрольные пробы прогона зелёные.
    pub fn all_green(&self) -> bool {
        self.targets.iter().all(|probe| probe.passed)
            && self.controls.iter().all(|probe| probe.passed)
    }
}

/// Причина провала кандидата в конкретном прогоне.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateFailure {
    /// Номер прогона (с 0).
    pub run: usize,
    /// Идентификатор сервиса.
    pub service_id: String,
    /// Имя пробы.
    pub probe: String,
    /// Контрольная ли это проба.
    pub is_control: bool,
    /// Класс сбоя (если известен).
    pub class: Option<ProbeClass>,
    /// Человекочитаемая безопасная причина.
    pub reason: String,
}

impl std::fmt::Display for CandidateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "прогон {}: {} {}/{} — {}",
            self.run + 1,
            if self.is_control {
                "контроль"
            } else {
                "цель"
            },
            self.service_id,
            self.probe,
            self.reason
        )
    }
}

/// Итоговый вердикт кандидата по массиву прогонов.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateVerdict {
    /// Все прогоны полностью зелёные (`runs > 0` и нет ни одного провала).
    pub passed: bool,
    /// Нестабильный кандидат: есть хотя бы один полностью зелёный прогон и хотя бы
    /// один прогон с провалом. Такой кандидат не выигрывает автоподбор.
    pub flaky: bool,
    /// Средний по всем прогонам score (провальные прогоны учитываются с их score).
    pub score: f64,
    /// Средняя доля успешных целевых проб по прогонам.
    pub pass_rate: f64,
    /// Средняя по прогонам измеренная скорость, Мбит/с (0, если замеров нет).
    pub avg_mbps: f64,
    /// Средняя по прогонам задержка успешных проб, мс.
    pub avg_latency_ms: f64,
    /// Число прогонов.
    pub runs: usize,
    /// Число полностью зелёных прогонов.
    pub green_runs: usize,
    /// Причины провалов (пусто у прошедшего кандидата).
    pub failures: Vec<CandidateFailure>,
    /// Оценка качества v2 (0..1) для прошедшего pass-гейт кандидата (`None` для
    /// провалившегося/нестабильного — ранжируются только прошедшие).
    pub score_v2: Option<f64>,
    /// Составляющие `score_v2` (latency/jitter/throughput/stability) для прошедшего.
    pub score_v2_components: Option<ScoreV2>,
}

/// Медиана R-7 по отсортированному массиву (та же линейная интерполяция, что в
/// [`crate::metrics::ping_stats`]): позиция `p·(n−1)`, интерполяция соседних рангов.
fn percentile_sorted_r7(sorted: &[f64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let position = fraction.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lower = position.floor() as usize;
    let upper = position.ceil() as usize;
    if lower == upper {
        sorted[lower]
    } else {
        let weight = position - lower as f64;
        sorted[lower] + (sorted[upper] - sorted[lower]) * weight
    }
}

/// Вход `score_v2` по прогонам кандидата (см. формулы в модуле).
///
/// Учитываются только успешные (`passed`) целевые пробы обоих прогонов; контрольные
/// пробы исключены. `p50_ms` — медиана R-7 задержек (0, если данных нет);
/// `jitter_ms` — `mean(|latency_i − p50_ms|)` (0 при менее чем двух значениях);
/// `max_mbps` — максимум конечных неотрицательных `mbps` (0, если замеров нет);
/// `stability` — доля полностью зелёных прогонов (`green_runs / runs`, 0 без прогонов).
pub fn candidate_quality_input(runs: &[CandidateRun]) -> ScoreV2Input {
    let mut latencies: Vec<f64> = Vec::new();
    let mut max_mbps = 0.0_f64;
    let mut green_runs = 0usize;
    for run in runs {
        if run.all_green() {
            green_runs += 1;
        }
        for probe in &run.targets {
            if !probe.passed {
                continue;
            }
            if let Some(latency) = probe.latency_ms {
                latencies.push(f64::from(latency));
            }
            if let Some(mbps) = probe.mbps {
                let value = f64::from(mbps);
                if value.is_finite() && value >= 0.0 && value > max_mbps {
                    max_mbps = value;
                }
            }
        }
    }
    let mut sorted = latencies.clone();
    sorted.sort_by(|left, right| left.partial_cmp(right).unwrap_or(Ordering::Equal));
    let p50_ms = percentile_sorted_r7(&sorted, 0.5);
    let jitter_ms = if latencies.len() >= 2 {
        latencies
            .iter()
            .map(|value| (value - p50_ms).abs())
            .sum::<f64>()
            / latencies.len() as f64
    } else {
        0.0
    };
    let stability = if runs.is_empty() {
        0.0
    } else {
        green_runs as f64 / runs.len() as f64
    };
    ScoreV2Input {
        p50_ms,
        jitter_ms,
        max_mbps,
        stability,
    }
}

/// Считает `score_v2` кандидата по его прогонам (через [`crate::metrics::score_v2`]).
pub fn candidate_score_v2(runs: &[CandidateRun]) -> ScoreV2 {
    score_v2(&candidate_quality_input(runs))
}

/// Оценивает кандидата по прогонам (любое `N >= 1`; штатно — [`SCORING_RUNS`]).
///
/// Расчёт по каждому прогону:
/// - `pass_rate` — доля успешных целевых проб (при отсутствии целевых проб — 1.0);
/// - `mbps` — средняя скорость успешных целевых проб с замером (иначе 0);
/// - `latency_ms` — средняя задержка всех успешных проб прогона (целевых и контрольных);
/// - `run_score = score(pass_rate, mbps, latency_ms)`.
///
/// Итог: `score`/`pass_rate`/`avg_mbps`/`avg_latency_ms` — среднее по всем прогонам
/// (`runs == 0` даёт нули, `passed = false`, причину «нет прогонов»).
/// `passed` — все прогоны зелёные. `flaky` — часть прогонов зелёная, часть с провалом.
pub fn evaluate_candidate(runs: &[CandidateRun]) -> CandidateVerdict {
    if runs.is_empty() {
        return CandidateVerdict {
            passed: false,
            flaky: false,
            score: 0.0,
            pass_rate: 0.0,
            avg_mbps: 0.0,
            avg_latency_ms: 0.0,
            runs: 0,
            green_runs: 0,
            failures: vec![CandidateFailure {
                run: 0,
                service_id: String::new(),
                probe: String::new(),
                is_control: false,
                class: None,
                reason: "нет прогонов".to_owned(),
            }],
            score_v2: None,
            score_v2_components: None,
        };
    }

    let mut failures = Vec::new();
    let mut total_score = 0.0;
    let mut total_pass_rate = 0.0;
    let mut total_mbps = 0.0;
    let mut total_latency = 0.0;
    let mut green_runs = 0;

    for (run_index, run) in runs.iter().enumerate() {
        let targets_total = run.targets.len();
        let targets_passed = run.targets.iter().filter(|probe| probe.passed).count();
        let pass_rate = if targets_total == 0 {
            1.0
        } else {
            targets_passed as f64 / targets_total as f64
        };

        let mut mbps_sum = 0.0;
        let mut mbps_count = 0usize;
        for probe in &run.targets {
            if probe.passed {
                if let Some(value) = probe.mbps {
                    let value = f64::from(value);
                    if value.is_finite() {
                        mbps_sum += value;
                        mbps_count += 1;
                    }
                }
            }
        }
        let mbps = if mbps_count == 0 {
            0.0
        } else {
            mbps_sum / mbps_count as f64
        };

        let mut latency_sum = 0.0;
        let mut latency_count = 0usize;
        for probe in run.targets.iter().chain(run.controls.iter()) {
            if probe.passed {
                if let Some(value) = probe.latency_ms {
                    latency_sum += f64::from(value);
                    latency_count += 1;
                }
            }
        }
        let latency_ms = if latency_count == 0 {
            0.0
        } else {
            latency_sum / latency_count as f64
        };

        let mut run_green = true;
        for probe in &run.targets {
            if !probe.passed {
                run_green = false;
                failures.push(failure_from_probe(run_index, probe, false));
            }
        }
        for probe in &run.controls {
            if !probe.passed {
                run_green = false;
                failures.push(failure_from_probe(run_index, probe, true));
            }
        }
        if run_green {
            green_runs += 1;
        }

        total_score += score(pass_rate, mbps, latency_ms);
        total_pass_rate += pass_rate;
        total_mbps += mbps;
        total_latency += latency_ms;
    }

    let runs_count = runs.len();
    let divisor = runs_count as f64;
    let passed = green_runs == runs_count;
    let flaky = !passed && green_runs > 0;
    let quality = if passed {
        Some(candidate_score_v2(runs))
    } else {
        None
    };

    CandidateVerdict {
        passed,
        flaky,
        score: total_score / divisor,
        pass_rate: total_pass_rate / divisor,
        avg_mbps: total_mbps / divisor,
        avg_latency_ms: total_latency / divisor,
        runs: runs_count,
        green_runs,
        failures,
        score_v2: quality.map(|value| value.total),
        score_v2_components: quality,
    }
}

fn failure_from_probe(run: usize, probe: &RunProbe, is_control: bool) -> CandidateFailure {
    let reason = match probe.class {
        Some(class) => format!("сбой пробы: {class}"),
        None => "проба не прошла (результат неизвестен)".to_owned(),
    };
    CandidateFailure {
        run,
        service_id: probe.service_id.clone(),
        probe: probe.probe.clone(),
        is_control,
        class: probe.class,
        reason,
    }
}

/// Сравнение качества двух вердиктов: выше `score_v2` (при наличии), затем выше
/// старый `score`, затем меньше средняя задержка; при полном равенстве — `Equal`
/// (порядок seed добавляет вызывающая сторона).
fn compare_candidate_quality(left: &CandidateVerdict, right: &CandidateVerdict) -> Ordering {
    let left_v2 = left.score_v2.filter(|value| value.is_finite());
    let right_v2 = right.score_v2.filter(|value| value.is_finite());
    let by_v2 = match (left_v2, right_v2) {
        (Some(a), Some(b)) => b.partial_cmp(&a).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    if by_v2 != Ordering::Equal {
        return by_v2;
    }
    let by_score = right
        .score
        .partial_cmp(&left.score)
        .unwrap_or(Ordering::Equal);
    if by_score != Ordering::Equal {
        return by_score;
    }
    match (
        left.avg_latency_ms.is_finite(),
        right.avg_latency_ms.is_finite(),
    ) {
        (true, true) => left
            .avg_latency_ms
            .partial_cmp(&right.avg_latency_ms)
            .unwrap_or(Ordering::Equal),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => Ordering::Equal,
    }
}

/// Индексы кандидатов, допущенных к сравнению (`passed && !flaky`), по убыванию
/// качества: `score_v2` → старый `score` → меньшая средняя задержка → порядок seed.
///
/// Нестабильные и провалившиеся кандидаты в список не попадают.
pub fn ranked_candidates(verdicts: &[CandidateVerdict]) -> Vec<usize> {
    let mut eligible: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, verdict)| verdict.passed && !verdict.flaky && verdict.score.is_finite())
        .map(|(index, _)| index)
        .collect();
    eligible.sort_by(|&a, &b| {
        compare_candidate_quality(&verdicts[a], &verdicts[b]).then_with(|| a.cmp(&b))
    });
    eligible
}

/// Выбирает лучшего кандидата среди `passed && !flaky`: максимум `score_v2`,
/// затем старый `score`, затем меньшая средняя задержка, затем порядок seed.
pub fn rank_candidates(verdicts: &[CandidateVerdict]) -> Option<usize> {
    ranked_candidates(verdicts).first().copied()
}

/// Набралось ли достаточно провалов подряд на цели, чтобы пометить стратегию
/// «плохой для этой сети» (порог — 2).
pub fn is_bad_for_network(consecutive_failures: u32) -> bool {
    consecutive_failures >= BAD_AFTER_FAILURES
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{ProbeDef, ProbeFamily, ProbeKind};

    fn approx(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "ожидалось {expected}, получено {actual}"
        );
    }

    fn http_probe(name: &str) -> ProbeDef {
        ProbeDef {
            kind: ProbeKind::Http,
            name: name.to_owned(),
            url: Some("https://example.com/".to_owned()),
            timeout_ms: Some(4000),
            min_mbps: None,
            host: None,
            port: None,
            family: ProbeFamily::Any,
        }
    }

    fn video_probe(min_mbps: f32) -> ProbeDef {
        ProbeDef {
            kind: ProbeKind::YoutubeVideo,
            name: "video".to_owned(),
            url: None,
            timeout_ms: Some(10_000),
            min_mbps: Some(min_mbps),
            host: None,
            port: None,
            family: ProbeFamily::Any,
        }
    }

    #[test]
    fn score_formula_boundaries() {
        approx(score(0.0, 0.0, 0.0), 0.2);
        approx(score(1.0, 0.0, 0.0), 0.7);
        approx(score(0.0, 10.0, 0.0), 0.5);
        approx(score(1.0, 10.0, 0.0), 1.0);
        approx(score(1.0, 20.0, 0.0), 1.0);
        approx(score(1.0, 10.0, 1000.0), 0.8);
        approx(score(1.0, 10.0, 2000.0), 0.8);
        approx(score(0.5, 5.0, 500.0), 0.5);
        approx(score(0.5, 10.0, 0.0), 0.75);
    }

    #[test]
    fn score_clamps_and_nan_protection() {
        approx(score(-1.0, -5.0, -100.0), 0.2);
        approx(score(2.0, 100.0, 0.0), 1.0);
        approx(score(f64::NAN, f64::NAN, f64::NAN), 0.0);
        approx(score(1.0, 10.0, f64::NAN), 0.8);
        approx(score(f64::NAN, 10.0, 0.0), 0.5);
        approx(score(f64::INFINITY, f64::INFINITY, 0.0), 1.0);
        approx(
            score(f64::NEG_INFINITY, f64::NEG_INFINITY, f64::INFINITY),
            0.0,
        );
        assert!(score(f64::NAN, f64::NAN, f64::NAN).is_finite());
    }

    #[test]
    fn probe_pass_handles_threshold_and_classes() {
        let http = http_probe("web");
        assert!(probe_pass(
            &http,
            &ProbeResult::Ok {
                latency_ms: 100,
                mbps: None,
                timings: None
            }
        ));
        assert!(!probe_pass(
            &http,
            &ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000
            }
        ));
        assert!(!probe_pass(
            &http,
            &ProbeResult::Fail {
                class: ProbeClass::Throttled,
                latency_ms: 500
            }
        ));
        assert!(!probe_pass(&http, &ProbeResult::Unknown));

        let video = video_probe(2.0);
        assert!(probe_pass(
            &video,
            &ProbeResult::Ok {
                latency_ms: 200,
                mbps: Some(2.0),
                timings: None
            }
        ));
        assert!(probe_pass(
            &video,
            &ProbeResult::Ok {
                latency_ms: 200,
                mbps: Some(5.5),
                timings: None
            }
        ));
        assert!(!probe_pass(
            &video,
            &ProbeResult::Ok {
                latency_ms: 200,
                mbps: Some(1.99),
                timings: None
            }
        ));
        assert!(!probe_pass(
            &video,
            &ProbeResult::Ok {
                latency_ms: 200,
                mbps: Some(f32::NAN),
                timings: None
            }
        ));
        // Ok без замера скорости считается успехом (порог проверяет сама проба).
        assert!(probe_pass(
            &video,
            &ProbeResult::Ok {
                latency_ms: 200,
                mbps: None,
                timings: None
            }
        ));
        assert!(!probe_pass(
            &video,
            &ProbeResult::Fail {
                class: ProbeClass::Throttled,
                latency_ms: 300
            }
        ));
    }

    #[test]
    fn run_probe_constructors() {
        let http = http_probe("web");
        let from_ok = RunProbe::from_result(
            "youtube",
            &http,
            &ProbeResult::Ok {
                latency_ms: 100,
                mbps: Some(4.0),
                timings: None,
            },
        );
        assert!(from_ok.passed);
        assert_eq!(from_ok.latency_ms, Some(100));
        assert_eq!(from_ok.mbps, Some(4.0));

        let direct = RunProbe::fail("youtube", "web", ProbeClass::Tls, 1000);
        assert!(!direct.passed);
        assert_eq!(direct.class, Some(ProbeClass::Tls));
        assert!(!direct.unknown);

        let ok = RunProbe::ok("youtube", "web", 50, None);
        assert!(ok.passed);
        assert!(!ok.unknown);

        let unknown = RunProbe::from_result("youtube", &http, &ProbeResult::Unknown);
        assert!(!unknown.passed);
        assert!(unknown.unknown);
        assert_eq!(unknown.class, None);
        assert!(unknown.latency_ms.is_none());
    }

    #[test]
    fn evaluate_all_green_runs() {
        let run = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 0, Some(10.0))],
            controls: vec![RunProbe::ok("github", "web", 0, None)],
        };
        let verdict = evaluate_candidate(&[run.clone(), run.clone(), run]);
        assert!(verdict.passed);
        assert!(!verdict.flaky);
        assert_eq!(verdict.runs, 3);
        assert_eq!(verdict.green_runs, 3);
        approx(verdict.score, 1.0);
        approx(verdict.pass_rate, 1.0);
        approx(verdict.avg_mbps, 10.0);
        approx(verdict.avg_latency_ms, 0.0);
        assert!(verdict.failures.is_empty());
    }

    #[test]
    fn evaluate_single_green_run_supported() {
        let run = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 500, Some(5.0))],
            controls: vec![],
        };
        let verdict = evaluate_candidate(&[run]);
        assert!(verdict.passed);
        assert!(!verdict.flaky);
        // pass_rate=1, mbps=5 -> 0.15, latency=500 -> 0.1 => 0.75
        approx(verdict.score, 0.75);
    }

    #[test]
    fn evaluate_flaky_candidate_not_passed() {
        let green = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 100, Some(8.0))],
            controls: vec![RunProbe::ok("github", "web", 100, None)],
        };
        let failed = CandidateRun {
            targets: vec![RunProbe::fail("youtube", "web", ProbeClass::Timeout, 4000)],
            controls: vec![RunProbe::ok("github", "web", 100, None)],
        };
        let verdict = evaluate_candidate(&[green.clone(), failed, green]);
        assert!(!verdict.passed);
        assert!(verdict.flaky);
        assert_eq!(verdict.green_runs, 2);
        assert_eq!(verdict.failures.len(), 1);
        assert!(!verdict.failures[0].is_control);
        assert_eq!(verdict.failures[0].run, 1);
        assert_eq!(verdict.failures[0].class, Some(ProbeClass::Timeout));
        assert!(verdict.score < 1.0);
        assert!(format!("{}", verdict.failures[0]).contains("timeout"));
    }

    #[test]
    fn evaluate_consistent_failure_is_not_flaky() {
        let failed = CandidateRun {
            targets: vec![RunProbe::fail("youtube", "web", ProbeClass::Dns, 10)],
            controls: vec![RunProbe::ok("github", "web", 100, None)],
        };
        let verdict = evaluate_candidate(&[failed.clone(), failed]);
        assert!(!verdict.passed);
        assert!(!verdict.flaky);
        assert_eq!(verdict.green_runs, 0);
    }

    #[test]
    fn evaluate_control_failure_recorded_and_latency_counts() {
        let run = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 1000, Some(10.0))],
            controls: vec![RunProbe::fail("github", "web", ProbeClass::Http, 100)],
        };
        let verdict = evaluate_candidate(&[run]);
        assert!(!verdict.passed);
        assert_eq!(verdict.failures.len(), 1);
        assert!(verdict.failures[0].is_control);
        assert_eq!(verdict.failures[0].service_id, "github");
        // latency только успешных проб = 1000 => 1 - 1 = 0; score = 0.5 + 0.3 = 0.8
        approx(verdict.score, 0.8);

        let mixed = CandidateRun {
            targets: vec![
                RunProbe::ok("youtube", "web", 1000, None),
                RunProbe::ok("youtube", "video", 0, Some(10.0)),
            ],
            controls: vec![RunProbe::ok("github", "web", 0, None)],
        };
        let verdict = evaluate_candidate(&[mixed]);
        assert!(verdict.passed);
        // latency среднее успешных: (1000+0+0)/3
        approx(verdict.avg_latency_ms, 1000.0 / 3.0);
        // mbps среднее только успешных целевых с замером: 10
        approx(verdict.avg_mbps, 10.0);
        approx(verdict.pass_rate, 1.0);
        let expected_lat = 1000.0 / 3.0;
        approx(
            verdict.score,
            0.5 + 0.3 + 0.2 * (1.0 - expected_lat / 1000.0),
        );
    }

    #[test]
    fn evaluate_empty_runs_fails() {
        let verdict = evaluate_candidate(&[]);
        assert!(!verdict.passed);
        assert!(!verdict.flaky);
        assert_eq!(verdict.runs, 0);
        approx(verdict.score, 0.0);
        assert_eq!(verdict.failures.len(), 1);
        assert!(verdict.failures[0].reason.contains("нет прогонов"));
    }

    fn fake_verdict(passed: bool, flaky: bool, score: f64) -> CandidateVerdict {
        CandidateVerdict {
            passed,
            flaky,
            score,
            pass_rate: 1.0,
            avg_mbps: 0.0,
            avg_latency_ms: 0.0,
            runs: 3,
            green_runs: 3,
            failures: vec![],
            score_v2: None,
            score_v2_components: None,
        }
    }

    fn fake_verdict_v2(
        passed: bool,
        flaky: bool,
        score: f64,
        score_v2: Option<f64>,
        avg_latency_ms: f64,
    ) -> CandidateVerdict {
        CandidateVerdict {
            avg_latency_ms,
            score_v2,
            ..fake_verdict(passed, flaky, score)
        }
    }

    #[test]
    fn rank_candidates_picks_max_and_seed_tiebreak() {
        let verdicts = vec![
            fake_verdict(true, false, 0.7),
            fake_verdict(false, false, 0.99),
            fake_verdict(true, false, 0.9),
            fake_verdict(true, true, 1.0),
        ];
        assert_eq!(rank_candidates(&verdicts), Some(2));
        assert_eq!(ranked_candidates(&verdicts), vec![2, 0]);

        let tie = vec![
            fake_verdict(true, false, 0.8),
            fake_verdict(true, false, 0.8),
            fake_verdict(true, false, 0.8),
        ];
        assert_eq!(rank_candidates(&tie), Some(0));
        assert_eq!(ranked_candidates(&tie), vec![0, 1, 2]);

        let none = vec![
            fake_verdict(false, false, 0.9),
            fake_verdict(false, true, 0.95),
        ];
        assert_eq!(rank_candidates(&none), None);
        assert!(ranked_candidates(&none).is_empty());
        assert_eq!(rank_candidates(&[]), None);
    }

    #[test]
    fn ranked_candidates_stable_score_order() {
        let verdicts = vec![
            fake_verdict(true, false, 0.5),
            fake_verdict(true, false, 0.9),
            fake_verdict(true, false, 0.9),
            fake_verdict(true, true, 1.0),
            fake_verdict(false, false, 1.0),
            fake_verdict(true, false, 0.7),
        ];
        assert_eq!(ranked_candidates(&verdicts), vec![1, 2, 5, 0]);
    }

    #[test]
    fn bad_after_two_failures() {
        assert!(!is_bad_for_network(0));
        assert!(!is_bad_for_network(1));
        assert!(is_bad_for_network(2));
        assert!(is_bad_for_network(3));
    }

    #[test]
    fn candidate_quality_input_fixed_vectors() {
        // Два прогона: цели 100/300 мс (прогон 1) и 200 мс + 20 Мбит/с (прогон 2);
        // контрольная проба 9999 мс и проваленная цель 4000 мс игнорируются.
        let run1 = CandidateRun {
            targets: vec![
                RunProbe::ok("youtube", "web", 100, Some(10.0)),
                RunProbe::ok("youtube", "video", 300, None),
            ],
            controls: vec![RunProbe::ok("github", "web", 9999, None)],
        };
        let run2 = CandidateRun {
            targets: vec![
                RunProbe::ok("youtube", "web", 200, Some(20.0)),
                RunProbe::fail("discord", "web", ProbeClass::Timeout, 4000),
            ],
            controls: vec![RunProbe::ok("github", "web", 9999, Some(50.0))],
        };
        let input = candidate_quality_input(&[run1.clone(), run2.clone()]);
        // Медиана R-7 [100, 200, 300] = 200; MAD = (100+0+100)/3 = 66.6667.
        approx(input.p50_ms, 200.0);
        approx(input.jitter_ms, 200.0 / 3.0);
        approx(input.max_mbps, 20.0);
        // Прогоны не полностью зелёные (run2 с провалом) → green 1/2.
        approx(input.stability, 0.5);
        let quality = candidate_score_v2(&[run1, run2]);
        // latency 1-200/500=0.6 (0.24), jitter 1-66.6667/100=0.333333 (0.083333),
        // throughput 20/50=0.4 (0.08), stability 0.5 (0.075) → 0.478333 → 0.4783.
        approx(quality.total, 0.4783);
        assert_eq!(quality.latency, 0.6);
        assert_eq!(quality.jitter, 0.3333);
        assert_eq!(quality.throughput, 0.4);
        assert_eq!(quality.stability, 0.5);

        // Менее двух значений: джиттер 0; нет mbps — 0.
        let single = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 120, None)],
            controls: vec![],
        };
        let input = candidate_quality_input(&[single.clone(), single]);
        approx(input.p50_ms, 120.0);
        approx(input.jitter_ms, 0.0);
        approx(input.max_mbps, 0.0);
        approx(input.stability, 1.0);

        // Пустые прогоны — нули, кроме stability=0; evaluate_candidate не даёт score_v2.
        let empty_input = candidate_quality_input(&[]);
        assert_eq!(empty_input, ScoreV2Input::default());
        assert!(evaluate_candidate(&[]).score_v2.is_none());
    }

    #[test]
    fn evaluate_candidate_sets_score_v2_only_for_passed() {
        let run = CandidateRun {
            targets: vec![RunProbe::ok("youtube", "web", 50, Some(25.0))],
            controls: vec![RunProbe::ok("github", "web", 20, None)],
        };
        let verdict = evaluate_candidate(&[run.clone(), run.clone()]);
        assert!(verdict.passed);
        let components = verdict.score_v2_components.expect("компоненты score_v2");
        // p50=50, jitter=0, max_mbps=25, stability=1.
        // 0.40*0.9 + 0.25*1.0 + 0.20*0.5 + 0.15*1.0 = 0.86.
        approx(verdict.score_v2.unwrap(), 0.86);
        approx(components.total, 0.86);
        approx(components.latency, 0.9);
        approx(components.jitter, 1.0);
        approx(components.throughput, 0.5);
        approx(components.stability, 1.0);

        let failed = CandidateRun {
            targets: vec![RunProbe::fail("youtube", "web", ProbeClass::Timeout, 4000)],
            controls: vec![],
        };
        let flaky = evaluate_candidate(&[run, failed]);
        assert!(!flaky.passed);
        assert!(flaky.flaky);
        assert!(flaky.score_v2.is_none());
        assert!(flaky.score_v2_components.is_none());
    }

    #[test]
    fn ranking_prefers_score_v2_then_old_score_then_latency_then_seed() {
        let verdicts = vec![
            fake_verdict_v2(true, false, 0.95, Some(0.70), 100.0),
            fake_verdict_v2(true, false, 0.60, Some(0.90), 500.0),
            fake_verdict_v2(true, false, 0.80, None, 1.0),
            fake_verdict_v2(true, false, 0.80, Some(0.90), 400.0),
        ];
        // score_v2 0.90 выше у индексов 1 и 3; у 3 старая score выше (0.80 > 0.60).
        // Далее идёт индекс 0 (score_v2 0.70), затем индекс 2 (score_v2 None, старая 0.80).
        assert_eq!(ranked_candidates(&verdicts), vec![3, 1, 0, 2]);
        assert_eq!(rank_candidates(&verdicts), Some(3));

        // Равные score_v2 и старый score — меньшая средняя задержка.
        let latency_tie = vec![
            fake_verdict_v2(true, false, 0.8, Some(0.85), 300.0),
            fake_verdict_v2(true, false, 0.8, Some(0.85), 100.0),
        ];
        assert_eq!(ranked_candidates(&latency_tie), vec![1, 0]);

        // Полное равенство — порядок seed.
        let seed_tie = vec![
            fake_verdict_v2(true, false, 0.8, Some(0.85), 100.0),
            fake_verdict_v2(true, false, 0.8, Some(0.85), 100.0),
        ];
        assert_eq!(ranked_candidates(&seed_tie), vec![0, 1]);

        // Провалившиеся/нестабильные не участвуют даже с высоким score_v2.
        let ineligible = vec![
            fake_verdict_v2(false, false, 0.99, Some(1.0), 1.0),
            fake_verdict_v2(true, true, 0.99, Some(1.0), 1.0),
        ];
        assert_eq!(rank_candidates(&ineligible), None);
    }
}
