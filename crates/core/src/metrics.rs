//! Формулы и статистика метрик M6.1 (чистые функции без I/O и WinAPI):
//! пинг-статистика (p50/p95 с линейной интерполяцией, джиттер, потери, 24 бакета),
//! bufferbloat grade, оценка качества соединения 0..10, `score_v2` стратегии,
//! сравнение замеров «до/после», разбор RFC3339 UTC и обрезка summary до лимита.
//!
//! # Определения (зафиксированы, §5.3 и S4)
//!
//! - **Перцентили** `p50`/`p95`: линейная интерполяция по ближайшим рангам
//!   (метод R-7 / numpy `percentile`): для отсортированного массива из `n`
//!   значений позиция `idx = p·(n−1)`, результат
//!   `x[lo] + (x[hi] − x[lo])·(idx − lo)`.
//! - **Джиттер**: `mean(|rtt_i − rtt_{i−1}|)` по успешным замерам в исходном
//!   порядке; при менее чем двух замерах — `0`.
//! - **Потери**: `loss_pct = (sent − recv) / sent × 100` (0 при `sent = 0`).
//! - **Бакеты**: 24 полуинтервала `[prev, upper)` с границами
//!   [`PING_BUCKET_UPPER_MS`], последний — `≥ 1500` мс.
//! - **Bufferbloat grade** (§5.3/S4): `A ≤ 30 мс`, `B ≤ 60`, `C ≤ 100`,
//!   `D ≤ 200`, `E ≤ 400`, `F > 400`; отрицательная прибавка = `A`.
//! - **Оценка качества соединения 0..10**: `10 × Σ(w_i·score_i)/Σw_i` по
//!   доступным метрикам, веса `ping 0.35` (по p50: `(100 − p50)/100`),
//!   `jitter 0.20` (`(30 − jitter)/30`), `speed 0.25` (`down/100`),
//!   `stability 0.20` (`1 − loss/100`); компоненты ограничены 0..1, при
//!   отсутствии метрики её вес не учитывается (оценка `None`, если нет ни одной).
//! - **Score стратегии v2** (§5.3, 0..1): `0.40·latency + 0.25·jitter +
//!   0.20·throughput + 0.15·stability`, где `latency = 1 − min(1, p50/500)`,
//!   `jitter = 1 − min(1, jitter/100)`, `throughput = min(1, max_mbps/50)`,
//!   `stability` — доля зелёных прогонов 0..1.
//! - **Сравнение `a → b`**: дельты `b − a`; метрика считается существенно
//!   изменившейся при `|Δ| ≥ max(floor, rel·|a|)`: пинг p50/p95 ≥ max(2 мс, 5%),
//!   джиттер ≥ max(1 мс, 5%), потери ≥ max(1 п.п., 5%), скорость ≥ max(1 Мбит/с,
//!   10%), bufferbloat ≥ max(2 мс, 10%). Голоса с весами: p50 3, p95 1,
//!   джиттер 2, потери 2, down 3, up 2, bufferbloat 2. `better` при сумме ≥ 2,
//!   `worse` при ≤ −2; иначе вердикт решает разница оценки качества
//!   (порог ±0.3 балла), иначе `same`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use perehod_common::metrics::{
    BufferbloatGrade, CompareDelta, CompareResult, CompareVerdict, MeasurementRunSummary, PingRtt,
    PingSeries, QualityComponents, QualityScore, MAX_DNS_ENTRIES, MAX_MTU_TARGETS, MAX_NOTES,
    MAX_NOTE_CHARS, MAX_PING_SERIES, MAX_RUN_SUMMARY_BYTES, MAX_TEXT_CHARS, MAX_TRACE_HOPS,
    PING_BUCKET_COUNT, PING_BUCKET_UPPER_MS,
};
use perehod_common::ProbeFamily;

/// Вес задержки (p50) в оценке качества соединения 0..10.
pub const QUALITY_WEIGHT_PING: f64 = 0.35;
/// Вес джиттера в оценке качества соединения 0..10.
pub const QUALITY_WEIGHT_JITTER: f64 = 0.20;
/// Вес скорости скачивания в оценке качества соединения 0..10.
pub const QUALITY_WEIGHT_SPEED: f64 = 0.25;
/// Вес стабильности (потерь) в оценке качества соединения 0..10.
pub const QUALITY_WEIGHT_STABILITY: f64 = 0.20;

/// Вес задержки в `score_v2` стратегии (0..1).
pub const SCORE_V2_WEIGHT_LATENCY: f64 = 0.40;
/// Вес джиттера в `score_v2` стратегии (0..1).
pub const SCORE_V2_WEIGHT_JITTER: f64 = 0.25;
/// Вес пропускной способности в `score_v2` стратегии (0..1).
pub const SCORE_V2_WEIGHT_THROUGHPUT: f64 = 0.20;
/// Вес стабильности в `score_v2` стратегии (0..1).
pub const SCORE_V2_WEIGHT_STABILITY: f64 = 0.15;

/// Пороги bufferbloat grade (мс): `A ≤ 30`, `B ≤ 60`, `C ≤ 100`, `D ≤ 200`, `E ≤ 400`, `F > 400`.
pub const BUFFERBLOAT_THRESHOLDS_MS: [f64; 5] = [30.0, 60.0, 100.0, 200.0, 400.0];

/// Минимальная значимая разница пинга при сравнении, мс.
pub const COMPARE_PING_FLOOR_MS: f64 = 2.0;
/// Относительный порог значимой разницы пинга/джиттера/потерь (5%).
pub const COMPARE_PING_REL: f64 = 0.05;
/// Минимальная значимая разница джиттера, мс.
pub const COMPARE_JITTER_FLOOR_MS: f64 = 1.0;
/// Минимальная значимая разница потерь, процентных пунктов.
pub const COMPARE_LOSS_FLOOR_PCT: f64 = 1.0;
/// Минимальная значимая разница скорости, Мбит/с (вместе с 10%).
pub const COMPARE_SPEED_FLOOR_MBPS: f64 = 1.0;
/// Относительный порог значимой разницы скорости (10%).
pub const COMPARE_SPEED_REL: f64 = 0.10;
/// Минимальная значимая разница bufferbloat, мс.
pub const COMPARE_BUFFERBLOAT_FLOOR_MS: f64 = 2.0;
/// Относительный порог значимой разницы bufferbloat (10%).
pub const COMPARE_BUFFERBLOAT_REL: f64 = 0.10;
/// Порог разницы оценки качества (0..10) для вердикта при равенстве голосов.
pub const COMPARE_QUALITY_FLOOR: f64 = 0.3;

const COMPARE_WEIGHT_PING_P50: i32 = 3;
const COMPARE_WEIGHT_PING_P95: i32 = 1;
const COMPARE_WEIGHT_JITTER: i32 = 2;
const COMPARE_WEIGHT_LOSS: i32 = 2;
const COMPARE_WEIGHT_DOWN: i32 = 3;
const COMPARE_WEIGHT_UP: i32 = 2;
const COMPARE_WEIGHT_BUFFERBLOAT: i32 = 2;
const COMPARE_VERDICT_VOTES: i32 = 2;

/// Статистика серии пингов (результат [`ping_stats`]).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PingStats {
    /// min/avg/p50/p95/max RTT, мс (округлены до 0.01 мс).
    pub rtt_ms: PingRtt,
    /// Джиттер (среднее `|rtt_i − rtt_{i−1}|`), мс (0.01 мс).
    pub jitter_ms: f64,
    /// 24 бакета гистограммы или пустой вектор, если успешных замеров нет.
    pub buckets_ms: Vec<u16>,
}

/// Агрегат пингов по всем сериям замера (для оценки качества и сравнения).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PingAggregate {
    /// Суммарно отправлено.
    pub sent: u32,
    /// Суммарно получено.
    pub recv: u32,
    /// Суммарные потери, %.
    pub loss_pct: f64,
    /// Взвешенный по `recv` p50, мс (если были ответы).
    pub p50_ms: Option<f64>,
    /// Взвешенный по `recv` p95, мс (если были ответы).
    pub p95_ms: Option<f64>,
    /// Взвешенный по `recv` джиттер, мс (если были ответы).
    pub jitter_ms: Option<f64>,
}

/// Результат обрезки summary под лимит размера.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FitOutcome {
    /// Размер сериализованного JSON после обрезки (без `\n`), байт.
    pub bytes: usize,
    /// Были ли данные изменены (обрезаны).
    pub trimmed: bool,
}

/// Вход `score_v2` стратегии (0..1).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ScoreV2Input {
    /// Медиана RTT, мс.
    pub p50_ms: f64,
    /// Джиттер, мс.
    pub jitter_ms: f64,
    /// Максимальная измеренная скорость, Мбит/с.
    pub max_mbps: f64,
    /// Доля зелёных прогонов 0..1.
    pub stability: f64,
}

/// Результат `score_v2` стратегии (0..1) с составляющими.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ScoreV2 {
    /// Итоговая оценка 0..1.
    pub total: f64,
    /// Составляющая задержки 0..1.
    pub latency: f64,
    /// Составляющая джиттера 0..1.
    pub jitter: f64,
    /// Составляющая пропускной способности 0..1.
    pub throughput: f64,
    /// Составляющая стабильности 0..1.
    pub stability: f64,
}

fn round_to(value: f64, decimals: i32) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    let factor = 10f64.powi(decimals);
    (value * factor).round() / factor
}

fn round2(value: f64) -> f64 {
    round_to(value, 2)
}

fn round4(value: f64) -> f64 {
    round_to(value, 4)
}

/// Ограничивает значение отрезком 0..1 (`NaN` → 0).
pub fn clamp01(value: f64) -> f64 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// Индекс бакета гистограммы RTT: первый `i`, где `rtt_ms < PING_BUCKET_UPPER_MS[i]`,
/// иначе последний бакет (`≥ 1500` мс). Неотрицательные значения; мусор → бакет 0.
pub fn ping_bucket_index(rtt_ms: f64) -> usize {
    if !rtt_ms.is_finite() || rtt_ms < 0.0 {
        return 0;
    }
    for (index, upper) in PING_BUCKET_UPPER_MS.iter().enumerate() {
        if rtt_ms < f64::from(*upper) {
            return index;
        }
    }
    PING_BUCKET_COUNT - 1
}

/// Потери в процентах: `(sent − recv) / sent × 100` (0 при `sent = 0`).
pub fn loss_pct(sent: u32, recv: u32) -> f64 {
    if sent == 0 {
        return 0.0;
    }
    let recv = recv.min(sent);
    let lost = sent - recv;
    round2(f64::from(lost) / f64::from(sent) * 100.0)
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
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

/// Считает статистику серии успешных RTT (мс).
///
/// Неконечные и отрицательные значения игнорируются. Если валидных значений
/// нет — возвращает нулевые RTT, джиттер 0 и пустые бакеты. p50/p95 — линейная
/// интерполяция (R-7); джиттер — среднее `|rtt_i − rtt_{i−1}|` в исходном
/// порядке; бакеты — 24 полуинтервала [`PING_BUCKET_UPPER_MS`].
pub fn ping_stats(samples: &[f64]) -> PingStats {
    let clean: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .collect();
    if clean.is_empty() {
        return PingStats::default();
    }
    let mut sorted = clean.clone();
    sorted.sort_by(|left, right| left.partial_cmp(right).unwrap_or(Ordering::Equal));
    let count = sorted.len() as f64;
    let sum: f64 = sorted.iter().sum();
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let avg = sum / count;
    let p50 = percentile(&sorted, 0.5);
    let p95 = percentile(&sorted, 0.95);
    let jitter = if clean.len() >= 2 {
        let total: f64 = clean.windows(2).map(|pair| (pair[1] - pair[0]).abs()).sum();
        total / (clean.len() - 1) as f64
    } else {
        0.0
    };
    let mut buckets = vec![0u16; PING_BUCKET_COUNT];
    for value in &clean {
        let index = ping_bucket_index(*value);
        buckets[index] = buckets[index].saturating_add(1);
    }
    PingStats {
        rtt_ms: PingRtt {
            min: round2(min),
            avg: round2(avg),
            p50: round2(p50),
            p95: round2(p95),
            max: round2(max),
        },
        jitter_ms: round2(jitter),
        buckets_ms: buckets,
    }
}

/// Собирает [`PingSeries`] из числа отправленных замеров и успешных RTT (мс).
///
/// `recv` = число валидных успешных замеров; `sent` не меньше `recv`.
pub fn build_ping_series(
    target: impl Into<String>,
    kind: Option<String>,
    family: ProbeFamily,
    sent: u32,
    samples_ms: &[f64],
) -> PingSeries {
    let stats = ping_stats(samples_ms);
    let clean = samples_ms
        .iter()
        .filter(|value| value.is_finite() && **value >= 0.0)
        .count();
    let recv = u32::try_from(clean).unwrap_or(u32::MAX);
    let sent = sent.max(recv);
    PingSeries {
        target: target.into(),
        kind,
        family,
        sent,
        recv,
        loss_pct: loss_pct(sent, recv),
        rtt_ms: stats.rtt_ms,
        jitter_ms: stats.jitter_ms,
        buckets_ms: stats.buckets_ms,
    }
}

/// Оценка bufferbloat по прибавке задержки под нагрузкой (`loaded − idle`), мс.
///
/// Шкала §5.3/S4: `A ≤ 30`, `B ≤ 60`, `C ≤ 100`, `D ≤ 200`, `E ≤ 400`, `F > 400`.
/// Отрицательная/нулевая прибавка — `A`; `NaN` трактуется как худшая `F`.
pub fn bufferbloat_grade(delta_ms: f64) -> BufferbloatGrade {
    if delta_ms.is_nan() {
        return BufferbloatGrade::F;
    }
    if delta_ms <= BUFFERBLOAT_THRESHOLDS_MS[0] {
        BufferbloatGrade::A
    } else if delta_ms <= BUFFERBLOAT_THRESHOLDS_MS[1] {
        BufferbloatGrade::B
    } else if delta_ms <= BUFFERBLOAT_THRESHOLDS_MS[2] {
        BufferbloatGrade::C
    } else if delta_ms <= BUFFERBLOAT_THRESHOLDS_MS[3] {
        BufferbloatGrade::D
    } else if delta_ms <= BUFFERBLOAT_THRESHOLDS_MS[4] {
        BufferbloatGrade::E
    } else {
        BufferbloatGrade::F
    }
}

/// Оценка bufferbloat для опциональной прибавки задержки.
pub fn speed_grade(delta_ms: Option<f64>) -> Option<BufferbloatGrade> {
    delta_ms.map(bufferbloat_grade)
}

/// Прибавка задержки под нагрузкой по методике S4:
/// `p50(loaded) − median(p50(idle_before), p50(idle_after))`, мс.
///
/// Для двух idle-замеров медиана равна их среднему.
pub fn bufferbloat_delta_ms(
    loaded_p50_ms: f64,
    idle_before_p50_ms: f64,
    idle_after_p50_ms: f64,
) -> f64 {
    round2(loaded_p50_ms - (idle_before_p50_ms + idle_after_p50_ms) / 2.0)
}

/// Агрегирует серии пинга замера: суммы sent/recv, потери по всем сериям,
/// p50/p95/джиттер — взвешенное по `recv` среднее. `None`, если пингов нет.
pub fn run_ping_aggregate(run: &MeasurementRunSummary) -> Option<PingAggregate> {
    let mut sent: u64 = 0;
    let mut recv: u64 = 0;
    let mut weight: u64 = 0;
    let mut p50_sum = 0.0;
    let mut p95_sum = 0.0;
    let mut jitter_sum = 0.0;
    for series in &run.ping {
        let series_sent = u64::from(series.sent);
        let series_recv = u64::from(series.recv.min(series.sent));
        sent = sent.saturating_add(series_sent);
        recv = recv.saturating_add(series_recv);
        if series_recv > 0 {
            let w = series_recv as f64;
            p50_sum += series.rtt_ms.p50 * w;
            p95_sum += series.rtt_ms.p95 * w;
            jitter_sum += series.jitter_ms * w;
            weight += series_recv;
        }
    }
    if sent == 0 {
        return None;
    }
    let loss = round2((sent.saturating_sub(recv)) as f64 / sent as f64 * 100.0);
    let (p50_ms, p95_ms, jitter_ms) = if weight > 0 {
        let weight_f = weight as f64;
        (
            Some(round2(p50_sum / weight_f)),
            Some(round2(p95_sum / weight_f)),
            Some(round2(jitter_sum / weight_f)),
        )
    } else {
        (None, None, None)
    };
    Some(PingAggregate {
        sent: u32::try_from(sent).unwrap_or(u32::MAX),
        recv: u32::try_from(recv).unwrap_or(u32::MAX),
        loss_pct: loss,
        p50_ms,
        p95_ms,
        jitter_ms,
    })
}

/// Оценка качества соединения 0..10 по агрегату пингов и скорости скачивания.
///
/// Доступные компоненты: `ping`/`jitter` (если были ответы), `speed` (если
/// передан `down_mbps ≥ 0`), `stability` (если известны потери, т.е. `sent > 0`).
/// Веса [`QUALITY_WEIGHT_PING`] 0.35, [`QUALITY_WEIGHT_JITTER`] 0.20,
/// [`QUALITY_WEIGHT_SPEED`] 0.25, [`QUALITY_WEIGHT_STABILITY`] 0.20
/// нормируются на сумму доступных весов. `None`, если нет ни одной метрики.
pub fn connection_quality(
    ping: Option<&PingAggregate>,
    down_mbps: Option<f64>,
) -> Option<QualityScore> {
    let ping_score =
        ping.and_then(|aggregate| aggregate.p50_ms.map(|p50| clamp01((100.0 - p50) / 100.0)));
    let jitter_score = ping.and_then(|aggregate| {
        aggregate
            .jitter_ms
            .map(|jitter| clamp01((30.0 - jitter) / 30.0))
    });
    let speed_score = down_mbps
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| clamp01(value / 100.0));
    let stability_score = ping
        .filter(|aggregate| aggregate.sent > 0)
        .map(|aggregate| clamp01(1.0 - aggregate.loss_pct / 100.0));

    let mut weighted = 0.0;
    let mut weight_total = 0.0;
    let mut add = |score: Option<f64>, weight: f64| {
        if let Some(score) = score {
            weighted += weight * score;
            weight_total += weight;
        }
    };
    add(ping_score, QUALITY_WEIGHT_PING);
    add(jitter_score, QUALITY_WEIGHT_JITTER);
    add(speed_score, QUALITY_WEIGHT_SPEED);
    add(stability_score, QUALITY_WEIGHT_STABILITY);
    if weight_total <= 0.0 {
        return None;
    }
    let total = round2((weighted / weight_total * 10.0).clamp(0.0, 10.0));
    Some(QualityScore {
        total,
        components: QualityComponents {
            ping: ping_score.map(round4),
            jitter: jitter_score.map(round4),
            speed: speed_score.map(round4),
            stability: stability_score.map(round4),
        },
    })
}

/// Вычисляет оценку качества соединения 0..10 по summary замера.
///
/// `None`, если в замере нет ни пингов, ни скорости.
pub fn quality_score_v2(run: &MeasurementRunSummary) -> Option<QualityScore> {
    let aggregate = run_ping_aggregate(run);
    let down_mbps = run.speed.as_ref().map(|speed| speed.down_mbps);
    connection_quality(aggregate.as_ref(), down_mbps)
}

/// Оценка качества замера: сохранённая в `run.quality`, иначе вычисленная
/// [`quality_score_v2`].
pub fn run_quality_score(run: &MeasurementRunSummary) -> Option<QualityScore> {
    run.quality.clone().or_else(|| quality_score_v2(run))
}

/// Score стратегии v2 (0..1) по §5.3: `0.40·latency + 0.25·jitter +
/// 0.20·throughput + 0.15·stability`; составляющие ограничены 0..1.
pub fn score_v2(input: &ScoreV2Input) -> ScoreV2 {
    let worst_if_invalid = |value: f64| {
        if value.is_finite() {
            value.max(0.0)
        } else {
            f64::INFINITY
        }
    };
    let throughput_input = if input.max_mbps.is_finite() {
        input.max_mbps.max(0.0)
    } else {
        0.0
    };
    let latency = clamp01(1.0 - (worst_if_invalid(input.p50_ms) / 500.0).min(1.0));
    let jitter = clamp01(1.0 - (worst_if_invalid(input.jitter_ms) / 100.0).min(1.0));
    let throughput = clamp01(throughput_input / 50.0);
    let stability = clamp01(input.stability);
    let total = round4(
        SCORE_V2_WEIGHT_LATENCY * latency
            + SCORE_V2_WEIGHT_JITTER * jitter
            + SCORE_V2_WEIGHT_THROUGHPUT * throughput
            + SCORE_V2_WEIGHT_STABILITY * stability,
    );
    ScoreV2 {
        total,
        latency: round4(latency),
        jitter: round4(jitter),
        throughput: round4(throughput),
        stability: round4(stability),
    }
}

fn opt_delta(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) if a.is_finite() && b.is_finite() => Some(round2(b - a)),
        _ => None,
    }
}

/// Значимое изменение метрики: `(голос, значимо)`.
fn weighted_vote(
    base: f64,
    delta: f64,
    floor: f64,
    rel: f64,
    higher_is_better: bool,
    weight: i32,
) -> (i32, bool) {
    if !base.is_finite() || !delta.is_finite() || delta == 0.0 {
        return (0, false);
    }
    let threshold = floor.max(rel * base.abs());
    if delta.abs() < threshold {
        return (0, false);
    }
    let better = if higher_is_better {
        delta > 0.0
    } else {
        delta < 0.0
    };
    (if better { weight } else { -weight }, true)
}

fn fmt_delta(delta: f64) -> String {
    format!("{delta:+.1}")
}

/// Сравнивает два замера `a → b`: считает дельты `b − a`, вердикт
/// `better | worse | same` по значимым изменениям метрик (см. модуль) и
/// русское пояснение.
pub fn compare_runs(a: &MeasurementRunSummary, b: &MeasurementRunSummary) -> CompareResult {
    let ping_a = run_ping_aggregate(a);
    let ping_b = run_ping_aggregate(b);
    let speed_a = a.speed.as_ref();
    let speed_b = b.speed.as_ref();
    let quality_a = run_quality_score(a);
    let quality_b = run_quality_score(b);

    let delta = CompareDelta {
        ping_p50_ms: opt_delta(
            ping_a.as_ref().and_then(|value| value.p50_ms),
            ping_b.as_ref().and_then(|value| value.p50_ms),
        ),
        ping_p95_ms: opt_delta(
            ping_a.as_ref().and_then(|value| value.p95_ms),
            ping_b.as_ref().and_then(|value| value.p95_ms),
        ),
        jitter_ms: opt_delta(
            ping_a.as_ref().and_then(|value| value.jitter_ms),
            ping_b.as_ref().and_then(|value| value.jitter_ms),
        ),
        loss_pct: opt_delta(
            ping_a.as_ref().map(|value| value.loss_pct),
            ping_b.as_ref().map(|value| value.loss_pct),
        ),
        down_mbps: opt_delta(
            speed_a.map(|value| value.down_mbps),
            speed_b.map(|value| value.down_mbps),
        ),
        up_mbps: opt_delta(
            speed_a.and_then(|value| value.up_mbps),
            speed_b.and_then(|value| value.up_mbps),
        ),
        bufferbloat_delta_ms: opt_delta(
            speed_a.and_then(|value| value.bufferbloat_delta_ms),
            speed_b.and_then(|value| value.bufferbloat_delta_ms),
        ),
        quality: opt_delta(
            quality_a.as_ref().map(|value| value.total),
            quality_b.as_ref().map(|value| value.total),
        ),
    };

    let mut votes = 0i32;
    let mut changes: Vec<String> = Vec::new();
    let mut vote_metric = |base: Option<f64>,
                           delta_value: Option<f64>,
                           floor: f64,
                           rel: f64,
                           higher_is_better: bool,
                           weight: i32,
                           label: &str,
                           unit: &str| {
        let (Some(base), Some(delta_value)) = (base, delta_value) else {
            return;
        };
        let (vote, significant) =
            weighted_vote(base, delta_value, floor, rel, higher_is_better, weight);
        if significant {
            votes += vote;
            changes.push(format!("{label} {} {unit}", fmt_delta(delta_value)));
        }
    };
    vote_metric(
        ping_a.as_ref().and_then(|value| value.p50_ms),
        delta.ping_p50_ms,
        COMPARE_PING_FLOOR_MS,
        COMPARE_PING_REL,
        false,
        COMPARE_WEIGHT_PING_P50,
        "пинг p50",
        "мс",
    );
    vote_metric(
        ping_a.as_ref().and_then(|value| value.p95_ms),
        delta.ping_p95_ms,
        COMPARE_PING_FLOOR_MS,
        COMPARE_PING_REL,
        false,
        COMPARE_WEIGHT_PING_P95,
        "пинг p95",
        "мс",
    );
    vote_metric(
        ping_a.as_ref().and_then(|value| value.jitter_ms),
        delta.jitter_ms,
        COMPARE_JITTER_FLOOR_MS,
        COMPARE_PING_REL,
        false,
        COMPARE_WEIGHT_JITTER,
        "джиттер",
        "мс",
    );
    vote_metric(
        ping_a.as_ref().map(|value| value.loss_pct),
        delta.loss_pct,
        COMPARE_LOSS_FLOOR_PCT,
        COMPARE_PING_REL,
        false,
        COMPARE_WEIGHT_LOSS,
        "потери",
        "п.п.",
    );
    vote_metric(
        speed_a.map(|value| value.down_mbps),
        delta.down_mbps,
        COMPARE_SPEED_FLOOR_MBPS,
        COMPARE_SPEED_REL,
        true,
        COMPARE_WEIGHT_DOWN,
        "скорость ↓",
        "Мбит/с",
    );
    vote_metric(
        speed_a.and_then(|value| value.up_mbps),
        delta.up_mbps,
        COMPARE_SPEED_FLOOR_MBPS,
        COMPARE_SPEED_REL,
        true,
        COMPARE_WEIGHT_UP,
        "скорость ↑",
        "Мбит/с",
    );
    vote_metric(
        speed_a.and_then(|value| value.bufferbloat_delta_ms),
        delta.bufferbloat_delta_ms,
        COMPARE_BUFFERBLOAT_FLOOR_MS,
        COMPARE_BUFFERBLOAT_REL,
        false,
        COMPARE_WEIGHT_BUFFERBLOAT,
        "bufferbloat",
        "мс",
    );

    let verdict = if votes >= COMPARE_VERDICT_VOTES {
        CompareVerdict::Better
    } else if votes <= -COMPARE_VERDICT_VOTES {
        CompareVerdict::Worse
    } else if let Some(quality_delta) = delta.quality {
        if quality_delta >= COMPARE_QUALITY_FLOOR {
            CompareVerdict::Better
        } else if quality_delta <= -COMPARE_QUALITY_FLOOR {
            CompareVerdict::Worse
        } else {
            CompareVerdict::Same
        }
    } else {
        CompareVerdict::Same
    };

    if let (Some(qa), Some(qb)) = (&quality_a, &quality_b) {
        if (qb.total - qa.total).abs() >= 0.1 {
            changes.push(format!("оценка {:.1} → {:.1}", qa.total, qb.total));
        }
    }
    let any_metric = delta.ping_p50_ms.is_some()
        || delta.ping_p95_ms.is_some()
        || delta.jitter_ms.is_some()
        || delta.loss_pct.is_some()
        || delta.down_mbps.is_some()
        || delta.up_mbps.is_some()
        || delta.bufferbloat_delta_ms.is_some()
        || delta.quality.is_some();
    let summary = if !any_metric {
        "Недостаточно данных для сравнения: нет общих метрик.".to_owned()
    } else if changes.is_empty() {
        match verdict {
            CompareVerdict::Better => "Стало лучше.".to_owned(),
            CompareVerdict::Worse => "Стало хуже.".to_owned(),
            CompareVerdict::Same => "Без существенных изменений (в пределах порога).".to_owned(),
        }
    } else {
        let joined = changes.join(", ");
        match verdict {
            CompareVerdict::Better => format!("Стало лучше: {joined}."),
            CompareVerdict::Worse => format!("Стало хуже: {joined}."),
            CompareVerdict::Same => format!("Без однозначного изменения: {joined}."),
        }
    };

    CompareResult {
        delta,
        verdict,
        summary,
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: u32 = 0;
    for byte in bytes {
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(byte.wrapping_sub(b'0')))?;
    }
    Some(value)
}

/// Дни от 1970-01-01 (обратный алгоритму Howard Hinnant).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Разбирает RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`, допускается дробная часть
/// секунд) в Unix-секунды. Некорректные строки → `None` (без паник).
pub fn parse_rfc3339_utc_seconds(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || *bytes.last()? != b'Z'
    {
        return None;
    }
    let fraction = &bytes[19..bytes.len() - 1];
    if !fraction.is_empty()
        && (fraction[0] != b'.'
            || fraction.len() < 2
            || !fraction[1..].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let year = i64::from(parse_ascii_digits(&bytes[0..4])?);
    let month = parse_ascii_digits(&bytes[5..7])?;
    let day = parse_ascii_digits(&bytes[8..10])?;
    let hour = parse_ascii_digits(&bytes[11..13])?;
    let minute = parse_ascii_digits(&bytes[14..16])?;
    let second = parse_ascii_digits(&bytes[17..19])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59)),
    )
}

fn truncate_chars(text: &mut String, max_chars: usize) {
    if text.chars().count() <= max_chars {
        return;
    }
    if let Some((index, _)) = text.char_indices().nth(max_chars) {
        text.truncate(index);
    }
}

fn truncate_all_text_fields(run: &mut MeasurementRunSummary, limit: usize) {
    truncate_chars(&mut run.id, limit);
    truncate_chars(&mut run.at, limit);
    truncate_chars(&mut run.network_profile_id, limit);
    if let Some(value) = run.route_snapshot.strategy_id.as_mut() {
        truncate_chars(value, limit);
    }
    if let Some(value) = run.route_snapshot.recipe_id.as_mut() {
        truncate_chars(value, limit);
    }
    truncate_chars(&mut run.route_snapshot.ipv6_mode, limit);
    for note in &mut run.notes {
        truncate_chars(note, limit);
    }
    for series in &mut run.ping {
        truncate_chars(&mut series.target, limit);
        if let Some(kind) = series.kind.as_mut() {
            truncate_chars(kind, limit);
        }
    }
    if let Some(speed) = run.speed.as_mut() {
        truncate_chars(&mut speed.endpoint, limit);
    }
    for entry in &mut run.dns {
        truncate_chars(&mut entry.resolver, limit);
        if let Some(error) = entry.error.as_mut() {
            truncate_chars(error, limit);
        }
    }
    if let Some(mtu) = run.mtu.as_mut() {
        let original = std::mem::take(&mut mtu.pmtu_by_target);
        let mut rebuilt: BTreeMap<String, u32> = BTreeMap::new();
        for (mut key, value) in original {
            truncate_chars(&mut key, limit);
            rebuilt.entry(key).or_insert(value);
        }
        mtu.pmtu_by_target = rebuilt;
    }
    if let Some(trace) = run.trace.as_mut() {
        truncate_chars(&mut trace.target, limit);
        if let Some(note) = trace.note.as_mut() {
            truncate_chars(note, limit);
        }
        for hop in &mut trace.hops {
            if let Some(addr) = hop.addr.as_mut() {
                truncate_chars(addr, limit);
            }
        }
    }
}

fn summary_json_len(run: &MeasurementRunSummary) -> usize {
    serde_json::to_vec(run)
        .map(|bytes| bytes.len())
        .unwrap_or(0)
}

/// Обрезает summary до лимита [`MAX_RUN_SUMMARY_BYTES`] (4 КиБ).
pub fn fit_run_summary(run: &mut MeasurementRunSummary) -> FitOutcome {
    fit_run_summary_to(run, MAX_RUN_SUMMARY_BYTES)
}

/// Детерминированно приводит summary к лимиту `max_bytes` байт JSON:
/// сначала нормализует длины строк/массивов (не более лимитов §5.5), затем
/// при превышении отбрасывает заметки, хвост трассировки, DNS, серии пинга,
/// цели PMTU, после чего урезает строки. Возвращает итоговый размер и признак
/// изменений. Гарантирует `bytes ≤ max_bytes` для реалистичных лимитов (при
/// экстремально малом лимите меньше фиксированного каркаса останавливается,
/// когда дальнейшая обрезка уже невозможна).
pub fn fit_run_summary_to(run: &mut MeasurementRunSummary, max_bytes: usize) -> FitOutcome {
    let before = run.clone();
    truncate_chars(&mut run.id, 64);
    truncate_chars(&mut run.at, 32);
    truncate_chars(&mut run.network_profile_id, 64);
    if let Some(value) = run.route_snapshot.strategy_id.as_mut() {
        truncate_chars(value, MAX_TEXT_CHARS);
    }
    if let Some(value) = run.route_snapshot.recipe_id.as_mut() {
        truncate_chars(value, MAX_TEXT_CHARS);
    }
    truncate_chars(&mut run.route_snapshot.ipv6_mode, 32);
    run.notes.truncate(MAX_NOTES);
    for note in &mut run.notes {
        truncate_chars(note, MAX_NOTE_CHARS);
    }
    run.notes.retain(|note| !note.is_empty());

    run.ping.truncate(MAX_PING_SERIES);
    for series in &mut run.ping {
        truncate_chars(&mut series.target, MAX_TEXT_CHARS);
        if let Some(kind) = series.kind.as_mut() {
            truncate_chars(kind, 32);
            if kind.is_empty() {
                series.kind = None;
            }
        }
        if series.buckets_ms.len() != PING_BUCKET_COUNT {
            series.buckets_ms.clear();
        }
    }
    if let Some(speed) = run.speed.as_mut() {
        truncate_chars(&mut speed.endpoint, MAX_TEXT_CHARS);
    }
    run.dns.truncate(MAX_DNS_ENTRIES);
    for entry in &mut run.dns {
        truncate_chars(&mut entry.resolver, MAX_TEXT_CHARS);
        if let Some(error) = entry.error.as_mut() {
            truncate_chars(error, MAX_TEXT_CHARS);
            if error.is_empty() {
                entry.error = None;
            }
        }
    }
    if let Some(mtu) = run.mtu.as_mut() {
        let original = std::mem::take(&mut mtu.pmtu_by_target);
        let mut rebuilt: BTreeMap<String, u32> = BTreeMap::new();
        for (mut key, value) in original {
            truncate_chars(&mut key, MAX_TEXT_CHARS);
            if rebuilt.len() < MAX_MTU_TARGETS || rebuilt.contains_key(&key) {
                rebuilt.insert(key, value);
            }
        }
        mtu.pmtu_by_target = rebuilt;
    }
    if let Some(trace) = run.trace.as_mut() {
        truncate_chars(&mut trace.target, MAX_TEXT_CHARS);
        if let Some(note) = trace.note.as_mut() {
            truncate_chars(note, MAX_TEXT_CHARS);
            if note.is_empty() {
                trace.note = None;
            }
        }
        trace.hops.truncate(MAX_TRACE_HOPS);
        for hop in &mut trace.hops {
            if let Some(addr) = hop.addr.as_mut() {
                truncate_chars(addr, MAX_TEXT_CHARS);
                if addr.is_empty() {
                    hop.addr = None;
                }
            }
        }
    }

    let mut bytes = summary_json_len(run);
    let mut texts_cut = false;
    while bytes > max_bytes {
        if !run.notes.is_empty() {
            run.notes.pop();
        } else if run.trace.is_some() {
            let mut drop_trace = false;
            if let Some(trace) = run.trace.as_mut() {
                if trace.note.take().is_some() {
                    // заметка трассировки убрана
                } else if trace.hops.len() > 1 {
                    let keep = (trace.hops.len() / 2).max(1);
                    trace.hops.truncate(keep);
                } else if !trace.hops.is_empty() {
                    trace.hops.clear();
                } else {
                    drop_trace = true;
                }
            }
            if drop_trace {
                run.trace = None;
            }
        } else if !run.dns.is_empty() {
            run.dns.pop();
        } else if !run.ping.is_empty() {
            run.ping.pop();
        } else if run.mtu.is_some() {
            let mut drop_mtu = false;
            if let Some(mtu) = run.mtu.as_mut() {
                if let Some(key) = mtu.pmtu_by_target.keys().next_back().cloned() {
                    mtu.pmtu_by_target.remove(&key);
                } else {
                    drop_mtu = true;
                }
            }
            if drop_mtu {
                run.mtu = None;
            }
        } else if !texts_cut {
            texts_cut = true;
            truncate_all_text_fields(run, 16);
        } else if run.speed.is_some() {
            run.speed = None;
        } else if run.quality.is_some() {
            run.quality = None;
        } else {
            let new_bytes = summary_json_len(run);
            if new_bytes == bytes {
                break;
            }
        }
        let new_bytes = summary_json_len(run);
        if new_bytes == bytes {
            break;
        }
        bytes = new_bytes;
    }
    FitOutcome {
        bytes,
        trimmed: *run != before,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::metrics::{
        DnsBenchEntry, DnsResolverKind, MeasurementKind, MeasurementRunSummary, MtuResult, PingRtt,
        PingSeries, RouteResult, SpeedResult, TraceHop,
    };
    use perehod_common::ProbeFamily;

    fn single_run(
        p50: f64,
        p95: f64,
        jitter: f64,
        sent: u32,
        recv: u32,
        down: Option<f64>,
    ) -> MeasurementRunSummary {
        let mut run = MeasurementRunSummary::new(
            MeasurementKind::Full,
            "2026-12-31T10:00:00Z",
            "np-1234567890abcdef",
        );
        run.id = format!("run-test-{p50}");
        run.ping.push(PingSeries {
            target: "1.1.1.1".into(),
            kind: Some("icmp".into()),
            family: ProbeFamily::V4,
            sent,
            recv,
            loss_pct: loss_pct(sent, recv),
            rtt_ms: PingRtt {
                min: p50,
                avg: p50,
                p50,
                p95,
                max: p95,
            },
            jitter_ms: jitter,
            buckets_ms: Vec::new(),
        });
        run.speed = down.map(|down| SpeedResult {
            down_mbps: down,
            ..SpeedResult::default()
        });
        run
    }

    #[test]
    fn ping_bucket_index_boundaries() {
        assert_eq!(ping_bucket_index(0.0), 0);
        assert_eq!(ping_bucket_index(0.99), 0);
        assert_eq!(ping_bucket_index(1.0), 1);
        assert_eq!(ping_bucket_index(1.99), 1);
        assert_eq!(ping_bucket_index(2.0), 2);
        assert_eq!(ping_bucket_index(4.99), 2);
        assert_eq!(ping_bucket_index(5.0), 3);
        assert_eq!(ping_bucket_index(9.99), 3);
        assert_eq!(ping_bucket_index(10.0), 4);
        assert_eq!(ping_bucket_index(29.99), 6);
        assert_eq!(ping_bucket_index(30.0), 7);
        assert_eq!(ping_bucket_index(149.99), 13);
        assert_eq!(ping_bucket_index(150.0), 14);
        assert_eq!(ping_bucket_index(1499.99), 22);
        assert_eq!(ping_bucket_index(1500.0), 23);
        assert_eq!(ping_bucket_index(1_000_000.0), 23);
        assert_eq!(ping_bucket_index(-1.0), 0);
        assert_eq!(ping_bucket_index(f64::NAN), 0);
    }

    #[test]
    fn ping_stats_fixed_vector() {
        let stats = ping_stats(&[10.0, 20.0, 30.0, 40.0]);
        assert_eq!(stats.rtt_ms.min, 10.0);
        assert_eq!(stats.rtt_ms.avg, 25.0);
        assert_eq!(stats.rtt_ms.p50, 25.0);
        assert_eq!(stats.rtt_ms.p95, 38.5);
        assert_eq!(stats.rtt_ms.max, 40.0);
        assert_eq!(stats.jitter_ms, 10.0);
        assert_eq!(stats.buckets_ms.len(), PING_BUCKET_COUNT);
        let total: u16 = stats.buckets_ms.iter().sum();
        assert_eq!(total, 4);
        assert_eq!(stats.buckets_ms[4], 1); // 10 мс -> [10,15)
        assert_eq!(stats.buckets_ms[6], 1); // 20 мс -> [20,30)
        assert_eq!(stats.buckets_ms[7], 1); // 30 мс -> [30,40)
        assert_eq!(stats.buckets_ms[8], 1); // 40 мс -> [40,50)
    }

    #[test]
    fn ping_stats_preserves_order_for_jitter_and_filters_garbage() {
        // Джиттер считается в исходном порядке: |30-10| + |20-30| = 30 / 2 = 15.
        let stats = ping_stats(&[10.0, 30.0, 20.0]);
        assert_eq!(stats.jitter_ms, 15.0);
        assert_eq!(stats.rtt_ms.avg, 20.0);
        assert_eq!(stats.rtt_ms.p50, 20.0);
        assert_eq!(stats.rtt_ms.p95, 29.0);

        let filtered = ping_stats(&[f64::NAN, -5.0, 10.0, f64::INFINITY]);
        assert_eq!(filtered.rtt_ms.min, 10.0);
        assert_eq!(filtered.rtt_ms.avg, 10.0);
        assert_eq!(filtered.rtt_ms.p50, 10.0);
        assert_eq!(filtered.rtt_ms.p95, 10.0);
        assert_eq!(filtered.rtt_ms.max, 10.0);
        assert_eq!(filtered.jitter_ms, 0.0);
        assert_eq!(filtered.buckets_ms[4], 1);

        let single = ping_stats(&[25.0]);
        assert_eq!(single.jitter_ms, 0.0);
        assert_eq!(single.rtt_ms.p95, 25.0);

        let empty = ping_stats(&[]);
        assert_eq!(empty, PingStats::default());
        assert!(empty.buckets_ms.is_empty());

        let huge = ping_stats(&[0.5, 1.0, 1500.0, 5000.0]);
        assert_eq!(huge.buckets_ms[0], 1);
        assert_eq!(huge.buckets_ms[1], 1);
        assert_eq!(huge.buckets_ms[23], 2);
    }

    #[test]
    fn loss_pct_formula_and_clamps() {
        assert_eq!(loss_pct(10, 10), 0.0);
        assert_eq!(loss_pct(10, 9), 10.0);
        assert_eq!(loss_pct(10, 0), 100.0);
        assert_eq!(loss_pct(0, 0), 0.0);
        assert_eq!(loss_pct(5, 7), 0.0);
        assert_eq!(loss_pct(3, 2), 33.33);
    }

    #[test]
    fn build_ping_series_fills_aggregates() {
        let series = build_ping_series(
            "youtube.com",
            Some("tcp".into()),
            ProbeFamily::V6,
            10,
            &[20.0, 30.0, 40.0, 50.0],
        );
        assert_eq!(series.target, "youtube.com");
        assert_eq!(series.kind.as_deref(), Some("tcp"));
        assert_eq!(series.family, ProbeFamily::V6);
        assert_eq!(series.sent, 10);
        assert_eq!(series.recv, 4);
        assert_eq!(series.loss_pct, 60.0);
        assert_eq!(series.rtt_ms.min, 20.0);
        assert_eq!(series.rtt_ms.max, 50.0);
        assert_eq!(series.jitter_ms, 10.0);
        assert_eq!(series.buckets_ms.len(), PING_BUCKET_COUNT);

        // sent меньше числа успешных замеров — поднимается до recv.
        let series = build_ping_series("t", None, ProbeFamily::Any, 0, &[10.0, 20.0]);
        assert_eq!(series.sent, 2);
        assert_eq!(series.recv, 2);
        assert_eq!(series.loss_pct, 0.0);
    }

    #[test]
    fn bufferbloat_grade_thresholds() {
        let cases = [
            (-10.0, BufferbloatGrade::A),
            (0.0, BufferbloatGrade::A),
            (30.0, BufferbloatGrade::A),
            (30.01, BufferbloatGrade::B),
            (60.0, BufferbloatGrade::B),
            (60.01, BufferbloatGrade::C),
            (100.0, BufferbloatGrade::C),
            (100.01, BufferbloatGrade::D),
            (200.0, BufferbloatGrade::D),
            (200.01, BufferbloatGrade::E),
            (400.0, BufferbloatGrade::E),
            (400.01, BufferbloatGrade::F),
            (f64::INFINITY, BufferbloatGrade::F),
            (f64::NAN, BufferbloatGrade::F),
        ];
        for (delta, expected) in cases {
            assert_eq!(bufferbloat_grade(delta), expected, "delta={delta}");
        }
        assert_eq!(speed_grade(None), None);
        assert_eq!(speed_grade(Some(1.0)), Some(BufferbloatGrade::A));
        assert_eq!(bufferbloat_delta_ms(40.0, 28.0, 32.0), 10.0);
        assert_eq!(bufferbloat_delta_ms(28.5, 27.0, 27.0), 1.5);
    }

    #[test]
    fn connection_quality_formula_and_missing_components() {
        let aggregate = PingAggregate {
            sent: 10,
            recv: 10,
            loss_pct: 2.0,
            p50_ms: Some(40.0),
            p95_ms: Some(60.0),
            jitter_ms: Some(5.0),
        };
        let quality = connection_quality(Some(&aggregate), Some(50.0)).unwrap();
        // 0.35*0.6 + 0.20*(25/30) + 0.25*0.5 + 0.20*0.98 = 0.6976667 -> 6.98 / 10
        assert_eq!(quality.total, 6.98);
        let components = &quality.components;
        assert_eq!(components.ping, Some(0.6));
        assert_eq!(components.jitter, Some(0.8333));
        assert_eq!(components.speed, Some(0.5));
        assert_eq!(components.stability, Some(0.98));

        // Только пинг: веса нормируются на 0.35 + 0.20 + 0.20 = 0.75.
        let ping_only = PingAggregate {
            sent: 10,
            recv: 10,
            loss_pct: 0.0,
            p50_ms: Some(30.0),
            p95_ms: Some(40.0),
            jitter_ms: Some(0.0),
        };
        let quality = connection_quality(Some(&ping_only), None).unwrap();
        assert_eq!(quality.total, 8.6);
        assert_eq!(quality.components.ping, Some(0.7));
        assert_eq!(quality.components.jitter, Some(1.0));
        assert_eq!(quality.components.speed, None);
        assert_eq!(quality.components.stability, Some(1.0));

        // Только скорость.
        let quality = connection_quality(None, Some(62.0)).unwrap();
        assert_eq!(quality.total, 6.2);
        assert_eq!(quality.components.speed, Some(0.62));
        assert_eq!(quality.components.ping, None);

        // Все пакеты потеряны: p50/jitter неизвестны, stability = 0.
        let lost = PingAggregate {
            sent: 5,
            recv: 0,
            loss_pct: 100.0,
            p50_ms: None,
            p95_ms: None,
            jitter_ms: None,
        };
        let quality = connection_quality(Some(&lost), None).unwrap();
        assert_eq!(quality.total, 0.0);
        assert_eq!(quality.components.stability, Some(0.0));
        assert_eq!(quality.components.ping, None);

        // Ограничение компонентов 0..1.
        let extreme = PingAggregate {
            sent: 10,
            recv: 10,
            loss_pct: 0.0,
            p50_ms: Some(250.0),
            p95_ms: Some(300.0),
            jitter_ms: Some(40.0),
        };
        let quality = connection_quality(Some(&extreme), Some(200.0)).unwrap();
        assert_eq!(quality.components.ping, Some(0.0));
        assert_eq!(quality.components.jitter, Some(0.0));
        assert_eq!(quality.components.speed, Some(1.0));
        assert_eq!(quality.total, 4.5);

        assert_eq!(connection_quality(None, None), None);
        assert_eq!(connection_quality(Some(&lost_with_sent_zero()), None), None);
    }

    fn lost_with_sent_zero() -> PingAggregate {
        PingAggregate {
            sent: 0,
            recv: 0,
            loss_pct: 0.0,
            p50_ms: None,
            p95_ms: None,
            jitter_ms: None,
        }
    }

    #[test]
    fn run_ping_aggregate_weights_by_recv() {
        let mut run = MeasurementRunSummary::default();
        run.ping.push(PingSeries {
            target: "a".into(),
            sent: 10,
            recv: 8,
            rtt_ms: PingRtt {
                min: 15.0,
                avg: 20.0,
                p50: 20.0,
                p95: 30.0,
                max: 35.0,
            },
            jitter_ms: 2.0,
            ..PingSeries::default()
        });
        run.ping.push(PingSeries {
            target: "b".into(),
            sent: 10,
            recv: 10,
            rtt_ms: PingRtt {
                min: 40.0,
                avg: 50.0,
                p50: 50.0,
                p95: 80.0,
                max: 90.0,
            },
            jitter_ms: 6.0,
            ..PingSeries::default()
        });
        let aggregate = run_ping_aggregate(&run).unwrap();
        assert_eq!(aggregate.sent, 20);
        assert_eq!(aggregate.recv, 18);
        assert_eq!(aggregate.loss_pct, 10.0);
        assert_eq!(aggregate.p50_ms, Some(36.67));
        assert_eq!(aggregate.p95_ms, Some(57.78));
        assert_eq!(aggregate.jitter_ms, Some(4.22));

        let mut lost = MeasurementRunSummary::default();
        lost.ping.push(PingSeries {
            target: "x".into(),
            sent: 5,
            recv: 0,
            ..PingSeries::default()
        });
        let aggregate = run_ping_aggregate(&lost).unwrap();
        assert_eq!(aggregate.sent, 5);
        assert_eq!(aggregate.loss_pct, 100.0);
        assert_eq!(aggregate.p50_ms, None);

        assert_eq!(run_ping_aggregate(&MeasurementRunSummary::default()), None);
    }

    #[test]
    fn quality_score_v2_from_run_and_stored_quality() {
        let run = single_run(30.0, 50.0, 2.0, 10, 10, Some(50.0));
        let quality = quality_score_v2(&run).unwrap();
        // ping 0.7, jitter 28/30=0.9333, speed 0.5, stability 1.0
        // (0.245 + 0.1866667 + 0.125 + 0.2) * 10 = 7.566667 -> 7.57
        assert_eq!(quality.total, 7.57);
        assert_eq!(quality.components.ping, Some(0.7));
        assert_eq!(quality.components.jitter, Some(0.9333));
        assert_eq!(quality.components.speed, Some(0.5));
        assert_eq!(quality.components.stability, Some(1.0));

        let empty = MeasurementRunSummary::default();
        assert_eq!(quality_score_v2(&empty), None);
        assert_eq!(run_quality_score(&empty), None);

        let mut stored = run.clone();
        stored.quality = Some(QualityScore {
            total: 5.5,
            components: QualityComponents::default(),
        });
        assert_eq!(run_quality_score(&stored).unwrap().total, 5.5);
        assert_eq!(run_quality_score(&run).unwrap().total, 7.57);
    }

    #[test]
    fn score_v2_strategy_formula() {
        let score = score_v2(&ScoreV2Input {
            p50_ms: 100.0,
            jitter_ms: 20.0,
            max_mbps: 10.0,
            stability: 0.5,
        });
        assert_eq!(score.latency, 0.8);
        assert_eq!(score.jitter, 0.8);
        assert_eq!(score.throughput, 0.2);
        assert_eq!(score.stability, 0.5);
        assert_eq!(score.total, 0.635);

        let best = score_v2(&ScoreV2Input {
            p50_ms: 0.0,
            jitter_ms: 0.0,
            max_mbps: 100.0,
            stability: 1.0,
        });
        assert_eq!(best.total, 1.0);
        let worst = score_v2(&ScoreV2Input {
            p50_ms: 1000.0,
            jitter_ms: 1000.0,
            max_mbps: 0.0,
            stability: 0.0,
        });
        assert_eq!(worst.total, 0.0);
        let clamped = score_v2(&ScoreV2Input {
            p50_ms: -5.0,
            jitter_ms: -5.0,
            max_mbps: f64::NAN,
            stability: 2.0,
        });
        assert_eq!(clamped.total, 0.8);
    }

    #[test]
    fn compare_runs_better_worse_same_and_thresholds() {
        let slow = single_run(40.0, 60.0, 5.0, 10, 10, Some(40.0));
        let fast = single_run(30.0, 55.0, 4.0, 10, 10, Some(55.0));

        let better = compare_runs(&slow, &fast);
        assert_eq!(better.verdict, CompareVerdict::Better);
        assert_eq!(better.delta.ping_p50_ms, Some(-10.0));
        assert_eq!(better.delta.ping_p95_ms, Some(-5.0));
        assert_eq!(better.delta.jitter_ms, Some(-1.0));
        assert_eq!(better.delta.down_mbps, Some(15.0));
        assert_eq!(better.delta.quality, Some(0.79));
        assert!(
            better.summary.starts_with("Стало лучше:"),
            "{}",
            better.summary
        );
        assert!(
            better.summary.contains("пинг p50 -10.0 мс"),
            "{}",
            better.summary
        );
        assert!(
            better.summary.contains("скорость ↓ +15.0 Мбит/с"),
            "{}",
            better.summary
        );

        let worse = compare_runs(&fast, &slow);
        assert_eq!(worse.verdict, CompareVerdict::Worse);
        assert_eq!(worse.delta.ping_p50_ms, Some(10.0));
        assert!(
            worse.summary.starts_with("Стало хуже:"),
            "{}",
            worse.summary
        );

        // Подпороговые изменения → same и пустой список изменений.
        let almost = single_run(41.0, 60.0, 5.0, 10, 10, Some(40.0));
        let same = compare_runs(&slow, &almost);
        assert_eq!(same.verdict, CompareVerdict::Same);
        assert_eq!(same.delta.ping_p50_ms, Some(1.0));
        assert_eq!(
            same.summary,
            "Без существенных изменений (в пределах порога)."
        );

        // Скорость: +3 Мбит/с от 40 — ниже порога max(1, 10%) = 4.
        let slightly_faster = single_run(40.0, 60.0, 5.0, 10, 10, Some(43.0));
        let same = compare_runs(&slow, &slightly_faster);
        assert_eq!(same.verdict, CompareVerdict::Same);
        assert_eq!(same.delta.down_mbps, Some(3.0));
        assert!(same.summary.starts_with("Без "), "{}", same.summary);
    }

    #[test]
    fn compare_runs_quality_tiebreak_conflict_and_no_data() {
        let a = MeasurementRunSummary {
            quality: Some(QualityScore {
                total: 5.0,
                ..QualityScore::default()
            }),
            ..MeasurementRunSummary::default()
        };
        let b = MeasurementRunSummary {
            quality: Some(QualityScore {
                total: 6.0,
                ..QualityScore::default()
            }),
            ..MeasurementRunSummary::default()
        };
        let result = compare_runs(&a, &b);
        assert_eq!(result.verdict, CompareVerdict::Better);
        assert_eq!(result.delta.quality, Some(1.0));
        assert_eq!(result.summary, "Стало лучше: оценка 5.0 → 6.0.");
        let reverse = compare_runs(&b, &a);
        assert_eq!(reverse.verdict, CompareVerdict::Worse);

        // Конфликт: пинг лучше (+3), скорость хуже (-3) → голоса 0, оценка +0.10 < 0.3 → same.
        let before = single_run(40.0, 60.0, 5.0, 10, 10, Some(40.0));
        let after = single_run(30.0, 60.0, 5.0, 10, 10, Some(30.0));
        let conflicted = compare_runs(&before, &after);
        assert_eq!(conflicted.verdict, CompareVerdict::Same);
        assert!(
            conflicted
                .summary
                .starts_with("Без однозначного изменения:"),
            "{}",
            conflicted.summary
        );
        assert!(conflicted.summary.contains("пинг p50 -10.0 мс"));
        assert!(conflicted.summary.contains("скорость ↓ -10.0 Мбит/с"));

        let empty_a = MeasurementRunSummary::default();
        let empty_b = MeasurementRunSummary::default();
        let result = compare_runs(&empty_a, &empty_b);
        assert_eq!(result.verdict, CompareVerdict::Same);
        assert_eq!(result.delta, CompareDelta::default());
        assert_eq!(
            result.summary,
            "Недостаточно данных для сравнения: нет общих метрик."
        );
    }

    #[test]
    fn parse_rfc3339_utc_fixed_vectors() {
        assert_eq!(parse_rfc3339_utc_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_seconds("2026-12-27T10:00:00Z"),
            Some(1_798_365_600)
        );
        assert_eq!(
            parse_rfc3339_utc_seconds("2026-12-27T10:00:00.123Z"),
            Some(1_798_365_600)
        );
        assert_eq!(
            parse_rfc3339_utc_seconds("2000-02-29T00:00:00Z"),
            Some(951_782_400)
        );
        for bad in [
            "",
            "2026-12-27",
            "2026-12-27 10:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-12-27T24:00:00Z",
            "2026-12-27T10:00:00",
            "2026-12-27T10:00:00+03:00",
            "2026-12-27T10:00:00.Z",
            "2026-12-27T10:00:00.12aZ",
            "2026-12-27T10:00:0éZ",
            "2026-12-27T10:00:00Я",
        ] {
            assert_eq!(parse_rfc3339_utc_seconds(bad), None, "bad={bad}");
        }
    }

    #[test]
    fn fit_run_summary_is_noop_for_small_run() {
        let run = single_run(30.0, 50.0, 2.0, 10, 10, Some(50.0));
        let mut fitted = run.clone();
        let outcome = fit_run_summary(&mut fitted);
        assert!(!outcome.trimmed);
        assert_eq!(fitted, run);
        assert_eq!(outcome.bytes, serde_json::to_vec(&fitted).unwrap().len());
        assert!(outcome.bytes <= MAX_RUN_SUMMARY_BYTES);
    }

    fn huge_summary() -> MeasurementRunSummary {
        let mut run = MeasurementRunSummary::new(
            MeasurementKind::Full,
            "2026-12-31T10:00:00Z",
            "np-1234567890abcdef",
        );
        run.id = "r".repeat(300);
        run.route_snapshot.strategy_id = Some("s".repeat(300));
        for index in 0..40 {
            run.ping.push(build_ping_series(
                format!("target-{index}-{}", "x".repeat(200)),
                Some("icmp".into()),
                ProbeFamily::V4,
                10,
                &[10.0, 20.0, 30.0],
            ));
        }
        for index in 0..40 {
            run.dns.push(DnsBenchEntry {
                resolver: format!("resolver-{index}-{}", "y".repeat(200)),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(30.0),
                p95_ms: Some(40.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: Some("e".repeat(300)),
            });
        }
        run.mtu = Some(MtuResult {
            iface_mtu: Some(1500),
            pmtu_by_target: (0..40)
                .map(|index| (format!("host-{index}-{}", "z".repeat(200)), 1400))
                .collect(),
            recommended: Some(1400),
        });
        run.trace = Some(RouteResult {
            target: "t".repeat(300),
            hops: (0..60)
                .map(|index| TraceHop {
                    ttl: (index + 1) as u8,
                    addr: Some(format!("10.0.0.{index}-{}", "a".repeat(200))),
                    rtt_ms: Some(1.0),
                    loss_pct: Some(0.0),
                })
                .collect(),
            note: Some("n".repeat(300)),
        });
        run.speed = Some(SpeedResult {
            down_mbps: 50.0,
            up_mbps: Some(10.0),
            idle_rtt_ms: Some(20.0),
            loaded_rtt_ms: Some(25.0),
            bufferbloat_delta_ms: Some(5.0),
            grade: Some(BufferbloatGrade::A),
            endpoint: "e".repeat(300),
            bytes: 10_000_000,
            duration_ms: 1500,
        });
        run.notes = (0..20)
            .map(|index| format!("note-{index}-{}", "n".repeat(300)))
            .collect();
        run
    }

    #[test]
    fn fit_run_summary_trims_huge_run_to_limit() {
        let mut run = huge_summary();
        let outcome = fit_run_summary(&mut run);
        assert!(outcome.trimmed);
        assert!(
            outcome.bytes <= MAX_RUN_SUMMARY_BYTES,
            "bytes={}",
            outcome.bytes
        );
        assert_eq!(outcome.bytes, serde_json::to_vec(&run).unwrap().len());
        assert!(run.id.chars().count() <= 64);
        assert!(run.notes.len() <= MAX_NOTES);
        assert!(run
            .notes
            .iter()
            .all(|note| note.chars().count() <= MAX_NOTE_CHARS));
        assert!(run.ping.len() <= MAX_PING_SERIES);
        assert!(run
            .ping
            .iter()
            .all(|series| series.target.chars().count() <= MAX_TEXT_CHARS));
        assert!(run.dns.len() <= MAX_DNS_ENTRIES);
        assert!(run
            .dns
            .iter()
            .all(|entry| entry.resolver.chars().count() <= MAX_TEXT_CHARS));
        assert!(run
            .trace
            .as_ref()
            .is_none_or(|trace| trace.hops.len() <= MAX_TRACE_HOPS));
        assert!(run
            .mtu
            .as_ref()
            .is_none_or(|mtu| mtu.pmtu_by_target.len() <= MAX_MTU_TARGETS));

        // Невалидная длина бакетов нормализуется к пустому вектору.
        let mut bad_buckets = single_run(30.0, 50.0, 2.0, 10, 10, None);
        bad_buckets.ping[0].buckets_ms = vec![1, 2, 3];
        let outcome = fit_run_summary(&mut bad_buckets);
        assert!(outcome.trimmed);
        assert!(bad_buckets.ping[0].buckets_ms.is_empty());
    }

    #[test]
    fn fit_run_summary_to_custom_limits() {
        let mut run = single_run(30.0, 50.0, 2.0, 10, 10, Some(50.0));
        run.notes = vec!["a".repeat(MAX_NOTE_CHARS), "b".repeat(MAX_NOTE_CHARS)];
        run.trace = Some(RouteResult {
            target: "1.1.1.1".into(),
            hops: (0..10)
                .map(|index| TraceHop {
                    ttl: index + 1,
                    addr: Some(format!("10.0.0.{index}")),
                    rtt_ms: Some(2.0),
                    loss_pct: None,
                })
                .collect(),
            note: None,
        });
        let outcome = fit_run_summary_to(&mut run, 512);
        assert!(outcome.trimmed);
        assert!(outcome.bytes <= 512, "bytes={}", outcome.bytes);
        assert_eq!(outcome.bytes, serde_json::to_vec(&run).unwrap().len());
        // Экстремально малый лимит не паникует и не зацикливается.
        let mut run = huge_summary();
        let outcome = fit_run_summary_to(&mut run, 10);
        assert!(outcome.trimmed);
        let _ = outcome.bytes;
    }
}
