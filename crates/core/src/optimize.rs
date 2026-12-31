//! Чистое ядро оптимизатора M6.1 (T6.1.7a): планировщик предложений,
//! оценка эффекта «до/после» по анти-плацебо порогам §5.3 и state machine
//! применения/подтверждения/отката. Без I/O, WinAPI, сети и реальных side
//! effects: фактические изменения выполняет [`OptimizeActionBackend`]
//! (реализация — в daemon, в тестах — mock).
//!
//! # Планировщик ([`plan_proposals`])
//!
//! Детерминированный порядок: `QuicPolicy` → `Mtu` → `TcpDefaults` →
//! `Strategy`; идентификаторы `prop-<run_id|now_ms>-<n>` (n с 1).
//!
//! - **QuicPolicy:** политика `fake`, в `run.ping` есть серия `youtube` с
//!   `p50 > QUIC_SLOW_P50_MS` (500 мс) → `SetQuicPolicy { BlockUdp443 }`
//!   (Low, обратно, без доп. подтверждения); `before = {"quic_policy":"fake"}`.
//!   При `block_udp443`, отсутствии серии `youtube` или `p50 ≤ 500` — нет.
//! - **Mtu:** `run.mtu.recommended = Some(m)`, `m ≥ 1280`, MTU интерфейса
//!   (`run.mtu.iface_mtu` или `ctx.iface_mtu`) `Some(mt)` и `m < mt` →
//!   `SetInterfaceMtu { interface_luid_hash, mtu: m }` (Medium, требует
//!   подтверждения, авто-откат 120 с); `before = {"interface_mtu": mt,
//!   "iface_luid_hash": ...}`. Иначе — нет.
//! - **TcpDefaults:** `tcp_autotuninglevel` непустой и (trim, без учёта
//!   регистра) не `normal` → `ResetTcpParameter { name: "autotuninglevel",
//!   value: "normal" }` (Medium, требует подтверждения, 120 с); `before =
//!   {"autotuninglevel": "<текущее>"}`. Параметры `timestamps`/`rss`/`ecn`/
//!   `qos` и значения `restricted`/`disabled` не предлагаются (S5 No‑Go).
//! - **Strategy:** `active_strategy` и `active_score_v2 = Some(a)` заданы;
//!   альтернатива (не равная активной) с конечным `score_v2 > 0` и
//!   `score_v2 ≥ a·1.10` → лучшая (максимум `score_v2`, при равенстве —
//!   лексикографически меньший `id`) → `ReapplyStrategy { strategy_id:
//!   Some(id), recompose: false }` (Low, без доп. подтверждения, 60 с);
//!   `before = {"strategy_id": active}`. Запас < 10% или `active_score_v2`
//!   `None` — нет.
//! - Зарезервированные действия M6.2/M6.3 (`DnsGuard`, `PreferIpv4`,
//!   `Server`, `GameExclude`, `QosGame`) планировщик не предлагает.
//!
//! # Оценка эффекта ([`evaluate_effect`])
//!
//! - Пинг/джиттер (p50): улучшение, если `after ≤ before·0.90` **или**
//!   `after ≤ before − 3.0` мс (пороги [`PING_IMPROVE_REL`] и
//!   [`PING_IMPROVE_FLOOR_MS`], граница включительна, допуск 1e-9 на
//!   округление f64).
//! - Скорость: `after ≥ before·1.10` **и** `after ≥ before + 1.0` Мбит/с
//!   ([`SPEED_IMPROVE_REL`], [`SPEED_IMPROVE_FLOOR_MBPS`]).
//! - Качество (0..10): `after ≥ before·1.10` **и** `after ≥ before + 0.3`
//!   ([`QUALITY_IMPROVE_REL`], [`QUALITY_IMPROVE_FLOOR`]); берётся
//!   `run.quality`, а если не сохранена — `quality_score_v2`.
//! - Контроль: серии `gateway`/`dns`, присутствующие в обоих замерах;
//!   взвешенный по `recv` p50 не должен вырасти более чем на 5%
//!   ([`CONTROL_DEGRADATION_PCT`]; ровно +5% допустимо, если контроль
//!   перестал отвечать — ухудшение). Нет контрольных серий — контроль не
//!   учитывается. Для `ResetTcpParameter`, если контрольных серий нет,
//!   используется оценка качества (падение > 5% — ухудшение).
//! - `SetQuicPolicy`: цель — p50 серии `youtube`; нет серии — false.
//! - `ReapplyStrategy`: цель — оценка качества; нет — false.
//! - `SetInterfaceMtu`: `after.mtu` обязателен и содержит данные; эффект
//!   подтверждён, если (рекомендация PMTU `before.recommended = Some(..)` →
//!   `after.recommended = None`) **или** (суммарные потери на целях
//!   `youtube`/`dns` при `before.loss > 0` снизились ≥ 50%,
//!   [`MTU_LOSS_REDUCTION`]), и контроль не ухудшен.
//! - `ResetTcpParameter`: цель — агрегированный p50 или p50 `youtube`
//!   (порог пинга) **или** скорость down (порог скорости), контроль не
//!   ухудшен.
//! - Зарезервированные действия: `confirmed = false`, summary «Действие
//!   пока не поддерживается в M6.1».
//!
//! Метрики [`EffectVerdict::metrics`] — стабильные ключи: `youtube_p50_before_ms`,
//! `youtube_p50_after_ms`, `youtube_change_pct`, `control_before_ms`,
//! `control_after_ms`, `control_change_pct`, `quality_before`, `quality_after`,
//! `quality_change_pct`, `quality_delta`, `mtu_recommended_before`,
//! `mtu_recommended_after`, `target_loss_before_pct`, `target_loss_after_pct`,
//! `ping_p50_before_ms`, `ping_p50_after_ms`, `down_before_mbps`,
//! `down_after_mbps`.
//!
//! # State machine ([`OptimizeEngine`])
//!
//! - `apply(proposal, before_run_id, confirm, backend, now)` — `confirm =
//!   false` → [`OptimizeError::ConfirmationRequired`]; уже есть pending →
//!   [`OptimizeError::Conflict`]; зарезервированное действие →
//!   [`OptimizeError::Unsupported`]; несовпадение `kind` и `action.kind()` →
//!   [`OptimizeError::InvalidProposal`]. Создаёт запись `Applying` с
//!   `rollback_at = now + rollback_delay_secs(proposal)` ([`QuicPolicy`]/
//!   [`Strategy`] — 60 с, `Mtu`/`TcpDefaults` — 120 с), вызывает
//!   `backend.apply`. Успех → `PendingKeep` + `pending`/`record`. Ошибка
//!   `apply`: движок пытается `backend.rollback`; успех → запись
//!   `RolledBack`/`RolledBackError` + `error`, ошибка отката →
//!   `RollbackFailed`/`RollbackFailed`. **Решение:** результат ошибки
//!   применения/отката возвращается как `Ok(record)` (состояние и исход — в
//!   записи, как требует §5.7: «результат отката/эффекта — в
//!   `OptimizeRecord.state/outcome`, не в `ErrorCode`»), запись остаётся в
//!   `record()`/`last()`.
//! - `validate(record_id, before_run, after_run, backend, now)` — требует
//!   pending `PendingKeep` с тем же `id` (нет pending → `NotFound`,
//!   чужой `id` или другое состояние → `Conflict`). Заполняет
//!   `after_run_id`, `effect_confirmed`, `effect_summary`. Эффект
//!   подтверждён → запись остаётся `PendingKeep` (ждём `keep`/таймер);
//!   не подтверждён → `backend.rollback`: успех → `RolledBack`/
//!   `RolledBackNoEffect`, ошибка → `RollbackFailed`/`RollbackFailed` +
//!   `error`; `pending` очищается, `finished_at = now`.
//! - `keep(record_id, now)` — только `PendingKeep` → `Kept`/`Kept`,
//!   `finished_at = now`, `pending = None`.
//! - `rollback(record_id, backend, now)` — ручной откат `PendingKeep` →
//!   успех `RolledBack`/`RolledBackByUser`, ошибка `RollbackFailed`/
//!   `RollbackFailed` + `error`; `pending = None`.
//! - `tick(now, backend)` — если pending `PendingKeep` и `now ≥ дедлайна`
//!   (внутренний `SystemTime` или `rollback_at` после `restore`) →
//!   авто-откат: успех `RolledBack`/`RolledBackTimeout`, ошибка
//!   `RollbackFailed`; возвращает запись.
//! - `recover_pending(record, backend, now)` — восстановление после
//!   рестарта daemon: для `Applying`/`PendingKeep` выполняет `rollback`
//!   (успех → `RolledBack`/`RolledBackTimeout`, ошибка → `RollbackFailed`/
//!   `RollbackFailed` + `error`), `finished_at = now`; для терминальных
//!   состояний возвращает запись без изменений и без вызова backend.
//!   `recover(&mut self, ...)` дополнительно сохраняет результат в движке;
//!   `restore(record)` восстанавливает последнюю/pending-запись из
//!   хранилища без side effects.
//! - Времена — RFC3339 UTC через `common::format_rfc3339_utc`; `now:
//!   SystemTime` инжектируется для тестируемости.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use perehod_common::metrics::MeasurementRunSummary;
use perehod_common::{
    format_rfc3339_utc, EffectVerdict, OptimizeAction, OptimizeOutcome, OptimizeProposal,
    OptimizeProposalKind, OptimizeRecord, OptimizeState, QuicPolicy, RiskLevel,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::metrics::{parse_rfc3339_utc_seconds, run_ping_aggregate, run_quality_score};

/// Порог «медленного» p50 YouTube (мс) для предложения сменить QUIC на TCP.
pub const QUIC_SLOW_P50_MS: f64 = 500.0;
/// Относительное улучшение пинга/джиттера (10%) для подтверждения эффекта.
pub const PING_IMPROVE_REL: f64 = 0.10;
/// Абсолютное улучшение пинга/джиттера (мс) для подтверждения эффекта.
pub const PING_IMPROVE_FLOOR_MS: f64 = 3.0;
/// Допустимая деградация контрольной метрики (5%).
pub const CONTROL_DEGRADATION_PCT: f64 = 0.05;
/// Относительный прирост скорости down (10%) для подтверждения эффекта.
pub const SPEED_IMPROVE_REL: f64 = 0.10;
/// Абсолютный прирост скорости down (Мбит/с) для подтверждения эффекта.
pub const SPEED_IMPROVE_FLOOR_MBPS: f64 = 1.0;
/// Относительный прирост оценки качества (10%) для подтверждения эффекта.
pub const QUALITY_IMPROVE_REL: f64 = 0.10;
/// Абсолютный прирост оценки качества (баллы 0..10) для подтверждения эффекта.
pub const QUALITY_IMPROVE_FLOOR: f64 = 0.3;
/// Минимальный запас `score_v2` альтернативной стратегии относительно активной (10%).
pub const STRATEGY_SCORE_IMPROVE_REL: f64 = 0.10;
/// Минимальное снижение потерь на целевых сериях для подтверждения эффекта MTU (50%).
pub const MTU_LOSS_REDUCTION: f64 = 0.5;
/// Минимально допустимый MTU при оптимизации (байт, IPv6-минимум 1280).
pub const MIN_OPTIMIZE_MTU: u32 = 1280;
/// Таймаут «Оставить» для системных изменений (MTU/TCP), секунд.
pub const OPTIMIZE_ROLLBACK_SECS: u64 = 120;
/// Таймаут «Оставить» для низкорисковых действий (QUIC/стратегия), секунд.
pub const OPTIMIZE_ROLLBACK_LOW_RISK_SECS: u64 = 60;
/// Идентификатор целевой серии пинга YouTube в `MeasurementRunSummary.ping`.
pub const YOUTUBE_TARGET: &str = "youtube";
/// Идентификаторы контрольных серий пинга.
pub const CONTROL_TARGETS: [&str; 2] = ["gateway", "dns"];
/// Идентификаторы целевых серий для оценки потерь MTU.
pub const MTU_TARGETS: [&str; 2] = ["youtube", "dns"];

/// Допуск сравнения f64 на границе порогов (округление).
const OPTIMIZE_EPS: f64 = 1e-9;

/// Кандидат-альтернатива активной стратегии для [`PlanContext`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StrategyAlternative {
    /// Идентификатор стратегии.
    pub id: String,
    /// Оценка `score_v2` (0..1) по последним замерам.
    pub score_v2: f64,
}

/// Вход планировщика [`plan_proposals`].
#[derive(Debug, Clone, Default)]
pub struct PlanContext<'a> {
    /// Последний замер (если есть).
    pub run: Option<&'a MeasurementRunSummary>,
    /// Текущая политика QUIC.
    pub quic_policy: QuicPolicy,
    /// Идентификатор активной стратегии.
    pub active_strategy: Option<&'a str>,
    /// `score_v2` активной стратегии (0..1); без него стратегия не предлагается.
    pub active_score_v2: Option<f64>,
    /// Альтернативные стратегии с известным `score_v2` (не активные).
    pub alternative_strategies: Vec<StrategyAlternative>,
    /// Хэш LUID активного интерфейса (для `SetInterfaceMtu`; по умолчанию `active`).
    pub iface_luid_hash: Option<&'a str>,
    /// MTU активного интерфейса, если известен вне замера.
    pub iface_mtu: Option<u32>,
    /// Текущее значение `netsh interface tcp show global` (`autotuninglevel`).
    pub tcp_autotuninglevel: Option<&'a str>,
    /// Текущее время в Unix-мс (для id, если нет `run_id`).
    pub now_ms: u64,
    /// Идентификатор замера (для id предложений).
    pub run_id: Option<&'a str>,
}

impl<'a> PlanContext<'a> {
    /// Пустой контекст с заданной политикой QUIC и временем.
    pub fn new(quic_policy: QuicPolicy, now_ms: u64) -> Self {
        Self {
            quic_policy,
            now_ms,
            ..Self::default()
        }
    }
}

/// Планирует предложения оптимизации по последнему замеру и контексту.
///
/// Детерминированный порядок: `QuicPolicy`, `Mtu`, `TcpDefaults`, `Strategy`;
/// идентификаторы `prop-<run_id|now_ms>-<n>` (n с 1 только для выданных
/// предложений). Зарезервированные действия M6.2/M6.3 не предлагаются.
pub fn plan_proposals(ctx: &PlanContext<'_>) -> Vec<OptimizeProposal> {
    let base = proposal_id_base(ctx);
    let mut proposals = Vec::new();
    let mut seq: u32 = 0;
    let mut push = |mut proposal: OptimizeProposal| {
        seq += 1;
        proposal.id = format!("prop-{base}-{seq}");
        proposals.push(proposal);
    };
    if let Some(proposal) = quic_proposal(ctx) {
        push(proposal);
    }
    if let Some(proposal) = mtu_proposal(ctx) {
        push(proposal);
    }
    if let Some(proposal) = tcp_defaults_proposal(ctx) {
        push(proposal);
    }
    if let Some(proposal) = strategy_proposal(ctx) {
        push(proposal);
    }
    proposals
}

fn proposal_id_base(ctx: &PlanContext<'_>) -> String {
    let run_id = ctx.run_id.filter(|value| !value.is_empty()).or_else(|| {
        ctx.run
            .map(|run| run.id.as_str())
            .filter(|value| !value.is_empty())
    });
    match run_id {
        Some(value) => value.to_owned(),
        None => ctx.now_ms.to_string(),
    }
}

fn quic_proposal(ctx: &PlanContext<'_>) -> Option<OptimizeProposal> {
    if ctx.quic_policy != QuicPolicy::Fake {
        return None;
    }
    let run = ctx.run?;
    let p50 = series_p50(run, YOUTUBE_TARGET)?;
    if p50 <= QUIC_SLOW_P50_MS {
        return None;
    }
    Some(OptimizeProposal {
        id: String::new(),
        kind: OptimizeProposalKind::QuicPolicy,
        title: "Переключить QUIC на TCP".to_owned(),
        reason: format!(
            "Задержка p50 до YouTube {:.1} мс выше порога {:.0} мс при политике QUIC fake: похоже, QUIC тормозит или режется провайдером.",
            p50, QUIC_SLOW_P50_MS
        ),
        expected_effect: "YouTube через TCP: ниже задержка/стабильнее, если провайдер режет QUIC"
            .to_owned(),
        risk: RiskLevel::Low,
        reversible: true,
        requires_confirm: false,
        before: json!({"quic_policy": ctx.quic_policy.as_str()}),
        action: OptimizeAction::SetQuicPolicy {
            policy: QuicPolicy::BlockUdp443,
        },
    })
}

fn mtu_proposal(ctx: &PlanContext<'_>) -> Option<OptimizeProposal> {
    let run = ctx.run?;
    let mtu = run.mtu.as_ref()?;
    let recommended = mtu.recommended?;
    if recommended < MIN_OPTIMIZE_MTU {
        return None;
    }
    let new_mtu = u16::try_from(recommended).ok()?;
    let iface_mtu = mtu.iface_mtu.or(ctx.iface_mtu)?;
    if recommended >= iface_mtu {
        return None;
    }
    let luid_hash = ctx.iface_luid_hash.unwrap_or("active").to_owned();
    let matched: Vec<&str> = mtu
        .pmtu_by_target
        .iter()
        .filter(|(_, value)| **value == recommended)
        .map(|(key, _)| key.as_str())
        .collect();
    let targets_text = if matched.is_empty() {
        "замера".to_owned()
    } else {
        matched.join(", ")
    };
    Some(OptimizeProposal {
        id: String::new(),
        kind: OptimizeProposalKind::Mtu,
        title: format!("Уменьшить MTU до {recommended}"),
        reason: format!(
            "PMTU до целей {targets_text} = {recommended} байт, MTU интерфейса {iface_mtu} байт: возможны фрагментация и потери."
        ),
        expected_effect:
            "Устранит фрагментацию/потери; авто-откат 120 с, если эффект не подтвердится".to_owned(),
        risk: RiskLevel::Medium,
        reversible: true,
        requires_confirm: true,
        before: json!({"interface_mtu": iface_mtu, "iface_luid_hash": luid_hash}),
        action: OptimizeAction::SetInterfaceMtu {
            interface_luid_hash: luid_hash.clone(),
            mtu: new_mtu,
        },
    })
}

fn tcp_defaults_proposal(ctx: &PlanContext<'_>) -> Option<OptimizeProposal> {
    let current = ctx.tcp_autotuninglevel?.trim();
    if current.is_empty() || current.eq_ignore_ascii_case("normal") {
        return None;
    }
    Some(OptimizeProposal {
        id: String::new(),
        kind: OptimizeProposalKind::TcpDefaults,
        title: "Вернуть автоподбор TCP в норму (normal)".to_owned(),
        reason: format!(
            "Сейчас autotuninglevel = «{current}» — отклонение от дефолта Windows (normal); возвращаем безопасное значение."
        ),
        expected_effect: "Сброс к дефолту Windows; другие параметры (timestamps/RSS/QoS) не трогаем (S5)"
            .to_owned(),
        risk: RiskLevel::Medium,
        reversible: true,
        requires_confirm: true,
        before: json!({"autotuninglevel": current}),
        action: OptimizeAction::ResetTcpParameter {
            name: "autotuninglevel".to_owned(),
            value: "normal".to_owned(),
        },
    })
}

fn strategy_proposal(ctx: &PlanContext<'_>) -> Option<OptimizeProposal> {
    let active_id = ctx.active_strategy.filter(|value| !value.is_empty())?;
    let active_score = ctx
        .active_score_v2
        .filter(|value| value.is_finite() && *value >= 0.0)?;
    let threshold = active_score * (1.0 + STRATEGY_SCORE_IMPROVE_REL);
    let mut best: Option<&StrategyAlternative> = None;
    for alternative in &ctx.alternative_strategies {
        if alternative.id.is_empty() || alternative.id == active_id {
            continue;
        }
        if !alternative.score_v2.is_finite() || alternative.score_v2 <= 0.0 {
            continue;
        }
        if alternative.score_v2 + OPTIMIZE_EPS < threshold {
            continue;
        }
        let better = match best {
            None => true,
            Some(current) => {
                alternative.score_v2 > current.score_v2
                    || (alternative.score_v2 == current.score_v2 && alternative.id < current.id)
            }
        };
        if better {
            best = Some(alternative);
        }
    }
    let best = best?;
    Some(OptimizeProposal {
        id: String::new(),
        kind: OptimizeProposalKind::Strategy,
        title: format!("Переключить стратегию на {}", best.id),
        reason: format!(
            "score_v2 {:.3} против {:.3} (+≥10%)",
            best.score_v2, active_score
        ),
        expected_effect: format!(
            "Лучшее качество по последним замерам; откат на {active_id} при отсутствии эффекта"
        ),
        risk: RiskLevel::Low,
        reversible: true,
        requires_confirm: false,
        before: json!({"strategy_id": active_id}),
        action: OptimizeAction::ReapplyStrategy {
            strategy_id: Some(best.id.clone()),
            recompose: false,
        },
    })
}

fn series_p50(run: &MeasurementRunSummary, target: &str) -> Option<f64> {
    run.ping
        .iter()
        .filter(|series| series.target == target)
        .find_map(|series| {
            let value = series.rtt_ms.p50;
            value.is_finite().then_some(value)
        })
}

fn pct_change(before: f64, after: f64) -> Option<f64> {
    if before.is_finite() && after.is_finite() && before > 0.0 {
        Some((after - before) / before * 100.0)
    } else {
        None
    }
}

/// Улучшение пинга/джиттера: `after ≤ before·0.90` ИЛИ `after ≤ before − 3 мс`.
fn ping_improved(before: f64, after: f64) -> bool {
    if !before.is_finite() || !after.is_finite() || before <= 0.0 || after < 0.0 {
        return false;
    }
    // §5.3: улучшение минимум на max(10%, 3 мс) — нужны оба условия.
    after <= before * (1.0 - PING_IMPROVE_REL) + OPTIMIZE_EPS
        && after <= before - PING_IMPROVE_FLOOR_MS + OPTIMIZE_EPS
}

/// Улучшение скорости down: `after ≥ before·1.10` И `after ≥ before + 1 Мбит/с`.
fn speed_improved(before: f64, after: f64) -> bool {
    if !before.is_finite() || !after.is_finite() || before < 0.0 || after < 0.0 {
        return false;
    }
    after > before
        && after + OPTIMIZE_EPS >= before * (1.0 + SPEED_IMPROVE_REL)
        && after + OPTIMIZE_EPS >= before + SPEED_IMPROVE_FLOOR_MBPS
}

/// Улучшение оценки качества: `after ≥ before·1.10` И `after ≥ before + 0.3`.
fn quality_improved(before: f64, after: f64) -> bool {
    if !before.is_finite() || !after.is_finite() || before < 0.0 || after < 0.0 {
        return false;
    }
    after + OPTIMIZE_EPS >= before * (1.0 + QUALITY_IMPROVE_REL)
        && after + OPTIMIZE_EPS >= before + QUALITY_IMPROVE_FLOOR
}

#[derive(Debug, Default)]
struct ControlCheck {
    compared: bool,
    before_ms: Option<f64>,
    after_ms: Option<f64>,
    change_pct: Option<f64>,
    degraded: bool,
}

fn control_check(before: &MeasurementRunSummary, after: &MeasurementRunSummary) -> ControlCheck {
    let mut matched = false;
    let mut before_weight = 0u64;
    let mut before_sum = 0.0_f64;
    let mut after_weight = 0u64;
    let mut after_sum = 0.0_f64;
    for target in CONTROL_TARGETS {
        let has_before = before.ping.iter().any(|series| series.target == target);
        let has_after = after.ping.iter().any(|series| series.target == target);
        if !has_before || !has_after {
            continue;
        }
        matched = true;
        for series in before.ping.iter().filter(|series| series.target == target) {
            if series.recv > 0 && series.rtt_ms.p50.is_finite() {
                let weight = f64::from(series.recv);
                before_sum += series.rtt_ms.p50 * weight;
                before_weight += u64::from(series.recv);
            }
        }
        for series in after.ping.iter().filter(|series| series.target == target) {
            if series.recv > 0 && series.rtt_ms.p50.is_finite() {
                let weight = f64::from(series.recv);
                after_sum += series.rtt_ms.p50 * weight;
                after_weight += u64::from(series.recv);
            }
        }
    }
    if !matched {
        return ControlCheck::default();
    }
    let before_ms = (before_weight > 0).then(|| before_sum / before_weight as f64);
    let after_ms = (after_weight > 0).then(|| after_sum / after_weight as f64);
    let degraded = match (before_ms, after_ms) {
        (Some(before_value), Some(after_value)) => {
            after_value > before_value * (1.0 + CONTROL_DEGRADATION_PCT) + OPTIMIZE_EPS
        }
        (Some(_), None) => true,
        _ => false,
    };
    let change_pct = match (before_ms, after_ms) {
        (Some(before_value), Some(after_value)) => pct_change(before_value, after_value),
        _ => None,
    };
    ControlCheck {
        compared: true,
        before_ms,
        after_ms,
        change_pct,
        degraded,
    }
}

fn insert_opt(metrics: &mut BTreeMap<String, f64>, key: &str, value: Option<f64>) {
    if let Some(value) = value.filter(|value| value.is_finite()) {
        metrics.insert(key.to_owned(), value);
    }
}

fn control_metrics(metrics: &mut BTreeMap<String, f64>, control: &ControlCheck) {
    insert_opt(metrics, "control_before_ms", control.before_ms);
    insert_opt(metrics, "control_after_ms", control.after_ms);
    insert_opt(metrics, "control_change_pct", control.change_pct);
}

fn control_degraded_text(control: &ControlCheck) -> String {
    match (control.before_ms, control.after_ms) {
        (Some(before_value), Some(after_value)) => format!(
            "контроль ухудшился более чем на 5% ({:.1} → {:.1} мс)",
            before_value, after_value
        ),
        (Some(before_value), None) => {
            format!("контроль перестал отвечать (было {:.1} мс)", before_value)
        }
        _ => "контроль ухудшился более чем на 5%".to_owned(),
    }
}

/// Суммарные потери (%) на целевых сериях `youtube`/`dns`, присутствующих в
/// обоих замерах: `(потери_до, потери_после)`.
fn target_loss(
    before: &MeasurementRunSummary,
    after: &MeasurementRunSummary,
) -> Option<(f64, f64)> {
    let mut matched = false;
    let mut before_sent = 0u64;
    let mut before_recv = 0u64;
    let mut after_sent = 0u64;
    let mut after_recv = 0u64;
    for target in MTU_TARGETS {
        let has_before = before
            .ping
            .iter()
            .any(|series| series.target == target && series.sent > 0);
        let has_after = after
            .ping
            .iter()
            .any(|series| series.target == target && series.sent > 0);
        if !has_before || !has_after {
            continue;
        }
        matched = true;
        for series in before
            .ping
            .iter()
            .filter(|series| series.target == target && series.sent > 0)
        {
            before_sent += u64::from(series.sent);
            before_recv += u64::from(series.recv.min(series.sent));
        }
        for series in after
            .ping
            .iter()
            .filter(|series| series.target == target && series.sent > 0)
        {
            after_sent += u64::from(series.sent);
            after_recv += u64::from(series.recv.min(series.sent));
        }
    }
    if !matched || before_sent == 0 || after_sent == 0 {
        return None;
    }
    let before_loss = (before_sent - before_recv) as f64 / before_sent as f64 * 100.0;
    let after_loss = (after_sent - after_recv) as f64 / after_sent as f64 * 100.0;
    Some((before_loss, after_loss))
}

/// Оценивает эффект предложения по замерам «до» и «после» (см. правила модуля).
pub fn evaluate_effect(
    proposal: &OptimizeProposal,
    before: &MeasurementRunSummary,
    after: &MeasurementRunSummary,
) -> EffectVerdict {
    match &proposal.action {
        OptimizeAction::SetQuicPolicy { .. } => evaluate_quic(before, after),
        OptimizeAction::ReapplyStrategy { .. } => evaluate_strategy(before, after),
        OptimizeAction::SetInterfaceMtu { .. } => evaluate_mtu(before, after),
        OptimizeAction::ResetTcpParameter { .. } => evaluate_tcp(before, after),
        _ => EffectVerdict::not_confirmed(
            "Действие пока не поддерживается в M6.1: эффект не оценивается.".to_owned(),
            BTreeMap::new(),
        ),
    }
}

fn evaluate_quic(before: &MeasurementRunSummary, after: &MeasurementRunSummary) -> EffectVerdict {
    let youtube_before = series_p50(before, YOUTUBE_TARGET);
    let youtube_after = series_p50(after, YOUTUBE_TARGET);
    let mut metrics = BTreeMap::new();
    insert_opt(&mut metrics, "youtube_p50_before_ms", youtube_before);
    insert_opt(&mut metrics, "youtube_p50_after_ms", youtube_after);
    if let (Some(before_value), Some(after_value)) = (youtube_before, youtube_after) {
        insert_opt(
            &mut metrics,
            "youtube_change_pct",
            pct_change(before_value, after_value),
        );
    }
    let control = control_check(before, after);
    control_metrics(&mut metrics, &control);

    let (Some(before_value), Some(after_value)) = (youtube_before, youtube_after) else {
        let missing = match (youtube_before.is_none(), youtube_after.is_none()) {
            (true, true) => "до и после изменения",
            (true, false) => "до изменения",
            _ => "после изменения",
        };
        return EffectVerdict::not_confirmed(
            format!("Недостаточно данных: нет серии youtube {missing}."),
            metrics,
        );
    };
    if control.degraded {
        return EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён: {}; YouTube p50 {:.1} → {:.1} мс.",
                control_degraded_text(&control),
                before_value,
                after_value
            ),
            metrics,
        );
    }
    let change = pct_change(before_value, after_value).unwrap_or(0.0);
    if ping_improved(before_value, after_value) {
        EffectVerdict::confirmed(
            format!(
                "YouTube p50 {:.1} → {:.1} мс ({:+.1}%), контроль в норме.",
                before_value, after_value, change
            ),
            metrics,
        )
    } else {
        EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён: YouTube p50 {:.1} → {:.1} мс (нужно ≥10% или ≥3 мс), контроль в норме.",
                before_value, after_value
            ),
            metrics,
        )
    }
}

fn evaluate_strategy(
    before: &MeasurementRunSummary,
    after: &MeasurementRunSummary,
) -> EffectVerdict {
    let quality_before = run_quality_score(before)
        .map(|quality| quality.total)
        .filter(|value| value.is_finite());
    let quality_after = run_quality_score(after)
        .map(|quality| quality.total)
        .filter(|value| value.is_finite());
    let mut metrics = BTreeMap::new();
    insert_opt(&mut metrics, "quality_before", quality_before);
    insert_opt(&mut metrics, "quality_after", quality_after);
    if let (Some(before_value), Some(after_value)) = (quality_before, quality_after) {
        insert_opt(
            &mut metrics,
            "quality_change_pct",
            pct_change(before_value, after_value),
        );
        metrics.insert("quality_delta".to_owned(), after_value - before_value);
    }
    let control = control_check(before, after);
    control_metrics(&mut metrics, &control);

    let (Some(before_value), Some(after_value)) = (quality_before, quality_after) else {
        let missing = match (quality_before.is_none(), quality_after.is_none()) {
            (true, true) => "до и после изменения",
            (true, false) => "до изменения",
            _ => "после изменения",
        };
        return EffectVerdict::not_confirmed(
            format!("Недостаточно данных: оценка качества отсутствует {missing}."),
            metrics,
        );
    };
    if control.degraded {
        return EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён: {}; оценка качества {:.2} → {:.2}.",
                control_degraded_text(&control),
                before_value,
                after_value
            ),
            metrics,
        );
    }
    let change = pct_change(before_value, after_value).unwrap_or(0.0);
    if quality_improved(before_value, after_value) {
        EffectVerdict::confirmed(
            format!(
                "Оценка качества {:.2} → {:.2} ({:+.1}%), контроль в норме.",
                before_value, after_value, change
            ),
            metrics,
        )
    } else {
        EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён: оценка качества {:.2} → {:.2} ({:+.1}%, нужно ≥10% и ≥0.3 балла), контроль в норме.",
                before_value, after_value, change
            ),
            metrics,
        )
    }
}

fn evaluate_mtu(before: &MeasurementRunSummary, after: &MeasurementRunSummary) -> EffectVerdict {
    let mut metrics = BTreeMap::new();
    let before_recommended = before.mtu.as_ref().and_then(|mtu| mtu.recommended);
    insert_opt(
        &mut metrics,
        "mtu_recommended_before",
        before_recommended.map(f64::from),
    );
    let loss = target_loss(before, after);
    if let Some((before_loss, after_loss)) = loss {
        metrics.insert("target_loss_before_pct".to_owned(), before_loss);
        metrics.insert("target_loss_after_pct".to_owned(), after_loss);
    }
    let control = control_check(before, after);
    control_metrics(&mut metrics, &control);

    let Some(after_mtu) = after.mtu.as_ref() else {
        return EffectVerdict::not_confirmed(
            "Нет данных PMTU после изменения: эффект не подтверждён.".to_owned(),
            metrics,
        );
    };
    let after_has_data = !after_mtu.pmtu_by_target.is_empty() || after_mtu.iface_mtu.is_some();
    if !after_has_data {
        return EffectVerdict::not_confirmed(
            "Нет данных PMTU после изменения: эффект не подтверждён.".to_owned(),
            metrics,
        );
    }
    let after_recommended = after_mtu.recommended;
    insert_opt(
        &mut metrics,
        "mtu_recommended_after",
        after_recommended.map(f64::from),
    );
    let pmtu_fixed = before_recommended.is_some() && after_recommended.is_none();
    let loss_improved = match loss {
        Some((before_loss, after_loss)) => {
            before_loss > 0.0
                && after_loss <= before_loss * (1.0 - MTU_LOSS_REDUCTION) + OPTIMIZE_EPS
        }
        None => false,
    };
    let losses_text = match loss {
        Some((before_loss, after_loss)) => format!(
            "потери на целях YouTube/DNS {:.1}% → {:.1}%",
            before_loss, after_loss
        ),
        None => "нет данных потерь на целях YouTube/DNS".to_owned(),
    };
    if control.degraded {
        return EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён: {}; {}.",
                control_degraded_text(&control),
                losses_text
            ),
            metrics,
        );
    }
    if pmtu_fixed {
        let recommendation = before_recommended
            .map(|value| value.to_string())
            .unwrap_or_default();
        return EffectVerdict::confirmed(
            format!(
                "PMTU теперь покрывается MTU интерфейса (рекомендация {recommendation} снята); {losses_text}, контроль в норме."
            ),
            metrics,
        );
    }
    if loss_improved {
        if let Some((before_loss, after_loss)) = loss {
            let reduction = if before_loss > 0.0 {
                (before_loss - after_loss) / before_loss * 100.0
            } else {
                0.0
            };
            return EffectVerdict::confirmed(
                format!(
                    "Потери на целях YouTube/DNS {:.1}% → {:.1}% (снижение {:.0}% ≥50%), контроль в норме.",
                    before_loss, after_loss, reduction
                ),
                metrics,
            );
        }
    }
    let summary = match before_recommended {
        Some(recommendation) => format!(
            "Эффект не подтверждён: рекомендация PMTU {recommendation} осталась; {losses_text}."
        ),
        None => format!(
            "Эффект не подтверждён: {losses_text} (нужно устранение PMTU или снижение потерь ≥50%)."
        ),
    };
    EffectVerdict::not_confirmed(summary, metrics)
}

fn evaluate_tcp(before: &MeasurementRunSummary, after: &MeasurementRunSummary) -> EffectVerdict {
    let mut metrics = BTreeMap::new();
    let aggregate_before = run_ping_aggregate(before)
        .and_then(|aggregate| aggregate.p50_ms)
        .filter(|value| value.is_finite());
    let aggregate_after = run_ping_aggregate(after)
        .and_then(|aggregate| aggregate.p50_ms)
        .filter(|value| value.is_finite());
    insert_opt(&mut metrics, "ping_p50_before_ms", aggregate_before);
    insert_opt(&mut metrics, "ping_p50_after_ms", aggregate_after);
    let youtube_before = series_p50(before, YOUTUBE_TARGET);
    let youtube_after = series_p50(after, YOUTUBE_TARGET);
    insert_opt(&mut metrics, "youtube_p50_before_ms", youtube_before);
    insert_opt(&mut metrics, "youtube_p50_after_ms", youtube_after);
    let down_before = before
        .speed
        .as_ref()
        .map(|speed| speed.down_mbps)
        .filter(|value| value.is_finite());
    let down_after = after
        .speed
        .as_ref()
        .map(|speed| speed.down_mbps)
        .filter(|value| value.is_finite());
    insert_opt(&mut metrics, "down_before_mbps", down_before);
    insert_opt(&mut metrics, "down_after_mbps", down_after);
    let quality_before = run_quality_score(before)
        .map(|quality| quality.total)
        .filter(|value| value.is_finite());
    let quality_after = run_quality_score(after)
        .map(|quality| quality.total)
        .filter(|value| value.is_finite());
    insert_opt(&mut metrics, "quality_before", quality_before);
    insert_opt(&mut metrics, "quality_after", quality_after);

    let aggregate_improved =
        matches!((aggregate_before, aggregate_after), (Some(b), Some(a)) if ping_improved(b, a));
    let youtube_improved =
        matches!((youtube_before, youtube_after), (Some(b), Some(a)) if ping_improved(b, a));
    let ping_ok = aggregate_improved || youtube_improved;
    let speed_ok = matches!((down_before, down_after), (Some(b), Some(a)) if speed_improved(b, a));

    let control = control_check(before, after);
    control_metrics(&mut metrics, &control);
    let mut control_degraded = control.degraded;
    let mut control_fallback_text: Option<String> = None;
    if !control.compared {
        if let (Some(before_value), Some(after_value)) = (quality_before, quality_after) {
            if before_value > 0.0
                && after_value < before_value * (1.0 - CONTROL_DEGRADATION_PCT) - OPTIMIZE_EPS
            {
                control_degraded = true;
                control_fallback_text = Some(format!(
                    "оценка качества ухудшилась более чем на 5% ({:.1} → {:.1})",
                    before_value, after_value
                ));
            }
        }
    }

    let has_ping = (aggregate_before.is_some() && aggregate_after.is_some())
        || (youtube_before.is_some() && youtube_after.is_some());
    let has_speed = down_before.is_some() && down_after.is_some();
    if !has_ping && !has_speed {
        return EffectVerdict::not_confirmed(
            "Недостаточно данных: нет пинга и скорости до и после изменения.".to_owned(),
            metrics,
        );
    }

    let format_ping = |before_value: f64, after_value: f64, label: &str| {
        format!(
            "{label} {:.1} → {:.1} мс ({:+.1}%)",
            before_value,
            after_value,
            pct_change(before_value, after_value).unwrap_or(0.0)
        )
    };
    let ping_part = if aggregate_improved {
        match (aggregate_before, aggregate_after) {
            (Some(b), Some(a)) => format_ping(b, a, "пинг p50"),
            _ => "пинг: нет данных".to_owned(),
        }
    } else if youtube_improved {
        match (youtube_before, youtube_after) {
            (Some(b), Some(a)) => format_ping(b, a, "YouTube p50"),
            _ => "пинг: нет данных".to_owned(),
        }
    } else if let (Some(b), Some(a)) = (aggregate_before, aggregate_after) {
        format_ping(b, a, "пинг p50")
    } else if let (Some(b), Some(a)) = (youtube_before, youtube_after) {
        format_ping(b, a, "YouTube p50")
    } else {
        "пинг: нет данных".to_owned()
    };
    let speed_part = match (down_before, down_after) {
        (Some(b), Some(a)) => format!(
            "скорость ↓ {:.1} → {:.1} Мбит/с ({:+.1}%)",
            b,
            a,
            pct_change(b, a).unwrap_or(0.0)
        ),
        _ => "скорость: нет данных".to_owned(),
    };
    if control_degraded {
        let text = match (&control_fallback_text, control.compared) {
            (Some(text), _) => text.clone(),
            (None, true) => control_degraded_text(&control),
            _ => "контроль ухудшился более чем на 5%".to_owned(),
        };
        return EffectVerdict::not_confirmed(
            format!("Эффект не подтверждён: {text}; {ping_part}; {speed_part}."),
            metrics,
        );
    }
    if ping_ok || speed_ok {
        EffectVerdict::confirmed(
            format!("Эффект подтверждён: {ping_part}; {speed_part}; контроль в норме."),
            metrics,
        )
    } else {
        EffectVerdict::not_confirmed(
            format!(
                "Эффект не подтверждён (нужно ≥10% или ≥3 мс для пинга, ≥10% и ≥1 Мбит/с для скорости): {ping_part}; {speed_part}."
            ),
            metrics,
        )
    }
}

/// Задержка авто-отката «Оставить» для предложения: 60 с для `SetQuicPolicy`/
/// `ReapplyStrategy`, 120 с для системных действий (`SetInterfaceMtu`,
/// `ResetTcpParameter` и зарезервированных).
pub fn rollback_delay_secs(proposal: &OptimizeProposal) -> u64 {
    match &proposal.action {
        OptimizeAction::SetQuicPolicy { .. } | OptimizeAction::ReapplyStrategy { .. } => {
            OPTIMIZE_ROLLBACK_LOW_RISK_SECS
        }
        _ => OPTIMIZE_ROLLBACK_SECS,
    }
}

/// Ошибка API движка оптимизации (не результат отката: исход отката хранится
/// в [`OptimizeRecord`]).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OptimizeError {
    /// Применение без явного подтверждения (`confirm = false`).
    #[error("требуется подтверждение действия")]
    ConfirmationRequired,
    /// Некорректное предложение (например, `kind` не совпадает с действием).
    #[error("некорректное предложение: {0}")]
    InvalidProposal(String),
    /// Конфликт состояния (уже есть pending, чужой `record_id`, не то состояние).
    #[error("конфликт состояния оптимизации: {0}")]
    Conflict(String),
    /// Нет активной записи для `validate`/`keep`/`rollback`.
    #[error("запись оптимизации не найдена: {0}")]
    NotFound(String),
    /// Действие зарезервировано и не поддерживается в M6.1.
    #[error("действие не поддерживается в M6.1: {0}")]
    Unsupported(String),
}

/// Бэкенд фактических изменений (реализация в daemon; в тестах — mock).
///
/// `apply` выполняет действие предложения; `rollback` возвращает состояние по
/// снимку `record.proposal.before`. Ошибки — безопасные тексты без секретов.
pub trait OptimizeActionBackend {
    /// Применяет предложение (идемпотентно к `proposal.before`).
    fn apply(&mut self, proposal: &OptimizeProposal) -> Result<(), String>;
    /// Откатывает применённое предложение по записи (снимок `before`).
    fn rollback(&mut self, record: &OptimizeRecord) -> Result<(), String>;
}

/// Чистая state machine оптимизатора с инжектируемым временем.
#[derive(Debug, Default)]
pub struct OptimizeEngine {
    pending: Option<OptimizeRecord>,
    record: Option<OptimizeRecord>,
    deadline: Option<SystemTime>,
    next_seq: u64,
}

impl OptimizeEngine {
    /// Создаёт пустой движок.
    pub fn new() -> Self {
        Self::default()
    }

    /// Активная (незавершённая) запись, если есть.
    pub fn pending(&self) -> Option<&OptimizeRecord> {
        self.pending.as_ref()
    }

    /// Последняя запись (текущая или завершённая).
    pub fn record(&self) -> Option<&OptimizeRecord> {
        self.record.as_ref()
    }

    /// Синоним [`Self::record`] — последняя запись.
    pub fn last(&self) -> Option<&OptimizeRecord> {
        self.record.as_ref()
    }

    /// Есть ли незавершённая оптимизация.
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Применяет предложение: `Applying` → `backend.apply` → `PendingKeep` с
    /// дедлайном `rollback_at`. См. правила модуля.
    pub fn apply(
        &mut self,
        proposal: &OptimizeProposal,
        before_run_id: &str,
        confirm: bool,
        backend: &mut dyn OptimizeActionBackend,
        now: SystemTime,
    ) -> Result<OptimizeRecord, OptimizeError> {
        if !confirm {
            return Err(OptimizeError::ConfirmationRequired);
        }
        if let Some(pending) = self.pending.as_ref() {
            return Err(OptimizeError::Conflict(format!(
                "уже есть незавершённая оптимизация {} ({})",
                pending.id, pending.state
            )));
        }
        if proposal.kind != proposal.action.kind() {
            return Err(OptimizeError::InvalidProposal(format!(
                "вид {} не совпадает с действием {}",
                proposal.kind,
                proposal.action.kind()
            )));
        }
        if !proposal.action.is_supported_m61() {
            return Err(OptimizeError::Unsupported(
                proposal.kind.as_str().to_owned(),
            ));
        }
        let id = self.next_record_id(now);
        let applied_at = format_rfc3339_utc(now);
        let delay = rollback_delay_secs(proposal);
        let deadline = now.checked_add(Duration::from_secs(delay)).unwrap_or(now);
        let mut record = OptimizeRecord {
            id,
            proposal: proposal.clone(),
            before_run_id: before_run_id.to_owned(),
            after_run_id: None,
            state: OptimizeState::Applying,
            outcome: None,
            applied_at,
            rollback_at: Some(format_rfc3339_utc(deadline)),
            finished_at: None,
            error: None,
            effect_confirmed: None,
            effect_summary: None,
        };
        match backend.apply(proposal) {
            Ok(()) => {
                record.state = OptimizeState::PendingKeep;
                self.record = Some(record.clone());
                self.pending = Some(record.clone());
                self.deadline = Some(deadline);
                Ok(record)
            }
            Err(apply_error) => {
                let finished_at = format_rfc3339_utc(now);
                match backend.rollback(&record) {
                    Ok(()) => {
                        record.state = OptimizeState::RolledBack;
                        record.outcome = Some(OptimizeOutcome::RolledBackError);
                        record.error = Some(apply_error);
                    }
                    Err(rollback_error) => {
                        record.state = OptimizeState::RollbackFailed;
                        record.outcome = Some(OptimizeOutcome::RollbackFailed);
                        record.error = Some(format!(
                            "ошибка применения: {apply_error}; ошибка отката: {rollback_error}"
                        ));
                    }
                }
                record.finished_at = Some(finished_at);
                self.pending = None;
                self.deadline = None;
                self.record = Some(record.clone());
                Ok(record)
            }
        }
    }

    /// Проверяет эффект по замерам «до/после» для pending-записи `PendingKeep`.
    pub fn validate(
        &mut self,
        record_id: &str,
        before_run: &MeasurementRunSummary,
        after_run: &MeasurementRunSummary,
        backend: &mut dyn OptimizeActionBackend,
        now: SystemTime,
    ) -> Result<OptimizeRecord, OptimizeError> {
        let mut record = self.pending_keep_clone(record_id)?;
        let verdict = evaluate_effect(&record.proposal, before_run, after_run);
        record.after_run_id = Some(after_run.id.clone());
        record.effect_confirmed = Some(verdict.confirmed);
        record.effect_summary = Some(verdict.summary);
        if verdict.confirmed {
            self.pending = Some(record.clone());
            self.record = Some(record.clone());
            return Ok(record);
        }
        let finished_at = format_rfc3339_utc(now);
        match backend.rollback(&record) {
            Ok(()) => {
                record.state = OptimizeState::RolledBack;
                record.outcome = Some(OptimizeOutcome::RolledBackNoEffect);
            }
            Err(error) => {
                record.state = OptimizeState::RollbackFailed;
                record.outcome = Some(OptimizeOutcome::RollbackFailed);
                record.error = Some(format!("откат после неподтверждённого эффекта: {error}"));
            }
        }
        record.finished_at = Some(finished_at);
        self.pending = None;
        self.deadline = None;
        self.record = Some(record.clone());
        Ok(record)
    }

    /// Оставляет изменение (`PendingKeep` → `Kept`).
    pub fn keep(
        &mut self,
        record_id: &str,
        now: SystemTime,
    ) -> Result<OptimizeRecord, OptimizeError> {
        let mut record = self.pending_keep_clone(record_id)?;
        record.state = OptimizeState::Kept;
        record.outcome = Some(OptimizeOutcome::Kept);
        record.finished_at = Some(format_rfc3339_utc(now));
        self.pending = None;
        self.deadline = None;
        self.record = Some(record.clone());
        Ok(record)
    }

    /// Ручной откат `PendingKeep` (`RolledBackByUser` или `RollbackFailed`).
    pub fn rollback(
        &mut self,
        record_id: &str,
        backend: &mut dyn OptimizeActionBackend,
        now: SystemTime,
    ) -> Result<OptimizeRecord, OptimizeError> {
        let mut record = self.pending_keep_clone(record_id)?;
        let finished_at = format_rfc3339_utc(now);
        match backend.rollback(&record) {
            Ok(()) => {
                record.state = OptimizeState::RolledBack;
                record.outcome = Some(OptimizeOutcome::RolledBackByUser);
            }
            Err(error) => {
                record.state = OptimizeState::RollbackFailed;
                record.outcome = Some(OptimizeOutcome::RollbackFailed);
                record.error = Some(format!("ручной откат: {error}"));
            }
        }
        record.finished_at = Some(finished_at);
        self.pending = None;
        self.deadline = None;
        self.record = Some(record.clone());
        Ok(record)
    }

    /// Авто-откат по дедлайну `rollback_at`, если `now ≥ дедлайна`.
    pub fn tick(
        &mut self,
        now: SystemTime,
        backend: &mut dyn OptimizeActionBackend,
    ) -> Option<OptimizeRecord> {
        let pending = self.pending.as_ref()?;
        if pending.state != OptimizeState::PendingKeep {
            return None;
        }
        let due = match self.deadline {
            Some(deadline) => now >= deadline,
            None => match pending
                .rollback_at
                .as_deref()
                .and_then(parse_rfc3339_utc_seconds)
            {
                Some(seconds) => unix_secs(now) >= seconds,
                None => true,
            },
        };
        if !due {
            return None;
        }
        let mut record = pending.clone();
        let finished_at = format_rfc3339_utc(now);
        match backend.rollback(&record) {
            Ok(()) => {
                record.state = OptimizeState::RolledBack;
                record.outcome = Some(OptimizeOutcome::RolledBackTimeout);
            }
            Err(error) => {
                record.state = OptimizeState::RollbackFailed;
                record.outcome = Some(OptimizeOutcome::RollbackFailed);
                record.error = Some(format!("авто-откат по таймауту: {error}"));
            }
        }
        record.finished_at = Some(finished_at);
        self.pending = None;
        self.deadline = None;
        self.record = Some(record.clone());
        Some(record)
    }

    /// Восстановление после рестарта daemon: незавершённую запись
    /// (`Applying`/`PendingKeep`) безопасно откатывает, терминальную возвращает
    /// без изменений. Исход отката — `RolledBackTimeout`/`RollbackFailed`.
    pub fn recover_pending(
        mut record: OptimizeRecord,
        backend: &mut dyn OptimizeActionBackend,
        now: SystemTime,
    ) -> OptimizeRecord {
        if !record.state.is_pending() {
            return record;
        }
        let finished_at = format_rfc3339_utc(now);
        match backend.rollback(&record) {
            Ok(()) => {
                record.state = OptimizeState::RolledBack;
                record.outcome = Some(OptimizeOutcome::RolledBackTimeout);
            }
            Err(error) => {
                record.state = OptimizeState::RollbackFailed;
                record.outcome = Some(OptimizeOutcome::RollbackFailed);
                record.error = Some(format!("восстановление после перезапуска службы: {error}"));
            }
        }
        record.finished_at = Some(finished_at);
        record
    }

    /// Восстанавливает запись после рестарта и сохраняет результат в движке.
    pub fn recover(
        &mut self,
        record: OptimizeRecord,
        backend: &mut dyn OptimizeActionBackend,
        now: SystemTime,
    ) -> OptimizeRecord {
        let recovered = Self::recover_pending(record, backend, now);
        self.bump_seq_from_id(&recovered.id);
        self.pending = None;
        self.deadline = None;
        self.record = Some(recovered.clone());
        recovered
    }

    /// Восстанавливает последнюю/pending-запись из хранилища без side effects
    /// (для `recover_pending`/`tick` после старта daemon).
    pub fn restore(&mut self, record: OptimizeRecord) {
        self.bump_seq_from_id(&record.id);
        if record.state.is_pending() {
            self.deadline = if record.state == OptimizeState::PendingKeep {
                deadline_from_record(&record)
            } else {
                None
            };
            self.pending = Some(record.clone());
        } else {
            self.pending = None;
            self.deadline = None;
        }
        self.record = Some(record);
    }

    fn next_record_id(&mut self, now: SystemTime) -> String {
        self.next_seq = self.next_seq.saturating_add(1);
        format!("opt-{}-{}", unix_ms(now), self.next_seq)
    }

    fn bump_seq_from_id(&mut self, id: &str) {
        if let Some(sequence) = id
            .rsplit('-')
            .next()
            .and_then(|part| part.parse::<u64>().ok())
        {
            if sequence > self.next_seq {
                self.next_seq = sequence;
            }
        }
    }

    fn pending_keep_clone(&self, record_id: &str) -> Result<OptimizeRecord, OptimizeError> {
        let Some(pending) = self.pending.as_ref() else {
            return Err(OptimizeError::NotFound(format!(
                "нет активной оптимизации (record_id={record_id})"
            )));
        };
        if pending.id != record_id {
            return Err(OptimizeError::Conflict(format!(
                "активна другая запись: {}",
                pending.id
            )));
        }
        if pending.state != OptimizeState::PendingKeep {
            return Err(OptimizeError::Conflict(format!(
                "запись {} в состоянии {} — требуется pending_keep",
                pending.id, pending.state
            )));
        }
        Ok(pending.clone())
    }
}

fn unix_ms(time: SystemTime) -> u64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

fn unix_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn deadline_from_record(record: &OptimizeRecord) -> Option<SystemTime> {
    let seconds = parse_rfc3339_utc_seconds(record.rollback_at.as_deref()?)?;
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::metrics::MeasurementKind;

    fn sample_proposal(action: OptimizeAction, kind: OptimizeProposalKind) -> OptimizeProposal {
        OptimizeProposal {
            id: "prop-test-1".into(),
            kind,
            title: "Тест".into(),
            reason: "Причина".into(),
            expected_effect: "Эффект".into(),
            risk: RiskLevel::Low,
            reversible: true,
            requires_confirm: false,
            before: json!({}),
            action,
        }
    }

    #[test]
    fn rollback_delay_secs_rules() {
        let quic = sample_proposal(
            OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443,
            },
            OptimizeProposalKind::QuicPolicy,
        );
        assert_eq!(rollback_delay_secs(&quic), 60);
        let strategy = sample_proposal(
            OptimizeAction::ReapplyStrategy {
                strategy_id: None,
                recompose: false,
            },
            OptimizeProposalKind::Strategy,
        );
        assert_eq!(rollback_delay_secs(&strategy), 60);
        let mtu = sample_proposal(
            OptimizeAction::SetInterfaceMtu {
                interface_luid_hash: "active".into(),
                mtu: 1400,
            },
            OptimizeProposalKind::Mtu,
        );
        assert_eq!(rollback_delay_secs(&mtu), 120);
        let tcp = sample_proposal(
            OptimizeAction::ResetTcpParameter {
                name: "autotuninglevel".into(),
                value: "normal".into(),
            },
            OptimizeProposalKind::TcpDefaults,
        );
        assert_eq!(rollback_delay_secs(&tcp), 120);
        assert_eq!(OPTIMIZE_ROLLBACK_SECS, 120);
        assert_eq!(OPTIMIZE_ROLLBACK_LOW_RISK_SECS, 60);
    }

    #[test]
    fn evaluate_reserved_action_is_unsupported() {
        let proposal = sample_proposal(
            OptimizeAction::EnableDnsGuard {
                upstreams: vec!["dns.google".into()],
                prefer_ipv4_domains: vec![],
            },
            OptimizeProposalKind::DnsGuard,
        );
        let run =
            MeasurementRunSummary::new(MeasurementKind::Quick, "2026-12-31T10:00:00Z", "np-1");
        let verdict = evaluate_effect(&proposal, &run, &run);
        assert!(!verdict.confirmed);
        assert!(verdict.summary.contains("не поддерживается"));
        assert!(verdict.metrics.is_empty());
    }

    #[test]
    fn plan_context_new_defaults() {
        let context = PlanContext::new(QuicPolicy::Fake, 1000);
        assert_eq!(context.quic_policy, QuicPolicy::Fake);
        assert_eq!(context.now_ms, 1000);
        assert!(context.run.is_none());
        assert!(plan_proposals(&context).is_empty());
    }
}
