//! Модель инцидентов «чёрного ящика» (Health 2.0, M6.0).
//!
//! Оркестратор формирует [`IncidentDraft`] на провал/переключение/откат, а демон
//! обогащает его профилем сети, версиями движков и хвостом лога (после редакции
//! [`crate::redact::redact_text`]) и атомарно пишет в `%ProgramData%\Perehod\incidents`.
//! Секреты и токены в файлы инцидентов не попадают.

use std::collections::BTreeMap;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::probe::{ProbeClass, ProbeResult};

/// Действие, вызвавшее запись инцидента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentAction {
    /// Подтверждённый провал дешёвой канарейки.
    CanaryFailure,
    /// Провал/отказ контрольной пробы в глубоком health-цикле.
    ControlFailure,
    /// Деградация, подтверждённая глубоким health-циклом.
    HealthFailure,
    /// Потеря процесса DPI-движка.
    EngineLost,
    /// Переключение на заранее проверенный warm standby.
    StandbySwitch,
    /// Полный автоподбор стратегии.
    FullPick,
    /// Переход на прямое подключение (fail-open) или откат.
    DirectFallback,
    /// Откат стратегии после провала контроля.
    Rollback,
    /// Нет интернета: стратегия не штрафуется, ожидаем возврат сети.
    NoInternet,
    /// Прочее безопасное событие (например, восстановление после NoInternet).
    Recovery,
}

impl IncidentAction {
    /// Строковое имя действия (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CanaryFailure => "canary_failure",
            Self::ControlFailure => "control_failure",
            Self::HealthFailure => "health_failure",
            Self::EngineLost => "engine_lost",
            Self::StandbySwitch => "standby_switch",
            Self::FullPick => "full_pick",
            Self::DirectFallback => "direct_fallback",
            Self::Rollback => "rollback",
            Self::NoInternet => "no_internet",
            Self::Recovery => "recovery",
        }
    }

    /// Понятная русская подпись действия для UI.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::CanaryFailure => "Провал канарейки",
            Self::ControlFailure => "Провал контрольной пробы",
            Self::HealthFailure => "Сбой по health-циклу",
            Self::EngineLost => "Потеря движка",
            Self::StandbySwitch => "Переключение на резервную стратегию",
            Self::FullPick => "Полный подбор стратегии",
            Self::DirectFallback => "Переход напрямую",
            Self::Rollback => "Откат стратегии",
            Self::NoInternet => "Нет интернета",
            Self::Recovery => "Восстановление",
        }
    }
}

/// Исход действия инцидента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentOutcome {
    /// Переключились на warm standby.
    SwitchedStandby,
    /// Полный подбор выбрал стратегию.
    Picked,
    /// Восстановлена прежняя/активная стратегия.
    Restored,
    /// Перешли на Direct (fail-open).
    Direct,
    /// Действие не удалось / все кандидаты провалились.
    Failed,
    /// Откат (rollback).
    RolledBack,
    /// Нет интернета — ожидание возврата сети.
    NoInternet,
    /// Провал признан временным и проигнорирован (без штрафа стратегии).
    Ignored,
}

impl IncidentOutcome {
    /// Строковое имя исхода (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SwitchedStandby => "switched_standby",
            Self::Picked => "picked",
            Self::Restored => "restored",
            Self::Direct => "direct",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::NoInternet => "no_internet",
            Self::Ignored => "ignored",
        }
    }

    /// Понятная русская подпись исхода для UI.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::SwitchedStandby => "переключились на резерв",
            Self::Picked => "стратегия подобрана",
            Self::Restored => "стратегия восстановлена",
            Self::Direct => "напрямую",
            Self::Failed => "не удалось",
            Self::RolledBack => "откат",
            Self::NoInternet => "нет интернета",
            Self::Ignored => "проигнорировано",
        }
    }
}

/// Профиль сети в инциденте (id `np-…` и человеческое название, если известно).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentNetwork {
    /// Идентификатор профиля сети.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Название профиля сети.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Последний результат пробы, попавший в инцидент.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentProbe {
    /// Идентификатор сервиса.
    pub service: String,
    /// Имя пробы.
    pub probe: String,
    /// Статус: `ok` | `fail` | `unknown`.
    pub status: String,
    /// Класс сбоя (для `fail`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<ProbeClass>,
    /// Задержка, мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// Скорость, Мбит/с.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbps: Option<f32>,
}

impl IncidentProbe {
    /// Строит запись из результата пробы.
    pub fn from_result(
        service: impl Into<String>,
        probe: impl Into<String>,
        result: &ProbeResult,
    ) -> Self {
        let status = match result {
            ProbeResult::Ok { .. } => "ok",
            ProbeResult::Fail { .. } => "fail",
            ProbeResult::Unknown => "unknown",
        };
        Self {
            service: service.into(),
            probe: probe.into(),
            status: status.to_owned(),
            class: result.class(),
            latency_ms: result.latency(),
            mbps: result.mbps(),
        }
    }
}

/// Черновик инцидента от оркестратора (без метаданных среды).
#[derive(Debug, Clone, PartialEq)]
pub struct IncidentDraft {
    /// Момент события (для имени файла и поля `at`).
    pub timestamp: SystemTime,
    /// Время события (RFC3339 UTC).
    pub at: String,
    /// Идентификатор профиля сети (`np-…`), если известен.
    pub network_id: Option<String>,
    /// Активная стратегия на момент события.
    pub active_strategy: Option<String>,
    /// Кандидат/стратегия, с которой выполнялось действие.
    pub candidate: Option<String>,
    /// Последние результаты проб.
    pub probes: Vec<IncidentProbe>,
    /// Действие.
    pub action: IncidentAction,
    /// Исход.
    pub outcome: IncidentOutcome,
    /// Краткое безопасное сообщение (без секретов).
    pub message: Option<String>,
}

/// Полная запись инцидента для файла `incidents/incident-<ts>.json`.
///
/// Пишется атомарно, размер ограничен 64 КиБ; хвост лога и сообщение проходят
/// редакцию [`redact_text`](crate::redact::redact_text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IncidentRecord {
    /// Время события (RFC3339 UTC).
    pub at: String,
    /// Версия схемы записи (1).
    pub schema_version: u32,
    /// Профиль сети.
    pub network: IncidentNetwork,
    /// Активная стратегия на момент события.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_strategy: Option<String>,
    /// Кандидат/стратегия, с которой выполнялось действие.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate: Option<String>,
    /// Последние результаты проб.
    pub probes: Vec<IncidentProbe>,
    /// Действие.
    pub action: IncidentAction,
    /// Исход.
    pub outcome: IncidentOutcome,
    /// Краткое безопасное сообщение.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Версии движков (`id -> version`).
    pub engine_versions: BTreeMap<String, String>,
    /// Последние строки лога (уже после редакции секретов).
    pub log_tail: Vec<String>,
}

impl Default for IncidentRecord {
    fn default() -> Self {
        Self {
            at: String::new(),
            schema_version: 1,
            network: IncidentNetwork::default(),
            active_strategy: None,
            candidate: None,
            probes: Vec::new(),
            action: IncidentAction::CanaryFailure,
            outcome: IncidentOutcome::Ignored,
            message: None,
            engine_versions: BTreeMap::new(),
            log_tail: Vec::new(),
        }
    }
}

impl IncidentRecord {
    /// Строит запись из черновика оркестратора.
    pub fn from_draft(draft: &IncidentDraft) -> Self {
        Self {
            at: draft.at.clone(),
            schema_version: 1,
            network: IncidentNetwork {
                id: draft.network_id.clone(),
                label: None,
            },
            active_strategy: draft.active_strategy.clone(),
            candidate: draft.candidate.clone(),
            probes: draft.probes.clone(),
            action: draft.action,
            outcome: draft.outcome,
            message: draft.message.clone(),
            engine_versions: BTreeMap::new(),
            log_tail: Vec::new(),
        }
    }
}

/// Краткая сводка последнего инцидента для `get_diagnostics.incidents_recent`
/// и UI (без хвоста лога, проб и секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentSummaryView {
    /// Имя файла инцидента (идентификатор).
    pub id: String,
    /// Время события (RFC3339 UTC).
    pub at: String,
    /// Действие.
    pub action: IncidentAction,
    /// Исход.
    pub outcome: IncidentOutcome,
    /// Активная стратегия на момент события (если известна).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_strategy: Option<String>,
    /// Кандидат/стратегия (если известна).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<String>,
    /// Идентификатор сетевого профиля (если известен).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_roundtrip_and_status_helpers() {
        let ok = ProbeResult::Ok {
            latency_ms: 25,
            mbps: Some(1.5),
            timings: None,
        };
        let fail = ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 4000,
        };
        let probe_ok = IncidentProbe::from_result("youtube", "canary", &ok);
        assert_eq!(probe_ok.status, "ok");
        assert_eq!(probe_ok.latency_ms, Some(25));
        assert_eq!(probe_ok.mbps, Some(1.5));
        let probe_fail = IncidentProbe::from_result("youtube", "canary", &fail);
        assert_eq!(probe_fail.status, "fail");
        assert_eq!(probe_fail.class, Some(ProbeClass::Timeout));
        let probe_unknown = IncidentProbe::from_result("youtube", "canary", &ProbeResult::Unknown);
        assert_eq!(probe_unknown.status, "unknown");

        let draft = IncidentDraft {
            timestamp: SystemTime::UNIX_EPOCH,
            at: "1970-01-01T00:00:00Z".to_owned(),
            network_id: Some("np-12345678".to_owned()),
            active_strategy: Some("alpha".to_owned()),
            candidate: Some("beta".to_owned()),
            probes: vec![probe_fail],
            action: IncidentAction::CanaryFailure,
            outcome: IncidentOutcome::SwitchedStandby,
            message: Some("переключение".to_owned()),
        };
        let record = IncidentRecord::from_draft(&draft);
        let json = serde_json::to_string(&record).unwrap();
        let parsed: IncidentRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, record);
        assert_eq!(
            serde_json::to_value(IncidentAction::StandbySwitch).unwrap(),
            serde_json::json!("standby_switch")
        );
        assert_eq!(
            serde_json::to_value(IncidentOutcome::NoInternet).unwrap(),
            serde_json::json!("no_internet")
        );
        assert_eq!(IncidentAction::CanaryFailure.as_str(), "canary_failure");
        assert_eq!(IncidentOutcome::Picked.as_str(), "picked");
        // Минимальный JSON читается дефолтами.
        let minimal: IncidentRecord = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal.schema_version, 1);
    }
}
