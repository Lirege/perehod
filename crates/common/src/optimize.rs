//! Модели оптимизатора M6.1 (T6.1.7): предложения, действия, записи истории,
//! состояния и вердикт эффекта «до/после».
//!
//! Модуль чистый: без I/O, WinAPI и сети; используется `core::optimize`
//! (планировщик, оценка эффекта, state machine), daemon (IPC `optimize.*`,
//! персистентность истории) и UI.
//!
//! # Формат JSON
//!
//! - Все перечисления сериализуются в `snake_case`.
//! - [`OptimizeAction`] — внутренне тегированное по `type`: например
//!   `{"type":"set_quic_policy","policy":"block_udp443"}` или
//!   `{"type":"set_interface_mtu","interface_luid_hash":"abc","mtu":1400}`.
//! - [`OptimizeProposal::before`] — снимок предыдущих значений для отката
//!   (без секретов): например `{"quic_policy":"fake"}`,
//!   `{"interface_mtu":1500,"iface_luid_hash":"active"}`,
//!   `{"autotuninglevel":"restricted"}`, `{"strategy_id":"general-mixed"}`.
//! - [`OptimizeRecord`] — опциональные поля (`after_run_id`, `outcome`,
//!   `rollback_at`, `finished_at`, `error`, `effect_confirmed`,
//!   `effect_summary`) опускаются при сериализации и читаются как `None`,
//!   если отсутствуют в старом JSON (аддитивные `effect_*`).
//!
//! # Исходы [`OptimizeOutcome`]
//!
//! Базовые значения §5.7: `Kept`, `RolledBackNoEffect`, `RolledBackError`,
//! `RollbackFailed`. Аддитивно добавлены `RolledBackTimeout` (авто-откат по
//! таймеру «Оставить» или восстановление незавершённой записи после
//! перезапуска службы) и `RolledBackByUser` (ручной откат кнопкой), чтобы
//! история и UI различали причину отката без разбора текста `error`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::state::QuicPolicy;

/// Вид предложения оптимизации (`OptimizeProposal.kind`).
///
/// Первые четыре вида (`QuicPolicy`, `Strategy`, `Mtu`, `TcpDefaults`)
/// поддерживаются планировщиком M6.1; остальные зарезервированы под M6.2/M6.3
/// и не предлагаются планировщиком M6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizeProposalKind {
    /// Политика QUIC (`fake` ↔ `block_udp443`).
    QuicPolicy,
    /// Переключение/пересборка стратегии обхода.
    Strategy,
    /// Изменение MTU активного интерфейса по результату PMTU.
    Mtu,
    /// Сброс отклонённого от дефолта Windows TCP-параметра (`autotuninglevel`).
    TcpDefaults,
    /// Включение DNS-щита (зарезервировано, M6.2).
    DnsGuard,
    /// Предпочтение IPv4 для доменов (зарезервировано, M6.2).
    PreferIpv4,
    /// Выбор сервера подписки/WARP (зарезервировано, M6.3).
    Server,
    /// Исключение игровых процессов из DPI (зарезервировано, M6.2).
    GameExclude,
    /// DSCP/QoS для игры (зарезервировано, M6.2, экспериментально).
    QosGame,
}

impl OptimizeProposalKind {
    /// Строковое имя вида (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::QuicPolicy => "quic_policy",
            Self::Strategy => "strategy",
            Self::Mtu => "mtu",
            Self::TcpDefaults => "tcp_defaults",
            Self::DnsGuard => "dns_guard",
            Self::PreferIpv4 => "prefer_ipv4",
            Self::Server => "server",
            Self::GameExclude => "game_exclude",
            Self::QosGame => "qos_game",
        }
    }

    /// Поддерживается ли вид планировщиком/движком в M6.1.
    pub fn is_m61(&self) -> bool {
        matches!(
            self,
            Self::QuicPolicy | Self::Strategy | Self::Mtu | Self::TcpDefaults
        )
    }
}

impl fmt::Display for OptimizeProposalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Уровень риска предложения (`OptimizeProposal.risk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Обратимое действие без системного вмешательства (QUIC, стратегия).
    Low,
    /// Системное изменение с авто-откатом и подтверждением (MTU, TCP).
    Medium,
    /// Опасное действие (зарезервировано; в M6.1 не предлагается).
    High,
}

impl RiskLevel {
    /// Строковое имя уровня риска (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Русская подпись для UI.
    pub fn title_ru(&self) -> &'static str {
        match self {
            Self::Low => "Низкий",
            Self::Medium => "Средний",
            Self::High => "Высокий",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Действие, которое нужно применить для предложения оптимизации.
///
/// JSON: внутренне тегировано по `type` (`snake_case`). Зарезервированные
/// варианты (`EnableDnsGuard`, `SetPreferIpv4`, `SelectServer`,
/// `SetGameExclusions`, `SetGameQos`) не предлагаются планировщиком M6.1;
/// движок отклоняет их применение с понятной ошибкой, а оценка эффекта
/// возвращает `confirmed = false` («действие пока не поддерживается»).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OptimizeAction {
    /// Установить политику QUIC.
    SetQuicPolicy {
        /// Новая политика QUIC (`fake` / `block_udp443`).
        policy: QuicPolicy,
    },
    /// Переприменить/пересобрать стратегию обхода.
    ReapplyStrategy {
        /// Идентификатор стратегии; `None` — пересборка текущей/лучшей.
        strategy_id: Option<String>,
        /// Пересобрать профиль из фрагментов перед применением.
        recompose: bool,
    },
    /// Установить MTU активного интерфейса (байт).
    SetInterfaceMtu {
        /// Хэш LUID активного интерфейса (или `active`).
        interface_luid_hash: String,
        /// Новый MTU, байт (не ниже 1280).
        mtu: u16,
    },
    /// Сбросить TCP-параметр к значению по умолчанию.
    ResetTcpParameter {
        /// Имя параметра (`netsh interface tcp show global`), например `autotuninglevel`.
        name: String,
        /// Целевое значение, например `normal`.
        value: String,
    },
    /// Включить DNS-щит (зарезервировано, M6.2).
    EnableDnsGuard {
        /// Upstream-резолверы (без секретов).
        upstreams: Vec<String>,
        /// Домены с предпочтением IPv4.
        prefer_ipv4_domains: Vec<String>,
    },
    /// Включить/выключить предпочтение IPv4 для доменов (зарезервировано, M6.2).
    SetPreferIpv4 {
        /// Домены.
        domains: Vec<String>,
        /// Включено ли предпочтение.
        enabled: bool,
    },
    /// Выбрать сервер подписки/WARP (зарезервировано, M6.3).
    SelectServer {
        /// Тег сервера.
        tag: String,
    },
    /// Исключить игровые процессы из DPI (зарезервировано, M6.2).
    SetGameExclusions {
        /// Имена процессов (`game.exe`).
        processes: Vec<String>,
        /// Включены ли исключения.
        enabled: bool,
    },
    /// Настроить QoS/DSCP для процесса игры (зарезервировано, M6.2).
    SetGameQos {
        /// Имя процесса.
        process: String,
        /// Значение DSCP (0..63).
        dscp: u8,
        /// Включено ли правило.
        enabled: bool,
    },
}

impl OptimizeAction {
    /// Вид предложения, к которому относится действие.
    pub fn kind(&self) -> OptimizeProposalKind {
        match self {
            Self::SetQuicPolicy { .. } => OptimizeProposalKind::QuicPolicy,
            Self::ReapplyStrategy { .. } => OptimizeProposalKind::Strategy,
            Self::SetInterfaceMtu { .. } => OptimizeProposalKind::Mtu,
            Self::ResetTcpParameter { .. } => OptimizeProposalKind::TcpDefaults,
            Self::EnableDnsGuard { .. } => OptimizeProposalKind::DnsGuard,
            Self::SetPreferIpv4 { .. } => OptimizeProposalKind::PreferIpv4,
            Self::SelectServer { .. } => OptimizeProposalKind::Server,
            Self::SetGameExclusions { .. } => OptimizeProposalKind::GameExclude,
            Self::SetGameQos { .. } => OptimizeProposalKind::QosGame,
        }
    }

    /// Поддерживается ли действие движком оптимизации M6.1.
    pub fn is_supported_m61(&self) -> bool {
        matches!(
            self,
            Self::SetQuicPolicy { .. }
                | Self::ReapplyStrategy { .. }
                | Self::SetInterfaceMtu { .. }
                | Self::ResetTcpParameter { .. }
        )
    }
}

/// Предложение оптимизации, показываемое пользователю и применяемое движком.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizeProposal {
    /// Идентификатор `prop-<run_id|now_ms>-<n>`.
    pub id: String,
    /// Вид предложения (должен совпадать с `action.kind()`).
    pub kind: OptimizeProposalKind,
    /// Заголовок карточки по-русски.
    pub title: String,
    /// Причина предложения по-русски (с цифрами замера, без секретов).
    pub reason: String,
    /// Ожидаемый эффект по-русски.
    pub expected_effect: String,
    /// Уровень риска.
    pub risk: RiskLevel,
    /// Обратимо ли действие (откат по снимку `before`).
    pub reversible: bool,
    /// Требует ли действие подтверждения пользователя (Medium/High).
    pub requires_confirm: bool,
    /// Снимок предыдущих значений для отката (без секретов).
    #[serde(default)]
    pub before: serde_json::Value,
    /// Действие для применения.
    pub action: OptimizeAction,
}

/// Состояние записи оптимизации (`OptimizeRecord.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizeState {
    /// Действие применяется (бэкенд ещё не завершил `apply`).
    #[default]
    Applying,
    /// Действие применено, эффект проверяется; ждём «Оставить» или таймер.
    PendingKeep,
    /// Пользователь оставил изменение (эффект подтверждён/принят).
    Kept,
    /// Изменение откачено (нет эффекта, ошибка, таймер или ручной откат).
    RolledBack,
    /// Откат не удался; требуется внимание пользователя/службы.
    RollbackFailed,
}

impl OptimizeState {
    /// Строковое имя состояния (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Applying => "applying",
            Self::PendingKeep => "pending_keep",
            Self::Kept => "kept",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
        }
    }

    /// Ожидает ли запись завершения (применяется или ждёт «Оставить»).
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Applying | Self::PendingKeep)
    }
}

impl fmt::Display for OptimizeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Итог записи оптимизации (`OptimizeRecord.outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizeOutcome {
    /// Изменение оставлено пользователем (`state = Kept`).
    Kept,
    /// Эффект не подтверждён — авто-откат (`state = RolledBack`).
    RolledBackNoEffect,
    /// Ошибка применения — выполнен откат (`state = RolledBack`).
    RolledBackError,
    /// Откат не удался (`state = RollbackFailed`).
    RollbackFailed,
    /// Авто-откат по таймеру «Оставить» или восстановление после рестарта
    /// службы (`state = RolledBack`).
    RolledBackTimeout,
    /// Ручной откат пользователем (`state = RolledBack`).
    RolledBackByUser,
}

impl OptimizeOutcome {
    /// Строковое имя исхода (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::RolledBackNoEffect => "rolled_back_no_effect",
            Self::RolledBackError => "rolled_back_error",
            Self::RollbackFailed => "rollback_failed",
            Self::RolledBackTimeout => "rolled_back_timeout",
            Self::RolledBackByUser => "rolled_back_by_user",
        }
    }
}

impl fmt::Display for OptimizeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Запись истории оптимизации (строка JSONL истории и ответ `optimize.*`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizeRecord {
    /// Идентификатор `opt-<unix_ms>-<n>`.
    pub id: String,
    /// Предложение, которое было применено (включая снимок `before`).
    pub proposal: OptimizeProposal,
    /// Идентификатор замера «до» (`MeasurementRunSummary.id`).
    pub before_run_id: String,
    /// Идентификатор проверочного замера «после» (заполняется в `validate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_run_id: Option<String>,
    /// Текущее состояние записи.
    pub state: OptimizeState,
    /// Итог записи (заполняется при завершении).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OptimizeOutcome>,
    /// Время применения (RFC3339 UTC).
    pub applied_at: String,
    /// Дедлайн «Оставить» (RFC3339 UTC); после него — авто-откат.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_at: Option<String>,
    /// Время завершения записи (RFC3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Безопасный текст ошибки (без секретов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Подтверждён ли эффект по `evaluate_effect` (аддитивно, для UI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_confirmed: Option<bool>,
    /// Краткое пояснение оценки эффекта по-русски (аддитивно, для UI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_summary: Option<String>,
}

/// Вердикт оценки эффекта «до/после» (`core::optimize::evaluate_effect`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EffectVerdict {
    /// Подтверждён ли эффект по анти-плацебо порогам §5.3.
    pub confirmed: bool,
    /// Пояснение по-русски с цифрами (без секретов).
    pub summary: String,
    /// Числовые метрики сравнения (ключи стабильные, см. `core::optimize`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metrics: BTreeMap<String, f64>,
}

impl EffectVerdict {
    /// Подтверждённый вердикт с метриками.
    pub fn confirmed(summary: impl Into<String>, metrics: BTreeMap<String, f64>) -> Self {
        Self {
            confirmed: true,
            summary: summary.into(),
            metrics,
        }
    }

    /// Неподтверждённый вердикт с метриками (метрики могут быть пустыми).
    pub fn not_confirmed(summary: impl Into<String>, metrics: BTreeMap<String, f64>) -> Self {
        Self {
            confirmed: false,
            summary: summary.into(),
            metrics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_proposal(kind: OptimizeProposalKind, action: OptimizeAction) -> OptimizeProposal {
        OptimizeProposal {
            id: "prop-run-1-1".into(),
            kind,
            title: "Тест".into(),
            reason: "Причина".into(),
            expected_effect: "Эффект".into(),
            risk: RiskLevel::Low,
            reversible: true,
            requires_confirm: false,
            before: json!({"quic_policy": "fake"}),
            action,
        }
    }

    #[test]
    fn proposal_kind_names_and_m61_flag() {
        let cases = [
            (OptimizeProposalKind::QuicPolicy, "quic_policy", true),
            (OptimizeProposalKind::Strategy, "strategy", true),
            (OptimizeProposalKind::Mtu, "mtu", true),
            (OptimizeProposalKind::TcpDefaults, "tcp_defaults", true),
            (OptimizeProposalKind::DnsGuard, "dns_guard", false),
            (OptimizeProposalKind::PreferIpv4, "prefer_ipv4", false),
            (OptimizeProposalKind::Server, "server", false),
            (OptimizeProposalKind::GameExclude, "game_exclude", false),
            (OptimizeProposalKind::QosGame, "qos_game", false),
        ];
        for (kind, name, m61) in cases {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<OptimizeProposalKind>(json!(name)).unwrap(),
                kind
            );
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
            assert_eq!(kind.is_m61(), m61);
        }
    }

    #[test]
    fn risk_state_outcome_names() {
        for (risk, name) in [
            (RiskLevel::Low, "low"),
            (RiskLevel::Medium, "medium"),
            (RiskLevel::High, "high"),
        ] {
            assert_eq!(serde_json::to_value(risk).unwrap(), json!(name));
            assert_eq!(risk.as_str(), name);
            assert!(!risk.title_ru().is_empty());
        }
        for (state, name, pending) in [
            (OptimizeState::Applying, "applying", true),
            (OptimizeState::PendingKeep, "pending_keep", true),
            (OptimizeState::Kept, "kept", false),
            (OptimizeState::RolledBack, "rolled_back", false),
            (OptimizeState::RollbackFailed, "rollback_failed", false),
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<OptimizeState>(json!(name)).unwrap(),
                state
            );
            assert_eq!(state.as_str(), name);
            assert_eq!(state.is_pending(), pending);
        }
        for (outcome, name) in [
            (OptimizeOutcome::Kept, "kept"),
            (OptimizeOutcome::RolledBackNoEffect, "rolled_back_no_effect"),
            (OptimizeOutcome::RolledBackError, "rolled_back_error"),
            (OptimizeOutcome::RollbackFailed, "rollback_failed"),
            (OptimizeOutcome::RolledBackTimeout, "rolled_back_timeout"),
            (OptimizeOutcome::RolledBackByUser, "rolled_back_by_user"),
        ] {
            assert_eq!(serde_json::to_value(outcome).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<OptimizeOutcome>(json!(name)).unwrap(),
                outcome
            );
            assert_eq!(outcome.as_str(), name);
            assert_eq!(outcome.to_string(), name);
        }
    }

    #[test]
    fn actions_type_tag_snake_case_roundtrip() {
        let cases = [
            (
                OptimizeAction::SetQuicPolicy {
                    policy: QuicPolicy::BlockUdp443,
                },
                "set_quic_policy",
                OptimizeProposalKind::QuicPolicy,
            ),
            (
                OptimizeAction::ReapplyStrategy {
                    strategy_id: Some("general-mixed".into()),
                    recompose: false,
                },
                "reapply_strategy",
                OptimizeProposalKind::Strategy,
            ),
            (
                OptimizeAction::SetInterfaceMtu {
                    interface_luid_hash: "h1".into(),
                    mtu: 1400,
                },
                "set_interface_mtu",
                OptimizeProposalKind::Mtu,
            ),
            (
                OptimizeAction::ResetTcpParameter {
                    name: "autotuninglevel".into(),
                    value: "normal".into(),
                },
                "reset_tcp_parameter",
                OptimizeProposalKind::TcpDefaults,
            ),
            (
                OptimizeAction::EnableDnsGuard {
                    upstreams: vec!["dns.google".into()],
                    prefer_ipv4_domains: vec![],
                },
                "enable_dns_guard",
                OptimizeProposalKind::DnsGuard,
            ),
            (
                OptimizeAction::SetPreferIpv4 {
                    domains: vec!["example.com".into()],
                    enabled: true,
                },
                "set_prefer_ipv4",
                OptimizeProposalKind::PreferIpv4,
            ),
            (
                OptimizeAction::SelectServer {
                    tag: "srv-1".into(),
                },
                "select_server",
                OptimizeProposalKind::Server,
            ),
            (
                OptimizeAction::SetGameExclusions {
                    processes: vec!["game.exe".into()],
                    enabled: true,
                },
                "set_game_exclusions",
                OptimizeProposalKind::GameExclude,
            ),
            (
                OptimizeAction::SetGameQos {
                    process: "game.exe".into(),
                    dscp: 46,
                    enabled: true,
                },
                "set_game_qos",
                OptimizeProposalKind::QosGame,
            ),
        ];
        for (action, type_name, kind) in cases {
            let value = serde_json::to_value(&action).unwrap();
            assert_eq!(value["type"], type_name);
            let back: OptimizeAction = serde_json::from_value(value).unwrap();
            assert_eq!(back, action);
            assert_eq!(back.kind(), kind);
            assert_eq!(back.is_supported_m61(), kind.is_m61());
        }
        let quic: OptimizeAction = serde_json::from_value(json!({
            "type": "set_quic_policy",
            "policy": "block_udp443"
        }))
        .unwrap();
        assert_eq!(
            quic,
            OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443
            }
        );
        let strategy_none: OptimizeAction = serde_json::from_value(json!({
            "type": "reapply_strategy",
            "recompose": true
        }))
        .unwrap();
        assert_eq!(
            strategy_none,
            OptimizeAction::ReapplyStrategy {
                strategy_id: None,
                recompose: true
            }
        );
    }

    #[test]
    fn proposal_and_record_roundtrip_and_legacy_defaults() {
        let proposal = sample_proposal(
            OptimizeProposalKind::QuicPolicy,
            OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443,
            },
        );
        let value = serde_json::to_value(&proposal).unwrap();
        assert_eq!(value["kind"], "quic_policy");
        assert_eq!(value["risk"], "low");
        assert_eq!(value["before"]["quic_policy"], "fake");
        assert_eq!(value["action"]["type"], "set_quic_policy");
        let back: OptimizeProposal = serde_json::from_value(value).unwrap();
        assert_eq!(back, proposal);

        let record = OptimizeRecord {
            id: "opt-1798365600000-1".into(),
            proposal: proposal.clone(),
            before_run_id: "run-1".into(),
            after_run_id: Some("run-2".into()),
            state: OptimizeState::RolledBack,
            outcome: Some(OptimizeOutcome::RolledBackNoEffect),
            applied_at: "2026-12-31T10:00:00Z".into(),
            rollback_at: Some("2026-12-31T10:01:00Z".into()),
            finished_at: Some("2026-12-31T10:00:30Z".into()),
            error: None,
            effect_confirmed: Some(false),
            effect_summary: Some("Эффект не подтверждён".into()),
        };
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["state"], "rolled_back");
        assert_eq!(value["outcome"], "rolled_back_no_effect");
        assert_eq!(value["effect_confirmed"], false);
        assert_eq!(value["effect_summary"], "Эффект не подтверждён");
        assert!(value.get("error").is_none());
        let back: OptimizeRecord = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(back, record);

        // Старый JSON без аддитивных effect_* и опциональных полей читается.
        let mut legacy = value;
        let object = legacy.as_object_mut().unwrap();
        object.remove("effect_confirmed");
        object.remove("effect_summary");
        object.remove("after_run_id");
        object.remove("outcome");
        object.remove("finished_at");
        let back: OptimizeRecord = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.effect_confirmed, None);
        assert_eq!(back.effect_summary, None);
        assert_eq!(back.after_run_id, None);
        assert_eq!(back.outcome, None);
        assert_eq!(back.finished_at, None);

        // Пропущенный before читается как null.
        let minimal_proposal = json!({
            "id": "prop-1-1",
            "kind": "mtu",
            "title": "t",
            "reason": "r",
            "expected_effect": "e",
            "risk": "medium",
            "reversible": true,
            "requires_confirm": true,
            "action": {"type": "reset_tcp_parameter", "name": "autotuninglevel", "value": "normal"}
        });
        let parsed: OptimizeProposal = serde_json::from_value(minimal_proposal).unwrap();
        assert_eq!(parsed.before, serde_json::Value::Null);
    }

    #[test]
    fn effect_verdict_serde_and_helpers() {
        let empty = EffectVerdict::not_confirmed("мало данных", BTreeMap::new());
        let value = serde_json::to_value(&empty).unwrap();
        assert_eq!(value["confirmed"], false);
        assert_eq!(value["summary"], "мало данных");
        assert!(value.get("metrics").is_none());
        let back: EffectVerdict = serde_json::from_value(value).unwrap();
        assert_eq!(back, empty);

        let metrics = BTreeMap::from([("youtube_p50_before_ms".to_owned(), 650.0)]);
        let ok = EffectVerdict::confirmed("YouTube p50 650.0 → 300.0 мс", metrics.clone());
        assert!(ok.confirmed);
        let value = serde_json::to_value(&ok).unwrap();
        assert_eq!(value["metrics"]["youtube_p50_before_ms"], 650.0);
        let back: EffectVerdict = serde_json::from_value(value).unwrap();
        assert_eq!(back, ok);

        let minimal: EffectVerdict = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal, EffectVerdict::default());
    }
}
