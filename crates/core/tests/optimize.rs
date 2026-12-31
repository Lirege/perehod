//! Интеграционные тесты чистой логики оптимизатора M6.1 (T6.1.7a):
//! планировщик, оценка эффекта «до/после» с анти-плацебо порогами §5.3,
//! state machine с mock-бэкендом и сериализация записей.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use perehod_common::metrics::{
    MeasurementKind, MeasurementRunSummary, MtuResult, PingRtt, PingSeries, QualityComponents,
    QualityScore, SpeedResult,
};
use perehod_common::{
    format_rfc3339_utc, OptimizeAction, OptimizeOutcome, OptimizeProposal, OptimizeProposalKind,
    OptimizeRecord, OptimizeState, QuicPolicy, RiskLevel,
};
use perehod_core::optimize::{
    evaluate_effect, plan_proposals, rollback_delay_secs, OptimizeActionBackend, OptimizeEngine,
    OptimizeError, PlanContext, StrategyAlternative, CONTROL_DEGRADATION_PCT, MIN_OPTIMIZE_MTU,
    MTU_LOSS_REDUCTION, OPTIMIZE_ROLLBACK_LOW_RISK_SECS, OPTIMIZE_ROLLBACK_SECS,
    PING_IMPROVE_FLOOR_MS, PING_IMPROVE_REL, QUALITY_IMPROVE_FLOOR, QUALITY_IMPROVE_REL,
    QUIC_SLOW_P50_MS, SPEED_IMPROVE_FLOOR_MBPS, SPEED_IMPROVE_REL, STRATEGY_SCORE_IMPROVE_REL,
};
use perehod_core::parse_rfc3339_utc_seconds;

fn t0() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_798_365_600)
}

fn at(seconds: u64) -> SystemTime {
    t0() + Duration::from_secs(seconds)
}

fn run(id: &str) -> MeasurementRunSummary {
    let mut summary =
        MeasurementRunSummary::new(MeasurementKind::Full, "2026-12-31T10:00:00Z", "np-test");
    summary.id = id.to_owned();
    summary
}

fn series(target: &str, p50: f64, sent: u32, recv: u32) -> PingSeries {
    let loss = if sent == 0 {
        0.0
    } else {
        f64::from(sent.saturating_sub(recv)) / f64::from(sent) * 100.0
    };
    PingSeries {
        target: target.to_owned(),
        kind: Some("icmp".to_owned()),
        sent,
        recv,
        loss_pct: loss,
        rtt_ms: PingRtt {
            min: p50,
            avg: p50,
            p50,
            p95: p50,
            max: p50,
        },
        jitter_ms: 0.0,
        buckets_ms: Vec::new(),
        ..PingSeries::default()
    }
}

fn with_ping(mut summary: MeasurementRunSummary, target: &str, p50: f64) -> MeasurementRunSummary {
    summary.ping.push(series(target, p50, 10, 10));
    summary
}

fn with_loss(
    mut summary: MeasurementRunSummary,
    target: &str,
    sent: u32,
    recv: u32,
) -> MeasurementRunSummary {
    summary.ping.push(series(target, 30.0, sent, recv));
    summary
}

fn with_quality(mut summary: MeasurementRunSummary, total: f64) -> MeasurementRunSummary {
    summary.quality = Some(QualityScore {
        total,
        components: QualityComponents::default(),
    });
    summary
}

fn with_speed(mut summary: MeasurementRunSummary, down: f64) -> MeasurementRunSummary {
    summary.speed = Some(SpeedResult {
        down_mbps: down,
        ..SpeedResult::default()
    });
    summary
}

fn with_mtu(
    mut summary: MeasurementRunSummary,
    iface_mtu: Option<u32>,
    pmtu: &[(&str, u32)],
    recommended: Option<u32>,
) -> MeasurementRunSummary {
    summary.mtu = Some(MtuResult {
        iface_mtu,
        pmtu_by_target: pmtu
            .iter()
            .map(|(target, value)| ((*target).to_owned(), *value))
            .collect::<BTreeMap<_, _>>(),
        recommended,
    });
    summary
}

fn proposal_for(action: OptimizeAction) -> OptimizeProposal {
    let kind = action.kind();
    OptimizeProposal {
        id: "prop-test-1".to_owned(),
        kind,
        title: "Тест".to_owned(),
        reason: "Причина".to_owned(),
        expected_effect: "Эффект".to_owned(),
        risk: RiskLevel::Low,
        reversible: true,
        requires_confirm: false,
        before: serde_json::json!({}),
        action,
    }
}

fn quic_proposal() -> OptimizeProposal {
    let mut proposal = proposal_for(OptimizeAction::SetQuicPolicy {
        policy: QuicPolicy::BlockUdp443,
    });
    proposal.before = serde_json::json!({"quic_policy": "fake"});
    proposal
}

fn strategy_action_proposal() -> OptimizeProposal {
    let mut proposal = proposal_for(OptimizeAction::ReapplyStrategy {
        strategy_id: Some("alt-2".to_owned()),
        recompose: false,
    });
    proposal.before = serde_json::json!({"strategy_id": "general-mixed"});
    proposal
}

fn mtu_action_proposal() -> OptimizeProposal {
    let mut proposal = proposal_for(OptimizeAction::SetInterfaceMtu {
        interface_luid_hash: "hash-1".to_owned(),
        mtu: 1400,
    });
    proposal.before = serde_json::json!({"interface_mtu": 1500, "iface_luid_hash": "hash-1"});
    proposal
}

fn tcp_proposal() -> OptimizeProposal {
    let mut proposal = proposal_for(OptimizeAction::ResetTcpParameter {
        name: "autotuninglevel".to_owned(),
        value: "normal".to_owned(),
    });
    proposal.before = serde_json::json!({"autotuninglevel": "restricted"});
    proposal
}

#[derive(Default)]
struct MockBackend {
    applied: Vec<OptimizeProposal>,
    rolled_back: Vec<OptimizeRecord>,
    fail_apply: bool,
    fail_rollback: bool,
}

impl OptimizeActionBackend for MockBackend {
    fn apply(&mut self, proposal: &OptimizeProposal) -> Result<(), String> {
        self.applied.push(proposal.clone());
        if self.fail_apply {
            Err("mock: сбой применения".to_owned())
        } else {
            Ok(())
        }
    }

    fn rollback(&mut self, record: &OptimizeRecord) -> Result<(), String> {
        self.rolled_back.push(record.clone());
        if self.fail_rollback {
            Err("mock: сбой отката".to_owned())
        } else {
            Ok(())
        }
    }
}

fn has_digit(text: &str) -> bool {
    text.chars().any(|ch| ch.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Планировщик
// ---------------------------------------------------------------------------

#[test]
fn planner_quic_slow_youtube_with_fake_policy() {
    let summary = with_ping(run("run-1"), "youtube", 650.0);
    let ctx = PlanContext {
        run: Some(&summary),
        quic_policy: QuicPolicy::Fake,
        run_id: Some("run-1"),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(proposal.id, "prop-run-1-1");
    assert_eq!(proposal.kind, OptimizeProposalKind::QuicPolicy);
    assert_eq!(proposal.title, "Переключить QUIC на TCP");
    assert!(proposal.reason.contains("650.0"));
    assert!(proposal.reason.contains("500"));
    assert_eq!(
        proposal.expected_effect,
        "YouTube через TCP: ниже задержка/стабильнее, если провайдер режет QUIC"
    );
    assert_eq!(proposal.risk, RiskLevel::Low);
    assert!(proposal.reversible);
    assert!(!proposal.requires_confirm);
    assert_eq!(proposal.before, serde_json::json!({"quic_policy": "fake"}));
    assert_eq!(
        proposal.action,
        OptimizeAction::SetQuicPolicy {
            policy: QuicPolicy::BlockUdp443
        }
    );
    assert_eq!(rollback_delay_secs(proposal), 60);
}

#[test]
fn planner_quic_negative_cases_and_boundary() {
    // Уже block_udp443 — не предлагаем.
    let summary = with_ping(run("run-1"), "youtube", 650.0);
    let ctx = PlanContext {
        run: Some(&summary),
        quic_policy: QuicPolicy::BlockUdp443,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Хороший p50 — не предлагаем.
    let good = with_ping(run("run-1"), "youtube", 200.0);
    let ctx = PlanContext {
        run: Some(&good),
        quic_policy: QuicPolicy::Fake,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Граница: ровно 500.0 — не предлагаем, 500.1 — предлагаем.
    let boundary = with_ping(run("run-1"), "youtube", QUIC_SLOW_P50_MS);
    let ctx = PlanContext {
        run: Some(&boundary),
        quic_policy: QuicPolicy::Fake,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());
    let slightly_slow = with_ping(run("run-1"), "youtube", QUIC_SLOW_P50_MS + 0.1);
    let ctx = PlanContext {
        run: Some(&slightly_slow),
        quic_policy: QuicPolicy::Fake,
        ..PlanContext::default()
    };
    assert_eq!(plan_proposals(&ctx).len(), 1);

    // Нет серии youtube — не предлагаем.
    let other = with_ping(run("run-1"), "discord", 900.0);
    let ctx = PlanContext {
        run: Some(&other),
        quic_policy: QuicPolicy::Fake,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Нет замера — не предлагаем.
    let ctx = PlanContext {
        run: None,
        quic_policy: QuicPolicy::Fake,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());
}

#[test]
fn planner_mtu_proposal_with_confirm_and_snapshot() {
    let summary = with_mtu(
        run("run-1"),
        Some(1500),
        &[("1.1.1.1", 1400), ("youtube", 1400)],
        Some(1400),
    );
    let ctx = PlanContext {
        run: Some(&summary),
        iface_luid_hash: Some("hash-1"),
        run_id: Some("run-1"),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(proposal.id, "prop-run-1-1");
    assert_eq!(proposal.kind, OptimizeProposalKind::Mtu);
    assert_eq!(proposal.title, "Уменьшить MTU до 1400");
    assert!(proposal.reason.contains("1.1.1.1"));
    assert!(proposal.reason.contains("1400"));
    assert!(proposal.reason.contains("1500"));
    assert_eq!(
        proposal.expected_effect,
        "Устранит фрагментацию/потери; авто-откат 120 с, если эффект не подтвердится"
    );
    assert_eq!(proposal.risk, RiskLevel::Medium);
    assert!(proposal.reversible);
    assert!(proposal.requires_confirm);
    assert_eq!(
        proposal.before,
        serde_json::json!({"interface_mtu": 1500, "iface_luid_hash": "hash-1"})
    );
    assert_eq!(
        proposal.action,
        OptimizeAction::SetInterfaceMtu {
            interface_luid_hash: "hash-1".to_owned(),
            mtu: 1400
        }
    );
    assert_eq!(rollback_delay_secs(proposal), 120);
}

#[test]
fn planner_mtu_uses_context_fallback_and_active_hash() {
    let summary = with_mtu(run("run-1"), None, &[("youtube", 1280)], Some(1280));
    let ctx = PlanContext {
        run: Some(&summary),
        iface_mtu: Some(1500),
        iface_luid_hash: None,
        run_id: Some("run-1"),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(
        proposal.action,
        OptimizeAction::SetInterfaceMtu {
            interface_luid_hash: "active".to_owned(),
            mtu: 1280
        }
    );
    assert_eq!(
        proposal.before,
        serde_json::json!({"interface_mtu": 1500, "iface_luid_hash": "active"})
    );
}

#[test]
fn planner_mtu_negative_cases() {
    // recommended None.
    let none_recommended = with_mtu(run("run-1"), Some(1500), &[("1.1.1.1", 1500)], None);
    let ctx = PlanContext {
        run: Some(&none_recommended),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // m >= MTU интерфейса.
    let equal = with_mtu(run("run-1"), Some(1500), &[("1.1.1.1", 1500)], Some(1500));
    let ctx = PlanContext {
        run: Some(&equal),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    let bigger = with_mtu(run("run-1"), Some(1400), &[("1.1.1.1", 1500)], Some(1500));
    let ctx = PlanContext {
        run: Some(&bigger),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // m < 1280 — запрещено (IPv6 floor).
    let too_small = with_mtu(run("run-1"), Some(1500), &[("1.1.1.1", 1200)], Some(1200));
    let ctx = PlanContext {
        run: Some(&too_small),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());
    assert_eq!(MIN_OPTIMIZE_MTU, 1280);

    let below_floor = with_mtu(
        run("run-1"),
        Some(1500),
        &[("1.1.1.1", MIN_OPTIMIZE_MTU - 1)],
        Some(MIN_OPTIMIZE_MTU - 1),
    );
    let ctx = PlanContext {
        run: Some(&below_floor),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // iface_mtu неизвестен.
    let unknown_iface = with_mtu(run("run-1"), None, &[("1.1.1.1", 1400)], Some(1400));
    let ctx = PlanContext {
        run: Some(&unknown_iface),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Нет mtu в замере.
    let ctx = PlanContext {
        run: Some(&run("run-1")),
        iface_mtu: Some(1500),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());
}

#[test]
fn planner_tcp_defaults_only_resets_autotuninglevel_to_normal() {
    let summary = run("run-1");
    let ctx = PlanContext {
        run: Some(&summary),
        tcp_autotuninglevel: Some("restricted"),
        run_id: Some("run-1"),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(proposal.id, "prop-run-1-1");
    assert_eq!(proposal.kind, OptimizeProposalKind::TcpDefaults);
    assert_eq!(proposal.title, "Вернуть автоподбор TCP в норму (normal)");
    assert!(proposal.reason.contains("restricted"));
    assert_eq!(
        proposal.expected_effect,
        "Сброс к дефолту Windows; другие параметры (timestamps/RSS/QoS) не трогаем (S5)"
    );
    assert_eq!(proposal.risk, RiskLevel::Medium);
    assert!(proposal.reversible);
    assert!(proposal.requires_confirm);
    assert_eq!(
        proposal.before,
        serde_json::json!({"autotuninglevel": "restricted"})
    );
    assert_eq!(
        proposal.action,
        OptimizeAction::ResetTcpParameter {
            name: "autotuninglevel".to_owned(),
            value: "normal".to_owned()
        }
    );
    assert_eq!(rollback_delay_secs(proposal), 120);

    // Значение с пробелами/регистром нормализуется только для сравнения.
    let ctx = PlanContext {
        tcp_autotuninglevel: Some("  Disabled  "),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    match &proposals[0].action {
        OptimizeAction::ResetTcpParameter { name, value } => {
            assert_eq!(name, "autotuninglevel");
            assert_eq!(value, "normal");
        }
        other => panic!("неожиданное действие: {other:?}"),
    }
    assert_eq!(
        proposals[0].before,
        serde_json::json!({"autotuninglevel": "Disabled"})
    );
}

#[test]
fn planner_tcp_defaults_negative_cases() {
    for value in ["normal", " Normal ", "NORMAL", "", "   "] {
        let ctx = PlanContext {
            tcp_autotuninglevel: Some(value),
            ..PlanContext::default()
        };
        assert!(
            plan_proposals(&ctx).is_empty(),
            "значение {value:?} не должно давать предложение"
        );
    }
    let ctx = PlanContext::default();
    assert!(plan_proposals(&ctx).is_empty());
}

#[test]
fn planner_strategy_picks_best_alternative_with_tiebreak() {
    let alternatives = vec![
        StrategyAlternative {
            id: "general-mixed".to_owned(),
            score_v2: 0.9,
        },
        StrategyAlternative {
            id: "alt-1".to_owned(),
            score_v2: 0.54,
        },
        StrategyAlternative {
            id: "alt-3".to_owned(),
            score_v2: 0.56,
        },
        StrategyAlternative {
            id: "alt-2".to_owned(),
            score_v2: 0.56,
        },
        StrategyAlternative {
            id: "zero".to_owned(),
            score_v2: 0.0,
        },
    ];
    let ctx = PlanContext {
        active_strategy: Some("general-mixed"),
        active_score_v2: Some(0.5),
        alternative_strategies: alternatives,
        run_id: Some("run-7"),
        ..PlanContext::default()
    };
    let proposals = plan_proposals(&ctx);
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(proposal.id, "prop-run-7-1");
    assert_eq!(proposal.kind, OptimizeProposalKind::Strategy);
    assert_eq!(proposal.title, "Переключить стратегию на alt-2");
    assert!(proposal.reason.contains("0.560"));
    assert!(proposal.reason.contains("0.500"));
    assert!(proposal.reason.contains("+≥10%"));
    assert_eq!(
        proposal.expected_effect,
        "Лучшее качество по последним замерам; откат на general-mixed при отсутствии эффекта"
    );
    assert_eq!(proposal.risk, RiskLevel::Low);
    assert!(proposal.reversible);
    assert!(!proposal.requires_confirm);
    assert_eq!(
        proposal.before,
        serde_json::json!({"strategy_id": "general-mixed"})
    );
    assert_eq!(
        proposal.action,
        OptimizeAction::ReapplyStrategy {
            strategy_id: Some("alt-2".to_owned()),
            recompose: false
        }
    );
    assert_eq!(rollback_delay_secs(proposal), 60);
    assert!((STRATEGY_SCORE_IMPROVE_REL - 0.10).abs() < 1e-12);
}

#[test]
fn planner_strategy_threshold_and_negative_cases() {
    // Запас < 10%.
    let weak = vec![StrategyAlternative {
        id: "alt".to_owned(),
        score_v2: 0.54,
    }];
    let ctx = PlanContext {
        active_strategy: Some("active"),
        active_score_v2: Some(0.5),
        alternative_strategies: weak,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Ровно 10% — предлагаем.
    let exact = vec![StrategyAlternative {
        id: "alt".to_owned(),
        score_v2: 1.1,
    }];
    let ctx = PlanContext {
        active_strategy: Some("active"),
        active_score_v2: Some(1.0),
        alternative_strategies: exact,
        ..PlanContext::default()
    };
    assert_eq!(plan_proposals(&ctx).len(), 1);

    // active_score_v2 None — не предлагаем.
    let alternatives = vec![StrategyAlternative {
        id: "alt".to_owned(),
        score_v2: 0.9,
    }];
    let ctx = PlanContext {
        active_strategy: Some("active"),
        active_score_v2: None,
        alternative_strategies: alternatives.clone(),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // active_strategy None — не предлагаем.
    let ctx = PlanContext {
        active_strategy: None,
        active_score_v2: Some(0.5),
        alternative_strategies: alternatives.clone(),
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // Только сама активная стратегия / нулевые/нечисловые score_v2.
    let bad = vec![
        StrategyAlternative {
            id: "active".to_owned(),
            score_v2: 0.99,
        },
        StrategyAlternative {
            id: "zero".to_owned(),
            score_v2: 0.0,
        },
        StrategyAlternative {
            id: "neg".to_owned(),
            score_v2: -1.0,
        },
        StrategyAlternative {
            id: "nan".to_owned(),
            score_v2: f64::NAN,
        },
        StrategyAlternative {
            id: "inf".to_owned(),
            score_v2: f64::INFINITY,
        },
    ];
    let ctx = PlanContext {
        active_strategy: Some("active"),
        active_score_v2: Some(0.5),
        alternative_strategies: bad,
        ..PlanContext::default()
    };
    assert!(plan_proposals(&ctx).is_empty());

    // active_score_v2 = 0.0: подходит любая альтернатива > 0.
    let positive = vec![StrategyAlternative {
        id: "alt".to_owned(),
        score_v2: 0.25,
    }];
    let ctx = PlanContext {
        active_strategy: Some("active"),
        active_score_v2: Some(0.0),
        alternative_strategies: positive,
        ..PlanContext::default()
    };
    assert_eq!(plan_proposals(&ctx).len(), 1);
}

#[test]
fn planner_order_ids_determinism_and_no_reserved_actions() {
    let summary = with_mtu(
        with_ping(run("run-42"), "youtube", 650.0),
        Some(1500),
        &[("1.1.1.1", 1400)],
        Some(1400),
    );
    let alternatives = vec![StrategyAlternative {
        id: "alt".to_owned(),
        score_v2: 0.6,
    }];
    let ctx = PlanContext {
        run: Some(&summary),
        quic_policy: QuicPolicy::Fake,
        active_strategy: Some("general-mixed"),
        active_score_v2: Some(0.5),
        alternative_strategies: alternatives,
        iface_luid_hash: Some("hash-1"),
        iface_mtu: Some(1500),
        tcp_autotuninglevel: Some("restricted"),
        now_ms: 123,
        run_id: Some("run-42"),
    };
    let proposals = plan_proposals(&ctx);
    let kinds: Vec<OptimizeProposalKind> = proposals.iter().map(|proposal| proposal.kind).collect();
    assert_eq!(
        kinds,
        vec![
            OptimizeProposalKind::QuicPolicy,
            OptimizeProposalKind::Mtu,
            OptimizeProposalKind::TcpDefaults,
            OptimizeProposalKind::Strategy
        ]
    );
    let ids: Vec<&str> = proposals
        .iter()
        .map(|proposal| proposal.id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "prop-run-42-1",
            "prop-run-42-2",
            "prop-run-42-3",
            "prop-run-42-4"
        ]
    );
    for proposal in &proposals {
        assert!(proposal.kind.is_m61());
        assert_eq!(proposal.kind, proposal.action.kind());
        assert!(proposal.action.is_supported_m61());
        assert!(!matches!(
            proposal.action,
            OptimizeAction::EnableDnsGuard { .. }
                | OptimizeAction::SetPreferIpv4 { .. }
                | OptimizeAction::SelectServer { .. }
                | OptimizeAction::SetGameExclusions { .. }
                | OptimizeAction::SetGameQos { .. }
        ));
    }
    // Детерминированность: повторный вызов даёт тот же результат.
    assert_eq!(plan_proposals(&ctx), proposals);

    // Без run_id: используется run.id, затем now_ms.
    let ctx_without_id = PlanContext {
        run: Some(&summary),
        quic_policy: QuicPolicy::Fake,
        now_ms: 999,
        ..PlanContext::default()
    };
    let by_run_id = plan_proposals(&ctx_without_id);
    assert_eq!(by_run_id[0].id, "prop-run-42-1");
    let empty_id_run = with_ping(run(""), "youtube", 650.0);
    let ctx_by_now = PlanContext {
        run: Some(&empty_id_run),
        quic_policy: QuicPolicy::Fake,
        now_ms: 777,
        run_id: None,
        ..PlanContext::default()
    };
    assert_eq!(plan_proposals(&ctx_by_now)[0].id, "prop-777-1");

    // Всегда только M6.1-действия; никаких timestamps/rss/qos/dns.
    for proposal in plan_proposals(&ctx) {
        if let OptimizeAction::ResetTcpParameter { name, value } = &proposal.action {
            assert_eq!(name, "autotuninglevel");
            assert_eq!(value, "normal");
        }
    }
}

// ---------------------------------------------------------------------------
// Оценка эффекта
// ---------------------------------------------------------------------------

#[test]
fn effect_quic_confirmed_and_control_ok() {
    let before = with_ping(
        with_ping(with_ping(run("before"), "youtube", 650.0), "gateway", 5.0),
        "dns",
        20.0,
    );
    let after = with_ping(
        with_ping(with_ping(run("after"), "youtube", 300.0), "gateway", 5.1),
        "dns",
        19.9,
    );
    let verdict = evaluate_effect(&quic_proposal(), &before, &after);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("650.0"));
    assert!(verdict.summary.contains("300.0"));
    assert!(has_digit(&verdict.summary));
    assert_eq!(verdict.metrics.get("youtube_p50_before_ms"), Some(&650.0));
    assert_eq!(verdict.metrics.get("youtube_p50_after_ms"), Some(&300.0));
    assert!(verdict.metrics.contains_key("control_before_ms"));
    assert!(verdict.metrics.contains_key("control_after_ms"));
}

#[test]
fn effect_quic_not_improved_and_missing_data() {
    let before = with_ping(run("before"), "youtube", 650.0);
    let after = with_ping(run("after"), "youtube", 648.0);
    let verdict = evaluate_effect(&quic_proposal(), &before, &after);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("648.0"));
    assert!(verdict.summary.contains("650.0"));

    // Нет серии youtube до/после.
    let empty = run("empty");
    let no_before = evaluate_effect(&quic_proposal(), &empty, &after);
    assert!(!no_before.confirmed);
    assert!(no_before
        .summary
        .to_lowercase()
        .contains("недостаточно данных"));
    let no_after = evaluate_effect(&quic_proposal(), &before, &empty);
    assert!(!no_after.confirmed);
    assert!(no_after
        .summary
        .to_lowercase()
        .contains("недостаточно данных"));
}

#[test]
fn effect_quic_ping_threshold_boundaries() {
    // Низкий пинг: нужно max(10%, 3 мс) = 3 мс (20 → 17), 17.1 уже недостаточно.
    let before = with_ping(run("before"), "youtube", 20.0);
    let after_ok = with_ping(run("after"), "youtube", 17.0);
    assert!(evaluate_effect(&quic_proposal(), &before, &after_ok).confirmed);
    let after_small = with_ping(run("after"), "youtube", 17.1);
    let verdict = evaluate_effect(&quic_proposal(), &before, &after_small);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("17.1"));
    assert!((PING_IMPROVE_REL - 0.10).abs() < 1e-12);

    // Высокий пинг: нужно max(10%, 3 мс) = 10% (100 → 90), 90.1 уже недостаточно.
    let before = with_ping(run("before"), "youtube", 100.0);
    let after_ok = with_ping(run("after"), "youtube", 90.0);
    assert!(evaluate_effect(&quic_proposal(), &before, &after_ok).confirmed);
    let after_small = with_ping(run("after"), "youtube", 90.1);
    assert!(!evaluate_effect(&quic_proposal(), &before, &after_small).confirmed);
    assert!((PING_IMPROVE_FLOOR_MS - 3.0).abs() < 1e-12);
}

#[test]
fn effect_quic_control_degradation_and_boundary() {
    // Контроль вырос на 6% (>5%) — эффект не подтверждён.
    let before = with_ping(with_ping(run("before"), "youtube", 650.0), "gateway", 10.0);
    let after = with_ping(with_ping(run("after"), "youtube", 300.0), "gateway", 10.6);
    let verdict = evaluate_effect(&quic_proposal(), &before, &after);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("контроль"));

    // Ровно +5% — допустимо.
    let after_exact = with_ping(with_ping(run("after"), "youtube", 300.0), "gateway", 10.5);
    let verdict = evaluate_effect(&quic_proposal(), &before, &after_exact);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!((CONTROL_DEGRADATION_PCT - 0.05).abs() < 1e-12);
}

#[test]
fn effect_strategy_confirmed_and_boundaries() {
    let make = |quality: f64| with_quality(with_ping(run("q"), "gateway", 10.0), quality);
    let verdict = evaluate_effect(&strategy_action_proposal(), &make(5.0), &make(5.5));
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("5.0"));
    assert!(verdict.summary.contains("5.5"));
    assert!(verdict.summary.contains("+10"));
    assert_eq!(verdict.metrics.get("quality_before"), Some(&5.0));
    assert_eq!(verdict.metrics.get("quality_after"), Some(&5.5));
    assert_eq!(verdict.metrics.get("quality_delta"), Some(&0.5));

    // 5.0 → 5.49: меньше +10% / +0.5 — не подтверждено.
    let verdict = evaluate_effect(&strategy_action_proposal(), &make(5.0), &make(5.49));
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("5.49"));

    // Малый балл: 2.0 → 2.3 (+15% и +0.3) — подтверждено; 2.29 — нет.
    let verdict = evaluate_effect(&strategy_action_proposal(), &make(2.0), &make(2.3));
    assert!(verdict.confirmed, "{}", verdict.summary);
    let verdict = evaluate_effect(&strategy_action_proposal(), &make(2.0), &make(2.29));
    assert!(!verdict.confirmed);
    assert!((QUALITY_IMPROVE_REL - 0.10).abs() < 1e-12);
    assert!((QUALITY_IMPROVE_FLOOR - 0.3).abs() < 1e-12);
}

#[test]
fn effect_strategy_control_missing_and_computed_quality() {
    // Контроль ухудшен.
    let before = with_quality(with_ping(run("before"), "gateway", 10.0), 5.0);
    let after = with_quality(with_ping(run("after"), "gateway", 10.6), 6.0);
    let verdict = evaluate_effect(&strategy_action_proposal(), &before, &after);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("контроль"));

    // Нет оценки качества и нет метрик.
    let verdict = evaluate_effect(&strategy_action_proposal(), &run("before"), &run("after"));
    assert!(!verdict.confirmed);
    assert!(verdict
        .summary
        .to_lowercase()
        .contains("недостаточно данных"));

    // Оценка качества не сохранена — вычисляется quality_score_v2.
    let before = with_speed(with_ping(run("before"), "1.1.1.1", 80.0), 20.0);
    let after = with_speed(with_ping(run("after"), "1.1.1.1", 40.0), 40.0);
    let verdict = evaluate_effect(&strategy_action_proposal(), &before, &after);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.metrics.contains_key("quality_before"));
    assert!(verdict.metrics.contains_key("quality_after"));
}

#[test]
fn effect_mtu_pmtu_fixed_and_missing_after() {
    let before = with_mtu(run("before"), Some(1500), &[("1.1.1.1", 1400)], Some(1400));
    let after = with_mtu(run("after"), Some(1500), &[("1.1.1.1", 1500)], None);
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &after);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("1400"));
    assert_eq!(verdict.metrics.get("mtu_recommended_before"), Some(&1400.0));
    assert!(!verdict.metrics.contains_key("mtu_recommended_after"));

    // after.mtu None — нет данных PMTU после изменения.
    let mut after_none = run("after");
    after_none.mtu = None;
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &after_none);
    assert!(!verdict.confirmed);
    assert!(verdict
        .summary
        .to_lowercase()
        .contains("нет данных pmtu после изменения"));

    // after.mtu Some, но без данных.
    let mut empty_mtu = run("after");
    empty_mtu.mtu = Some(MtuResult::default());
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &empty_mtu);
    assert!(!verdict.confirmed);
    assert!(verdict
        .summary
        .to_lowercase()
        .contains("нет данных pmtu после изменения"));
}

#[test]
fn effect_mtu_loss_reduction_and_boundaries() {
    let before = with_mtu(
        with_loss(run("before"), "youtube", 20, 10),
        Some(1500),
        &[("youtube", 1500)],
        None,
    );
    // Потери 50% → 25%: снижение ровно 50% — подтверждено.
    let after_exact = with_mtu(
        with_loss(run("after"), "youtube", 20, 15),
        Some(1500),
        &[("youtube", 1500)],
        None,
    );
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &after_exact);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("50.0"));
    assert!(verdict.summary.contains("25.0"));
    assert_eq!(verdict.metrics.get("target_loss_before_pct"), Some(&50.0));
    assert_eq!(verdict.metrics.get("target_loss_after_pct"), Some(&25.0));

    // Потери 50% → 30%: снижение 40% — не подтверждено.
    let after_weak = with_mtu(
        with_loss(run("after"), "youtube", 20, 14),
        Some(1500),
        &[("youtube", 1500)],
        None,
    );
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &after_weak);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("50.0"));
    assert!(verdict.summary.contains("30.0"));
    assert!((MTU_LOSS_REDUCTION - 0.5).abs() < 1e-12);

    // Потери до = 0 — ветка потерь не срабатывает.
    let zero_before = with_mtu(
        with_loss(run("before"), "youtube", 20, 20),
        Some(1500),
        &[("youtube", 1500)],
        None,
    );
    let verdict = evaluate_effect(&mtu_action_proposal(), &zero_before, &after_exact);
    assert!(!verdict.confirmed);

    // Цель dns тоже учитывается.
    let dns_before = with_mtu(
        with_loss(run("before"), "dns", 10, 5),
        Some(1500),
        &[("dns", 1500)],
        None,
    );
    let dns_after = with_mtu(
        with_loss(run("after"), "dns", 10, 9),
        Some(1500),
        &[("dns", 1500)],
        None,
    );
    assert!(evaluate_effect(&mtu_action_proposal(), &dns_before, &dns_after).confirmed);
}

#[test]
fn effect_mtu_control_degraded_and_recommendation_remains() {
    let before = with_mtu(
        with_ping(run("before"), "gateway", 10.0),
        Some(1500),
        &[("1.1.1.1", 1400)],
        Some(1400),
    );
    let fixed_but_control = with_mtu(
        with_ping(run("after"), "gateway", 10.6),
        Some(1500),
        &[("1.1.1.1", 1500)],
        None,
    );
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &fixed_but_control);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("контроль"));

    // Рекомендация осталась и потери не улучшились.
    let after_still = with_mtu(
        with_ping(run("after"), "gateway", 10.0),
        Some(1500),
        &[("1.1.1.1", 1400)],
        Some(1400),
    );
    let verdict = evaluate_effect(&mtu_action_proposal(), &before, &after_still);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("1400"));
}

#[test]
fn effect_tcp_ping_improvement_and_boundaries() {
    let before = with_ping(run("before"), "1.1.1.1", 100.0);
    let after = with_ping(run("after"), "1.1.1.1", 90.0);
    let verdict = evaluate_effect(&tcp_proposal(), &before, &after);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("100.0"));
    assert!(verdict.summary.contains("90.0"));
    assert_eq!(verdict.metrics.get("ping_p50_before_ms"), Some(&100.0));
    assert_eq!(verdict.metrics.get("ping_p50_after_ms"), Some(&90.0));

    // Низкий пинг: нужно max(10%, 3 мс) = 3 мс (20 → 17 / 17.1).
    let before_low = with_ping(run("before"), "1.1.1.1", 20.0);
    let after_ok = with_ping(run("after"), "1.1.1.1", 17.0);
    assert!(evaluate_effect(&tcp_proposal(), &before_low, &after_ok).confirmed);
    let after_small = with_ping(run("after"), "1.1.1.1", 17.1);
    assert!(!evaluate_effect(&tcp_proposal(), &before_low, &after_small).confirmed);

    // Высокий пинг: нужно max(10%, 3 мс) = 10% (100 → 90 / 90.1).
    let after_three = with_ping(run("after"), "1.1.1.1", 90.0);
    assert!(evaluate_effect(&tcp_proposal(), &before, &after_three).confirmed);
    let after_weak = with_ping(run("after"), "1.1.1.1", 90.1);
    assert!(!evaluate_effect(&tcp_proposal(), &before, &after_weak).confirmed);
}

#[test]
fn effect_tcp_speed_thresholds() {
    let before = with_speed(run("before"), 50.0);
    let after_ok = with_speed(run("after"), 55.0);
    let verdict = evaluate_effect(&tcp_proposal(), &before, &after_ok);
    assert!(verdict.confirmed, "{}", verdict.summary);
    assert!(verdict.summary.contains("50.0"));
    assert!(verdict.summary.contains("55.0"));
    assert_eq!(verdict.metrics.get("down_before_mbps"), Some(&50.0));
    assert_eq!(verdict.metrics.get("down_after_mbps"), Some(&55.0));

    // Чуть меньше +10% — нет.
    let after_weak = with_speed(run("after"), 54.9);
    assert!(!evaluate_effect(&tcp_proposal(), &before, &after_weak).confirmed);

    // +100%, но меньше +1 Мбит/с (1.0 → 1.5) — нет.
    let before_slow = with_speed(run("before"), 1.0);
    let after_slow = with_speed(run("after"), 1.5);
    assert!(!evaluate_effect(&tcp_proposal(), &before_slow, &after_slow).confirmed);
    // 1.0 → 2.0: +100% и +1 Мбит/с — да.
    let after_fast = with_speed(run("after"), 2.0);
    assert!(evaluate_effect(&tcp_proposal(), &before_slow, &after_fast).confirmed);
    assert!((SPEED_IMPROVE_REL - 0.10).abs() < 1e-12);
    assert!((SPEED_IMPROVE_FLOOR_MBPS - 1.0).abs() < 1e-12);
}

#[test]
fn effect_tcp_control_and_fallback_quality() {
    // Контроль gateway ухудшен на 6% — эффект не подтверждён.
    let before = with_ping(with_ping(run("before"), "1.1.1.1", 100.0), "gateway", 10.0);
    let after = with_ping(with_ping(run("after"), "1.1.1.1", 90.0), "gateway", 10.6);
    let verdict = evaluate_effect(&tcp_proposal(), &before, &after);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("контроль"));

    // Контрольных серий нет — fallback на оценку качества (падение >5%).
    let before_q = with_quality(with_ping(run("before"), "1.1.1.1", 100.0), 5.0);
    let after_q = with_quality(with_ping(run("after"), "1.1.1.1", 90.0), 4.7);
    let verdict = evaluate_effect(&tcp_proposal(), &before_q, &after_q);
    assert!(!verdict.confirmed);
    assert!(verdict.summary.contains("оценка качества"));

    // Нет данных пинга/скорости.
    let verdict = evaluate_effect(&tcp_proposal(), &run("before"), &run("after"));
    assert!(!verdict.confirmed);
    assert!(verdict
        .summary
        .to_lowercase()
        .contains("недостаточно данных"));
}

#[test]
fn effect_reserved_actions_unsupported() {
    let before = with_ping(run("before"), "youtube", 650.0);
    let after = with_ping(run("after"), "youtube", 300.0);
    let actions = vec![
        OptimizeAction::EnableDnsGuard {
            upstreams: vec!["dns.google".to_owned()],
            prefer_ipv4_domains: vec![],
        },
        OptimizeAction::SetPreferIpv4 {
            domains: vec!["example.com".to_owned()],
            enabled: true,
        },
        OptimizeAction::SelectServer {
            tag: "srv-1".to_owned(),
        },
        OptimizeAction::SetGameExclusions {
            processes: vec!["game.exe".to_owned()],
            enabled: true,
        },
        OptimizeAction::SetGameQos {
            process: "game.exe".to_owned(),
            dscp: 46,
            enabled: true,
        },
    ];
    for action in actions {
        let proposal = proposal_for(action);
        let verdict = evaluate_effect(&proposal, &before, &after);
        assert!(!verdict.confirmed);
        assert!(verdict.summary.contains("не поддерживается"));
        assert!(verdict.metrics.is_empty());
    }
}

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

#[test]
fn engine_apply_success_pending_keep_and_deadline() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let proposal = quic_proposal();
    let record = engine
        .apply(&proposal, "run-before", true, &mut backend, t0())
        .expect("apply");
    assert_eq!(record.state, OptimizeState::PendingKeep);
    assert!(record.outcome.is_none());
    assert_eq!(record.before_run_id, "run-before");
    assert_eq!(record.applied_at, format_rfc3339_utc(t0()));
    let applied_secs = parse_rfc3339_utc_seconds(&record.applied_at).unwrap();
    let rollback_secs = parse_rfc3339_utc_seconds(record.rollback_at.as_deref().unwrap()).unwrap();
    assert_eq!(rollback_secs - applied_secs, 60);
    assert!(record.id.starts_with("opt-"));
    assert!(record.id.ends_with("-1"));
    assert_eq!(
        record.proposal.before,
        serde_json::json!({"quic_policy": "fake"})
    );
    assert_eq!(engine.pending(), Some(&record));
    assert_eq!(engine.record(), Some(&record));
    assert_eq!(engine.last(), Some(&record));
    assert!(engine.is_pending());
    assert_eq!(backend.applied, vec![proposal]);

    // Для MTU — 120 секунд.
    let mut engine_mtu = OptimizeEngine::new();
    let mut backend_mtu = MockBackend::default();
    let record = engine_mtu
        .apply(
            &mtu_action_proposal(),
            "run-before",
            true,
            &mut backend_mtu,
            t0(),
        )
        .expect("apply mtu");
    let applied_secs = parse_rfc3339_utc_seconds(&record.applied_at).unwrap();
    let rollback_secs = parse_rfc3339_utc_seconds(record.rollback_at.as_deref().unwrap()).unwrap();
    assert_eq!(rollback_secs - applied_secs, 120);
    assert_eq!(record.state, OptimizeState::PendingKeep);
    assert_eq!(OPTIMIZE_ROLLBACK_SECS, 120);
    assert_eq!(OPTIMIZE_ROLLBACK_LOW_RISK_SECS, 60);
}

#[test]
fn engine_apply_requires_confirm_and_rejects_conflicts() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let proposal = quic_proposal();
    assert!(!proposal.requires_confirm);
    let error = engine
        .apply(&proposal, "run-1", false, &mut backend, t0())
        .unwrap_err();
    assert_eq!(error, OptimizeError::ConfirmationRequired);
    assert!(error.to_string().contains("подтверждение"));
    assert!(backend.applied.is_empty());
    assert!(engine.record().is_none());
    assert!(!engine.is_pending());

    let first = engine
        .apply(&proposal, "run-1", true, &mut backend, t0())
        .expect("first apply");
    let error = engine
        .apply(&tcp_proposal(), "run-1", true, &mut backend, t0())
        .unwrap_err();
    assert!(matches!(error, OptimizeError::Conflict(_)));
    assert_eq!(backend.applied.len(), 1);
    assert_eq!(engine.pending(), Some(&first));
    assert_eq!(engine.record(), Some(&first));
}

#[test]
fn engine_apply_unsupported_and_invalid_proposal() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let reserved = proposal_for(OptimizeAction::EnableDnsGuard {
        upstreams: vec!["dns.google".to_owned()],
        prefer_ipv4_domains: vec![],
    });
    let error = engine
        .apply(&reserved, "run-1", true, &mut backend, t0())
        .unwrap_err();
    assert!(matches!(error, OptimizeError::Unsupported(_)));
    assert!(backend.applied.is_empty());
    assert!(engine.record().is_none());

    let mut invalid = quic_proposal();
    invalid.kind = OptimizeProposalKind::Strategy;
    let error = engine
        .apply(&invalid, "run-1", true, &mut backend, t0())
        .unwrap_err();
    assert!(matches!(error, OptimizeError::InvalidProposal(_)));
    assert!(backend.applied.is_empty());
    assert!(engine.record().is_none());
}

#[test]
fn engine_apply_backend_error_rolls_back_and_returns_record() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend {
        fail_apply: true,
        ..MockBackend::default()
    };
    let record = engine
        .apply(&quic_proposal(), "run-1", true, &mut backend, t0())
        .expect("record returned even on apply failure");
    assert_eq!(record.state, OptimizeState::RolledBack);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackError));
    assert!(record
        .error
        .as_deref()
        .unwrap_or("")
        .contains("сбой применения"));
    assert_eq!(
        record.finished_at.as_deref(),
        Some(format_rfc3339_utc(t0()).as_str())
    );
    assert!(record.effect_confirmed.is_none());
    assert!(record.effect_summary.is_none());
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&record));
    assert_eq!(backend.applied.len(), 1);
    assert_eq!(backend.rolled_back.len(), 1);
    assert_eq!(backend.rolled_back[0].id, record.id);

    // Ошибка и apply, и rollback → RollbackFailed.
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend {
        fail_apply: true,
        fail_rollback: true,
        ..MockBackend::default()
    };
    let record = engine
        .apply(&quic_proposal(), "run-1", true, &mut backend, t0())
        .expect("record returned");
    assert_eq!(record.state, OptimizeState::RollbackFailed);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RollbackFailed));
    let error_text = record.error.as_deref().unwrap_or("");
    assert!(error_text.contains("сбой применения"));
    assert!(error_text.contains("сбой отката"));
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&record));
}

#[test]
fn engine_validate_confirmed_keeps_pending_then_keep() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 300.0);
    let validated = engine
        .validate(&applied.id, &before, &after, &mut backend, at(30))
        .expect("validate");
    assert_eq!(validated.state, OptimizeState::PendingKeep);
    assert!(validated.outcome.is_none());
    assert_eq!(validated.after_run_id.as_deref(), Some("run-after"));
    assert_eq!(validated.effect_confirmed, Some(true));
    assert!(validated.effect_summary.as_deref().is_some_and(has_digit));
    assert_eq!(validated.rollback_at, applied.rollback_at);
    assert!(validated.finished_at.is_none());
    assert_eq!(engine.pending(), Some(&validated));
    assert_eq!(engine.record(), Some(&validated));
    assert!(backend.rolled_back.is_empty());

    let kept = engine.keep(&validated.id, at(40)).expect("keep");
    assert_eq!(kept.state, OptimizeState::Kept);
    assert_eq!(kept.outcome, Some(OptimizeOutcome::Kept));
    assert_eq!(
        kept.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(40)).as_str())
    );
    assert_eq!(kept.effect_confirmed, Some(true));
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&kept));
    assert!(backend.rolled_back.is_empty());
}

#[test]
fn engine_validate_no_effect_rolls_back() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 648.0);
    let record = engine
        .validate(&applied.id, &before, &after, &mut backend, at(30))
        .expect("validate");
    assert_eq!(record.state, OptimizeState::RolledBack);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackNoEffect));
    assert_eq!(record.effect_confirmed, Some(false));
    assert!(record.effect_summary.as_deref().is_some_and(has_digit));
    assert_eq!(record.after_run_id.as_deref(), Some("run-after"));
    assert_eq!(
        record.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(30)).as_str())
    );
    assert!(record.error.is_none());
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&record));
    assert_eq!(backend.rolled_back.len(), 1);
    assert_eq!(
        backend.rolled_back[0].proposal.before,
        serde_json::json!({"quic_policy": "fake"})
    );
    assert_eq!(
        backend.rolled_back[0].proposal.action,
        applied.proposal.action
    );

    // Второй validate по завершённой записи — NotFound.
    let error = engine
        .validate(&record.id, &before, &after, &mut backend, at(31))
        .unwrap_err();
    assert!(matches!(error, OptimizeError::NotFound(_)));
}

#[test]
fn engine_validate_no_effect_rollback_failure() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend {
        fail_rollback: true,
        ..MockBackend::default()
    };
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 648.0);
    let record = engine
        .validate(&applied.id, &before, &after, &mut backend, at(30))
        .expect("validate");
    assert_eq!(record.state, OptimizeState::RollbackFailed);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RollbackFailed));
    assert!(record
        .error
        .as_deref()
        .unwrap_or("")
        .contains("сбой отката"));
    assert!(record.finished_at.is_some());
    assert_eq!(record.effect_confirmed, Some(false));
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&record));
}

#[test]
fn engine_validate_keep_rollback_state_errors() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 300.0);

    // Нет pending — NotFound для validate/keep/rollback.
    assert!(matches!(
        engine.validate("opt-x", &before, &after, &mut backend, t0()),
        Err(OptimizeError::NotFound(_))
    ));
    assert!(matches!(
        engine.keep("opt-x", t0()),
        Err(OptimizeError::NotFound(_))
    ));
    assert!(matches!(
        engine.rollback("opt-x", &mut backend, t0()),
        Err(OptimizeError::NotFound(_))
    ));

    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    // Чужой record_id — Conflict.
    assert!(matches!(
        engine.validate("opt-other", &before, &after, &mut backend, at(1)),
        Err(OptimizeError::Conflict(_))
    ));
    assert!(matches!(
        engine.keep("opt-other", at(1)),
        Err(OptimizeError::Conflict(_))
    ));
    assert!(matches!(
        engine.rollback("opt-other", &mut backend, at(1)),
        Err(OptimizeError::Conflict(_))
    ));
    assert!(backend.rolled_back.is_empty());
    assert_eq!(engine.pending(), Some(&applied));
}

#[test]
fn engine_manual_rollback_outcomes() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&tcp_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let rolled = engine
        .rollback(&applied.id, &mut backend, at(10))
        .expect("rollback");
    assert_eq!(rolled.state, OptimizeState::RolledBack);
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackByUser));
    assert_eq!(
        rolled.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(10)).as_str())
    );
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&rolled));
    assert_eq!(backend.rolled_back.len(), 1);
    assert_eq!(
        backend.rolled_back[0].proposal.before,
        serde_json::json!({"autotuninglevel": "restricted"})
    );

    // Ошибка ручного отката.
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend {
        fail_rollback: true,
        ..MockBackend::default()
    };
    let applied = engine
        .apply(&tcp_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let rolled = engine
        .rollback(&applied.id, &mut backend, at(10))
        .expect("rollback");
    assert_eq!(rolled.state, OptimizeState::RollbackFailed);
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RollbackFailed));
    assert!(rolled
        .error
        .as_deref()
        .unwrap_or("")
        .contains("сбой отката"));
    assert!(!engine.is_pending());
}

#[test]
fn engine_tick_auto_rollback_at_deadline() {
    // QUIC: 60 секунд.
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    assert!(engine.tick(at(59), &mut backend).is_none());
    assert_eq!(engine.pending(), Some(&applied));
    assert!(backend.rolled_back.is_empty());
    let record = engine.tick(at(60), &mut backend).expect("авто-откат");
    assert_eq!(record.state, OptimizeState::RolledBack);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert_eq!(
        record.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(60)).as_str())
    );
    assert!(!engine.is_pending());
    assert_eq!(engine.record(), Some(&record));
    assert_eq!(backend.rolled_back.len(), 1);
    assert!(engine.tick(at(61), &mut backend).is_none());

    // MTU: 120 секунд.
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    engine
        .apply(
            &mtu_action_proposal(),
            "run-before",
            true,
            &mut backend,
            t0(),
        )
        .expect("apply");
    assert!(engine.tick(at(119), &mut backend).is_none());
    let record = engine.tick(at(120), &mut backend).expect("авто-откат");
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackTimeout));

    // Ошибка авто-отката → RollbackFailed.
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend {
        fail_rollback: true,
        ..MockBackend::default()
    };
    engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let record = engine.tick(at(60), &mut backend).expect("авто-откат");
    assert_eq!(record.state, OptimizeState::RollbackFailed);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RollbackFailed));
    assert!(record.error.as_deref().unwrap_or("").contains("таймауту"));
    assert!(!engine.is_pending());
}

#[test]
fn engine_tick_after_validate_confirmed_still_times_out_without_keep() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 300.0);
    let validated = engine
        .validate(&applied.id, &before, &after, &mut backend, at(20))
        .expect("validate");
    assert_eq!(validated.effect_confirmed, Some(true));
    assert!(engine.tick(at(30), &mut backend).is_none());
    let record = engine.tick(at(60), &mut backend).expect("таймер истёк");
    assert_eq!(record.state, OptimizeState::RolledBack);
    assert_eq!(record.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert_eq!(record.effect_confirmed, Some(true));
    assert_eq!(backend.rolled_back.len(), 1);
}

#[test]
fn engine_recover_pending_and_terminal() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let mut backend_recover = MockBackend::default();
    let recovered = OptimizeEngine::recover_pending(applied.clone(), &mut backend_recover, at(15));
    assert_eq!(recovered.state, OptimizeState::RolledBack);
    assert_eq!(recovered.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert_eq!(
        recovered.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(15)).as_str())
    );
    assert_eq!(backend_recover.rolled_back.len(), 1);
    assert_eq!(backend_recover.rolled_back[0].id, applied.id);

    // Applying тоже откатывается.
    let mut applying = applied.clone();
    applying.state = OptimizeState::Applying;
    let mut backend_applying = MockBackend::default();
    let recovered = OptimizeEngine::recover_pending(applying, &mut backend_applying, at(16));
    assert_eq!(recovered.state, OptimizeState::RolledBack);
    assert_eq!(recovered.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert_eq!(backend_applying.rolled_back.len(), 1);

    // Ошибка отката при восстановлении.
    let mut backend_fail = MockBackend {
        fail_rollback: true,
        ..MockBackend::default()
    };
    let recovered = OptimizeEngine::recover_pending(applied.clone(), &mut backend_fail, at(17));
    assert_eq!(recovered.state, OptimizeState::RollbackFailed);
    assert_eq!(recovered.outcome, Some(OptimizeOutcome::RollbackFailed));
    assert!(recovered
        .error
        .as_deref()
        .unwrap_or("")
        .contains("сбой отката"));
    assert_eq!(
        recovered.finished_at.as_deref(),
        Some(format_rfc3339_utc(at(17)).as_str())
    );

    // Терминальная запись не трогается и backend не вызывается.
    let kept = engine.keep(&applied.id, at(5)).expect("keep");
    let mut backend_terminal = MockBackend::default();
    let same = OptimizeEngine::recover_pending(kept.clone(), &mut backend_terminal, at(18));
    assert_eq!(same, kept);
    assert!(backend_terminal.rolled_back.is_empty());
}

#[test]
fn engine_recover_and_restore_keep_state() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&quic_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");

    // restore: pending восстанавливается, tick срабатывает по rollback_at.
    let mut restored_engine = OptimizeEngine::new();
    restored_engine.restore(applied.clone());
    assert_eq!(restored_engine.pending(), Some(&applied));
    assert_eq!(restored_engine.record(), Some(&applied));
    assert!(restored_engine.is_pending());
    let mut backend_restore = MockBackend::default();
    assert!(restored_engine.tick(at(59), &mut backend_restore).is_none());
    let rolled = restored_engine
        .tick(at(60), &mut backend_restore)
        .expect("таймер после restore");
    assert_eq!(rolled.state, OptimizeState::RolledBack);
    assert_eq!(rolled.outcome, Some(OptimizeOutcome::RolledBackTimeout));

    // restore терминальной записи: pending пуст, record сохранён.
    let mut terminal_engine = OptimizeEngine::new();
    terminal_engine.restore(rolled.clone());
    assert!(!terminal_engine.is_pending());
    assert_eq!(terminal_engine.record(), Some(&rolled));
    // Счётчик id продолжает нумерацию после restore.
    let mut backend_new = MockBackend::default();
    let next = terminal_engine
        .apply(&quic_proposal(), "run-before", true, &mut backend_new, t0())
        .expect("apply after restore");
    assert_eq!(next.id, "opt-1798365600000-2");

    // recover(&mut self) сохраняет результат и очищает pending.
    let mut recover_engine = OptimizeEngine::new();
    recover_engine.restore(applied.clone());
    let mut backend_recover = MockBackend::default();
    let recovered = recover_engine.recover(applied.clone(), &mut backend_recover, at(7));
    assert_eq!(recovered.state, OptimizeState::RolledBack);
    assert_eq!(recovered.outcome, Some(OptimizeOutcome::RolledBackTimeout));
    assert!(!recover_engine.is_pending());
    assert_eq!(recover_engine.record(), Some(&recovered));
    assert_eq!(backend_recover.rolled_back.len(), 1);
}

#[test]
fn engine_record_ids_are_unique_with_fixed_clock() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let first = engine
        .apply(&quic_proposal(), "run-1", true, &mut backend, t0())
        .expect("apply 1");
    engine.keep(&first.id, t0()).expect("keep");
    let second = engine
        .apply(&quic_proposal(), "run-1", true, &mut backend, t0())
        .expect("apply 2");
    assert_eq!(first.id, "opt-1798365600000-1");
    assert_eq!(second.id, "opt-1798365600000-2");
    assert_ne!(first.id, second.id);
}

#[test]
fn record_and_proposal_json_roundtrip_snake_case() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let proposal = quic_proposal();
    let applied = engine
        .apply(&proposal, "run-before", true, &mut backend, t0())
        .expect("apply");

    // Pending-запись: опциональные поля опущены.
    let pending_value = serde_json::to_value(&applied).unwrap();
    assert_eq!(pending_value["state"], "pending_keep");
    assert_eq!(
        pending_value["proposal"]["action"]["type"],
        "set_quic_policy"
    );
    assert_eq!(
        pending_value["proposal"]["action"]["policy"],
        "block_udp443"
    );
    assert_eq!(pending_value["proposal"]["before"]["quic_policy"], "fake");
    assert!(pending_value.get("outcome").is_none());
    assert!(pending_value.get("after_run_id").is_none());
    assert!(pending_value.get("effect_confirmed").is_none());
    let pending_back: OptimizeRecord = serde_json::from_value(pending_value).unwrap();
    assert_eq!(pending_back, applied);

    // Завершённая запись с эффектом.
    let before = with_ping(run("run-before"), "youtube", 650.0);
    let after = with_ping(run("run-after"), "youtube", 648.0);
    let finished = engine
        .validate(&applied.id, &before, &after, &mut backend, at(30))
        .expect("validate");
    let value = serde_json::to_value(&finished).unwrap();
    assert_eq!(value["state"], "rolled_back");
    assert_eq!(value["outcome"], "rolled_back_no_effect");
    assert_eq!(value["after_run_id"], "run-after");
    assert_eq!(value["effect_confirmed"], false);
    assert!(value["effect_summary"]
        .as_str()
        .unwrap_or("")
        .contains("648.0"));
    assert!(value["proposal"]["expected_effect"]
        .as_str()
        .is_some_and(|text| !text.is_empty()));
    let back: OptimizeRecord = serde_json::from_value(value).unwrap();
    assert_eq!(back, finished);
}

#[test]
fn record_legacy_json_without_effect_fields_is_readable() {
    let mut engine = OptimizeEngine::new();
    let mut backend = MockBackend::default();
    let applied = engine
        .apply(&tcp_proposal(), "run-before", true, &mut backend, t0())
        .expect("apply");
    let mut value = serde_json::to_value(&applied).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("effect_confirmed");
    object.remove("effect_summary");
    object.remove("after_run_id");
    let back: OptimizeRecord = serde_json::from_value(value).unwrap();
    assert_eq!(back.id, applied.id);
    assert_eq!(back.effect_confirmed, None);
    assert_eq!(back.effect_summary, None);
    assert_eq!(back.after_run_id, None);
    assert_eq!(back.proposal.action, applied.proposal.action);
}
