//! Интеграционные тесты IPC-клиента UI против реального `PipeServer`
//! (`perehod-win`) на уникальном имени канала. Без GUI и без сети.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    AppFilterMode, AppFilterPresetView, AppFilterSetParams, AppFilterSetResult,
    AppFilterStatusResult, DnsEnableParams, DnsFlushResult, DnsPoisonCheckResult, DnsShieldState,
    DnsStateEvent, DnsStatusResult, DnsStatusView, PoisonCheckResult,
};
use perehod_common::{
    BlockerClass, CompareDelta, CompareResult, CompareVerdict, CoreState, CustomSiteAddParams,
    CustomSiteExportResult, CustomSiteImportParams, CustomSiteImportResult, CustomSiteImportSkip,
    CustomSiteKind, CustomSiteParams, CustomSitePreset, CustomSitePresetsResult, CustomSiteResult,
    CustomSiteSetEnabledParams, CustomSiteUpdateParams, CustomSiteView, CustomSitesListResult,
    DiagnoseParams, DiagnosisReport, DiagnosticsResult, EngineProcessStatus, EngineStatus,
    Envelope, EnvelopeKind, ErrorBody, ErrorCode, ExportReportResult, FragmentPriority,
    FragmentView, GetStateOptimization, GetStateResult, HealthSummary, HelloResult, LogEvent,
    LogLevel, MeasurementKind, MeasurementRunSummary, MetricsCompareParams, MetricsErrorEvent,
    MetricsGetStateResult, MetricsHistoryParams, MetricsHistoryResult, MetricsJobState,
    MetricsJobView, MetricsProgressEvent, MetricsResultEvent, MetricsRunParams, MetricsRunResult,
    MetricsSuite, MobileExportResult, Mode, NetworkProfilesResult, OkResult, OptimizeAction,
    OptimizeApplyParams, OptimizeApplyResult, OptimizeOutcome, OptimizePlanParams,
    OptimizePlanResult, OptimizeProposal, OptimizeProposalKind, OptimizeRecord,
    OptimizeRecordParams, OptimizeRecordResult, OptimizeState, OptimizeStateEvent,
    OptimizeStatusResult, PassportErrorEvent, PassportExportFormat, PassportExportParams,
    PassportExportResult, PassportGetResult, PassportHistoryEntry, PassportJobState,
    PassportJobView, PassportProgressEvent, PassportReport, PassportResultEvent,
    PassportScanParams, PassportScanResult, PassportSummary, PassportTargetReport, PassportVerdict,
    PauseParams, PickCancelParams, PickCancelResult, PickProgress, PickProgressState,
    PickStrategyParams, PickStrategyResult, PingRtt, PingSeries, ProbeFamily, ProbeRecord,
    ProbeResult, ProbeResultEvent, ProbeServiceParams, ProbeServiceResult, QualityScore,
    QuicPolicy, ResponseError, RiskLevel, RouteSnapshot, ScenarioApplyResult, ScenarioIdParams,
    ScenarioPreview, ScenarioPreviewResult, ScenarioView, ScenariosListResult, ServiceRoute,
    ServiceRuntime, ServiceStateView, ServiceStatusEvent, SetModeParams, SetQuicPolicyParams,
    SetQuicPolicyResult, SetServiceParams, SetServiceResult, StateEvent, StateResult,
    StopDaemonParams, StrategyCompositionView, StrategyFragmentsResult, StrategyPreviewParams,
    StrategyPreviewResult, StrategyProfile, StrategyRecomposeParams, StrategyRecomposeResult,
    SubscribeParams, TelegramBridgeState, TelegramCfHealth, TelegramCfHostCheck,
    TelegramClientStats, TelegramGetLinkResult, TelegramSetCfDomainParams, TelegramSmartStatus,
    TelegramSmartStatusResult, TelegramStateResult, TelegramStatusView, ToastEvent, ToastLevel,
};
use perehod_win::{PipeEvent, PipeServer, PipeServerHandle};

use perehod_ui::ipc_client::{IpcClient, IpcClientConfig, IpcCommand, RepaintCallback};
use perehod_ui::model::{ConnectionState, UiModel, MANUAL_PROBE_NAME};

const FAKE_TG_LINK: &str =
    "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff";
const FAKE_TG_SECRET: &str = "00112233445566778899aabbccddeeff";

struct MockState {
    daemon_version: String,
    requests: Mutex<Vec<Envelope>>,
    ignore_methods: Mutex<Vec<String>>,
    reject_hello: bool,
    telegram_unavailable: bool,
    pick: Mutex<Option<PickProgress>>,
    custom_sites: Mutex<Vec<CustomSiteView>>,
    next_custom_site_id: AtomicUsize,
    custom_site_probe_result: Mutex<ProbeResult>,
    diagnose_verdict: Mutex<BlockerClass>,
    quic_policy: Mutex<QuicPolicy>,
    quic_reject: AtomicBool,
    telegram_status: Mutex<Option<TelegramStatusView>>,
    metrics_latest: Mutex<Option<MeasurementRunSummary>>,
    metrics_quality: Mutex<Option<QualityScore>>,
    metrics_history: Mutex<Vec<MeasurementRunSummary>>,
    metrics_run_conflict: AtomicBool,
    metrics_job: Mutex<Option<MetricsJobView>>,
    optimization: Mutex<Option<GetStateOptimization>>,
    optimize_proposals: Mutex<Vec<OptimizeProposal>>,
    optimize_plan_missing: AtomicBool,
    optimize_conflict: AtomicBool,
    optimize_record: Mutex<Option<OptimizeRecord>>,
    optimize_pending: Mutex<Option<OptimizeRecord>>,
    next_metrics_job: AtomicUsize,
    scenarios: Mutex<Vec<ScenarioView>>,
    scenario_current: Mutex<String>,
    scenario_previous: Mutex<Option<String>>,
    scenario_reject: AtomicBool,
    mobile_export: Mutex<Option<MobileExportResult>>,
    mobile_export_error: Mutex<Option<ErrorBody>>,
    network_label: Mutex<Option<String>>,
    strategy_fragments: Mutex<Vec<FragmentView>>,
    strategy_preview: Mutex<Option<StrategyPreviewResult>>,
    strategy_preview_error: Mutex<Option<ErrorBody>>,
    strategy_recompose_conflict: AtomicBool,
    strategy_composition: Mutex<Option<StrategyCompositionView>>,
    dns_status: Mutex<DnsStatusView>,
    dns_fail: AtomicBool,
    app_filter: Mutex<AppFilterStatusResult>,
    app_filter_reject: AtomicBool,
    passport_report: Mutex<Option<PassportReport>>,
    passport_history: Mutex<Vec<PassportHistoryEntry>>,
    passport_job: Mutex<Option<PassportJobView>>,
    passport_conflict: AtomicBool,
    telegram_smart: Mutex<Option<TelegramSmartStatus>>,
}

impl MockState {
    fn new(daemon_version: &str) -> Self {
        Self {
            daemon_version: daemon_version.to_owned(),
            requests: Mutex::new(Vec::new()),
            ignore_methods: Mutex::new(Vec::new()),
            reject_hello: false,
            telegram_unavailable: false,
            pick: Mutex::new(None),
            custom_sites: Mutex::new(Vec::new()),
            next_custom_site_id: AtomicUsize::new(1),
            custom_site_probe_result: Mutex::new(ProbeResult::Ok {
                latency_ms: 42,
                mbps: None,
                timings: None,
            }),
            diagnose_verdict: Mutex::new(BlockerClass::IpBlocked),
            quic_policy: Mutex::new(QuicPolicy::Fake),
            quic_reject: AtomicBool::new(false),
            telegram_status: Mutex::new(None),
            metrics_latest: Mutex::new(None),
            metrics_quality: Mutex::new(None),
            metrics_history: Mutex::new(Vec::new()),
            metrics_run_conflict: AtomicBool::new(false),
            metrics_job: Mutex::new(None),
            optimization: Mutex::new(None),
            optimize_proposals: Mutex::new(Vec::new()),
            optimize_plan_missing: AtomicBool::new(false),
            optimize_conflict: AtomicBool::new(false),
            optimize_record: Mutex::new(None),
            optimize_pending: Mutex::new(None),
            next_metrics_job: AtomicUsize::new(1),
            scenarios: Mutex::new(sample_scenarios()),
            scenario_current: Mutex::new("auto".to_owned()),
            scenario_previous: Mutex::new(None),
            scenario_reject: AtomicBool::new(false),
            mobile_export: Mutex::new(Some(MobileExportResult {
                config_json: "{\"outbounds\":[{\"uuid\":\"fake-secret-uuid\"}]}".to_owned(),
                filename: "perehod-mobile.json".to_owned(),
                servers_count: 2,
                proxy_domains_count: 5,
            })),
            mobile_export_error: Mutex::new(None),
            network_label: Mutex::new(Some("Домашний Wi-Fi".to_owned())),
            strategy_fragments: Mutex::new(vec![sample_strategy_fragment()]),
            strategy_preview: Mutex::new(Some(sample_strategy_preview())),
            strategy_preview_error: Mutex::new(None),
            strategy_recompose_conflict: AtomicBool::new(false),
            strategy_composition: Mutex::new(None),
            dns_status: Mutex::new(DnsStatusView {
                enabled: false,
                state: DnsShieldState::Off,
                listen_addr: None,
                upstreams: vec!["google".to_owned(), "cloudflare".to_owned()],
                cache_entries: 5,
                cache_hits: 10,
                cache_misses: 2,
                prefer_ipv4_domains: Vec::new(),
                poison: None,
                last_error: None,
                ipv6_mode: None,
            }),
            dns_fail: AtomicBool::new(false),
            app_filter: Mutex::new(AppFilterStatusResult {
                supported: true,
                engine_version: Some("1.0.9".to_owned()),
                enabled: false,
                mode: AppFilterMode::Exclude,
                processes: Vec::new(),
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
            }),
            app_filter_reject: AtomicBool::new(false),
            passport_report: Mutex::new(None),
            passport_history: Mutex::new(Vec::new()),
            passport_job: Mutex::new(None),
            passport_conflict: AtomicBool::new(false),
            telegram_smart: Mutex::new(None),
        }
    }

    fn request_methods(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|envelope| envelope.method.clone())
            .collect()
    }
}

fn sample_scenarios() -> Vec<ScenarioView> {
    let scenario = |id: &str, name: &str, direct: bool, enabled: Vec<&str>| ScenarioView {
        id: id.to_owned(),
        name: name.to_owned(),
        description: format!("Описание {name}"),
        mode: if direct { Mode::Off } else { Mode::Auto },
        enabled_services: enabled.into_iter().map(str::to_owned).collect(),
        telegram_enabled: matches!(id, "auto" | "telegram"),
        quic_policy: QuicPolicy::Fake,
        is_direct: direct,
        notes: vec!["Заметка".to_owned()],
        recommendations: Vec::new(),
    };
    vec![
        scenario("auto", "Авто", false, vec!["youtube", "discord"]),
        scenario("games", "Игры", false, vec!["discord"]),
        scenario("streaming", "Стриминг", false, vec!["youtube", "twitch"]),
        scenario("telegram", "Telegram", false, vec!["telegram"]),
        scenario("work", "Работа", false, vec!["openai"]),
        scenario("direct", "Напрямую", true, Vec::new()),
    ]
}

fn sample_state() -> GetStateResult {
    GetStateResult {
        core_state: CoreState::Off,
        mode: Mode::Auto,
        services: vec![
            ServiceStateView {
                id: "youtube".to_owned(),
                enabled: true,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Dpi {
                    strategy_id: "general".to_owned(),
                },
            },
            ServiceStateView {
                id: "discord".to_owned(),
                enabled: true,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Direct,
            },
        ],
        health: HealthSummary {
            healthy: true,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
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
        quic_policy: Default::default(),
        pick: None,
        metrics_job: None,
        optimization: None,
        scenario: "auto".to_owned(),
        previous_scenario: None,
        strategy_composition: None,
        dns_guard: None,
        passport_job: None,
        ipv6: None,
    }
}

fn sample_strategy_fragment() -> FragmentView {
    FragmentView {
        id: "youtube-tls-zero-multidisorder".to_owned(),
        title: "YouTube: TLS zero multidisorder".to_owned(),
        description: "Описание фрагмента".to_owned(),
        priority: FragmentPriority::High,
        tags: vec!["youtube".to_owned(), "tls".to_owned()],
        for_services: vec!["youtube".to_owned()],
        provenance: "seed:general (Flowseal zapret 2.0.0)".to_owned(),
    }
}

fn sample_strategy_preview() -> StrategyPreviewResult {
    let profile = StrategyProfile {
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
    StrategyPreviewResult {
        profile_id: profile.id.clone(),
        profile,
        fragment_ids: vec!["youtube-tls-zero-multidisorder".to_owned()],
        warnings: vec!["предупреждение композиции".to_owned()],
        argv: vec!["winws2.exe".to_owned(), "--wf-tcp-out=443".to_owned()],
        best_score_v2: Some(0.87),
    }
}

fn sample_metrics_run(id: &str, at: &str) -> MeasurementRunSummary {
    MeasurementRunSummary {
        id: id.to_owned(),
        kind: MeasurementKind::Quick,
        at: at.to_owned(),
        network_profile_id: "np-test".to_owned(),
        route_snapshot: Default::default(),
        ping: vec![PingSeries {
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
            jitter_ms: 2.0,
            buckets_ms: vec![1; perehod_common::PING_BUCKET_COUNT],
        }],
        speed: None,
        dns: Vec::new(),
        mtu: None,
        trace: None,
        quality: Some(QualityScore {
            total: 7.8,
            components: Default::default(),
        }),
        notes: Vec::new(),
    }
}

fn sample_optimize_proposal(id: &str, risk: RiskLevel) -> OptimizeProposal {
    OptimizeProposal {
        id: id.to_owned(),
        kind: OptimizeProposalKind::QuicPolicy,
        title: "Переключить QUIC на TCP".to_owned(),
        reason: "YouTube p50 выше 500 мс".to_owned(),
        expected_effect: "YouTube откроется быстрее".to_owned(),
        risk,
        reversible: true,
        requires_confirm: risk != RiskLevel::Low,
        before: serde_json::json!({"quic_policy": "fake"}),
        action: OptimizeAction::SetQuicPolicy {
            policy: QuicPolicy::BlockUdp443,
        },
    }
}

fn sample_optimize_record(
    id: &str,
    proposal: OptimizeProposal,
    state: OptimizeState,
) -> OptimizeRecord {
    OptimizeRecord {
        id: id.to_owned(),
        proposal,
        before_run_id: "run-old".to_owned(),
        after_run_id: None,
        state,
        outcome: None,
        applied_at: "2026-12-31T10:00:00Z".to_owned(),
        rollback_at: Some("2026-12-31T10:01:00Z".to_owned()),
        finished_at: None,
        error: None,
        effect_confirmed: None,
        effect_summary: None,
    }
}

fn build_reply(state: &MockState, envelope: &Envelope) -> Result<Envelope, serde_json::Error> {
    let id = envelope.id.clone();
    let method = envelope.method.clone();
    match envelope.method.as_str() {
        methods::HELLO => {
            if state.reject_hello {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotAvailable, "Служба занята")),
                );
            }
            let result =
                serde_json::to_value(HelloResult::new(state.daemon_version.clone(), true))?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SUBSCRIBE => {
            let params: SubscribeParams =
                serde_json::from_value(envelope.params.clone()).expect("subscribe params");
            assert!(!params.topics.is_empty());
            let result = serde_json::to_value(OkResult::ok())?;
            Envelope::response_ok(id, method, &result)
        }
        methods::GET_STATE => {
            let mut snapshot = sample_state();
            snapshot.pick = state.pick.lock().unwrap().clone();
            snapshot.quic_policy = *state.quic_policy.lock().unwrap();
            if let Some(telegram) = state.telegram_status.lock().unwrap().clone() {
                snapshot.telegram = telegram;
            }
            snapshot.metrics_job = state.metrics_job.lock().unwrap().clone();
            snapshot.optimization = state.optimization.lock().unwrap().clone();
            snapshot.strategy_composition = state.strategy_composition.lock().unwrap().clone();
            snapshot.passport_job = state.passport_job.lock().unwrap().clone();
            let result = serde_json::to_value(snapshot)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SET_QUIC_POLICY => {
            let params: SetQuicPolicyParams =
                serde_json::from_value(envelope.params.clone()).expect("set_quic_policy params");
            if state.quic_reject.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "Смена политики QUIC недоступна",
                    )),
                );
            }
            *state.quic_policy.lock().unwrap() = params.policy;
            let result = serde_json::to_value(SetQuicPolicyResult {
                policy: params.policy,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SET_MODE => {
            let params: SetModeParams =
                serde_json::from_value(envelope.params.clone()).expect("set_mode params");
            let state = if params.mode == Mode::Dpi {
                CoreState::Active
            } else {
                CoreState::Off
            };
            let result = serde_json::to_value(StateResult { state })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SET_SERVICE => {
            let params: SetServiceParams =
                serde_json::from_value(envelope.params.clone()).expect("set_service params");
            let enabled = params.enabled.unwrap_or(true);
            let runtime = if enabled {
                ServiceRuntime::Dpi {
                    strategy_id: "general".to_owned(),
                }
            } else {
                ServiceRuntime::Disabled
            };
            let service = ServiceStateView {
                id: params.id,
                enabled,
                route: params.route.unwrap_or(ServiceRoute::Auto),
                runtime,
            };
            let result = serde_json::to_value(SetServiceResult { service })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PICK_STRATEGY => {
            let _: PickStrategyParams =
                serde_json::from_value(envelope.params.clone()).expect("pick_strategy params");
            let result = serde_json::to_value(PickStrategyResult {
                job_id: "job-42".to_owned(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CANCEL_PICK => {
            let _: PickCancelParams =
                serde_json::from_value(envelope.params.clone()).expect("cancel_pick params");
            let result = serde_json::to_value(PickCancelResult { cancelled: true })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PROBE_SERVICE => {
            let _: ProbeServiceParams =
                serde_json::from_value(envelope.params.clone()).expect("probe_service params");
            let result = serde_json::to_value(ProbeServiceResult {
                result: ProbeResult::Ok {
                    latency_ms: 80,
                    mbps: None,
                    timings: None,
                },
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PAUSE => {
            let params: PauseParams =
                serde_json::from_value(envelope.params.clone()).expect("pause params");
            let state = if params.minutes == 0 {
                CoreState::Off
            } else {
                CoreState::Paused {
                    until: "2026-12-27T12:00:00Z".to_owned(),
                    reason: "user".to_owned(),
                }
            };
            let result = serde_json::to_value(StateResult { state })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::GET_DIAGNOSTICS => {
            let diagnostics = DiagnosticsResult {
                last_probes: vec![ProbeRecord {
                    service_id: "youtube".to_owned(),
                    probe: "web".to_owned(),
                    result: ProbeResult::Ok {
                        latency_ms: 100,
                        mbps: None,
                        timings: None,
                    },
                    at: Some("2026-12-27T10:00:00Z".to_owned()),
                }],
                engine_status: EngineStatus {
                    dpi: Some(EngineProcessStatus {
                        running: true,
                        pid: Some(1234),
                        version: Some("2.0.0".to_owned()),
                        detail: None,
                    }),
                    ..Default::default()
                },
                netguard_snapshot_summary: Some("ok".to_owned()),
                preflight_warnings: Vec::new(),
                incidents_recent: Vec::new(),
            };
            let result = serde_json::to_value(diagnostics)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::EXPORT_REPORT => {
            let result = serde_json::to_value(ExportReportResult {
                path: r"C:\PD\Perehod\reports\report.zip".to_owned(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::STOP_DAEMON => {
            let params: StopDaemonParams =
                serde_json::from_value(envelope.params.clone()).expect("stop_daemon params");
            assert!(params.confirm);
            let result = serde_json::to_value(OkResult::ok())?;
            Envelope::response_ok(id, method, &result)
        }
        methods::TELEGRAM_CONNECT => {
            if state.telegram_unavailable {
                Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotAvailable,
                        "Telegram-мост пока недоступен",
                    )),
                )
            } else {
                let result = serde_json::to_value(TelegramStateResult {
                    state: TelegramBridgeState::Running { pid: 7, port: 1443 },
                })?;
                Envelope::response_ok(id, method, &result)
            }
        }
        methods::TELEGRAM_DISCONNECT => {
            let result = serde_json::to_value(TelegramStateResult {
                state: TelegramBridgeState::Stopped,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::TELEGRAM_GET_LINK => {
            let result = serde_json::to_value(TelegramGetLinkResult {
                link: FAKE_TG_LINK.to_owned(),
                port: 1443,
                state: TelegramBridgeState::Stopped,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::TELEGRAM_SMART_STATUS => {
            let _: perehod_common::TelegramSmartStatusParams =
                serde_json::from_value(envelope.params.clone())
                    .expect("telegram.smart_status params");
            let status = {
                let mut guard = state.telegram_smart.lock().unwrap();
                if guard.is_none() {
                    *guard = Some(perehod_common::build_telegram_smart_status(
                        &sample_state().telegram,
                        None,
                        None,
                        false,
                    ));
                }
                guard.clone().unwrap()
            };
            let result = serde_json::to_value(TelegramSmartStatusResult { status })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::TELEGRAM_HEALTH_CHECK => {
            let _: perehod_common::TelegramHealthCheckParams =
                serde_json::from_value(envelope.params.clone())
                    .expect("telegram.health_check params");
            let health = TelegramCfHealth::from_results(
                Some("2026-12-31T10:00:00Z".to_owned()),
                vec![
                    TelegramCfHostCheck {
                        host: "kws2.pclead.co.uk".to_owned(),
                        ok: true,
                        latency_ms: Some(88),
                        error: None,
                    },
                    TelegramCfHostCheck {
                        host: "kws4.pclead.co.uk".to_owned(),
                        ok: false,
                        latency_ms: Some(3000),
                        error: Some("таймаут".to_owned()),
                    },
                ],
            );
            let status = {
                let mut guard = state.telegram_smart.lock().unwrap();
                let current = guard.clone().unwrap_or_else(|| {
                    perehod_common::build_telegram_smart_status(
                        &sample_state().telegram,
                        None,
                        None,
                        false,
                    )
                });
                let next = perehod_common::TelegramSmartStatus {
                    cf_health: health,
                    ..current
                };
                *guard = Some(next.clone());
                next
            };
            let result = serde_json::to_value(TelegramSmartStatusResult { status })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::TELEGRAM_SET_CF_DOMAIN => {
            let params: TelegramSetCfDomainParams = serde_json::from_value(envelope.params.clone())
                .expect("telegram.set_cf_domain params");
            let validated = match params.domain {
                Some(raw) => match perehod_common::validate_cf_domain(&raw) {
                    Ok(domain) => Some(domain),
                    Err(message) => {
                        return Envelope::response_error(
                            id,
                            method,
                            ResponseError::new(ErrorBody::new(ErrorCode::BadRequest, message)),
                        );
                    }
                },
                None => None,
            };
            let status = {
                let mut guard = state.telegram_smart.lock().unwrap();
                let current = guard.clone().unwrap_or_else(|| {
                    perehod_common::build_telegram_smart_status(
                        &sample_state().telegram,
                        None,
                        None,
                        false,
                    )
                });
                let next = perehod_common::TelegramSmartStatus {
                    cf_domain_enabled: validated.is_some(),
                    cf_user_domain: validated,
                    ..current
                };
                *guard = Some(next.clone());
                next
            };
            let result = serde_json::to_value(TelegramSmartStatusResult { status })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_LIST => {
            let _: perehod_common::CustomSitesParams =
                serde_json::from_value(envelope.params.clone()).expect("custom_sites.list params");
            let sites = state.custom_sites.lock().unwrap().clone();
            let result = serde_json::to_value(CustomSitesListResult { sites })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_ADD => {
            let params: CustomSiteAddParams =
                serde_json::from_value(envelope.params.clone()).expect("custom_sites.add params");
            if params.name.trim().is_empty() || params.domains.trim().is_empty() {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "Укажите название и хотя бы один домен",
                    )),
                );
            }
            let domains: Vec<String> = params
                .domains
                .split([',', ';', '\n'])
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect();
            let site = CustomSiteView {
                id: format!(
                    "custom-{}",
                    state.next_custom_site_id.fetch_add(1, Ordering::SeqCst)
                ),
                name: params.name.trim().to_owned(),
                kind: params.kind,
                domains,
                enabled: params.enabled.unwrap_or(true),
            };
            let mut sites = state.custom_sites.lock().unwrap();
            sites.push(site.clone());
            let result = serde_json::to_value(CustomSiteResult {
                site,
                sites: sites.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_REMOVE => {
            let params: CustomSiteParams = serde_json::from_value(envelope.params.clone())
                .expect("custom_sites.remove params");
            let mut sites = state.custom_sites.lock().unwrap();
            sites.retain(|site| site.id != params.id);
            let result = serde_json::to_value(CustomSitesListResult {
                sites: sites.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_SET_ENABLED => {
            let params: CustomSiteSetEnabledParams =
                serde_json::from_value(envelope.params.clone())
                    .expect("custom_sites.set_enabled params");
            let mut sites = state.custom_sites.lock().unwrap();
            let Some(site) = sites.iter_mut().find(|site| site.id == params.id) else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "Сайт не найден")),
                );
            };
            site.enabled = params.enabled;
            let site = site.clone();
            let result = serde_json::to_value(CustomSiteResult {
                site,
                sites: sites.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_PROBE => {
            let params: CustomSiteParams =
                serde_json::from_value(envelope.params.clone()).expect("custom_sites.probe params");
            if !state
                .custom_sites
                .lock()
                .unwrap()
                .iter()
                .any(|site| site.id == params.id)
            {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "Сайт не найден")),
                );
            }
            let result = serde_json::to_value(ProbeServiceResult {
                result: state.custom_site_probe_result.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_UPDATE => {
            let params: CustomSiteUpdateParams = serde_json::from_value(envelope.params.clone())
                .expect("custom_sites.update params");
            let mut sites = state.custom_sites.lock().unwrap();
            let Some(site) = sites.iter_mut().find(|site| site.id == params.id) else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "Сайт не найден")),
                );
            };
            if let Some(name) = params.name.as_deref() {
                if name.trim().is_empty() {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "Название не может быть пустым",
                        )),
                    );
                }
                site.name = name.trim().to_owned();
            }
            if let Some(kind) = params.kind {
                site.kind = kind;
            }
            if let Some(domains) = params.domains.as_deref() {
                let parsed: Vec<String> = domains
                    .split([',', ';', '\n'])
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect();
                if parsed.is_empty() {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "Укажите хотя бы один домен",
                        )),
                    );
                }
                site.domains = parsed;
            }
            if let Some(enabled) = params.enabled {
                site.enabled = enabled;
            }
            let site = site.clone();
            let result = serde_json::to_value(CustomSiteResult {
                site,
                sites: sites.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_EXPORT => {
            let sites = state.custom_sites.lock().unwrap().clone();
            let json = serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "sites": sites
            }))?;
            let text = sites
                .iter()
                .map(|site| format!("{}: {}\n", site.name, site.domains.join(", ")))
                .collect::<String>();
            let result = serde_json::to_value(CustomSiteExportResult {
                json,
                text,
                count: sites.len() as u32,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::CUSTOM_SITES_IMPORT => {
            let params: CustomSiteImportParams = serde_json::from_value(envelope.params.clone())
                .expect("custom_sites.import params");
            let trimmed = params.data.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "некорректный JSON: ошибка разбора",
                        )),
                    );
                };
                let Some(list) = value.get("sites").and_then(serde_json::Value::as_array) else {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "в JSON нет массива sites",
                        )),
                    );
                };
                let mut sites = state.custom_sites.lock().unwrap();
                let mut added = 0u32;
                let mut reasons: Vec<CustomSiteImportSkip> = Vec::new();
                for item in list {
                    let name = item
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let kind = match item.get("kind").and_then(serde_json::Value::as_str) {
                        Some("app") => CustomSiteKind::App,
                        _ => CustomSiteKind::Site,
                    };
                    let domains: Vec<String> = item
                        .get("domains")
                        .and_then(serde_json::Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    if name.is_empty() || domains.is_empty() {
                        reasons.push(CustomSiteImportSkip {
                            entry: name,
                            reason: "Укажите название и хотя бы один домен".to_owned(),
                        });
                        continue;
                    }
                    if let Some(existing) = sites
                        .iter()
                        .find(|site| domains.iter().any(|domain| site.domains.contains(domain)))
                    {
                        reasons.push(CustomSiteImportSkip {
                            entry: name,
                            reason: format!(
                                "Домен «{}» уже используется в записи «{}»",
                                domains[0], existing.name
                            ),
                        });
                        continue;
                    }
                    let id_suffix = state.next_custom_site_id.fetch_add(1, Ordering::SeqCst);
                    let enabled = item
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    sites.push(CustomSiteView {
                        id: format!("custom-{id_suffix}"),
                        name,
                        kind,
                        domains,
                        enabled,
                    });
                    added += 1;
                }
                let skipped = reasons.len() as u32;
                let result = serde_json::to_value(CustomSiteImportResult {
                    added,
                    skipped,
                    reasons,
                    sites: sites.clone(),
                })?;
                Envelope::response_ok(id, method, &result)
            } else {
                Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "некорректный формат импорта",
                    )),
                )
            }
        }
        methods::CUSTOM_SITES_PRESETS => {
            let result = serde_json::to_value(CustomSitePresetsResult {
                presets: vec![
                    CustomSitePreset {
                        id: "instagram-facebook".to_owned(),
                        name: "Instagram / Facebook".to_owned(),
                        description: "Instagram, Facebook и WhatsApp".to_owned(),
                        kind: CustomSiteKind::Site,
                        domains: vec!["instagram.com".to_owned(), "facebook.com".to_owned()],
                        warning: Some(
                            "Серверы могут быть заблокированы по IP — нужен резервный туннель (WARP/VPN)"
                                .to_owned(),
                        ),
                    },
                    CustomSitePreset {
                        id: "patreon".to_owned(),
                        name: "Patreon".to_owned(),
                        description: "Платформа Patreon".to_owned(),
                        kind: CustomSiteKind::Site,
                        domains: vec!["patreon.com".to_owned()],
                        warning: None,
                    },
                ],
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DIAGNOSE => {
            let params: DiagnoseParams =
                serde_json::from_value(envelope.params.clone()).expect("diagnose params");
            let (target, target_kind) = if let Some(service) = params.service.clone() {
                (format!("service:{service}"), "service".to_owned())
            } else {
                (params.url.unwrap_or_default(), "url".to_owned())
            };
            let verdict = *state.diagnose_verdict.lock().unwrap();
            let report = DiagnosisReport::from_verdict(
                "diag-mock",
                target,
                &target_kind,
                None,
                "2026-01-01T00:00:00Z",
                RouteSnapshot::default(),
                Vec::new(),
                verdict,
                Vec::new(),
                None,
            );
            let result = serde_json::to_value(report)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SCENARIOS_LIST => {
            let result = serde_json::to_value(ScenariosListResult {
                scenarios: state.scenarios.lock().unwrap().clone(),
                current: state.scenario_current.lock().unwrap().clone(),
                previous: state.scenario_previous.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SCENARIOS_PREVIEW => {
            let params: ScenarioIdParams =
                serde_json::from_value(envelope.params.clone()).expect("scenario preview params");
            let scenarios = state.scenarios.lock().unwrap().clone();
            let Some(scenario) = scenarios
                .iter()
                .find(|scenario| scenario.id == params.id)
                .cloned()
            else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotFound,
                        format!("сценарий «{}» не найден", params.id),
                    )),
                );
            };
            let preview = ScenarioPreview {
                scenario,
                mode_change: None,
                services_enable: vec!["discord".to_owned()],
                services_disable: Vec::new(),
                telegram_enabled_change: None,
                quic_policy_change: None,
                scenario_change: None,
                app_filter_change: None,
                preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
                notes: vec!["Заметка".to_owned()],
                recommendations: vec!["Рекомендация".to_owned()],
            };
            let result = serde_json::to_value(ScenarioPreviewResult { preview })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::SCENARIOS_APPLY => {
            let params: ScenarioIdParams =
                serde_json::from_value(envelope.params.clone()).expect("scenario apply params");
            if state.scenario_reject.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "сценарий не найден")),
                );
            }
            let scenarios = state.scenarios.lock().unwrap().clone();
            let Some(scenario) = scenarios
                .iter()
                .find(|scenario| scenario.id == params.id)
                .cloned()
            else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "сценарий не найден")),
                );
            };
            let mut current = state.scenario_current.lock().unwrap();
            let mut previous = state.scenario_previous.lock().unwrap();
            let changed = *current != scenario.id;
            if scenario.is_direct {
                if *current != "direct" {
                    *previous = Some(current.clone());
                }
                *current = "direct".to_owned();
            } else {
                *current = scenario.id.clone();
                *previous = None;
            }
            let preview = ScenarioPreview {
                scenario,
                mode_change: None,
                services_enable: Vec::new(),
                services_disable: Vec::new(),
                telegram_enabled_change: None,
                quic_policy_change: None,
                scenario_change: None,
                app_filter_change: None,
                preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
                notes: Vec::new(),
                recommendations: Vec::new(),
            };
            let result = serde_json::to_value(ScenarioApplyResult {
                current: current.clone(),
                previous: previous.clone(),
                changed,
                preview,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::NETWORK_PROFILES => {
            let result = serde_json::to_value(NetworkProfilesResult {
                profiles: Vec::new(),
                current_id: Some("np-1".to_owned()),
                current_label: state.network_label.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::MOBILE_EXPORT_PROFILE => {
            if let Some(error) = state.mobile_export_error.lock().unwrap().clone() {
                return Envelope::response_error(id, method, ResponseError::new(error));
            }
            let export = state.mobile_export.lock().unwrap().clone();
            match export {
                Some(export) => {
                    let result = serde_json::to_value(export)?;
                    Envelope::response_ok(id, method, &result)
                }
                None => Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "подписка не настроена — импортируйте подписку в Настройках",
                    )),
                ),
            }
        }
        methods::METRICS_GET_STATE => {
            let result = serde_json::to_value(MetricsGetStateResult {
                latest: state.metrics_latest.lock().unwrap().clone(),
                quality: state.metrics_quality.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::METRICS_HISTORY => {
            let params: MetricsHistoryParams =
                serde_json::from_value(envelope.params.clone()).expect("metrics.history params");
            if params.limit == Some(0) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "limit должен быть 1..=500",
                    )),
                );
            }
            let mut runs = state.metrics_history.lock().unwrap().clone();
            if let Some(kind) = params.kind {
                runs.retain(|run| run.kind == kind);
            }
            if let Some(limit) = params.limit {
                runs.truncate(limit as usize);
            }
            let result = serde_json::to_value(MetricsHistoryResult { runs })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::METRICS_COMPARE => {
            let params: MetricsCompareParams =
                serde_json::from_value(envelope.params.clone()).expect("metrics.compare params");
            if params.a.trim().is_empty() || params.b.trim().is_empty() {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "идентификаторы замеров не должны быть пустыми",
                    )),
                );
            }
            let known = {
                let mut runs = state.metrics_history.lock().unwrap().clone();
                if let Some(latest) = state.metrics_latest.lock().unwrap().clone() {
                    if !runs.iter().any(|run| run.id == latest.id) {
                        runs.push(latest);
                    }
                }
                runs
            };
            let resolve = |raw: &str| -> Option<String> {
                let raw = raw.trim();
                if raw == "latest" {
                    return Some("latest".to_owned());
                }
                known
                    .iter()
                    .find(|run| run.id == raw)
                    .map(|run| run.id.clone())
            };
            let (Some(a), Some(b)) = (resolve(&params.a), resolve(&params.b)) else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(ErrorCode::NotFound, "замер не найден")),
                );
            };
            if a == b {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "выберите два разных замера",
                    )),
                );
            }
            let result = serde_json::to_value(CompareResult {
                delta: CompareDelta {
                    ping_p50_ms: Some(-5.0),
                    down_mbps: Some(10.0),
                    ..Default::default()
                },
                verdict: CompareVerdict::Better,
                summary: "Стало лучше: пинг p50 -5.0 мс, скорость +10.0 Мбит/с".to_owned(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::METRICS_RUN => {
            let params: MetricsRunParams =
                serde_json::from_value(envelope.params.clone()).expect("metrics.run params");
            if state.metrics_run_conflict.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::Conflict,
                        "уже идёт измерение — дождитесь завершения",
                    )),
                );
            }
            if params.suite == MetricsSuite::Ping
                && params
                    .targets
                    .as_ref()
                    .is_some_and(|targets| targets.len() > 10)
            {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "слишком много целей ping",
                    )),
                );
            }
            let number = state.next_metrics_job.fetch_add(1, Ordering::SeqCst);
            let result = serde_json::to_value(MetricsRunResult {
                job_id: format!("metrics-job-{number}"),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::OPTIMIZE_PLAN => {
            let _: OptimizePlanParams =
                serde_json::from_value(envelope.params.clone()).expect("optimize.plan params");
            if state.optimize_plan_missing.load(Ordering::SeqCst)
                || state.metrics_latest.lock().unwrap().is_none()
            {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotFound,
                        "нет замеров — выполните metrics.run",
                    )),
                );
            }
            let proposals = state.optimize_proposals.lock().unwrap().clone();
            let result = serde_json::to_value(OptimizePlanResult { proposals })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::OPTIMIZE_APPLY => {
            let params: OptimizeApplyParams =
                serde_json::from_value(envelope.params.clone()).expect("optimize.apply params");
            if !params.confirm {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "требуется подтверждение действия (confirm=true)",
                    )),
                );
            }
            if state.optimize_conflict.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::Conflict,
                        "уже есть незавершённая оптимизация — дождитесь завершения",
                    )),
                );
            }
            let Some(proposal) = state
                .optimize_proposals
                .lock()
                .unwrap()
                .iter()
                .find(|proposal| proposal.id == params.proposal_id)
                .cloned()
            else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotFound,
                        "предложение не найдено в текущем плане",
                    )),
                );
            };
            let record = sample_optimize_record("opt-1", proposal, OptimizeState::PendingKeep);
            *state.optimize_pending.lock().unwrap() = Some(record.clone());
            *state.optimize_record.lock().unwrap() = Some(record.clone());
            let result = serde_json::to_value(OptimizeApplyResult {
                rollback_at: record.rollback_at.clone(),
                record,
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::OPTIMIZE_KEEP | methods::OPTIMIZE_ROLLBACK => {
            let params: OptimizeRecordParams =
                serde_json::from_value(envelope.params.clone()).expect("optimize record params");
            let existing = state
                .optimize_pending
                .lock()
                .unwrap()
                .clone()
                .or_else(|| state.optimize_record.lock().unwrap().clone());
            let Some(mut record) = existing.filter(|record| record.id == params.record_id) else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotFound,
                        "запись оптимизации не найдена",
                    )),
                );
            };
            if envelope.method == methods::OPTIMIZE_KEEP {
                record.state = OptimizeState::Kept;
                record.outcome = Some(perehod_common::OptimizeOutcome::Kept);
            } else {
                record.state = OptimizeState::RolledBack;
                record.outcome = Some(perehod_common::OptimizeOutcome::RolledBackByUser);
            }
            record.finished_at = Some("2026-12-31T10:01:00Z".to_owned());
            *state.optimize_pending.lock().unwrap() = None;
            *state.optimize_record.lock().unwrap() = Some(record.clone());
            let result = serde_json::to_value(OptimizeRecordResult { record })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::OPTIMIZE_STATUS => {
            let result = serde_json::to_value(OptimizeStatusResult {
                record: state.optimize_record.lock().unwrap().clone(),
                pending: state.optimize_pending.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::STRATEGY_FRAGMENTS => {
            let fragments = state.strategy_fragments.lock().unwrap().clone();
            let result = serde_json::to_value(StrategyFragmentsResult { fragments })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::STRATEGY_PREVIEW => {
            let params: StrategyPreviewParams =
                serde_json::from_value(envelope.params.clone()).expect("strategy.preview params");
            if params.recipe.per_service.is_empty() {
                if let Some(error) = state.strategy_preview_error.lock().unwrap().clone() {
                    return Envelope::response_error(id, method, ResponseError::new(error));
                }
            }
            let preview = state
                .strategy_preview
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(sample_strategy_preview);
            let result = serde_json::to_value(preview)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::STRATEGY_RECOMPOSE => {
            let _: StrategyRecomposeParams =
                serde_json::from_value(envelope.params.clone()).expect("strategy.recompose params");
            if state.strategy_recompose_conflict.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::Conflict,
                        "подбор стратегии уже выполняется (job-1)",
                    )),
                );
            }
            let result = serde_json::to_value(StrategyRecomposeResult {
                job_id: "job-strategy-1".to_owned(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::APP_FILTER_STATUS => {
            let status = state.app_filter.lock().unwrap().clone();
            let result = serde_json::to_value(status)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::APP_FILTER_SET => {
            let params: AppFilterSetParams =
                serde_json::from_value(envelope.params.clone()).expect("app_filter.set params");
            if state.app_filter_reject.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "движок winws2 не поддерживает фильтр приложений — обновите движки",
                    )),
                );
            }
            let mut status = state.app_filter.lock().unwrap();
            if let Some(preset_id) = params.preset_id {
                let Some(preset) = status.presets.iter().find(|p| p.id == preset_id) else {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            format!("пресет приложений «{preset_id}» не найден"),
                        )),
                    );
                };
                status.processes = preset.processes.clone();
            }
            if let Some(mode) = params.mode {
                status.mode = mode;
            }
            if let Some(processes) = params.processes {
                status.processes = processes
                    .into_iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect();
            }
            if let Some(enabled) = params.enabled {
                if enabled && status.processes.is_empty() {
                    return Envelope::response_error(
                        id,
                        method,
                        ResponseError::new(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "выберите хотя бы один процесс для фильтра приложений",
                        )),
                    );
                }
                status.enabled = enabled;
            }
            let result = serde_json::to_value(AppFilterSetResult {
                status: status.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DNS_STATUS => {
            let status = state.dns_status.lock().unwrap().clone();
            let result = serde_json::to_value(status)?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DNS_ENABLE => {
            let params: DnsEnableParams =
                serde_json::from_value(envelope.params.clone()).expect("dns.enable params");
            if state.dns_fail.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::Internal,
                        "не удалось занять 127.0.0.1:53 (порт занят)",
                    )),
                );
            }
            let mut status = state.dns_status.lock().unwrap();
            status.enabled = true;
            status.state = DnsShieldState::Running;
            status.listen_addr = Some("127.0.0.1:53".to_owned());
            if let Some(upstreams) = params.upstreams {
                status.upstreams = upstreams;
            }
            if let Some(domains) = params.prefer_ipv4_domains {
                status.prefer_ipv4_domains = domains;
            }
            let result = serde_json::to_value(DnsStatusResult {
                status: status.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DNS_DISABLE => {
            let mut status = state.dns_status.lock().unwrap();
            status.enabled = false;
            status.state = DnsShieldState::Off;
            status.listen_addr = None;
            let result = serde_json::to_value(DnsStatusResult {
                status: status.clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DNS_FLUSH => {
            let mut status = state.dns_status.lock().unwrap();
            let cleared = status.enabled;
            if cleared {
                status.cache_entries = 0;
            }
            let result = serde_json::to_value(DnsFlushResult { cleared })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::DNS_POISON_CHECK => {
            let mut status = state.dns_status.lock().unwrap();
            let result = PoisonCheckResult {
                checked_at: "2026-12-31T10:00:00Z".to_owned(),
                spoofed: false,
                mismatches: if status.enabled { 1 } else { 0 },
                details: if status.enabled {
                    vec!["DNS-щит включён: системный DNS идёт через DoH".to_owned()]
                } else {
                    Vec::new()
                },
                error: None,
            };
            status.poison = Some(result.clone());
            let result = serde_json::to_value(DnsPoisonCheckResult { result })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PASSPORT_GET => {
            let _: perehod_common::PassportGetParams =
                serde_json::from_value(envelope.params.clone()).expect("passport.get params");
            let result = serde_json::to_value(PassportGetResult {
                report: state.passport_report.lock().unwrap().clone(),
                history: state.passport_history.lock().unwrap().clone(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PASSPORT_SCAN => {
            let params: PassportScanParams =
                serde_json::from_value(envelope.params.clone()).expect("passport.scan params");
            if state.passport_conflict.load(Ordering::SeqCst) {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::Conflict,
                        "паспорт уже строится (passport-job-0)",
                    )),
                );
            }
            *state.passport_job.lock().unwrap() = Some(PassportJobView {
                job_id: "passport-job-1".to_owned(),
                state: PassportJobState::Running,
                fast: params.fast,
                include_custom: params.include_custom,
                stage: Some("classify".to_owned()),
                done: 0,
                total: 0,
                percent: 0,
                started_at: "2026-12-31T10:00:00Z".to_owned(),
                finished_at: None,
                message: None,
            });
            let result = serde_json::to_value(PassportScanResult {
                job_id: "passport-job-1".to_owned(),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PASSPORT_EXPORT => {
            let params: PassportExportParams =
                serde_json::from_value(envelope.params.clone()).expect("passport.export params");
            let report = state.passport_report.lock().unwrap().clone();
            let Some(report) = report else {
                return Envelope::response_error(
                    id,
                    method,
                    ResponseError::new(ErrorBody::new(
                        ErrorCode::NotFound,
                        "паспорт ещё не построен",
                    )),
                );
            };
            let content = match params.format {
                PassportExportFormat::Json => {
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                }
                PassportExportFormat::Txt => perehod_common::render_passport_txt(&report),
            };
            let result = serde_json::to_value(PassportExportResult {
                format: params.format,
                content,
                filename: perehod_common::passport_export_filename(&report, params.format),
            })?;
            Envelope::response_ok(id, method, &result)
        }
        methods::PASSPORT_INVALIDATE => {
            let removed = state.passport_report.lock().unwrap().take().is_some();
            state.passport_history.lock().unwrap().clear();
            let result =
                serde_json::to_value(perehod_common::PassportInvalidateResult { removed })?;
            Envelope::response_ok(id, method, &result)
        }
        other => Envelope::response_error(
            id,
            method,
            ResponseError::new(ErrorBody::new(
                ErrorCode::UnknownMethod,
                format!("Неизвестный метод: {other}"),
            )),
        ),
    }
}

fn spawn_mock_server(pipe_name: &str, state: Arc<MockState>) -> PipeServer {
    let handler_state = state.clone();
    PipeServer::start(pipe_name, move |event, handle| {
        if let PipeEvent::Message { client, line } = event {
            let Ok(envelope) = serde_json::from_str::<Envelope>(&line) else {
                return;
            };
            handler_state
                .requests
                .lock()
                .unwrap()
                .push(envelope.clone());
            if envelope.kind != EnvelopeKind::Cmd {
                return;
            }
            if handler_state
                .ignore_methods
                .lock()
                .unwrap()
                .iter()
                .any(|method| method == &envelope.method)
            {
                return;
            }
            match build_reply(&handler_state, &envelope) {
                Ok(reply) => {
                    if let Ok(text) = serde_json::to_string(&reply) {
                        let _ = handle.send_to(client, &text);
                    }
                }
                Err(err) => eprintln!("mock: ошибка сериализации ответа: {err}"),
            }
        }
    })
    .expect("запуск mock PipeServer")
}

fn unique_pipe(tag: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "perehod-ui-test-{}-{}-{}",
        std::process::id(),
        tag,
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

fn fast_config(pipe_name: &str) -> IpcClientConfig {
    IpcClientConfig {
        pipe_name: pipe_name.to_owned(),
        request_timeout: Duration::from_millis(500),
        connect_timeout: Duration::from_millis(80),
        reconnect_delays: vec![
            Duration::from_millis(20),
            Duration::from_millis(30),
            Duration::from_millis(40),
        ],
        poll_interval: Duration::from_millis(5),
        ..IpcClientConfig::default()
    }
}

fn with_model<R>(model: &Arc<Mutex<UiModel>>, f: impl FnOnce(&UiModel) -> R) -> R {
    let guard = model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f(&guard)
}

fn with_model_mut<R>(model: &Arc<Mutex<UiModel>>, f: impl FnOnce(&mut UiModel) -> R) -> R {
    let mut guard = model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f(&mut guard)
}

fn wait_for<F>(timeout: Duration, label: &str, mut condition: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("не дождались за {timeout:?}: {label}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn broadcast_event(handle: &PipeServerHandle, method: &str, params: serde_json::Value) {
    static EVENT_COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = format!("evt-{}", EVENT_COUNTER.fetch_add(1, Ordering::SeqCst));
    let event = Envelope::event(id, method, params);
    handle
        .broadcast(&serde_json::to_string(&event).expect("сериализация события"))
        .expect("broadcast события");
}

fn find_request(state: &MockState, method: &str) -> Envelope {
    state
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|envelope| envelope.method == method && envelope.kind == EnvelopeKind::Cmd)
        .cloned()
        .unwrap_or_else(|| panic!("запрос {method} не найден"))
}

fn find_last_request(state: &MockState, method: &str) -> Envelope {
    state
        .requests
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|envelope| envelope.method == method && envelope.kind == EnvelopeKind::Cmd)
        .cloned()
        .unwrap_or_else(|| panic!("запрос {method} не найден"))
}

#[test]
fn connects_handshakes_and_applies_events() {
    let pipe = unique_pipe("connect");
    let state = Arc::new(MockState::new("0.1.0-test"));
    let server = spawn_mock_server(&pipe, state.clone());

    let model = Arc::new(Mutex::new(UiModel::new()));
    let repaints = Arc::new(AtomicUsize::new(0));
    let counter = repaints.clone();
    let repaint: RepaintCallback = Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    let client = IpcClient::start(fast_config(&pipe), model.clone(), Some(repaint));

    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });
    wait_for(Duration::from_secs(3), "снимок get_state", || {
        with_model(&model, |m| m.snapshot.is_some())
    });

    // Порядок рукопожатия: hello → subscribe → get_state.
    let methods_seen = state.request_methods();
    assert!(methods_seen.len() >= 3, "запросы: {methods_seen:?}");
    assert_eq!(&methods_seen[..3], &["hello", "subscribe", "get_state"]);

    let hello = find_request(&state, "hello");
    assert_eq!(hello.v, 1);
    assert!(!hello.id.trim().is_empty());
    assert_eq!(hello.kind, EnvelopeKind::Cmd);
    assert_eq!(
        hello.params,
        serde_json::json!({"client": "ui", "version": env!("CARGO_PKG_VERSION")})
    );

    let subscribe = find_request(&state, "subscribe");
    assert_eq!(
        subscribe.params,
        serde_json::json!({
            "topics": [
                "state",
                "service_status",
                "probe_result",
                "log",
                "toast",
                "metrics",
                "optimize",
                "dns",
                "passport",
                "ipv6"
            ]
        })
    );
    let get_state = find_request(&state, "get_state");
    assert_eq!(get_state.params, serde_json::json!({}));

    with_model(&model, |m| {
        assert_eq!(m.daemon_version.as_deref(), Some("0.1.0-test"));
        assert_eq!(m.service_available, Some(true));
        let snapshot = m.snapshot.as_ref().expect("снимок");
        assert_eq!(snapshot.mode, Mode::Auto);
        assert_eq!(snapshot.core_state, CoreState::Off);
        assert_eq!(snapshot.services.len(), 2);
    });

    let handle = server.handle();
    // Битый JSON и неизвестное событие не должны ломать соединение.
    handle.broadcast("{not-json").expect("broadcast мусора");
    std::thread::sleep(Duration::from_millis(15));
    broadcast_event(&handle, "unknown_event", serde_json::json!({"x": 1}));
    std::thread::sleep(Duration::from_millis(15));
    broadcast_event(
        &handle,
        events::STATE,
        serde_json::to_value(StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Dpi,
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "событие state", || {
        with_model(&model, |m| {
            m.snapshot
                .as_ref()
                .is_some_and(|s| s.core_state == CoreState::Active && s.mode == Mode::Dpi)
        })
    });

    broadcast_event(
        &handle,
        events::SERVICE_STATUS,
        serde_json::to_value(ServiceStatusEvent {
            id: "youtube".to_owned(),
            runtime: ServiceRuntime::Probing,
        })
        .unwrap(),
    );
    wait_for(
        Duration::from_secs(3),
        "событие service_status",
        || {
            with_model(&model, |m| {
                m.service("youtube")
                    .is_some_and(|s| s.runtime == ServiceRuntime::Probing)
            })
        },
    );

    broadcast_event(
        &handle,
        events::PROBE_RESULT,
        serde_json::to_value(ProbeResultEvent {
            service_id: "youtube".to_owned(),
            probe: "web".to_owned(),
            result: ProbeResult::Ok {
                latency_ms: 50,
                mbps: None,
                timings: None,
            },
        })
        .unwrap(),
    );
    wait_for(
        Duration::from_secs(3),
        "событие probe_result",
        || {
            with_model(&model, |m| {
                m.last_probes.first().is_some_and(|record| {
                    record.service_id == "youtube"
                        && record.probe == "web"
                        && record.result
                            == (ProbeResult::Ok {
                                latency_ms: 50,
                                mbps: None,
                                timings: None,
                            })
                })
            })
        },
    );

    broadcast_event(
        &handle,
        events::LOG,
        serde_json::to_value(LogEvent {
            level: LogLevel::Warn,
            target: "core".to_owned(),
            message: "redacted message".to_owned(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "событие log", || {
        with_model(&model, |m| {
            m.logs.front().is_some_and(|entry| {
                entry.level == LogLevel::Warn
                    && entry.target == "core"
                    && entry.message == "redacted message"
            })
        })
    });

    broadcast_event(
        &handle,
        events::TOAST,
        serde_json::to_value(ToastEvent {
            level: ToastLevel::Error,
            text: "Тестовое уведомление".to_owned(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "событие toast", || {
        with_model(&model, |m| {
            m.toasts
                .front()
                .is_some_and(|toast| toast.text == "Тестовое уведомление")
        })
    });

    with_model(&model, |m| {
        assert_eq!(m.connection, ConnectionState::Connected);
    });
    assert!(
        repaints.load(Ordering::SeqCst) > 0,
        "колбэк перерисовки вызывался"
    );

    drop(client);
    drop(server);
}

#[test]
fn reconnects_after_server_restart() {
    let pipe = unique_pipe("reconnect");
    let state_one = Arc::new(MockState::new("1.0.0"));
    let server_one = spawn_mock_server(&pipe, state_one.clone());

    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);

    wait_for(
        Duration::from_secs(3),
        "первое подключение",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.daemon_version.as_deref() == Some("1.0.0")
                    && m.snapshot.is_some()
            })
        },
    );

    drop(server_one);
    wait_for(
        Duration::from_secs(3),
        "отключение после остановки сервера",
        || with_model(&model, |m| !m.connection.is_connected()),
    );
    with_model(&model, |m| {
        assert!(matches!(
            &m.connection,
            ConnectionState::Disconnected { reason } if !reason.is_empty()
        ));
        assert_eq!(m.daemon_version, None);
    });

    // Перезапускаем сервер на том же канале с новой версией.
    let state_two = Arc::new(MockState::new("2.0.0"));
    let server_two = spawn_mock_server(&pipe, state_two.clone());
    wait_for(
        Duration::from_secs(3),
        "переподключение",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.daemon_version.as_deref() == Some("2.0.0")
            })
        },
    );
    // После переподключения снова выполняются hello/subscribe/get_state.
    wait_for(
        Duration::from_secs(3),
        "get_state после переподключения",
        || {
            state_two
                .request_methods()
                .iter()
                .any(|method| method == "get_state")
        },
    );
    let methods_two = state_two.request_methods();
    assert!(methods_two.iter().any(|method| method == "hello"));
    assert!(methods_two.iter().any(|method| method == "subscribe"));
    assert!(methods_two.iter().any(|method| method == "get_state"));

    drop(client);
    drop(server_two);
}

#[test]
fn commands_reach_server_with_methods_and_params() {
    let pipe = unique_pipe("commands");
    let mut mock = MockState::new("0.1.0-cmd");
    mock.telegram_unavailable = true;
    let state = Arc::new(mock);
    let server = spawn_mock_server(&pipe, state.clone());

    let model = Arc::new(Mutex::new(UiModel::new()));
    let captured_link: Arc<Mutex<Option<TelegramGetLinkResult>>> = Arc::new(Mutex::new(None));
    let link_slot = captured_link.clone();
    let mut config = fast_config(&pipe);
    config.on_telegram_link = Some(Arc::new(move |result| {
        *link_slot.lock().unwrap() = Some(result);
    }));
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    client
        .send(IpcCommand::SetMode(Mode::Dpi))
        .expect("set_mode");
    client
        .send(IpcCommand::SetService {
            id: "youtube".to_owned(),
            enabled: Some(false),
            route: Some(ServiceRoute::Vpn),
        })
        .expect("set_service");
    client
        .send(IpcCommand::ProbeService {
            id: "discord".to_owned(),
        })
        .expect("probe_service");
    client
        .send(IpcCommand::Pause { minutes: 30 })
        .expect("pause");
    // Подбор отправляем последним: явные set_mode/pause сбрасывают признак подбора.
    client
        .send(IpcCommand::PickStrategy {
            services: Some(vec!["youtube".to_owned()]),
        })
        .expect("pick_strategy");

    wait_for(
        Duration::from_secs(3),
        "ответы на команды",
        || {
            with_model(&model, |m| {
                let service_ok = m.service("youtube").is_some_and(|service| {
                    !service.enabled
                        && service.route == ServiceRoute::Vpn
                        && service.runtime == ServiceRuntime::Disabled
                });
                let probe_ok = m.last_probes.first().is_some_and(|record| {
                    record.service_id == "discord"
                        && record.probe == MANUAL_PROBE_NAME
                        && record.result
                            == (ProbeResult::Ok {
                                latency_ms: 80,
                                mbps: None,
                                timings: None,
                            })
                });
                let paused = matches!(m.core_state(), Some(CoreState::Paused { .. }));
                service_ok
                    && probe_ok
                    && paused
                    && m.job_id.as_deref() == Some("job-42")
                    && m.picking
            })
        },
    );

    // Проверяем методы и параметры запросов, дошедших до сервера.
    assert_eq!(
        find_request(&state, "set_mode").params,
        serde_json::json!({"mode": "dpi"})
    );
    assert_eq!(
        find_request(&state, "set_service").params,
        serde_json::json!({"id": "youtube", "enabled": false, "route": "vpn"})
    );
    assert_eq!(
        find_request(&state, "pick_strategy").params,
        serde_json::json!({"services": ["youtube"]})
    );
    assert_eq!(
        find_request(&state, "probe_service").params,
        serde_json::json!({"id": "discord"})
    );
    assert_eq!(
        find_request(&state, "pause").params,
        serde_json::json!({"minutes": 30})
    );

    // cancel_pick: запрос доходит до службы, ответ {"cancelled": true}
    // выставляет признак запрошенной отмены в модели.
    client.cancel_pick().expect("cancel_pick");
    wait_for(Duration::from_secs(3), "cancel_pick", || {
        with_model(&model, |m| m.pick_cancel_requested)
    });
    assert_eq!(
        find_request(&state, "cancel_pick").params,
        serde_json::json!({})
    );

    client
        .send(IpcCommand::GetDiagnostics)
        .expect("get_diagnostics");
    wait_for(Duration::from_secs(3), "диагностика", || {
        with_model(&model, |m| {
            m.engine_status
                .dpi
                .as_ref()
                .is_some_and(|dpi| dpi.running && dpi.pid == Some(1234))
                && m.netguard_summary.as_deref() == Some("ok")
                && m.last_probes.len() == 1
                && m.last_probes[0].service_id == "youtube"
        })
    });
    assert_eq!(
        find_request(&state, "get_diagnostics").params,
        serde_json::json!({})
    );

    client
        .send(IpcCommand::ExportReport)
        .expect("export_report");
    wait_for(Duration::from_secs(3), "отчёт", || {
        with_model(&model, |m| {
            m.report_path.as_deref() == Some(r"C:\PD\Perehod\reports\report.zip")
        })
    });
    assert_eq!(
        find_request(&state, "export_report").params,
        serde_json::json!({})
    );

    client.send(IpcCommand::StopDaemon).expect("stop_daemon");
    wait_for(Duration::from_secs(3), "stop_daemon", || {
        state
            .request_methods()
            .iter()
            .any(|method| method == "stop_daemon")
    });
    assert_eq!(
        find_request(&state, "stop_daemon").params,
        serde_json::json!({"confirm": true})
    );
    wait_for(
        Duration::from_secs(3),
        "уведомление об остановке",
        || {
            with_model(&model, |m| {
                m.toasts
                    .iter()
                    .any(|toast| toast.text.contains("остановки службы"))
            })
        },
    );

    // M2: telegram.connect возвращает NotAvailable — показываем ошибку, связь жива.
    client
        .send(IpcCommand::TelegramConnect)
        .expect("telegram.connect");
    wait_for(
        Duration::from_secs(3),
        "ошибка telegram.connect",
        || {
            with_model(&model, |m| {
                m.toasts
                    .iter()
                    .any(|toast| toast.text.contains("Telegram-мост пока недоступен"))
            })
        },
    );
    assert_eq!(
        find_request(&state, "telegram.connect").params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        assert_eq!(m.connection, ConnectionState::Connected);
    });

    // telegram.get_link: результат уходит в колбэк, но не в модель/логи.
    client
        .send(IpcCommand::TelegramGetLink)
        .expect("telegram.get_link");
    wait_for(Duration::from_secs(3), "telegram.get_link", || {
        captured_link.lock().unwrap().is_some()
    });
    assert_eq!(
        find_request(&state, "telegram.get_link").params,
        serde_json::json!({})
    );
    let link = captured_link.lock().unwrap().clone().expect("ссылка");
    assert_eq!(link.link, FAKE_TG_LINK);
    assert_eq!(link.port, 1443);
    with_model(&model, |m| {
        let debug = format!("{m:?}");
        assert!(!debug.contains(FAKE_TG_SECRET));
        assert!(!debug.contains("tg://proxy"));
        assert!(m
            .toasts
            .iter()
            .all(|toast| !toast.text.contains(FAKE_TG_SECRET)));
    });

    // telegram.disconnect обновляет состояние Telegram в снимке.
    client
        .send(IpcCommand::TelegramDisconnect)
        .expect("telegram.disconnect");
    wait_for(Duration::from_secs(3), "telegram.disconnect", || {
        state
            .request_methods()
            .iter()
            .any(|method| method == "telegram.disconnect")
    });
    assert_eq!(
        find_request(&state, "telegram.disconnect").params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        let snapshot = m.snapshot.as_ref().expect("снимок");
        assert_eq!(snapshot.telegram.state, TelegramBridgeState::Stopped);
    });

    drop(client);
    drop(server);
}

#[test]
fn request_timeout_shows_notice_and_keeps_connection() {
    let pipe = unique_pipe("timeout");
    let state = Arc::new(MockState::new("0.1.0-timeout"));
    state
        .ignore_methods
        .lock()
        .unwrap()
        .push(methods::SET_MODE.to_owned());
    let server = spawn_mock_server(&pipe, state.clone());

    let model = Arc::new(Mutex::new(UiModel::new()));
    let mut config = fast_config(&pipe);
    config.request_timeout = Duration::from_millis(120);
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    client
        .send(IpcCommand::SetMode(Mode::Dpi))
        .expect("set_mode");
    wait_for(Duration::from_secs(3), "таймаут set_mode", || {
        with_model(&model, |m| {
            m.toasts.iter().any(|toast| {
                toast.level == ToastLevel::Error
                    && toast.text.contains("смена режима")
                    && toast.text.contains("таймаут")
            })
        })
    });
    with_model(&model, |m| {
        assert_eq!(m.connection, ConnectionState::Connected);
        // Ответа не было — состояние ядра не изменилось.
        assert_eq!(m.core_state(), Some(&CoreState::Off));
    });

    // Соединение продолжает работать после таймаута.
    client
        .send(IpcCommand::ExportReport)
        .expect("export_report");
    wait_for(
        Duration::from_secs(3),
        "отчёт после таймаута",
        || with_model(&model, |m| m.report_path.is_some()),
    );

    drop(client);
    drop(server);
}

#[test]
fn disconnected_service_reports_error_then_connects_when_started() {
    let pipe = unique_pipe("late-server");
    let model = Arc::new(Mutex::new(UiModel::new()));
    let mut config = fast_config(&pipe);
    config.connect_timeout = Duration::from_millis(60);
    config.reconnect_delays = vec![Duration::from_millis(20)];
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(
        Duration::from_secs(3),
        "Disconnected без службы",
        || {
            with_model(&model, |m| {
                matches!(m.connection, ConnectionState::Disconnected { .. })
            })
        },
    );
    with_model(&model, |m| {
        assert!(matches!(m.connection, ConnectionState::Disconnected { .. }));
    });

    client
        .send(IpcCommand::SetMode(Mode::Off))
        .expect("команда в очереди");
    wait_for(
        Duration::from_secs(3),
        "уведомление о недоступности",
        || {
            with_model(&model, |m| {
                m.toasts.iter().any(|toast| {
                    toast.level == ToastLevel::Error
                        && toast.text.contains("Служба недоступна")
                        && toast.text.contains("смена режима")
                })
            })
        },
    );

    // Запускаем службу — клиент должен подключиться сам.
    let server_state = Arc::new(MockState::new("0.9.0-late"));
    let server = spawn_mock_server(&pipe, server_state.clone());
    wait_for(
        Duration::from_secs(3),
        "подключение к запущенной службе",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.daemon_version.as_deref() == Some("0.9.0-late")
                    && m.snapshot.is_some()
            })
        },
    );

    // Telegram connect → Running, disconnect → Stopped.
    client
        .send(IpcCommand::TelegramConnect)
        .expect("telegram.connect");
    wait_for(Duration::from_secs(3), "Telegram Running", || {
        with_model(&model, |m| {
            m.snapshot.as_ref().is_some_and(|snapshot| {
                snapshot.telegram.state == TelegramBridgeState::Running { pid: 7, port: 1443 }
            })
        })
    });
    client
        .send(IpcCommand::TelegramDisconnect)
        .expect("telegram.disconnect");
    wait_for(Duration::from_secs(3), "Telegram Stopped", || {
        with_model(&model, |m| {
            m.snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.telegram.state == TelegramBridgeState::Stopped)
        })
    });

    drop(client);
    drop(server);
}

#[test]
fn rejected_hello_disconnects_with_reason() {
    let pipe = unique_pipe("reject-hello");
    let mut mock = MockState::new("0.1.0-reject");
    mock.reject_hello = true;
    let state = Arc::new(mock);
    let server = spawn_mock_server(&pipe, state.clone());

    let model = Arc::new(Mutex::new(UiModel::new()));
    let mut config = fast_config(&pipe);
    config.reconnect_delays = vec![Duration::from_millis(50)];
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(Duration::from_secs(3), "отказ hello", || {
        with_model(&model, |m| {
            matches!(
                &m.connection,
                ConnectionState::Disconnected { reason } if reason.contains("отклонила")
            )
        })
    });
    wait_for(
        Duration::from_secs(3),
        "повторные попытки hello",
        || {
            state
                .request_methods()
                .iter()
                .filter(|method| method.as_str() == "hello")
                .count()
                >= 2
        },
    );
    with_model(&model, |m| {
        assert!(!m.connection.is_connected());
        assert!(m.snapshot.is_none());
    });

    drop(client);
    drop(server);
}

#[test]
fn pick_progress_flows_through_get_state_and_completes_once() {
    let pipe = unique_pipe("pick-progress");
    let state = Arc::new(MockState::new("0.1.0-pick"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    let running = PickProgress {
        job_id: "job-7".to_owned(),
        state: PickProgressState::Running,
        candidate_id: Some("general".to_owned()),
        candidate_index: 2,
        candidate_total: 5,
        run: 1,
        runs_total: 2,
        service_id: Some("youtube".to_owned()),
        probe_name: Some("web".to_owned()),
        started_at: "2026-12-28T10:00:00Z".to_owned(),
        finished_at: None,
        message: None,
        ..PickProgress::default()
    };
    *state.pick.lock().unwrap() = Some(running.clone());
    client
        .send(IpcCommand::GetState)
        .expect("get_state running");
    wait_for(Duration::from_secs(3), "прогресс Running", || {
        with_model(&model, |m| {
            m.pick.as_ref().is_some_and(|pick| {
                pick.state == PickProgressState::Running && pick.job_id == "job-7"
            }) && m.picking
        })
    });
    with_model(&model, |m| {
        assert!(m.pick_is_running());
        assert_eq!(m.job_id.as_deref(), Some("job-7"));
        assert!(m.snapshot.as_ref().and_then(|s| s.pick.as_ref()).is_some());
        assert!(m.toasts.is_empty());
    });

    *state.pick.lock().unwrap() = Some(PickProgress {
        state: PickProgressState::Done,
        finished_at: Some("2026-12-28T10:00:08Z".to_owned()),
        message: Some("выбрана стратегия «general-simple-fake»".to_owned()),
        ..running
    });
    client.send(IpcCommand::GetState).expect("get_state done");
    wait_for(Duration::from_secs(3), "прогресс Done", || {
        with_model(&model, |m| {
            m.pick
                .as_ref()
                .is_some_and(|pick| pick.state == PickProgressState::Done)
                && !m.picking
                && m.toasts
                    .iter()
                    .any(|toast| toast.text.contains("Подбор завершён"))
        })
    });
    with_model(&model, |m| {
        assert!(!m.pick_is_running());
        assert_eq!(m.job_id, None);
        assert_eq!(m.toasts.len(), 1);
        assert_eq!(m.toasts[0].level, ToastLevel::Info);
        assert!(m.toasts[0].text.contains("general-simple-fake"));
    });

    // Повторный опрос с тем же Done не дублирует уведомление.
    client
        .send(IpcCommand::GetState)
        .expect("get_state done again");
    wait_for(
        Duration::from_secs(3),
        "повторный get_state",
        || {
            state
                .request_methods()
                .iter()
                .filter(|method| method.as_str() == "get_state")
                .count()
                >= 4
        },
    );
    std::thread::sleep(Duration::from_millis(80));
    with_model(&model, |m| assert_eq!(m.toasts.len(), 1));

    drop(client);
    drop(server);
}

#[test]
fn classify_subscription_inputs_for_ui() {
    use perehod_common::SubscriptionInput;
    use perehod_ui::ipc_client::classify_subscription_input;
    assert_eq!(
        classify_subscription_input("https://sub.example.com/token").unwrap(),
        SubscriptionInput::SubscriptionUrl("https://sub.example.com/token".into())
    );
    assert_eq!(
        classify_subscription_input("incy://crypt1/AAAA").unwrap(),
        SubscriptionInput::IncyKey("incy://crypt1/AAAA".into())
    );
    assert!(matches!(
        classify_subscription_input("{\"outbounds\":[]}").unwrap(),
        SubscriptionInput::SingBoxJson(_)
    ));
    assert_eq!(
        classify_subscription_input("vless://a@b:443\nhysteria2://c@d:443\n").unwrap(),
        SubscriptionInput::Links(vec!["vless://a@b:443".into(), "hysteria2://c@d:443".into()])
    );
    assert!(classify_subscription_input("   ").is_err());
    assert!(classify_subscription_input("not a subscription").is_err());
}

#[test]
fn custom_sites_flow_through_client_and_model() {
    let pipe = unique_pipe("custom-sites");
    let state = Arc::new(MockState::new("0.1.0-sites"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);

    // После подключения клиент сам запрашивает custom_sites.list.
    wait_for(
        Duration::from_secs(3),
        "подключение и список своих сайтов",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.snapshot.is_some()
                    && m.custom_sites_loaded
            })
        },
    );
    assert!(state
        .request_methods()
        .iter()
        .any(|method| method == methods::CUSTOM_SITES_LIST));
    assert_eq!(
        find_request(&state, "custom_sites.list").params,
        serde_json::json!({})
    );

    // Добавление сайта/приложения.
    client
        .send(IpcCommand::CustomSiteAdd {
            name: "Notion".to_owned(),
            kind: CustomSiteKind::App,
            domains: "notion.so, https://notion.com".to_owned(),
        })
        .expect("custom_sites.add");
    wait_for(Duration::from_secs(3), "сайт добавлен", || {
        with_model(&model, |m| {
            m.custom_sites.len() == 1
                && !m.custom_site_add_pending
                && m.custom_site_added.is_some()
                && m.custom_site_add_error.is_none()
        })
    });
    assert_eq!(
        find_request(&state, "custom_sites.add").params,
        serde_json::json!({
            "name": "Notion",
            "kind": "app",
            "domains": "notion.so, https://notion.com"
        })
    );
    with_model(&model, |m| {
        let site = &m.custom_sites[0];
        assert_eq!(site.id, "custom-1");
        assert_eq!(site.name, "Notion");
        assert_eq!(site.kind, CustomSiteKind::App);
        assert_eq!(site.domains, vec!["notion.so", "https://notion.com"]);
        assert!(site.enabled);
        let added = m
            .custom_site_added
            .clone()
            .expect("подтверждение добавления");
        assert_eq!(added.name, "Notion");
        assert_eq!(added.kind, CustomSiteKind::App);
    });
    model.lock().unwrap().custom_site_added = None;

    // Ошибка валидации от демона: BadRequest.message → inline-ошибка формы, без тоста.
    client
        .send(IpcCommand::CustomSiteAdd {
            name: "Пустой".to_owned(),
            kind: CustomSiteKind::Site,
            domains: "   ".to_owned(),
        })
        .expect("custom_sites.add invalid");
    wait_for(
        Duration::from_secs(3),
        "ошибка добавления",
        || {
            with_model(&model, |m| {
                !m.custom_site_add_pending
                    && m.custom_site_add_error
                        .as_deref()
                        .is_some_and(|error| error.contains("хотя бы один домен"))
            })
        },
    );
    with_model(&model, |m| {
        assert_eq!(m.custom_sites.len(), 1, "список не изменился");
        assert!(
            m.toasts
                .iter()
                .all(|toast| !toast.text.contains("добавление сайта")),
            "ошибка добавления показывается inline, а не тостом: {:?}",
            m.toasts
        );
    });
    // Успешное добавление очищает прошлую inline-ошибку.
    client
        .send(IpcCommand::CustomSiteAdd {
            name: "Пример".to_owned(),
            kind: CustomSiteKind::Site,
            domains: "example.com".to_owned(),
        })
        .expect("custom_sites.add second");
    wait_for(
        Duration::from_secs(3),
        "второй сайт добавлен",
        || {
            with_model(&model, |m| {
                m.custom_sites.len() == 2
                    && !m.custom_site_add_pending
                    && m.custom_site_add_error.is_none()
            })
        },
    );
    model.lock().unwrap().custom_site_added = None;

    // Переключение вкл/выкл.
    client
        .send(IpcCommand::CustomSiteSetEnabled {
            id: "custom-1".to_owned(),
            enabled: false,
        })
        .expect("custom_sites.set_enabled");
    wait_for(Duration::from_secs(3), "сайт выключен", || {
        with_model(&model, |m| {
            m.custom_site("custom-1").is_some_and(|site| !site.enabled)
                && m.custom_site_toggling.is_none()
        })
    });
    assert_eq!(
        find_request(&state, "custom_sites.set_enabled").params,
        serde_json::json!({"id": "custom-1", "enabled": false})
    );

    // Ручная проверка своего сайта: результат хранится отдельно от проб сервисов.
    client
        .send(IpcCommand::CustomSiteProbe {
            id: "custom-1".to_owned(),
        })
        .expect("custom_sites.probe");
    wait_for(
        Duration::from_secs(3),
        "проба своего сайта",
        || {
            with_model(&model, |m| {
                m.custom_site_probing.is_none()
                    && m.latest_custom_site_probe("custom-1")
                        .is_some_and(|record| {
                            record.result
                                == (ProbeResult::Ok {
                                    latency_ms: 42,
                                    mbps: None,
                                    timings: None,
                                })
                        })
            })
        },
    );
    assert_eq!(
        find_request(&state, "custom_sites.probe").params,
        serde_json::json!({"id": "custom-1"})
    );
    with_model(&model, |m| {
        assert!(m.last_probes.is_empty());
    });

    // Проверка несуществующего сайта: ошибка тостом и снятие признака проверки.
    client
        .send(IpcCommand::CustomSiteProbe {
            id: "missing".to_owned(),
        })
        .expect("custom_sites.probe missing");
    wait_for(
        Duration::from_secs(3),
        "ошибка проверки сайта",
        || {
            with_model(&model, |m| {
                m.custom_site_probing.is_none()
                    && m.toasts.iter().any(|toast| {
                        toast.level == ToastLevel::Error && toast.text.contains("проверка сайта")
                    })
            })
        },
    );

    // Удаление обновляет список и чистит последнюю пробу удалённого сайта.
    client
        .send(IpcCommand::CustomSiteRemove {
            id: "custom-1".to_owned(),
        })
        .expect("custom_sites.remove");
    wait_for(Duration::from_secs(3), "сайт удалён", || {
        with_model(&model, |m| {
            m.custom_sites.len() == 1
                && m.custom_sites[0].id == "custom-2"
                && m.custom_site_removing.is_none()
                && m.latest_custom_site_probe("custom-1").is_none()
        })
    });
    assert_eq!(
        find_request(&state, "custom_sites.remove").params,
        serde_json::json!({"id": "custom-1"})
    );

    drop(client);
    drop(server);
}

#[test]
fn custom_sites_edit_import_export_presets_and_probe_hint() {
    let pipe = unique_pipe("custom-sites-2");
    let state = Arc::new(MockState::new("0.3.0-sites2"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(
        Duration::from_secs(3),
        "подключение и список своих сайтов",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected && m.custom_sites_loaded
            })
        },
    );

    // Добавление: после add клиент автоматически запускает пробу новой записи.
    client
        .send(IpcCommand::CustomSiteAdd {
            name: "Patreon".to_owned(),
            kind: CustomSiteKind::Site,
            domains: "patreon.com, patreonusercontent.com".to_owned(),
        })
        .expect("custom_sites.add");
    wait_for(
        Duration::from_secs(3),
        "сайт добавлен и проверен",
        || {
            with_model(&model, |m| {
                m.custom_sites.len() == 1
                    && m.custom_site_added.is_some()
                    && !m.custom_site_add_pending
                    && m.custom_site_probing.is_none()
                    && m.latest_custom_site_probe("custom-1").is_some()
            })
        },
    );
    model.lock().unwrap().custom_site_added = None;
    assert_eq!(
        find_request(&state, "custom_sites.probe").params,
        serde_json::json!({"id": "custom-1"})
    );

    // Провал пробы → follow-up `diagnose` по URL первого домена → вердикт IpBlocked.
    *state.custom_site_probe_result.lock().unwrap() = ProbeResult::Fail {
        class: perehod_common::ProbeClass::TcpReset,
        latency_ms: 10,
    };
    *state.diagnose_verdict.lock().unwrap() = BlockerClass::IpBlocked;
    client
        .send(IpcCommand::CustomSiteProbe {
            id: "custom-1".to_owned(),
        })
        .expect("custom_sites.probe fail");
    wait_for(Duration::from_secs(3), "вердикт ip_blocked", || {
        with_model(&model, |m| {
            m.custom_site_verdict("custom-1") == Some(BlockerClass::IpBlocked)
                && m.custom_site_diagnosing.is_none()
                && m.custom_site_probing.is_none()
        })
    });
    let diagnose = find_request(&state, methods::DIAGNOSE);
    assert_eq!(
        diagnose.params,
        serde_json::json!({"url": "https://patreon.com/"})
    );
    let hint = perehod_ui::view_model::custom_site_block_hint(BlockerClass::IpBlocked)
        .expect("подсказка IP-блока");
    assert!(hint.contains("заблокирован по IP") && hint.contains("резервный туннель"));

    // Редактирование: частичное обновление + автопроба; старый вердикт сбрасывается.
    *state.custom_site_probe_result.lock().unwrap() = ProbeResult::Ok {
        latency_ms: 33,
        mbps: None,
        timings: None,
    };
    client
        .send(IpcCommand::CustomSiteUpdate {
            id: "custom-1".to_owned(),
            name: Some("Patreon RU".to_owned()),
            kind: Some(CustomSiteKind::App),
            domains: Some("patreon.com, patreonusercontent.com, patreon.net".to_owned()),
            enabled: None,
        })
        .expect("custom_sites.update");
    wait_for(
        Duration::from_secs(3),
        "сайт изменён и перепроверен",
        || {
            with_model(&model, |m| {
                m.custom_site_update_pending.is_none()
                    && m.custom_site_update_error.is_none()
                    && m.custom_site_probing.is_none()
                    && m.custom_site("custom-1").is_some_and(|site| {
                        site.name == "Patreon RU"
                            && site.kind == CustomSiteKind::App
                            && site.domains.len() == 3
                    })
                    && m.custom_site_verdict("custom-1").is_none()
                    && m.latest_custom_site_probe("custom-1")
                        .is_some_and(|record| {
                            record.result
                                == (ProbeResult::Ok {
                                    latency_ms: 33,
                                    mbps: None,
                                    timings: None,
                                })
                        })
            })
        },
    );
    with_model(&model, |m| {
        let updated = m
            .custom_site_updated
            .clone()
            .expect("подтверждение изменения");
        assert_eq!(updated.id, "custom-1");
        assert_eq!(updated.name, "Patreon RU");
        assert_eq!(updated.kind, CustomSiteKind::App);
    });
    model.lock().unwrap().custom_site_updated = None;
    assert_eq!(
        find_request(&state, "custom_sites.update").params,
        serde_json::json!({
            "id": "custom-1",
            "name": "Patreon RU",
            "kind": "app",
            "domains": "patreon.com, patreonusercontent.com, patreon.net"
        })
    );
    let probe_calls = state
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|envelope| envelope.method == "custom_sites.probe")
        .count();
    assert!(
        probe_calls >= 3,
        "add + manual + update автопробы: {probe_calls}"
    );

    // Ошибка update показывается inline (без тоста) и не меняет запись.
    client
        .send(IpcCommand::CustomSiteUpdate {
            id: "custom-1".to_owned(),
            name: Some("   ".to_owned()),
            kind: None,
            domains: None,
            enabled: None,
        })
        .expect("custom_sites.update invalid");
    wait_for(
        Duration::from_secs(3),
        "ошибка изменения",
        || {
            with_model(&model, |m| {
                m.custom_site_update_pending.is_none()
                    && m.custom_site_update_error
                        .as_deref()
                        .is_some_and(|error| error.contains("Название не может быть пустым"))
            })
        },
    );
    with_model(&model, |m| {
        assert_eq!(m.custom_site("custom-1").unwrap().name, "Patreon RU");
        assert!(
            m.toasts
                .iter()
                .all(|toast| !toast.text.contains("изменение сайта")),
            "ошибка изменения inline, не тостом: {:?}",
            m.toasts
        );
    });

    // Пресеты.
    client
        .send(IpcCommand::CustomSitePresets)
        .expect("custom_sites.presets");
    wait_for(
        Duration::from_secs(3),
        "пресеты загружены",
        || {
            with_model(&model, |m| {
                m.custom_site_presets_loaded
                    && !m.custom_site_presets_loading
                    && m.custom_site_presets.len() == 2
            })
        },
    );
    let instagram = with_model(&model, |m| {
        m.custom_site_presets
            .iter()
            .find(|preset| preset.id == "instagram-facebook")
            .cloned()
            .expect("пресет Instagram/Facebook")
    });
    assert!(instagram
        .warning
        .as_deref()
        .unwrap_or_default()
        .contains("резервный туннель"));

    // Экспорт JSON/текст.
    client
        .send(IpcCommand::CustomSitesExport)
        .expect("custom_sites.export");
    wait_for(Duration::from_secs(3), "экспорт готов", || {
        with_model(&model, |m| {
            !m.custom_site_export_pending
                && m.custom_site_export_error.is_none()
                && m.custom_site_export
                    .as_ref()
                    .is_some_and(|export| export.count == 1)
        })
    });
    with_model(&model, |m| {
        let export = m.custom_site_export.as_ref().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&export.json).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["sites"][0]["name"], "Patreon RU");
        assert!(export
            .text
            .contains("Patreon RU: patreon.com, patreonusercontent.com, patreon.net"));
    });
    assert_eq!(
        find_request(&state, "custom_sites.export").params,
        serde_json::json!({})
    );

    // Импорт пресета (JSON) → отчёт added/skipped, автопроба новой записи.
    let preset_json = perehod_ui::view_model::custom_site_preset_import_json(&instagram);
    client
        .send(IpcCommand::CustomSiteImport {
            data: preset_json.clone(),
        })
        .expect("custom_sites.import");
    wait_for(
        Duration::from_secs(3),
        "импорт выполнен",
        || {
            with_model(&model, |m| {
                !m.custom_site_import_pending
                    && m.custom_site_import_error.is_none()
                    && m.custom_site_import_report
                        .as_ref()
                        .is_some_and(|report| report.added == 1 && report.skipped == 0)
                    && m.custom_sites.len() == 2
                    && m.custom_site_probing.is_none()
                    && m.latest_custom_site_probe("custom-2").is_some()
            })
        },
    );
    assert_eq!(
        find_request(&state, "custom_sites.import").params,
        serde_json::json!({"data": preset_json})
    );

    // Повторный импорт того же пресета → дубликат пропущен с причиной.
    client
        .send(IpcCommand::CustomSiteImport {
            data: preset_json.clone(),
        })
        .expect("custom_sites.import duplicate");
    wait_for(
        Duration::from_secs(3),
        "дубликат импорта пропущен",
        || {
            with_model(&model, |m| {
                !m.custom_site_import_pending
                    && m.custom_site_import_report.as_ref().is_some_and(|report| {
                        report.added == 0
                            && report.skipped == 1
                            && report
                                .reasons
                                .first()
                                .is_some_and(|skip| skip.reason.contains("уже используется"))
                    })
                    && m.custom_sites.len() == 2
            })
        },
    );

    // Битый JSON импорта → inline-ошибка, список не меняется.
    client
        .send(IpcCommand::CustomSiteImport {
            data: "{broken".to_owned(),
        })
        .expect("custom_sites.import invalid");
    wait_for(
        Duration::from_secs(3),
        "ошибка импорта",
        || {
            with_model(&model, |m| {
                !m.custom_site_import_pending
                    && m.custom_site_import_error
                        .as_deref()
                        .is_some_and(|error| error.contains("некорректный JSON"))
                    && m.custom_sites.len() == 2
            })
        },
    );

    drop(client);
    drop(server);
}

#[test]
fn reconnect_method_bypasses_reconnect_delay() {
    let pipe = unique_pipe("reconnect-now");
    let model = Arc::new(Mutex::new(UiModel::new()));
    let mut config = fast_config(&pipe);
    config.connect_timeout = Duration::from_millis(40);
    config.reconnect_delays = vec![Duration::from_secs(30)];
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(
        Duration::from_secs(3),
        "Disconnected без службы",
        || {
            with_model(&model, |m| {
                matches!(m.connection, ConnectionState::Disconnected { .. })
            })
        },
    );

    let state = Arc::new(MockState::new("0.2.0-now"));
    let server = spawn_mock_server(&pipe, state);
    let started = Instant::now();
    client.reconnect().expect("reconnect");
    wait_for(
        Duration::from_secs(2),
        "подключение после reconnect",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.daemon_version.as_deref() == Some("0.2.0-now")
                    && m.snapshot.is_some()
            })
        },
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "reconnect должен сбросить 30-секундную задержку, прошло {:?}",
        started.elapsed()
    );

    drop(client);
    drop(server);
}

#[test]
fn quic_policy_command_updates_model_and_surfaces_error() {
    let pipe = unique_pipe("quic");
    let state = Arc::new(MockState::new("0.2.0-quic"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);

    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });
    assert_eq!(
        with_model(&model, |m| m.quic_policy()),
        Some(QuicPolicy::Fake)
    );

    client
        .set_quic_policy(QuicPolicy::BlockUdp443)
        .expect("set_quic_policy");
    wait_for(
        Duration::from_secs(3),
        "политика QUIC изменена",
        || {
            with_model(&model, |m| {
                m.quic_policy() == Some(QuicPolicy::BlockUdp443)
                    && !m.quic_pending
                    && m.toasts.iter().any(|toast| {
                        toast.level == ToastLevel::Info
                            && toast.text.contains("Политика QUIC изменена")
                            && toast.text.contains("Блокировать UDP/443")
                    })
            })
        },
    );
    assert_eq!(
        find_request(&state, "set_quic_policy").params,
        serde_json::json!({"policy": "block_udp443"})
    );
    assert_eq!(*state.quic_policy.lock().unwrap(), QuicPolicy::BlockUdp443);

    // Ошибка сервера: toast с сообщением, прежнее значение сохраняется.
    state.quic_reject.store(true, Ordering::SeqCst);
    client
        .set_quic_policy(QuicPolicy::Fake)
        .expect("set_quic_policy rejected");
    wait_for(
        Duration::from_secs(3),
        "ошибка смены QUIC",
        || {
            with_model(&model, |m| {
                !m.quic_pending
                    && m.quic_policy() == Some(QuicPolicy::BlockUdp443)
                    && m.toasts.iter().any(|toast| {
                        toast.level == ToastLevel::Error
                            && toast.text.contains("смена политики QUIC")
                            && toast.text.contains("Смена политики QUIC недоступна")
                    })
            })
        },
    );

    drop(client);
    drop(server);
}

#[test]
fn quic_policy_pending_clears_on_timeout() {
    let pipe = unique_pipe("quic-timeout");
    let state = Arc::new(MockState::new("0.2.0-quic-timeout"));
    state
        .ignore_methods
        .lock()
        .unwrap()
        .push(methods::SET_QUIC_POLICY.to_owned());
    let server = spawn_mock_server(&pipe, state);
    let model = Arc::new(Mutex::new(UiModel::new()));
    let mut config = fast_config(&pipe);
    config.request_timeout = Duration::from_millis(150);
    let client = IpcClient::start(config, model.clone(), None);

    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });
    client
        .set_quic_policy(QuicPolicy::BlockUdp443)
        .expect("set_quic_policy");
    wait_for(Duration::from_secs(3), "pending QUIC", || {
        with_model(&model, |m| m.quic_pending)
    });
    wait_for(Duration::from_secs(3), "таймаут QUIC", || {
        with_model(&model, |m| {
            !m.quic_pending
                && m.quic_policy() == Some(QuicPolicy::Fake)
                && m.toasts.iter().any(|toast| {
                    toast.level == ToastLevel::Error
                        && toast.text.contains("смена политики QUIC")
                        && toast.text.contains("таймаут")
                })
        })
    });

    drop(client);
    drop(server);
}

#[test]
fn telegram_client_stats_flow_through_state_and_reset() {
    let pipe = unique_pipe("tg-stats");
    let state = Arc::new(MockState::new("0.2.0-tg"));
    *state.telegram_status.lock().unwrap() = Some(TelegramStatusView {
        state: TelegramBridgeState::Running { pid: 7, port: 1443 },
        port: 1443,
        secret_configured: true,
        client_stats: Some(TelegramClientStats {
            total: 260,
            active: 2,
            ws: 0,
            h2: 5,
            h2_req: 12,
            cf: 257,
            tcp_fb: 0,
            bad: 0,
            err: 3,
            up_bytes: 1_572_864,
            down_bytes: 10_445,
        }),
        client_seen: true,
    });
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(
        Duration::from_secs(3),
        "подключение со статистикой",
        || {
            with_model(&model, |m| {
                m.connection == ConnectionState::Connected
                    && m.snapshot
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.telegram.client_seen)
            })
        },
    );
    with_model(&model, |m| {
        let telegram = &m.snapshot.as_ref().unwrap().telegram;
        let stats = telegram
            .client_stats
            .as_ref()
            .expect("статистика сохранена");
        assert_eq!(stats.total, 260);
        assert_eq!(stats.cf, 257);
        assert_eq!(stats.active, 2);
        assert!(telegram.client_seen);
    });

    // Backend прислал Stopped — статистика и флаг клиента сбрасываются.
    *state.telegram_status.lock().unwrap() = Some(TelegramStatusView {
        state: TelegramBridgeState::Stopped,
        port: 1443,
        secret_configured: true,
        client_stats: None,
        client_seen: false,
    });
    client
        .send(IpcCommand::GetState)
        .expect("get_state stopped");
    wait_for(
        Duration::from_secs(3),
        "Telegram Stopped без статистики",
        || {
            with_model(&model, |m| {
                m.snapshot.as_ref().is_some_and(|snapshot| {
                    snapshot.telegram.state == TelegramBridgeState::Stopped
                        && snapshot.telegram.client_stats.is_none()
                        && !snapshot.telegram.client_seen
                })
            })
        },
    );

    drop(client);
    drop(server);
}

#[test]
fn metrics_flow_run_progress_result_history_compare_and_errors() {
    let pipe = unique_pipe("metrics");
    let state = Arc::new(MockState::new("0.3.0-metrics"));
    let old = sample_metrics_run("run-old", "2026-12-31T09:00:00Z");
    let latest = sample_metrics_run("run-latest", "2026-12-31T10:00:00Z");
    *state.metrics_latest.lock().unwrap() = Some(latest.clone());
    *state.metrics_quality.lock().unwrap() = latest.quality.clone();
    *state.metrics_history.lock().unwrap() = vec![latest.clone(), old.clone()];
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    let handle = server.handle();
    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    // metrics.get_state
    client.send(IpcCommand::MetricsGetState).expect("get_state");
    wait_for(Duration::from_secs(3), "metrics.get_state", || {
        with_model(&model, |m| {
            m.optimize.metrics_loaded && m.optimize.latest.is_some()
        })
    });
    assert_eq!(
        find_request(&state, "metrics.get_state").params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        assert_eq!(
            m.optimize.latest.as_ref().map(|run| run.id.as_str()),
            Some("run-latest")
        );
        assert_eq!(m.optimize.quality.as_ref().map(|q| q.total), Some(7.8));
        assert!(m.optimize.plan_request_pending);
    });
    assert_eq!(
        model.lock().unwrap().optimize.take_plan_request(),
        Some(Some("run-latest".to_owned()))
    );

    // metrics.history
    client
        .send(IpcCommand::MetricsHistory {
            kind: None,
            limit: Some(30),
        })
        .expect("history");
    wait_for(Duration::from_secs(3), "metrics.history", || {
        with_model(&model, |m| {
            m.optimize.history_loaded && m.optimize.history.len() == 2
        })
    });
    assert_eq!(
        find_request(&state, "metrics.history").params,
        serde_json::json!({"limit": 30})
    );

    // metrics.run quick → job_id
    client
        .send(IpcCommand::MetricsRun {
            suite: MetricsSuite::Quick,
            targets: None,
            samples: None,
        })
        .expect("metrics.run quick");
    wait_for(Duration::from_secs(3), "metrics.run принят", || {
        with_model(&model, |m| {
            m.optimize.run_active() && m.optimize.run_job_id.as_deref() == Some("metrics-job-1")
        })
    });
    assert_eq!(
        find_last_request(&state, "metrics.run").params,
        serde_json::json!({"suite": "quick"})
    );

    // metrics.progress
    broadcast_event(
        &handle,
        events::METRICS_PROGRESS,
        serde_json::to_value(MetricsProgressEvent {
            job_id: "metrics-job-1".to_owned(),
            stage: "ping".to_owned(),
            percent: 35,
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "metrics.progress", || {
        with_model(&model, |m| {
            m.optimize
                .progress
                .as_ref()
                .is_some_and(|progress| progress.percent == 35 && progress.stage == "ping")
        })
    });
    with_model(&model, |m| {
        assert_eq!(
            m.optimize.metrics_job.as_ref().map(|job| job.state),
            Some(MetricsJobState::Running)
        );
    });

    // metrics.result
    let new_run = sample_metrics_run("run-new", "2026-12-31T11:00:00Z");
    broadcast_event(
        &handle,
        events::METRICS_RESULT,
        serde_json::to_value(MetricsResultEvent {
            run: new_run.clone(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "metrics.result", || {
        with_model(&model, |m| {
            m.optimize
                .latest
                .as_ref()
                .is_some_and(|run| run.id == "run-new")
                && !m.optimize.run_active()
        })
    });
    with_model(&model, |m| {
        assert!(m.optimize.progress.is_none());
        assert_eq!(
            m.optimize.history.first().map(|run| run.id.as_str()),
            Some("run-new")
        );
        assert_eq!(m.optimize.history.len(), 3);
        assert_eq!(
            m.optimize.metrics_job.as_ref().map(|job| job.state),
            Some(MetricsJobState::Done)
        );
        assert!(m.optimize.plan_request_pending);
    });
    state
        .metrics_history
        .lock()
        .unwrap()
        .insert(0, new_run.clone());

    // metrics.run ping с целями и samples → metrics.error
    client
        .send(IpcCommand::MetricsRun {
            suite: MetricsSuite::Ping,
            targets: Some(vec!["example.com".to_owned()]),
            samples: Some(1),
        })
        .expect("metrics.run ping");
    wait_for(
        Duration::from_secs(3),
        "metrics.run ping принят",
        || {
            with_model(&model, |m| {
                m.optimize.run_job_id.as_deref() == Some("metrics-job-2")
            })
        },
    );
    assert_eq!(
        find_last_request(&state, "metrics.run").params,
        serde_json::json!({"suite": "ping", "targets": ["example.com"], "samples": 1})
    );
    broadcast_event(
        &handle,
        events::METRICS_ERROR,
        serde_json::to_value(MetricsErrorEvent {
            job_id: "metrics-job-2".to_owned(),
            message: "сбой бэкенда".to_owned(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "metrics.error", || {
        with_model(&model, |m| {
            m.optimize.run_error.as_deref() == Some("сбой бэкенда") && !m.optimize.run_active()
        })
    });
    with_model(&model, |m| {
        let request = m.optimize.retry_request().expect("запрос для повтора");
        assert_eq!(request.suite, MetricsSuite::Ping);
        assert_eq!(request.targets, Some(vec!["example.com".to_owned()]));
        assert_eq!(request.samples, Some(1));
        assert_eq!(
            m.optimize.metrics_job.as_ref().map(|job| job.state),
            Some(MetricsJobState::Failed)
        );
    });

    // Conflict metrics.run → мягкая ошибка/тост
    state.metrics_run_conflict.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::MetricsRun {
            suite: MetricsSuite::Dns,
            targets: None,
            samples: None,
        })
        .expect("metrics.run dns");
    wait_for(
        Duration::from_secs(3),
        "конфликт metrics.run",
        || {
            with_model(&model, |m| {
                m.optimize
                    .run_error
                    .as_deref()
                    .is_some_and(|error| error.contains("уже идёт измерение"))
                    && !m.optimize.run_pending
            })
        },
    );
    with_model(&model, |m| {
        assert_eq!(
            m.optimize.retry_request().map(|request| request.suite),
            Some(MetricsSuite::Dns)
        );
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("уже идёт измерение")));
    });
    state.metrics_run_conflict.store(false, Ordering::SeqCst);

    // metrics.history с limit=0 → BadRequest inline, без тоста
    client
        .send(IpcCommand::MetricsHistory {
            kind: None,
            limit: Some(0),
        })
        .expect("history limit 0");
    wait_for(Duration::from_secs(3), "BadRequest истории", || {
        with_model(&model, |m| {
            m.optimize
                .history_error
                .as_deref()
                .is_some_and(|error| error.contains("limit"))
                && !m.optimize.history_loading
        })
    });

    // metrics.compare успех
    client
        .send(IpcCommand::MetricsCompare {
            a: "run-old".to_owned(),
            b: "run-new".to_owned(),
        })
        .expect("compare");
    wait_for(Duration::from_secs(3), "metrics.compare", || {
        with_model(&model, |m| {
            m.optimize.compare.is_some() && !m.optimize.compare_loading
        })
    });
    assert_eq!(
        find_last_request(&state, "metrics.compare").params,
        serde_json::json!({"a": "run-old", "b": "run-new"})
    );
    with_model(&model, |m| {
        let compare = m.optimize.compare.as_ref().expect("сравнение");
        assert_eq!(compare.verdict, CompareVerdict::Better);
        assert!(compare.summary.contains("Стало лучше"));
        assert_eq!(
            m.optimize.compare_pair,
            Some(("run-old".to_owned(), "run-new".to_owned()))
        );
    });

    // metrics.compare NotFound → inline ошибка
    client
        .send(IpcCommand::MetricsCompare {
            a: "missing".to_owned(),
            b: "run-new".to_owned(),
        })
        .expect("compare missing");
    wait_for(
        Duration::from_secs(3),
        "NotFound сравнения",
        || {
            with_model(&model, |m| {
                m.optimize
                    .compare_error
                    .as_deref()
                    .is_some_and(|error| error.contains("не найден"))
                    && !m.optimize.compare_loading
            })
        },
    );

    drop(client);
    drop(server);
}

#[test]
fn optimize_flow_plan_apply_events_keep_rollback_and_status() {
    let pipe = unique_pipe("optimize");
    let state = Arc::new(MockState::new("0.3.0-optimize"));
    let run = sample_metrics_run("run-old", "2026-12-31T10:00:00Z");
    *state.metrics_latest.lock().unwrap() = Some(run.clone());
    *state.metrics_history.lock().unwrap() = vec![run];
    let low = sample_optimize_proposal("prop-low", RiskLevel::Low);
    let medium = sample_optimize_proposal("prop-medium", RiskLevel::Medium);
    *state.optimize_proposals.lock().unwrap() = vec![low, medium.clone()];
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    let handle = server.handle();
    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    // optimize.plan
    client
        .send(IpcCommand::OptimizePlan {
            run_id: Some("run-old".to_owned()),
        })
        .expect("plan");
    wait_for(Duration::from_secs(3), "optimize.plan", || {
        with_model(&model, |m| {
            m.optimize.plan_loaded && m.optimize.proposals.len() == 2
        })
    });
    assert_eq!(
        find_request(&state, "optimize.plan").params,
        serde_json::json!({"run_id": "run-old"})
    );
    with_model(&model, |m| {
        assert_eq!(m.optimize.visible_proposal_count(), 2);
        assert!(m.optimize.auto_modal.is_none());
        assert!(!m.optimize.plan_loading);
    });

    // optimize.apply (Low) → PendingKeep
    client
        .send(IpcCommand::OptimizeApply {
            proposal_id: "prop-low".to_owned(),
            confirm: true,
        })
        .expect("apply");
    wait_for(Duration::from_secs(3), "optimize.apply", || {
        with_model(&model, |m| {
            m.optimize.pending.is_some() && m.optimize.apply_pending.is_none()
        })
    });
    assert_eq!(
        find_request(&state, "optimize.apply").params,
        serde_json::json!({"proposal_id": "prop-low", "confirm": true})
    );
    with_model(&model, |m| {
        assert_eq!(
            m.optimize.record.as_ref().map(|record| record.state),
            Some(OptimizeState::PendingKeep)
        );
        assert_eq!(
            m.optimize
                .pending
                .as_ref()
                .map(|record| record.effect_confirmed),
            Some(None)
        );
        assert!(m.optimize.dismissed.contains(&"prop-low".to_owned()));
        assert_eq!(m.optimize.visible_proposal_count(), 1);
    });

    // optimize.state: эффект подтверждён
    let pending_record = state
        .optimize_pending
        .lock()
        .unwrap()
        .clone()
        .expect("pending в моке");
    let mut confirmed = pending_record.clone();
    confirmed.effect_confirmed = Some(true);
    confirmed.effect_summary = Some("YouTube p50 650 → 300 мс".to_owned());
    broadcast_event(
        &handle,
        events::OPTIMIZE_STATE,
        serde_json::to_value(OptimizeStateEvent {
            record: confirmed.clone(),
        })
        .unwrap(),
    );
    wait_for(
        Duration::from_secs(3),
        "optimize.state подтверждён",
        || {
            with_model(&model, |m| {
                m.optimize
                    .pending
                    .as_ref()
                    .and_then(|record| record.effect_confirmed)
                    == Some(true)
            })
        },
    );

    // optimize.keep
    client
        .send(IpcCommand::OptimizeKeep {
            record_id: "opt-1".to_owned(),
        })
        .expect("keep");
    wait_for(Duration::from_secs(3), "optimize.keep", || {
        with_model(&model, |m| {
            m.optimize
                .record
                .as_ref()
                .is_some_and(|record| record.state == OptimizeState::Kept)
                && m.optimize.pending.is_none()
                && !m.optimize.keep_pending
        })
    });
    assert_eq!(
        find_request(&state, "optimize.keep").params,
        serde_json::json!({"record_id": "opt-1"})
    );

    // Conflict optimize.apply → inline ошибка + тост
    state.optimize_conflict.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::OptimizeApply {
            proposal_id: "prop-medium".to_owned(),
            confirm: true,
        })
        .expect("apply conflict");
    wait_for(Duration::from_secs(3), "Conflict optimize.apply", || {
        with_model(&model, |m| {
            m.optimize
                .optimize_error
                .as_deref()
                .is_some_and(|error| error.contains("незавершённая оптимизация"))
                && m.optimize.apply_pending.is_none()
        })
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("оптимизации")));
    });
    state.optimize_conflict.store(false, Ordering::SeqCst);

    // optimize.status подтягивает pending
    let mut status_pending = sample_optimize_record("opt-2", medium, OptimizeState::PendingKeep);
    status_pending.effect_confirmed = Some(true);
    *state.optimize_pending.lock().unwrap() = Some(status_pending.clone());
    *state.optimize_record.lock().unwrap() = Some(status_pending.clone());
    client
        .send(IpcCommand::OptimizeStatus)
        .expect("optimize.status");
    wait_for(Duration::from_secs(3), "optimize.status", || {
        with_model(&model, |m| {
            m.optimize
                .pending
                .as_ref()
                .is_some_and(|record| record.id == "opt-2")
                && !m.optimize.optimize_loading
        })
    });
    assert_eq!(
        find_request(&state, "optimize.status").params,
        serde_json::json!({})
    );

    // optimize.rollback (ручной откат)
    client
        .send(IpcCommand::OptimizeRollback {
            record_id: "opt-2".to_owned(),
        })
        .expect("rollback");
    wait_for(Duration::from_secs(3), "optimize.rollback", || {
        with_model(&model, |m| {
            m.optimize.record.as_ref().is_some_and(|record| {
                record.state == OptimizeState::RolledBack
                    && record.outcome == Some(OptimizeOutcome::RolledBackByUser)
            }) && m.optimize.pending.is_none()
                && !m.optimize.rollback_pending
        })
    });
    assert_eq!(
        find_request(&state, "optimize.rollback").params,
        serde_json::json!({"record_id": "opt-2"})
    );

    // optimize.state: RollbackFailed → «Есть замечания»
    let mut failed = status_pending.clone();
    failed.state = OptimizeState::RollbackFailed;
    failed.outcome = Some(OptimizeOutcome::RollbackFailed);
    failed.error = Some("netsh: отказ".to_owned());
    broadcast_event(
        &handle,
        events::OPTIMIZE_STATE,
        serde_json::to_value(OptimizeStateEvent { record: failed }).unwrap(),
    );
    wait_for(Duration::from_secs(3), "RollbackFailed", || {
        with_model(&model, |m| {
            m.optimize
                .record
                .as_ref()
                .is_some_and(|record| record.state == OptimizeState::RollbackFailed)
                && m.optimize.pending.is_none()
        })
    });
    with_model(&model, |m| {
        assert_eq!(m.optimize.header_pill().0, "Есть замечания");
    });

    // optimize.plan без замеров → ошибка плана
    state.metrics_latest.lock().unwrap().take();
    client
        .send(IpcCommand::OptimizePlan { run_id: None })
        .expect("plan missing");
    wait_for(Duration::from_secs(3), "ошибка optimize.plan", || {
        with_model(&model, |m| {
            m.optimize
                .plan_error
                .as_deref()
                .is_some_and(|error| error.contains("нет замеров"))
                && !m.optimize.plan_loading
        })
    });
    with_model(&model, |m| assert!(m.optimize.plan_loaded));

    drop(client);
    drop(server);
}

#[test]
fn optimize_get_state_syncs_metrics_job_and_optimization() {
    let pipe = unique_pipe("opt-state");
    let state = Arc::new(MockState::new("0.3.0-state"));
    let proposal = sample_optimize_proposal("prop-1", RiskLevel::Medium);
    let mut pending = sample_optimize_record("opt-9", proposal, OptimizeState::PendingKeep);
    pending.rollback_at = Some("2026-12-31T10:02:00Z".to_owned());
    *state.optimization.lock().unwrap() = Some(GetStateOptimization {
        active_record: Some(pending.clone()),
        pending: Some(pending),
        last_quality: Some(QualityScore {
            total: 6.4,
            components: Default::default(),
        }),
    });
    *state.metrics_job.lock().unwrap() = Some(MetricsJobView {
        job_id: "metrics-job-77".to_owned(),
        state: MetricsJobState::Running,
        suite: MetricsSuite::Full,
        stage: Some("dns".to_owned()),
        percent: 60,
        started_at: "2026-12-31T10:00:00Z".to_owned(),
        finished_at: None,
        message: None,
    });
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(
        Duration::from_secs(3),
        "get_state синхронизирован",
        || {
            with_model(&model, |m| {
                m.snapshot.is_some()
                    && m.optimize.pending.is_some()
                    && m.optimize.metrics_job.is_some()
            })
        },
    );
    with_model(&model, |m| {
        assert!(m.optimize.run_active());
        assert_eq!(
            m.optimize.metrics_job.as_ref().map(|job| job.percent),
            Some(60)
        );
        assert_eq!(
            m.optimize
                .progress
                .as_ref()
                .map(|progress| progress.stage.as_str()),
            Some("dns")
        );
        assert_eq!(m.optimize.effective_quality().map(|q| q.total), Some(6.4));
        assert_eq!(
            m.optimize.pending.as_ref().map(|record| record.id.as_str()),
            Some("opt-9")
        );
        assert_eq!(
            m.optimize
                .pending
                .as_ref()
                .map(|record| record.effect_confirmed),
            Some(None)
        );
        assert_eq!(m.optimize.header_pill().0, "Идёт измерение…");
    });

    drop(client);
    drop(server);
}

#[test]
fn scenarios_flow_list_preview_apply_return_and_errors() {
    let pipe = unique_pipe("scenarios");
    let state = Arc::new(MockState::new("0.4.0-scenarios"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });

    client
        .send(IpcCommand::ScenariosList)
        .expect("scenarios.list");
    wait_for(Duration::from_secs(3), "scenarios.list", || {
        with_model(&model, |m| {
            m.home.scenarios_loaded && m.home.scenarios.len() == 6
        })
    });
    with_model(&model, |m| {
        assert_eq!(m.home.current_scenario.as_deref(), Some("auto"));
        assert!(m.home.previous_scenario.is_none());
        assert!(m.snapshot.as_ref().unwrap().scenario == "auto");
    });

    // Предпросмотр.
    client
        .send(IpcCommand::ScenariosPreview {
            id: "games".to_owned(),
        })
        .expect("scenarios.preview");
    wait_for(Duration::from_secs(3), "scenarios.preview", || {
        with_model(&model, |m| m.home.scenario_preview.is_some())
    });
    with_model(&model, |m| {
        let preview = m.home.scenario_preview.as_ref().unwrap();
        assert_eq!(preview.scenario.name, "Игры");
        assert!(m.home.preview_loading_id.is_none());
    });

    // Применение: модалка закрывается, тост «применён», снимок обновлён.
    client
        .send(IpcCommand::ScenariosApply {
            id: "games".to_owned(),
        })
        .expect("scenarios.apply");
    wait_for(Duration::from_secs(3), "scenarios.apply", || {
        with_model(&model, |m| {
            m.home.current_scenario.as_deref() == Some("games")
                && m.home.scenario_preview.is_none()
                && m.home.apply_pending.is_none()
        })
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text == "Сценарий „Игры“ применён"));
        assert_eq!(m.snapshot.as_ref().unwrap().scenario, "games");
        assert!(m
            .home
            .events
            .iter()
            .any(|event| event.text.contains("Игры")));
    });

    // «Напрямую» → previous=games → «Вернуть» прямо применяет games.
    client
        .send(IpcCommand::ScenariosApply {
            id: "direct".to_owned(),
        })
        .expect("apply direct");
    wait_for(Duration::from_secs(3), "direct applied", || {
        with_model(&model, |m| {
            m.home.current_scenario.as_deref() == Some("direct")
        })
    });
    with_model(&model, |m| {
        assert_eq!(m.home.previous_scenario.as_deref(), Some("games"));
    });
    client
        .send(IpcCommand::ScenariosApply {
            id: "games".to_owned(),
        })
        .expect("return games");
    wait_for(Duration::from_secs(3), "returned to games", || {
        with_model(&model, |m| {
            m.home.current_scenario.as_deref() == Some("games")
                && m.home.previous_scenario.is_none()
        })
    });

    // Ошибка предпросмотра (NotFound) → inline ошибка + тост.
    client
        .send(IpcCommand::ScenariosPreview {
            id: "missing".to_owned(),
        })
        .expect("preview missing");
    wait_for(Duration::from_secs(3), "preview error", || {
        with_model(&model, |m| m.home.preview_error.is_some())
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось подготовить сценарий")));
        assert!(m.home.scenario_preview.is_none());
    });

    // Ошибка применения → inline ошибка + тост, pending снят.
    state.scenario_reject.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::ScenariosApply {
            id: "streaming".to_owned(),
        })
        .expect("apply rejected");
    wait_for(Duration::from_secs(3), "apply error", || {
        with_model(&model, |m| {
            m.home.apply_error.is_some() && m.home.apply_pending.is_none()
        })
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось применить сценарий")));
        assert_eq!(m.home.current_scenario.as_deref(), Some("games"));
    });
    state.scenario_reject.store(false, Ordering::SeqCst);

    // Сетевые профили дают название текущей сети для Главной.
    client
        .send(IpcCommand::NetworkProfiles)
        .expect("network_profiles");
    wait_for(Duration::from_secs(3), "network_profiles", || {
        with_model(&model, |m| m.home.network_profiles_loaded)
    });
    with_model(&model, |m| {
        assert_eq!(m.home.network_label.as_deref(), Some("Домашний Wi-Fi"));
    });

    drop(client);
    drop(server);
}

#[test]
fn diagnose_service_flows_to_onboarding_and_service_card() {
    let pipe = unique_pipe("diagnose-service");
    let state = Arc::new(MockState::new("0.4.0-diag"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });

    // Мастер: diagnose для youtube → проверка завершена отчётом.
    with_model_mut(&model, |m| {
        m.onboarding.open = true;
        m.onboarding.start_checks();
        assert_eq!(m.onboarding.take_next_check().as_deref(), Some("youtube"));
    });
    client
        .send(IpcCommand::DiagnoseService {
            service: "youtube".to_owned(),
            onboarding: true,
        })
        .expect("diagnose onboarding");
    wait_for(Duration::from_secs(3), "onboarding check", || {
        with_model(&model, |m| {
            m.onboarding.checks.iter().any(|(id, status)| {
                id == "youtube" && matches!(status, perehod_ui::model::CheckStatus::Done(_))
            })
        })
    });
    with_model(&model, |m| {
        assert!(m.onboarding.check_running.is_none());
        // Для мастера ошибки/результаты не тостятся как ошибки.
        assert!(m.toasts.is_empty());
    });

    // Карточка сервиса: diagnose для discord → вердикт в модели + тост.
    state
        .diagnose_verdict
        .lock()
        .unwrap()
        .clone_from(&BlockerClass::SniReset);
    client
        .send(IpcCommand::DiagnoseService {
            service: "discord".to_owned(),
            onboarding: false,
        })
        .expect("diagnose service");
    wait_for(Duration::from_secs(3), "service diagnose", || {
        with_model(&model, |m| m.home.service_diagnoses.contains_key("discord"))
    });
    with_model(&model, |m| {
        let diagnosis = m.home.service_diagnoses.get("discord").unwrap();
        assert_eq!(diagnosis.verdict, BlockerClass::SniReset);
        assert!(m.home.service_diagnose_pending.is_none());
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.starts_with("Discord: ")));
    });

    drop(client);
    drop(server);
}

#[test]
fn mobile_export_writes_file_to_temp_dir_and_keeps_only_metadata() {
    let pipe = unique_pipe("mobile-export");
    let state = Arc::new(MockState::new("0.4.0-mobile"));
    let server = spawn_mock_server(&pipe, state.clone());
    let dir = std::env::temp_dir().join(format!(
        "perehod-ui-ipc-mobile-{}-{}",
        std::process::id(),
        unique_pipe("dir")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut config = fast_config(&pipe);
    config.mobile_export_dir = Some(dir.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(config, model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });

    with_model_mut(&model, |m| m.mobile_export.open_confirm());
    client
        .send(IpcCommand::MobileExportProfile)
        .expect("mobile.export_profile");
    wait_for(Duration::from_secs(3), "mobile export", || {
        with_model(&model, |m| m.mobile_export.result.is_some())
    });
    let expected_file = dir.join("perehod-mobile.json");
    let contents = std::fs::read_to_string(&expected_file).expect("файл профиля создан");
    assert_eq!(
        contents,
        "{\"outbounds\":[{\"uuid\":\"fake-secret-uuid\"}]}\n"
    );
    with_model(&model, |m| {
        assert!(!m.mobile_export.pending);
        assert!(!m.mobile_export.confirm_open);
        assert!(m.mobile_export.error.is_none());
        let result = m.mobile_export.result.as_ref().unwrap();
        assert_eq!(result.filename, "perehod-mobile.json");
        assert_eq!(result.servers_count, 2);
        assert_eq!(result.proxy_domains_count, 5);
        assert!(result.path.ends_with("perehod-mobile.json"));
        assert!(result.path.starts_with(&dir.display().to_string()));
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Профиль для телефона сохранён")));
        let debug = format!("{:?}", m.mobile_export);
        assert!(!debug.contains("fake-secret-uuid"));
    });

    // Ошибка BadRequest («подписка не настроена») → понятная ошибка inline + тост.
    *state.mobile_export_error.lock().unwrap() = Some(ErrorBody::new(
        ErrorCode::BadRequest,
        "подписка не настроена — импортируйте подписку в Настройках",
    ));
    client
        .send(IpcCommand::MobileExportProfile)
        .expect("mobile export error");
    wait_for(Duration::from_secs(3), "mobile export error", || {
        with_model(&model, |m| m.mobile_export.error.is_some())
    });
    with_model(&model, |m| {
        assert!(m
            .mobile_export
            .error
            .as_deref()
            .unwrap()
            .contains("подписка не настроена"));
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Не удалось экспортировать профиль")));
        assert!(!m.mobile_export.pending);
    });

    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn probe_service_updates_site_check_and_toasts() {
    let pipe = unique_pipe("site-check");
    let state = Arc::new(MockState::new("0.4.0-site"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });
    with_model_mut(&model, |m| {
        m.home
            .site_check
            .start(vec![perehod_ui::model::SiteCheckTarget::Service(
                "youtube".to_owned(),
            )]);
        assert_eq!(
            m.home.site_check.take_next(),
            Some(perehod_ui::model::SiteCheckTarget::Service(
                "youtube".to_owned()
            ))
        );
    });
    client
        .send(IpcCommand::ProbeService {
            id: "youtube".to_owned(),
        })
        .expect("probe youtube");
    wait_for(Duration::from_secs(3), "site check result", || {
        with_model(&model, |m| !m.home.site_check.running)
    });
    with_model(&model, |m| {
        let entry = m.home.site_check.entry("svc:youtube").unwrap();
        assert!(matches!(
            entry.state,
            perehod_ui::model::SiteCheckState::Ok { latency_ms: 80, .. }
        ));
        assert!(entry.checked_at.is_some());
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Проверка YouTube")));
        assert!(m.service_probing.is_none());
        assert!(m.latest_probe_for("youtube").is_some());
    });

    drop(client);
    drop(server);
}

#[test]
fn strategy_commands_update_model_and_surface_errors() {
    use perehod_common::{FragmentRef, StrategyRecipe};
    use std::collections::BTreeMap;

    let pipe = unique_pipe("strategy");
    let state = Arc::new(MockState::new("0.4.1-strategy"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });

    // strategy.fragments → кэш названий фрагментов в модели.
    client
        .send(IpcCommand::StrategyFragments)
        .expect("strategy fragments");
    wait_for(Duration::from_secs(3), "strategy fragments", || {
        with_model(&model, |m| m.optimize.strategy_fragments_loaded)
    });
    with_model(&model, |m| {
        assert_eq!(m.optimize.strategy_fragments.len(), 1);
        assert_eq!(
            m.optimize
                .strategy_fragment_title("youtube-tls-zero-multidisorder"),
            "YouTube: TLS zero multidisorder"
        );
        assert!(m.optimize.strategy_fragments_error.is_none());
    });
    assert_eq!(
        find_request(&state, methods::STRATEGY_FRAGMENTS).params,
        serde_json::json!({})
    );

    // strategy.preview → результат в состоянии конструктора.
    let mut per_service = BTreeMap::new();
    per_service.insert(
        "youtube".to_owned(),
        vec![FragmentRef::new("youtube-tls-zero-multidisorder")],
    );
    let recipe = StrategyRecipe::from_per_service(per_service);
    client
        .send(IpcCommand::StrategyPreview {
            recipe: recipe.clone(),
        })
        .expect("strategy preview");
    wait_for(Duration::from_secs(3), "strategy preview", || {
        with_model(&model, |m| m.optimize.strategy_builder.preview.is_some())
    });
    with_model(&model, |m| {
        let builder = &m.optimize.strategy_builder;
        assert!(!builder.preview_loading);
        assert!(builder.preview_error.is_none());
        let preview = builder.preview.as_ref().unwrap();
        assert_eq!(preview.profile_id, "composed-12345678");
        assert_eq!(preview.fragment_ids, vec!["youtube-tls-zero-multidisorder"]);
        assert_eq!(preview.warnings, vec!["предупреждение композиции"]);
        assert_eq!(preview.best_score_v2, Some(0.87));
    });
    let request = find_request(&state, methods::STRATEGY_PREVIEW);
    assert_eq!(
        request.params["recipe"]["per_service"]["youtube"][0]["fragment_id"],
        "youtube-tls-zero-multidisorder"
    );

    // Невалидный рецепт (BadRequest службы) → ошибка предпросмотра inline.
    *state.strategy_preview_error.lock().unwrap() = Some(ErrorBody::new(
        ErrorCode::BadRequest,
        "рецепт композиции пуст: не задан ни один сервис",
    ));
    client
        .send(IpcCommand::StrategyPreview {
            recipe: StrategyRecipe::new(),
        })
        .expect("strategy preview invalid");
    wait_for(Duration::from_secs(3), "strategy preview error", || {
        with_model(&model, |m| {
            m.optimize.strategy_builder.preview_error.is_some()
        })
    });
    with_model(&model, |m| {
        assert!(m.optimize.strategy_builder.preview.is_none());
        assert!(m
            .optimize
            .strategy_builder
            .preview_error
            .as_deref()
            .unwrap()
            .contains("рецепт композиции пуст"));
    });

    // get_state со strategy_composition попадает в снимок модели.
    *state.strategy_composition.lock().unwrap() = Some(StrategyCompositionView {
        strategy_id: Some("composed-12345678".to_owned()),
        fragments: vec!["youtube-tls-zero-multidisorder".to_owned()],
        recipe_id: Some("composed-12345678".to_owned()),
        warnings: Vec::new(),
    });
    client.send(IpcCommand::GetState).expect("get_state");
    wait_for(Duration::from_secs(3), "state composition", || {
        with_model(&model, |m| {
            m.snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.strategy_composition.is_some())
        })
    });
    with_model(&model, |m| {
        let composition = m
            .snapshot
            .as_ref()
            .unwrap()
            .strategy_composition
            .as_ref()
            .unwrap();
        assert_eq!(
            composition.strategy_id.as_deref(),
            Some("composed-12345678")
        );
        assert_eq!(
            composition.fragments,
            vec!["youtube-tls-zero-multidisorder"]
        );
    });

    // strategy.recompose → job_id, конструктор закрывается, тост, прогресс-флаг.
    with_model_mut(&model, |m| {
        m.optimize.open_strategy_builder(vec!["youtube".to_owned()]);
    });
    client
        .send(IpcCommand::StrategyRecompose {
            targets: Some(vec!["youtube".to_owned()]),
        })
        .expect("strategy recompose");
    wait_for(
        Duration::from_secs(3),
        "strategy recompose accepted",
        || {
            with_model(&model, |m| {
                m.optimize.strategy_recompose_job_id.as_deref() == Some("job-strategy-1")
            })
        },
    );
    with_model(&model, |m| {
        assert!(m.pick_is_running());
        assert_eq!(m.job_id.as_deref(), Some("job-strategy-1"));
        assert!(!m.optimize.strategy_builder.open);
        assert!(!m.optimize.strategy_builder.apply_pending);
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Пересборка стратегии запущена")));
    });
    let request = find_request(&state, methods::STRATEGY_RECOMPOSE);
    assert_eq!(request.params["targets"], serde_json::json!(["youtube"]));

    // Conflict (уже идёт подбор) → мягкий тост и ошибка в конструкторе.
    state
        .strategy_recompose_conflict
        .store(true, Ordering::SeqCst);
    with_model_mut(&model, |m| {
        m.optimize.open_strategy_builder(vec!["youtube".to_owned()]);
    });
    client
        .send(IpcCommand::StrategyRecompose { targets: None })
        .expect("strategy recompose conflict");
    wait_for(
        Duration::from_secs(3),
        "strategy recompose conflict",
        || {
            with_model(&model, |m| {
                m.optimize.strategy_builder.apply_error.is_some()
            })
        },
    );
    with_model(&model, |m| {
        assert!(m
            .optimize
            .strategy_builder
            .apply_error
            .as_deref()
            .unwrap()
            .contains("подбор стратегии уже выполняется"));
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Подбор уже идёт")));
        assert!(!m.optimize.strategy_builder.apply_pending);
    });
    assert!(find_last_request(&state, methods::STRATEGY_RECOMPOSE).params["targets"].is_null());

    drop(client);
    drop(server);
}

#[test]
fn app_filter_flow_status_set_error_and_toast() {
    let pipe = unique_pipe("app-filter");
    let state = Arc::new(MockState::new("0.5.0-test"));
    let _server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });
    wait_for(Duration::from_secs(3), "снимок get_state", || {
        with_model(&model, |m| m.snapshot.is_some())
    });

    client
        .send(IpcCommand::AppFilterStatus)
        .expect("app_filter.status");
    wait_for(Duration::from_secs(3), "app_filter.status", || {
        with_model(&model, |m| {
            m.optimize.app_filter.is_some() && !m.optimize.app_filter_loading
        })
    });
    with_model(&model, |m| {
        let status = m.optimize.app_filter.as_ref().unwrap();
        assert!(status.supported);
        assert_eq!(status.engine_version.as_deref(), Some("1.0.9"));
        assert!(!status.enabled);
        assert_eq!(status.presets.len(), 2);
        assert!(m.optimize.app_filter_error.is_none());
    });

    client
        .send(IpcCommand::AppFilterSet {
            enabled: Some(true),
            mode: Some(AppFilterMode::Exclude),
            processes: None,
            preset_id: Some("games".to_owned()),
        })
        .expect("app_filter.set preset");
    wait_for(Duration::from_secs(3), "app_filter.set preset", || {
        with_model(&model, |m| {
            m.optimize
                .app_filter
                .as_ref()
                .is_some_and(|s| s.enabled && s.processes.contains(&"cs2.exe".to_owned()))
                && !m.optimize.app_filter_pending
        })
    });
    with_model(&model, |m| {
        let status = m.optimize.app_filter.as_ref().unwrap();
        assert_eq!(status.mode, AppFilterMode::Exclude);
        assert_eq!(
            status.processes,
            vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()]
        );
    });
    let request = find_last_request(&state, methods::APP_FILTER_SET);
    assert_eq!(
        request.params,
        serde_json::json!({
            "enabled": true,
            "mode": "exclude",
            "preset_id": "games"
        })
    );

    client
        .send(IpcCommand::AppFilterSet {
            enabled: None,
            mode: Some(AppFilterMode::Only),
            processes: Some(vec!["Firefox.EXE".to_owned()]),
            preset_id: None,
        })
        .expect("app_filter.set only");
    wait_for(Duration::from_secs(3), "app_filter.set only", || {
        with_model(&model, |m| {
            m.optimize
                .app_filter
                .as_ref()
                .is_some_and(|s| s.mode == AppFilterMode::Only)
                && !m.optimize.app_filter_pending
        })
    });
    with_model(&model, |m| {
        let status = m.optimize.app_filter.as_ref().unwrap();
        assert_eq!(status.processes, vec!["firefox.exe".to_owned()]);
        assert!(status.enabled);
    });

    // Ошибка BadRequest: inline-ошибка + тост, статус не ломается.
    state.app_filter_reject.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::AppFilterSet {
            enabled: Some(false),
            mode: None,
            processes: None,
            preset_id: None,
        })
        .expect("app_filter.set reject");
    wait_for(Duration::from_secs(3), "app_filter.set error", || {
        with_model(&model, |m| {
            !m.optimize.app_filter_pending && m.optimize.app_filter_error.is_some()
        })
    });
    with_model(&model, |m| {
        assert!(m
            .optimize
            .app_filter_error
            .as_deref()
            .unwrap_or("")
            .contains("не поддерживает фильтр приложений"));
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("фильтра приложений")));
        let status = m.optimize.app_filter.as_ref().unwrap();
        assert!(status.enabled, "статус не должен сбрасываться при ошибке");
    });
}

#[test]
fn dns_shield_flow_status_enable_disable_flush_poison_and_event() {
    let pipe = unique_pipe("dns");
    let state = Arc::new(MockState::new("0.4.1-test"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "Connected", || {
        with_model(&model, |m| m.connection == ConnectionState::Connected)
    });
    wait_for(Duration::from_secs(3), "снимок get_state", || {
        with_model(&model, |m| m.snapshot.is_some())
    });

    // dns.status заполняет полный статус DNS-щита.
    client.send(IpcCommand::DnsStatus).expect("dns.status");
    wait_for(Duration::from_secs(3), "dns.status", || {
        with_model(&model, |m| {
            m.optimize.dns_status.is_some() && !m.optimize.dns_loading
        })
    });
    with_model(&model, |m| {
        let status = m.optimize.dns_status.as_ref().unwrap();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Off);
        assert_eq!(status.upstreams, vec!["google", "cloudflare"]);
        assert_eq!(status.cache_entries, 5);
    });

    // dns.enable с параметрами.
    with_model_mut(&model, |m| m.optimize.open_dns_confirm());
    with_model_mut(&model, |m| m.optimize.mark_dns_action_sent());
    assert!(
        with_model(&model, |m| m.optimize.dns_pending),
        "команда в пути"
    );
    client
        .send(IpcCommand::DnsEnable {
            upstreams: Some(vec!["cloudflare".to_owned()]),
            prefer_ipv4_domains: Some(vec!["youtube.com".to_owned()]),
        })
        .expect("dns.enable");
    wait_for(Duration::from_secs(3), "dns.enable", || {
        with_model(&model, |m| {
            m.optimize
                .dns_status
                .as_ref()
                .is_some_and(|status| status.enabled && status.state == DnsShieldState::Running)
                && !m.optimize.dns_pending
        })
    });
    with_model(&model, |m| {
        let status = m.optimize.dns_status.as_ref().unwrap();
        assert_eq!(status.upstreams, vec!["cloudflare"]);
        assert_eq!(status.prefer_ipv4_domains, vec!["youtube.com"]);
        assert_eq!(status.listen_addr.as_deref(), Some("127.0.0.1:53"));
        assert!(m.optimize.dns_error.is_none());
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("DNS-щит включён")));
    });
    let request = find_last_request(&state, methods::DNS_ENABLE);
    assert_eq!(
        request.params,
        serde_json::json!({
            "upstreams": ["cloudflare"],
            "prefer_ipv4_domains": ["youtube.com"]
        })
    );

    // Событие dns.state (деградация) обновляет модель.
    let handle = server.handle();
    let mut degraded = with_model(&model, |m| m.optimize.dns_status.clone().unwrap());
    degraded.state = DnsShieldState::Degraded;
    degraded.last_error = Some("DoH недоступен".to_owned());
    broadcast_event(
        &handle,
        events::DNS_STATE,
        serde_json::to_value(DnsStateEvent {
            status: degraded.clone(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "событие dns.state", || {
        with_model(&model, |m| {
            m.optimize
                .dns_status
                .as_ref()
                .is_some_and(|status| status.state == DnsShieldState::Degraded)
        })
    });
    with_model(&model, |m| {
        assert!(m.optimize.dns_status.as_ref().unwrap().enabled);
        assert_eq!(
            m.optimize
                .dns_status
                .as_ref()
                .unwrap()
                .last_error
                .as_deref(),
            Some("DoH недоступен")
        );
    });

    // dns.poison_check обновляет poison и показывает тост.
    client
        .send(IpcCommand::DnsPoisonCheck)
        .expect("dns.poison_check");
    wait_for(Duration::from_secs(3), "dns.poison_check", || {
        with_model(&model, |m| {
            m.optimize
                .dns_status
                .as_ref()
                .and_then(|status| status.poison.as_ref())
                .is_some()
                && !m.optimize.dns_pending
        })
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Подмена DNS")));
    });
    assert_eq!(
        find_last_request(&state, methods::DNS_POISON_CHECK).params,
        serde_json::json!({})
    );

    // dns.flush очищает кэш в модели.
    client.send(IpcCommand::DnsFlush).expect("dns.flush");
    wait_for(Duration::from_secs(3), "dns.flush", || {
        with_model(&model, |m| {
            m.optimize
                .dns_status
                .as_ref()
                .is_some_and(|status| status.cache_entries == 0)
                && !m.optimize.dns_pending
        })
    });

    // dns.disable возвращает состояние off и тост.
    client.send(IpcCommand::DnsDisable).expect("dns.disable");
    wait_for(Duration::from_secs(3), "dns.disable", || {
        with_model(&model, |m| {
            m.optimize
                .dns_status
                .as_ref()
                .is_some_and(|status| !status.enabled && status.state == DnsShieldState::Off)
                && !m.optimize.dns_pending
        })
    });
    with_model(&model, |m| {
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("DNS-щит выключен")));
    });

    // Ошибка dns.enable: inline dns_error + тост, pending снят.
    state.dns_fail.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::DnsEnable {
            upstreams: None,
            prefer_ipv4_domains: None,
        })
        .expect("dns.enable ошибка");
    wait_for(Duration::from_secs(3), "ошибка dns.enable", || {
        with_model(&model, |m| {
            m.optimize.dns_error.is_some() && !m.optimize.dns_pending
        })
    });
    with_model(&model, |m| {
        assert!(m
            .optimize
            .dns_error
            .as_deref()
            .unwrap()
            .contains("порт занят"));
        assert!(m.toasts.iter().any(|toast| toast.text.contains("DNS-щит")));
    });

    drop(client);
    drop(server);
}

fn sample_passport_report(id: &str, network: &str) -> PassportReport {
    let target = PassportTargetReport {
        id: "instagram-web".to_owned(),
        name: "Instagram".to_owned(),
        service_id: Some("instagram".to_owned()),
        custom: false,
        target: "www.instagram.com".to_owned(),
        blocker: BlockerClass::IpBlocked,
        verdict: PassportVerdict::IpBlocked,
        note_ru: "Сервер недоступен по IP — DPI не поможет".to_owned(),
        latency_ms: None,
        evidence_short: None,
    };
    PassportReport {
        schema_version: 1,
        id: id.to_owned(),
        generated_at: "2026-12-31T10:00:00Z".to_owned(),
        network_profile_id: network.to_owned(),
        network_label: Some("Wi-Fi Home".to_owned()),
        fast: true,
        summary: PassportSummary {
            direct_ok: 1,
            blocked_ip: 1,
            total: 2,
            ..PassportSummary::default()
        },
        targets: vec![target],
        recommendations: vec!["Нужен резервный туннель".to_owned()],
        notes: Vec::new(),
    }
}

#[test]
fn passport_flow_get_scan_progress_result_export_and_events() {
    let pipe = unique_pipe("passport");
    let state = Arc::new(MockState::new("0.5.0-passport"));
    let report = sample_passport_report("passport-1", "np-1");
    *state.passport_report.lock().unwrap() = Some(report.clone());
    *state.passport_history.lock().unwrap() = vec![report.history_entry()];
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    let handle = server.handle();
    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    // Подписка по умолчанию включает тему passport.
    let subscribe = find_request(&state, "subscribe");
    let topics = subscribe.params["topics"].as_array().unwrap();
    assert!(topics.iter().any(|topic| topic == "passport"), "{topics:?}");

    // passport.get: последний отчёт и история.
    client.send(IpcCommand::PassportGet).expect("passport.get");
    wait_for(Duration::from_secs(3), "passport.get", || {
        with_model(&model, |m| {
            m.passport.loaded
                && !m.passport.loading
                && m.passport.report.is_some()
                && m.passport.history.len() == 1
        })
    });
    assert_eq!(
        find_request(&state, "passport.get").params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        assert_eq!(m.passport.report.as_ref().unwrap().id, "passport-1");
        assert!(m.passport.error.is_none());
    });

    // passport.scan: быстрый режим без своих сайтов.
    client
        .send(IpcCommand::PassportScan {
            fast: true,
            include_custom: false,
        })
        .expect("passport.scan");
    wait_for(Duration::from_secs(3), "passport.scan принят", || {
        with_model(&model, |m| {
            m.passport
                .job
                .as_ref()
                .is_some_and(|job| job.job_id == "passport-job-1")
                && m.passport.is_scanning()
        })
    });
    let scan = find_last_request(&state, "passport.scan");
    assert_eq!(scan.params, serde_json::json!({"fast": true}));
    assert!(scan.params.get("include_custom").is_none());

    // passport.progress.
    broadcast_event(
        &handle,
        events::PASSPORT_PROGRESS,
        serde_json::to_value(PassportProgressEvent {
            job_id: "passport-job-1".to_owned(),
            stage: "classify".to_owned(),
            done: 3,
            total: 7,
            percent: 42,
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "passport.progress", || {
        with_model(&model, |m| {
            m.passport
                .progress
                .as_ref()
                .is_some_and(|p| p.done == 3 && p.total == 7 && p.percent == 42)
        })
    });
    with_model(&model, |m| {
        assert_eq!(m.passport.job.as_ref().map(|job| job.percent), Some(42));
    });

    // passport.result: новый отчёт, job done, история дополняется.
    let new_report = sample_passport_report("passport-2", "np-1");
    *state.passport_report.lock().unwrap() = Some(new_report.clone());
    broadcast_event(
        &handle,
        events::PASSPORT_RESULT,
        serde_json::to_value(PassportResultEvent {
            report: new_report.clone(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "passport.result", || {
        with_model(&model, |m| {
            m.passport
                .report
                .as_ref()
                .is_some_and(|r| r.id == "passport-2")
                && !m.passport.is_scanning()
        })
    });
    with_model(&model, |m| {
        assert_eq!(
            m.passport.job.as_ref().map(|job| job.state),
            Some(PassportJobState::Done)
        );
        assert_eq!(m.passport.history.len(), 2);
        assert_eq!(m.passport.history[0].id, "passport-2");
    });

    // passport.export (txt) -> pending_export для записи файла.
    client
        .send(IpcCommand::PassportExport {
            format: PassportExportFormat::Txt,
        })
        .expect("passport.export");
    wait_for(Duration::from_secs(3), "passport.export", || {
        with_model(&model, |m| m.passport.pending_export.is_some())
    });
    assert_eq!(
        find_request(&state, "passport.export").params,
        serde_json::json!({"format": "txt"})
    );
    let pending = model
        .lock()
        .unwrap()
        .passport
        .take_pending_export()
        .expect("экспорт");
    assert_eq!(pending.format, PassportExportFormat::Txt);
    assert!(pending.filename.ends_with(".txt"));
    assert!(pending.content.contains("Паспорт сети Perehod"));

    // Конфликт passport.scan → тост и ошибка без снятия отчёта.
    state.passport_conflict.store(true, Ordering::SeqCst);
    client
        .send(IpcCommand::PassportScan {
            fast: false,
            include_custom: true,
        })
        .expect("passport.scan conflict");
    wait_for(
        Duration::from_secs(3),
        "конфликт passport.scan",
        || {
            with_model(&model, |m| {
                m.passport.error.is_some()
                    && !m.passport.scan_pending
                    && m.toasts
                        .iter()
                        .any(|toast| toast.text.contains("Паспорт уже строится"))
            })
        },
    );
    with_model(&model, |m| {
        assert!(m.passport.report.is_some());
        assert!(m
            .passport
            .error
            .as_deref()
            .unwrap()
            .contains("уже строится"));
    });
    state.passport_conflict.store(false, Ordering::SeqCst);

    // passport.error событие.
    client
        .send(IpcCommand::PassportScan {
            fast: true,
            include_custom: false,
        })
        .expect("passport.scan 2");
    wait_for(
        Duration::from_secs(3),
        "passport.scan 2 принят",
        || {
            with_model(&model, |m| {
                m.passport
                    .job
                    .as_ref()
                    .is_some_and(|job| job.state == PassportJobState::Running)
                    && m.passport.history.len() == 2
            })
        },
    );
    broadcast_event(
        &handle,
        events::PASSPORT_ERROR,
        serde_json::to_value(PassportErrorEvent {
            job_id: "passport-job-1".to_owned(),
            message: "не удалось сохранить паспорт".to_owned(),
        })
        .unwrap(),
    );
    wait_for(Duration::from_secs(3), "passport.error", || {
        with_model(&model, |m| {
            !m.passport.is_scanning()
                && m.passport.error.as_deref() == Some("не удалось сохранить паспорт")
        })
    });

    // get_state.passport_job синхронизирует задачу.
    *state.passport_job.lock().unwrap() = Some(PassportJobView {
        job_id: "passport-job-9".to_owned(),
        state: PassportJobState::Done,
        fast: false,
        include_custom: true,
        stage: Some("done".to_owned()),
        done: 22,
        total: 22,
        percent: 100,
        started_at: "2026-12-31T10:00:00Z".to_owned(),
        finished_at: Some("2026-12-31T10:01:00Z".to_owned()),
        message: Some("паспорт готов: passport-2".to_owned()),
    });
    client.send(IpcCommand::GetState).expect("get_state");
    wait_for(Duration::from_secs(3), "get_state passport_job", || {
        with_model(&model, |m| {
            m.passport
                .job
                .as_ref()
                .is_some_and(|job| job.job_id == "passport-job-9" && job.percent == 100)
        })
    });

    // passport.invalidate очищает кэш в модели.
    client
        .send(IpcCommand::PassportInvalidate)
        .expect("passport.invalidate");
    wait_for(Duration::from_secs(3), "passport.invalidate", || {
        with_model(&model, |m| {
            m.passport.report.is_none()
                && m.passport.history.is_empty()
                && m.toasts
                    .iter()
                    .any(|toast| toast.text.contains("Кэш паспорта очищен"))
        })
    });

    drop(client);
    drop(server);
}

#[test]
fn telegram_smart_commands_and_diagnostics_diagnose_flow() {
    let pipe = unique_pipe("telegram-smart");
    let state = Arc::new(MockState::new("0.6.0-smart"));
    let server = spawn_mock_server(&pipe, state.clone());
    let model = Arc::new(Mutex::new(UiModel::new()));
    let client = IpcClient::start(fast_config(&pipe), model.clone(), None);
    wait_for(Duration::from_secs(3), "подключение", || {
        with_model(&model, |m| {
            m.connection == ConnectionState::Connected && m.snapshot.is_some()
        })
    });

    // telegram.smart_status: базовый статус без секретов.
    client
        .send(IpcCommand::TelegramSmartStatus)
        .expect("telegram.smart_status");
    wait_for(Duration::from_secs(3), "telegram.smart_status", || {
        with_model(&model, |m| {
            m.telegram_smart.status.is_some()
                && !m.telegram_smart.loading
                && m.telegram_smart.error.is_none()
        })
    });
    assert_eq!(
        find_request(&state, methods::TELEGRAM_SMART_STATUS).params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        let status = m.telegram_smart.status.as_ref().unwrap();
        assert!(!status.can_open_link);
        assert!(status.cf_health.is_unchecked());
        assert!(
            status.summary.contains("Мост остановлен"),
            "{}",
            status.summary
        );
    });

    // telegram.health_check: 1 из 2 фронтов, тост-итог.
    client
        .send(IpcCommand::TelegramHealthCheck)
        .expect("telegram.health_check");
    wait_for(Duration::from_secs(3), "telegram.health_check", || {
        with_model(&model, |m| {
            !m.telegram_smart.health_pending
                && m.telegram_smart
                    .status
                    .as_ref()
                    .is_some_and(|status| status.cf_health.total == 2)
        })
    });
    assert_eq!(
        find_request(&state, methods::TELEGRAM_HEALTH_CHECK).params,
        serde_json::json!({})
    );
    with_model(&model, |m| {
        let status = m.telegram_smart.status.as_ref().unwrap();
        assert_eq!(status.cf_health.ok_count, 1);
        assert_eq!(
            status.cf_health.verdict,
            perehod_common::TelegramCfVerdict::Degraded
        );
        assert!(m.toasts.iter().any(|toast| toast.text.contains("1 из 2")));
    });

    // telegram.set_cf_domain: успешное сохранение (нормализация домена).
    client
        .send(IpcCommand::TelegramSetCfDomain {
            domain: Some("Example.COM".to_owned()),
        })
        .expect("telegram.set_cf_domain set");
    wait_for(Duration::from_secs(3), "telegram.set_cf_domain set", || {
        with_model(&model, |m| {
            !m.telegram_smart.cf_pending
                && m.telegram_smart.status.as_ref().is_some_and(|status| {
                    status.cf_domain_enabled
                        && status.cf_user_domain.as_deref() == Some("example.com")
                })
        })
    });
    let set_request = find_last_request(&state, methods::TELEGRAM_SET_CF_DOMAIN);
    assert_eq!(
        set_request.params,
        serde_json::json!({"domain": "Example.COM"})
    );
    with_model(&model, |m| {
        assert!(m.telegram_smart.cf_error.is_none());
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("Домен Cloudflare сохранён")));
    });

    // Ошибка валидации от службы → inline cf_error + тост, статус прежний.
    client
        .send(IpcCommand::TelegramSetCfDomain {
            domain: Some("bad domain".to_owned()),
        })
        .expect("telegram.set_cf_domain invalid");
    wait_for(
        Duration::from_secs(3),
        "telegram.set_cf_domain error",
        || {
            with_model(&model, |m| {
                !m.telegram_smart.cf_pending && m.telegram_smart.cf_error.is_some()
            })
        },
    );
    with_model(&model, |m| {
        assert!(m
            .telegram_smart
            .cf_error
            .as_deref()
            .unwrap()
            .contains("Домен"));
        let status = m.telegram_smart.status.as_ref().unwrap();
        assert_eq!(status.cf_user_domain.as_deref(), Some("example.com"));
    });

    // Сброс домена: params не содержат domain, статус без домена.
    client
        .send(IpcCommand::TelegramSetCfDomain { domain: None })
        .expect("telegram.set_cf_domain reset");
    wait_for(
        Duration::from_secs(3),
        "telegram.set_cf_domain reset",
        || {
            with_model(&model, |m| {
                !m.telegram_smart.cf_pending
                    && m.telegram_smart.status.as_ref().is_some_and(|status| {
                        !status.cf_domain_enabled && status.cf_user_domain.is_none()
                    })
            })
        },
    );
    let reset_request = find_last_request(&state, methods::TELEGRAM_SET_CF_DOMAIN);
    assert_eq!(reset_request.params, serde_json::json!({}));
    with_model(&model, |m| {
        assert!(m.telegram_smart.cf_error.is_none());
        assert!(m
            .toasts
            .iter()
            .any(|toast| toast.text.contains("сброшен на домен по умолчанию")));
    });

    // diagnose из Центра диагностики (сервис).
    *state.diagnose_verdict.lock().unwrap() = BlockerClass::SniReset;
    client
        .send(IpcCommand::DiagnosticsDiagnose {
            service: Some("youtube".to_owned()),
            url: None,
        })
        .expect("diagnose service");
    wait_for(Duration::from_secs(3), "diagnose service", || {
        with_model(&model, |m| {
            !m.diagnostics.running
                && m.diagnostics.report.is_some()
                && m.diagnostics.error.is_none()
        })
    });
    let diagnose = find_last_request(&state, methods::DIAGNOSE);
    assert_eq!(diagnose.params, serde_json::json!({"service": "youtube"}));
    with_model(&model, |m| {
        let report = m.diagnostics.report.as_ref().unwrap();
        assert_eq!(report.target, "service:youtube");
        assert_eq!(report.verdict, BlockerClass::SniReset);
        assert_eq!(
            m.diagnostics.last_request,
            Some(perehod_ui::model::DiagnoseRequest::Service(
                "youtube".to_owned()
            ))
        );
    });

    // diagnose по URL.
    *state.diagnose_verdict.lock().unwrap() = BlockerClass::OkDirect;
    client
        .send(IpcCommand::DiagnosticsDiagnose {
            service: None,
            url: Some("https://example.com/".to_owned()),
        })
        .expect("diagnose url");
    wait_for(Duration::from_secs(3), "diagnose url", || {
        with_model(&model, |m| {
            !m.diagnostics.running
                && m.diagnostics
                    .report
                    .as_ref()
                    .is_some_and(|report| report.target == "https://example.com/")
        })
    });
    let diagnose = find_last_request(&state, methods::DIAGNOSE);
    assert_eq!(
        diagnose.params,
        serde_json::json!({"url": "https://example.com/"})
    );

    drop(client);
    drop(server);
}
