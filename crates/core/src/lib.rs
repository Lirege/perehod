//! Чистая логика Perehod без WinAPI: policy, state machine, scoring, классификатор,
//! компилятор аргументов winws2, конфиг sing-box и пробы.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod diagnose;
pub mod dns_bench;
pub mod dns_shield;
pub mod dns_wire;
pub mod doh;
pub mod dpi;
pub mod fragments;
pub mod metrics;
pub mod netprobe;
pub mod optimize;
pub mod orchestrator;
pub mod passport;
pub mod ping;
pub mod policy;
pub mod probes;
pub mod scoring;
pub mod speed;
pub mod strategy;
pub mod subscription;

pub use diagnose::{
    classify_steps, resolve_reference_doh, run_diagnosis, DiagnoseError, DiagnoseLimits,
    DiagnoseTarget, DiagnoseTransport, HttpProbeOutcome, NetDiagProvider, SystemDiagnoseTransport,
    UdpProbeOutcome, CONTROL_URL, DIAG_HTTP_MAX_BYTES, DOH_JSON_ENDPOINTS,
};
pub use dns_bench::{
    is_bogus_ipv4, run_dns_benchmark, DnsBenchBackend, DnsBenchOptions, LiveDnsBenchBackend,
    DEFAULT_DNS_BENCH_BUDGET_MS, DEFAULT_DNS_BENCH_TIMEOUT_MS, DEFAULT_DNS_MIN_SUCCESS_RATIO,
    MAX_DNS_BENCH_BUDGET_MS, MAX_DNS_BENCH_TIMEOUT_MS, MAX_DNS_ERROR_CHARS,
    MIN_DNS_BENCH_BUDGET_MS, MIN_DNS_BENCH_TIMEOUT_MS,
};
pub use dns_shield::{
    normalize_domains, normalize_upstreams, DnsShield, DnsShieldError, DohTransport,
    LiveDohTransport, ShieldConfig, ShieldListenInfo, ShieldStats, ShieldSystemResolver,
    UdpSystemResolver, DNS_SHIELD_CACHE_MAX_ENTRIES, DNS_SHIELD_CACHE_TTL_MAX_SECS,
    DNS_SHIELD_CACHE_TTL_MIN_SECS, DNS_SHIELD_DEFAULT_TIMEOUT_MS,
    DNS_SHIELD_ENABLE_POISON_BUDGET_MS, DNS_SHIELD_MAX_CONCURRENT, DNS_SHIELD_MAX_TIMEOUT_MS,
    DNS_SHIELD_MAX_UDP_BYTES, DNS_SHIELD_MIN_TIMEOUT_MS, DNS_SHIELD_NEGATIVE_TTL_SECS,
    DNS_SHIELD_POISON_BUDGET_MS, DNS_SHIELD_POISON_DOMAINS,
};
pub use dns_wire::{
    encode_query, encode_query_with_id, encode_response, parse_query, parse_response, rcode_name,
    DnsAnswer, DnsQuestion, DnsRdata, DnsResponse, DnsWireError, DNS_CLASS_IN, DNS_FLAG_AA,
    DNS_FLAG_QR, DNS_FLAG_RA, DNS_FLAG_RD, DNS_FLAG_TC, DNS_HEADER_LEN, DNS_RCODE_FORMERR,
    DNS_RCODE_NOERROR, DNS_RCODE_NOTIMP, DNS_RCODE_NXDOMAIN, DNS_RCODE_REFUSED, DNS_RCODE_SERVFAIL,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_OPT, MAX_DNS_NAME_LEN,
    MAX_DNS_POINTER_JUMPS, MAX_DNS_RECORDS, MAX_EDNS_UDP_SIZE,
};
pub use doh::{
    DohClient, DOH_DEFAULT_TIMEOUT_MS, DOH_MAX_HEADER_BYTES, DOH_MAX_RESPONSE_BYTES,
    DOH_MAX_TIMEOUT_MS, DOH_MIN_TIMEOUT_MS,
};
pub use fragments::{
    fragment_to_profile, load_fragments_dir, seed_fragments, validate_fragment, FragmentError,
};
pub use metrics::{
    bufferbloat_delta_ms, bufferbloat_grade, build_ping_series, clamp01, compare_runs,
    connection_quality, fit_run_summary, fit_run_summary_to, loss_pct, parse_rfc3339_utc_seconds,
    ping_bucket_index, ping_stats, quality_score_v2, run_ping_aggregate, run_quality_score,
    score_v2, speed_grade, FitOutcome, PingAggregate, PingStats, ScoreV2, ScoreV2Input,
    BUFFERBLOAT_THRESHOLDS_MS, COMPARE_QUALITY_FLOOR, QUALITY_WEIGHT_JITTER, QUALITY_WEIGHT_PING,
    QUALITY_WEIGHT_SPEED, QUALITY_WEIGHT_STABILITY, SCORE_V2_WEIGHT_JITTER,
    SCORE_V2_WEIGHT_LATENCY, SCORE_V2_WEIGHT_STABILITY, SCORE_V2_WEIGHT_THROUGHPUT,
};
pub use netprobe::{
    parse_tracert_output, probe_pmtu, run_mtu_probe, run_traceroute, DEFAULT_PMTU_TIMEOUT_MS,
    DEFAULT_TRACERT_HOP_TIMEOUT_MS, DEFAULT_TRACERT_MAX_HOPS, MAX_PROBE_TIMEOUT_MS,
    MAX_TRACERT_HOPS, MIN_PROBE_TIMEOUT_MS,
};
pub use optimize::{
    evaluate_effect, plan_proposals, rollback_delay_secs, OptimizeActionBackend, OptimizeEngine,
    OptimizeError, PlanContext, StrategyAlternative, CONTROL_DEGRADATION_PCT, CONTROL_TARGETS,
    MIN_OPTIMIZE_MTU, MTU_LOSS_REDUCTION, MTU_TARGETS, OPTIMIZE_ROLLBACK_LOW_RISK_SECS,
    OPTIMIZE_ROLLBACK_SECS, PING_IMPROVE_FLOOR_MS, PING_IMPROVE_REL, QUALITY_IMPROVE_FLOOR,
    QUALITY_IMPROVE_REL, QUIC_SLOW_P50_MS, SPEED_IMPROVE_FLOOR_MBPS, SPEED_IMPROVE_REL,
    STRATEGY_SCORE_IMPROVE_REL, YOUTUBE_TARGET,
};
pub use orchestrator::{
    CoreEvent, DpiEngine, EngineError, HealthTickResult, NetGuardAction, Orchestrator,
    OrchestratorError, PickOutcome, ProbeExecutor, ProxyStub, HEALTH_INTERVAL_SECS,
    HEALTH_VIDEO_EVERY, LOG_TARGET, PICK_BUDGET_MS, PICK_BUDGET_SECS, PICK_COMMIT_RESERVE_MS,
    PICK_DEFAULT_PROBE_TIMEOUT_MS, PICK_MAX_PASSED_CANDIDATES, PICK_PROBE_MIN_REMAINING_MS,
    PICK_SECOND_CANDIDATE_MIN_REMAINING_MS,
};
pub use passport::{
    build_catalog, build_recommendations, diagnose_limits, fit_report_to_limit, normalize_domain,
    normalize_network_id, passport_budget, run_passport, target_report_from_diagnosis,
    PassportScanContext, FAST_BUDGET_MS, FAST_KEY_TARGET_IDS, FAST_TARGET_LIMIT, FULL_BUDGET_MS,
    MAX_EVIDENCE_CHARS,
};
pub use ping::{
    run_ping_targets, run_ping_targets_detailed, PingTargetOutcome, ICMP_FALLBACK_PROBES,
    MAX_SAMPLE_ERROR_CHARS,
};
pub use policy::{
    decide_route, should_mark_bad, should_trip_control_failure, strategy_covers_all,
    strategy_covers_service, strategy_is_bad, RouteDecision, BAD_STRATEGY_THRESHOLD,
    CONTROL_FAILURE_THRESHOLD,
};
pub use probes::{
    classify_transport_error, extract_videoplayback_url, HttpRequest, HttpResponse, ProbeEngine,
    ProbeTransport, SystemTransport, TransportError,
};
pub use scoring::{
    candidate_quality_input, candidate_score_v2, evaluate_candidate, is_bad_for_network,
    probe_pass, rank_candidates, ranked_candidates, score, CandidateFailure, CandidateRun,
    CandidateVerdict, RunProbe, BAD_AFTER_FAILURES, SCORING_RUNS,
};
pub use speed::{
    apply_down_bytes, median_ms, run_speedtest, run_speedtest_at, speed_mbps, SpeedOptions,
    SpeedtestOutcome, SpeedtestState, ALLOWED_CLOUDFLARE_DOWN_BYTES, DEFAULT_429_COOLDOWN_SECS,
    MAX_IDLE_SAMPLES, MAX_LATENCY_INTERVAL_MS, MAX_LATENCY_SAMPLES, MAX_SPEED_OPTION_TIMEOUT_MS,
    MIN_IDLE_SAMPLES, MIN_LATENCY_INTERVAL_MS, MIN_LATENCY_SAMPLES, MIN_SPEED_OPTION_BYTES,
    MIN_SPEED_OPTION_TIMEOUT_MS, QUICK_IDLE_SAMPLES, QUICK_LATENCY_INTERVAL_MS,
    QUICK_MAX_LATENCY_SAMPLES, QUICK_SPEED_DOWN_BYTES, QUICK_SPEED_TIMEOUT_MS,
    QUICK_SPEED_UP_BYTES,
};
pub use strategy::{
    compose_candidates, compose_recipe, preview_argv, recipe_with_priority, ComposeContext,
    ComposeError, ComposedCandidate, ComposedStrategy, MissingServicePolicy, PREVIEW_ENGINE_ROOT,
};
