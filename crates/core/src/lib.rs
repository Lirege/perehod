//! Чистая логика Perehod без WinAPI: policy, state machine, scoring, классификатор,
//! компилятор аргументов winws2, конфиг sing-box и пробы.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod diagnose;
pub mod dpi;
pub mod metrics;
pub mod netprobe;
pub mod orchestrator;
pub mod ping;
pub mod policy;
pub mod probes;
pub mod scoring;
pub mod subscription;

pub use diagnose::{
    classify_steps, resolve_reference_doh, run_diagnosis, DiagnoseError, DiagnoseLimits,
    DiagnoseTarget, DiagnoseTransport, HttpProbeOutcome, NetDiagProvider, SystemDiagnoseTransport,
    UdpProbeOutcome, CONTROL_URL, DIAG_HTTP_MAX_BYTES, DOH_JSON_ENDPOINTS,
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
pub use orchestrator::{
    CoreEvent, DpiEngine, EngineError, HealthTickResult, NetGuardAction, Orchestrator,
    OrchestratorError, PickOutcome, ProbeExecutor, ProxyStub, HEALTH_INTERVAL_SECS,
    HEALTH_VIDEO_EVERY, LOG_TARGET,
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
    evaluate_candidate, is_bad_for_network, probe_pass, rank_candidates, ranked_candidates, score,
    CandidateFailure, CandidateRun, CandidateVerdict, RunProbe, BAD_AFTER_FAILURES, SCORING_RUNS,
};
