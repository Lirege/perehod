//! Чистая логика Perehod без WinAPI: policy, state machine, scoring, классификатор,
//! компилятор аргументов winws2, конфиг sing-box и пробы.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod diagnose;
pub mod dpi;
pub mod orchestrator;
pub mod policy;
pub mod probes;
pub mod scoring;
pub mod subscription;

pub use diagnose::{
    classify_steps, resolve_reference_doh, run_diagnosis, DiagnoseError, DiagnoseLimits,
    DiagnoseTarget, DiagnoseTransport, HttpProbeOutcome, NetDiagProvider, SystemDiagnoseTransport,
    UdpProbeOutcome, CONTROL_URL, DIAG_HTTP_MAX_BYTES, DOH_JSON_ENDPOINTS,
};
pub use orchestrator::{
    CoreEvent, DpiEngine, EngineError, HealthTickResult, NetGuardAction, Orchestrator,
    OrchestratorError, PickOutcome, ProbeExecutor, ProxyStub, HEALTH_INTERVAL_SECS,
    HEALTH_VIDEO_EVERY, LOG_TARGET,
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
