//! Общие модели данных, IPC-сообщения, константы и коды ошибок Perehod.
//!
//! Крейт чистый: без WinAPI, сети и I/O. Содержит:
//! - константы версий/лимитов и пути по умолчанию ([`paths`]);
//! - модели `ServiceDef` ([`service`]), `StrategyProfile` ([`profile`]), проб ([`probe`]);
//! - `config.json`/`state.json` и runtime-состояния ([`state`]);
//! - модели подписки INCY и `ProxyServer` ([`subscription`]);
//! - модели Telegram-моста ([`telegram`]);
//! - манифест движков и раскладку установки ([`engine`]);
//! - IPC-конверт, методы и события ([`ipc`]);
//! - сценарии-пресеты и их применение к конфигурации ([`scenario`]);
//! - модели метрик и замеров M6.1 ([`metrics`]) и оптимизатора ([`optimize`]);
//! - цели/контракт пинг-набора M6.1 ([`ping`]) и сетевых зондов PMTU/
//!   трассировки/Wi‑Fi ([`netprobe`]);
//! - эндпоинты скорости и контракт бэкенда ([`speed`]) и DoH-провайдеры/
//!   контракт системного резолвера ([`dns`]);
//! - типизированные ошибки ([`error`]) и редакцию секретов ([`redact`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod app_filter;
pub mod diagnose;
pub mod dns;
pub mod engine;
pub mod error;
pub mod fragment;
pub mod incidents;
pub mod ipc;
pub mod ipv6;
pub mod metrics;
pub mod netprobe;
pub mod network_profile;
pub mod optimize;
pub mod passport;
pub mod paths;
pub mod ping;
pub mod probe;
pub mod profile;
pub mod recipe;
pub mod redact;
pub mod scenario;
pub mod service;
pub mod speed;
pub mod state;
pub mod subscription;
pub mod telegram;

pub use app_filter::{
    is_valid_preset_id, normalize_app_processes, seed_app_presets, validate_app_filter_config,
    validate_process_name, AppFilterConfig, AppFilterMode, AppFilterPresetView, AppFilterSetParams,
    AppFilterSetResult, AppFilterStatusResult, AppPreset, AppPresetsManifest,
    APP_FILTER_MAX_PROCESSES, APP_PRESETS_FILE_NAME, APP_PRESETS_SCHEMA_VERSION,
    SEED_APP_PRESETS_JSON,
};
pub use diagnose::{
    format_rfc3339_utc, BlockerClass, DiagnosisReport, DiagnosisStep, Evidence, InterfaceKind,
    NetInterface, RouteSnapshot, StepStatus, SuggestedAction, SystemNetworkInfo,
};
pub use dns::{
    load_dns_providers, seed_dns_providers, DnsProvider, DnsProviderKind, DnsProvidersError,
    DnsProvidersFile, DnsQueryType, PoisonCheckResult, SystemResolver, DNS_PROVIDERS_FILE_NAME,
    DNS_PROVIDERS_SCHEMA_VERSION, DNS_SHIELD_DEFAULT_PORT, DNS_SHIELD_DEFAULT_UPSTREAMS,
    MAX_BOOTSTRAP_IPS, MAX_DNS_HOST_CHARS, MAX_DNS_PROVIDERS, MAX_DNS_PROVIDER_ID_CHARS,
    MAX_TEST_DOMAINS,
};
pub use engine::{ArchiveKind, EngineEntry, EngineManifest, InstallLayout, Winws2Override};
pub use error::{
    InstallError, IpcValidationError, SecretHexError, ServiceValidationError, SubscriptionError,
    TelegramError,
};
pub use fragment::{
    FragmentDef, FragmentPriority, FRAGMENT_SCHEMA_VERSION, MAX_FRAGMENTS,
    MAX_FRAGMENT_DESCRIPTION_CHARS, MAX_FRAGMENT_FILTERS, MAX_FRAGMENT_PROVENANCE_CHARS,
    MAX_FRAGMENT_TAGS, MAX_FRAGMENT_TAG_CHARS, MAX_FRAGMENT_TITLE_CHARS,
};
pub use incidents::{
    IncidentAction, IncidentDraft, IncidentNetwork, IncidentOutcome, IncidentProbe, IncidentRecord,
    IncidentSummaryView,
};
pub use ipc::{
    validate_envelope, ClientKind, CustomSiteAddParams, CustomSiteExportResult,
    CustomSiteImportParams, CustomSiteImportResult, CustomSiteImportSkip, CustomSiteKind,
    CustomSiteParams, CustomSitePreset, CustomSitePresetsResult, CustomSiteResult,
    CustomSiteSetEnabledParams, CustomSiteUpdateParams, CustomSiteView, CustomSitesListResult,
    CustomSitesParams, DiagnoseParams, DiagnoseResult, DiagnosticsResult, DnsBenchmarkParams,
    DnsBenchmarkResult, DnsDisableParams, DnsEnableParams, DnsFlushParams, DnsFlushResult,
    DnsPoisonCheckParams, DnsPoisonCheckResult, DnsShieldState, DnsStateEvent, DnsStatusResult,
    DnsStatusView, EmptyParams, EngineProcessStatus, EngineStatus, Envelope, EnvelopeKind,
    ErrorBody, ErrorCode, ExportReportResult, FragmentView, GetDiagnosticsParams, GetStateDnsGuard,
    GetStateOptimization, GetStateParams, GetStateResult, HelloParams, HelloResult,
    Ipv6SetPolicyParams, Ipv6StateEvent, Ipv6StatusView, LogEvent, LogLevel, MetricsCompareParams,
    MetricsCompareResult, MetricsErrorEvent, MetricsGetStateParams, MetricsGetStateResult,
    MetricsHistoryParams, MetricsHistoryResult, MetricsJobState, MetricsJobView,
    MetricsProgressEvent, MetricsResultEvent, MetricsRunParams, MetricsRunResult, MetricsSuite,
    MobileExportParams, MobileExportResult, NetworkProfilesParams, NetworkProfilesResult,
    NetworkRenameProfileParams, NetworkRenameProfileResult, OkResult, OptimizeApplyParams,
    OptimizeApplyResult, OptimizePlanParams, OptimizePlanResult, OptimizeRecordParams,
    OptimizeRecordResult, OptimizeStateEvent, OptimizeStatusParams, OptimizeStatusResult,
    PassportErrorEvent, PassportExportParams, PassportExportResult, PassportGetParams,
    PassportGetResult, PassportInvalidateParams, PassportInvalidateResult, PassportJobState,
    PassportJobView, PassportProgressEvent, PassportResultEvent, PassportScanParams,
    PassportScanResult, PauseParams, PickCancelParams, PickCancelResult, PickProgress,
    PickProgressState, PickStrategyParams, PickStrategyResult, ProbeRecord, ProbeResultEvent,
    ProbeServiceParams, ProbeServiceResult, ProxyImportSubscriptionParams,
    ProxyRefreshSubscriptionParams, ProxyRemoveSubscriptionParams, ProxySubscriptionResult,
    ResponseError, ResponseOk, ServiceStateView, ServiceStatusEvent, SetModeParams,
    SetQuicPolicyParams, SetQuicPolicyResult, SetServiceParams, SetServiceResult, StateEvent,
    StateResult, StopDaemonParams, StrategyCompositionView, StrategyFragmentsParams,
    StrategyFragmentsResult, StrategyPreviewParams, StrategyPreviewResult, StrategyRecomposeParams,
    StrategyRecomposeResult, SubscribeParams, SubscribeTopic, SubscriptionStatusView,
    TelegramClientStats, TelegramConnectParams, TelegramDisconnectParams, TelegramGetLinkParams,
    TelegramGetLinkResult, TelegramHealthCheckParams, TelegramSetCfDomainParams,
    TelegramSmartStatusParams, TelegramSmartStatusResult, TelegramStateResult,
    TelegramStatusParams, TelegramStatusView, ToastEvent, ToastLevel, UpdatesApplyParams,
    UpdatesCheckParams, UpdatesCheckResult, MAX_METRICS_TARGETS,
};
pub use ipv6::{
    effective_ipv6_mode, effective_prefer_ipv4_domains, ipv6_status_hint, ipv6_target_domains,
    validate_ipv6_policy_domains, Ipv6EffectiveMode, Ipv6Mode, Ipv6PolicyConfig,
    IPV6_DNS_SHIELD_HINT, MAX_IPV6_POLICY_DOMAINS,
};
pub use metrics::{
    BackupKind, BufferbloatGrade, CompareDelta, CompareResult, CompareVerdict, DnsBenchEntry,
    DnsResolverKind, MeasurementKind, MeasurementRunSummary, MeasurementSnapshot, MtuResult,
    PingRtt, PingSeries, QualityComponents, QualityScore, RouteResult,
    RouteSnapshot as MetricsRouteSnapshot, SpeedResult, TraceHop, DEFAULT_HISTORY_LIMIT,
    MAX_BASELINE_SNAPSHOT_BYTES, MAX_DNS_ENTRIES, MAX_HISTORY_LIMIT, MAX_LATEST_SNAPSHOT_BYTES,
    MAX_MTU_TARGETS, MAX_NOTES, MAX_NOTE_CHARS, MAX_PING_SERIES, MAX_RUN_SUMMARY_BYTES,
    MAX_TEXT_CHARS, MAX_TRACE_HOPS, METRICS_SCHEMA_VERSION, PING_BUCKET_COUNT,
    PING_BUCKET_UPPER_MS,
};
pub use netprobe::{
    wifi_band_channel_from_khz, wifi_link_speed_mbps, PmtuBackend, TracerouteBackend, WifiInfo,
    IPV4_PMTU_OVERHEAD, MAX_PMTU_BYTES, MIN_PMTU_BYTES,
};
pub use network_profile::{
    default_profile_label, iface_luid_hash, ipv4_subnet, ipv6_global_present, ipv6_working_status,
    is_ipv6_global, NetworkCapabilities, NetworkHistory, NetworkKind, NetworkObservation,
    NetworkProfile, MAX_PROFILE_LABEL_CHARS, NETWORK_PROFILES_SCHEMA_VERSION,
};
pub use optimize::{
    EffectVerdict, OptimizeAction, OptimizeOutcome, OptimizeProposal, OptimizeProposalKind,
    OptimizeRecord, OptimizeState, RiskLevel,
};
pub use passport::{
    blocker_note_ru, passport_export_filename, render_passport_txt, PassportCacheFile,
    PassportCustomTarget, PassportExportFormat, PassportHistoryEntry, PassportReport,
    PassportSummary, PassportTargetReport, PassportTargetSpec, PassportVerdict,
    MAX_PASSPORT_CACHE_BYTES, MAX_PASSPORT_HISTORY, MAX_PASSPORT_NAME_CHARS, MAX_PASSPORT_NOTES,
    MAX_PASSPORT_RECOMMENDATIONS, MAX_PASSPORT_REPORT_BYTES, MAX_PASSPORT_TARGETS,
    MAX_PASSPORT_TARGET_CHARS, MAX_PASSPORT_TEXT_CHARS, PASSPORT_SCHEMA_VERSION,
    PASSPORT_UNKNOWN_NETWORK_ID,
};
pub use paths::{
    DaemonPaths, ARGV_MAX_LEN, CONFIG_VERSION, DEFAULT_TELEGRAM_HOST, DEFAULT_TELEGRAM_PORT,
    ENVELOPE_VERSION, INCIDENTS_DIR_NAME, IPC_MAX_MESSAGE_BYTES, IPC_PROTOCOL_VERSION,
    LOG_MAX_FILES, LOG_MAX_FILE_BYTES, METRICS_BASELINES_DIR_NAME, METRICS_DIR_NAME,
    METRICS_LATEST_FILE, METRICS_RUNS_FILE, NETWORK_PROFILES_FILE_NAME, OPTIMIZATION_DIR_NAME,
    OPTIMIZATION_HISTORY_FILE, OPTIMIZATION_PENDING_FILE, PASSPORT_DIR_NAME, PIPE_NAME,
    PROFILE_MAX_FILTERS, SCHEMA_VERSION, STATE_VERSION, SUBSCRIPTION_MAX_BYTES,
    SUBSCRIPTION_MAX_SERVERS,
};
pub use ping::{
    load_latency_targets, parse_custom_target, seed_latency_targets, validate_target,
    LatencyTargetError, LatencyTargetsFile, PingBackend, PingCategory, PingMethod, PingOptions,
    PingSample, PingTarget, DEFAULT_PING_INTERVAL_MS, DEFAULT_PING_SAMPLES,
    DEFAULT_PING_TIMEOUT_MS, DEFAULT_TCP_PORT, GATEWAY_HOST, LATENCY_TARGETS_FILE_NAME,
    LATENCY_TARGETS_SCHEMA_VERSION, MAX_CUSTOM_LATENCY_TARGETS, MAX_LATENCY_TARGETS,
    MAX_PING_SAMPLES, QUICK_PING_BUDGET_MS, QUICK_PING_SAMPLES,
};
pub use probe::{HttpTimings, ProbeClass, ProbeKind, ProbeResult};
pub use profile::{
    default_schema_version, AppFilter, CaptureSpec, DesyncStep, FilterL7, FilterSpec, OptsMap,
    PayloadType, PortSpec, Protocol, StrategyProfile,
};
pub use recipe::{
    default_recipe_schema_version, is_valid_recipe_id, FragmentRef, FragmentRefOverrides,
    StrategyRecipe, MAX_COMPOSE_FRAGMENTS, MAX_RECIPE_ID_CHARS, MAX_RECIPE_REFS,
    MAX_RECIPE_SERVICES, RECIPE_SCHEMA_VERSION,
};
pub use redact::{mask_crypt1, mask_link, mask_url, redact_text, SecretString, MASK};
pub use scenario::{
    apply_scenario_to_config, build_scenario_preview, default_scenario_id,
    effective_service_config, scenario_changes_effective_config, scenario_services_differ,
    seed_scenarios, AppFilterChange, ModeChange, QuicPolicyChange, ScenarioAppFilter,
    ScenarioApplyResult, ScenarioChange, ScenarioDef, ScenarioIdParams, ScenarioPreview,
    ScenarioPreviewResult, ScenarioValidationError, ScenarioView, ScenariosListResult,
    ScenariosManifest, DEFAULT_SCENARIO_ID, DIRECT_SCENARIO_ID, SCENARIOS_FILE_NAME,
    SCENARIOS_SCHEMA_VERSION, SCENARIO_PRESERVED_NOTE, SEED_SCENARIOS_JSON,
};
pub use service::{
    is_valid_service_id, seed_services, validate_services, ProbeDef, ProbeFamily, ServiceDef,
    ServicePolicy, ServicePrefer, ServicesManifest,
};
pub use speed::{
    load_speedtest_endpoints, seed_speedtest_endpoints, DownloadOutcome, LoadOutcome,
    SpeedEndpoint, SpeedEndpointError, SpeedEndpointKind, SpeedtestBackend, SpeedtestEndpointsFile,
    UploadOutcome, DEFAULT_IDLE_SAMPLES, DEFAULT_LATENCY_INTERVAL_MS, DEFAULT_MAX_LATENCY_SAMPLES,
    DEFAULT_SPEED_DOWN_BYTES, DEFAULT_SPEED_TIMEOUT_MS, DEFAULT_SPEED_UP_BYTES,
    MAX_SPEEDTEST_ENDPOINTS, SPEEDTEST_ENDPOINTS_FILE_NAME, SPEEDTEST_ENDPOINTS_SCHEMA_VERSION,
};
pub use state::{
    Config, CoreState, DevConfig, DnsGuardConfig, HealthSummary, Mode, NetworkState, QuicPolicy,
    ServiceConfig, ServiceHistory, ServiceRoute, ServiceRuntime, StandbyInfo, StandbyKind, State,
    SubscriptionMeta, SubscriptionStateMeta, TelegramPrefs, TelegramStateMeta, HISTORY_VERSION,
};
pub use subscription::{
    HttpProxyServer, Hysteria2Obfs, Hysteria2Options, Hysteria2Server, ProxyProtocol, ProxyServer,
    Reality, ServerView, ShadowsocksPlugin, ShadowsocksServer, SkippedReason, SkippedServer,
    SocksServer, SourceKind, SubscriptionInput, SubscriptionUserInfo, SubscriptionView, TlsConfig,
    Transport, TrojanServer, Utls, VlessServer, VmessServer, WireGuardEndpoint, WireGuardPeer,
};
pub use telegram::{
    build_telegram_smart_status, tg_proxy_link, tg_proxy_link_from_hex, validate_cf_domain,
    validate_cf_domains, SecretHex32, TelegramBridgeState, TelegramCfHealth, TelegramCfHostCheck,
    TelegramCfVerdict, TelegramClientState, TelegramConfig, TelegramOptions, TelegramSmartStatus,
    TgWsProxyConfig, MAX_CF_USER_DOMAINS, TELEGRAM_CF_DEFAULT_DOMAINS,
    TELEGRAM_CF_DOMAIN_MAX_CHARS, TELEGRAM_HEALTH_MAX_HOSTS,
};
