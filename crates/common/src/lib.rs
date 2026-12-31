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
//! - типизированные ошибки ([`error`]) и редакцию секретов ([`redact`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod diagnose;
pub mod engine;
pub mod error;
pub mod incidents;
pub mod ipc;
pub mod network_profile;
pub mod paths;
pub mod probe;
pub mod profile;
pub mod redact;
pub mod service;
pub mod state;
pub mod subscription;
pub mod telegram;

pub use diagnose::{
    format_rfc3339_utc, BlockerClass, DiagnosisReport, DiagnosisStep, Evidence, InterfaceKind,
    NetInterface, RouteSnapshot, StepStatus, SuggestedAction, SystemNetworkInfo,
};
pub use engine::{ArchiveKind, EngineEntry, EngineManifest, InstallLayout};
pub use error::{
    InstallError, IpcValidationError, SecretHexError, ServiceValidationError, SubscriptionError,
    TelegramError,
};
pub use incidents::{
    IncidentAction, IncidentDraft, IncidentNetwork, IncidentOutcome, IncidentProbe, IncidentRecord,
};
pub use ipc::{
    validate_envelope, ClientKind, CustomSiteAddParams, CustomSiteExportResult,
    CustomSiteImportParams, CustomSiteImportResult, CustomSiteImportSkip, CustomSiteKind,
    CustomSiteParams, CustomSitePreset, CustomSitePresetsResult, CustomSiteResult,
    CustomSiteSetEnabledParams, CustomSiteUpdateParams, CustomSiteView, CustomSitesListResult,
    CustomSitesParams, DiagnoseParams, DiagnoseResult, DiagnosticsResult, EmptyParams,
    EngineProcessStatus, EngineStatus, Envelope, EnvelopeKind, ErrorBody, ErrorCode,
    ExportReportResult, GetDiagnosticsParams, GetStateParams, GetStateResult, HelloParams,
    HelloResult, LogEvent, LogLevel, NetworkProfilesParams, NetworkProfilesResult,
    NetworkRenameProfileParams, NetworkRenameProfileResult, OkResult, PauseParams,
    PickCancelParams, PickCancelResult, PickProgress, PickProgressState, PickStrategyParams,
    PickStrategyResult, ProbeRecord, ProbeResultEvent, ProbeServiceParams, ProbeServiceResult,
    ProxyImportSubscriptionParams, ProxyRefreshSubscriptionParams, ProxyRemoveSubscriptionParams,
    ProxySubscriptionResult, ResponseError, ResponseOk, ServiceStateView, ServiceStatusEvent,
    SetModeParams, SetQuicPolicyParams, SetQuicPolicyResult, SetServiceParams, SetServiceResult,
    StateEvent, StateResult, StopDaemonParams, SubscribeParams, SubscribeTopic,
    SubscriptionStatusView, TelegramClientStats, TelegramConnectParams, TelegramDisconnectParams,
    TelegramGetLinkParams, TelegramGetLinkResult, TelegramStateResult, TelegramStatusParams,
    TelegramStatusView, ToastEvent, ToastLevel, UpdatesApplyParams, UpdatesCheckParams,
    UpdatesCheckResult,
};
pub use network_profile::{
    default_profile_label, iface_luid_hash, ipv4_subnet, is_ipv6_global, NetworkCapabilities,
    NetworkHistory, NetworkKind, NetworkObservation, NetworkProfile, MAX_PROFILE_LABEL_CHARS,
    NETWORK_PROFILES_SCHEMA_VERSION,
};
pub use paths::{
    DaemonPaths, ARGV_MAX_LEN, CONFIG_VERSION, DEFAULT_TELEGRAM_HOST, DEFAULT_TELEGRAM_PORT,
    ENVELOPE_VERSION, INCIDENTS_DIR_NAME, IPC_MAX_MESSAGE_BYTES, IPC_PROTOCOL_VERSION,
    LOG_MAX_FILES, LOG_MAX_FILE_BYTES, NETWORK_PROFILES_FILE_NAME, PIPE_NAME, PROFILE_MAX_FILTERS,
    SCHEMA_VERSION, STATE_VERSION, SUBSCRIPTION_MAX_BYTES, SUBSCRIPTION_MAX_SERVERS,
};
pub use probe::{HttpTimings, ProbeClass, ProbeKind, ProbeResult};
pub use profile::{
    CaptureSpec, DesyncStep, FilterL7, FilterSpec, OptsMap, PayloadType, PortSpec, Protocol,
    StrategyProfile,
};
pub use redact::{mask_crypt1, mask_link, mask_url, redact_text, SecretString, MASK};
pub use service::{
    is_valid_service_id, seed_services, validate_services, ProbeDef, ProbeFamily, ServiceDef,
    ServicePolicy, ServicePrefer, ServicesManifest,
};
pub use state::{
    Config, CoreState, DevConfig, HealthSummary, Mode, NetworkState, QuicPolicy, ServiceConfig,
    ServiceHistory, ServiceRoute, ServiceRuntime, StandbyInfo, StandbyKind, State,
    SubscriptionMeta, SubscriptionStateMeta, TelegramPrefs, TelegramStateMeta, HISTORY_VERSION,
};
pub use subscription::{
    HttpProxyServer, Hysteria2Obfs, Hysteria2Options, Hysteria2Server, ProxyProtocol, ProxyServer,
    Reality, ServerView, ShadowsocksPlugin, ShadowsocksServer, SkippedReason, SkippedServer,
    SocksServer, SourceKind, SubscriptionInput, SubscriptionUserInfo, SubscriptionView, TlsConfig,
    Transport, TrojanServer, Utls, VlessServer, VmessServer, WireGuardEndpoint, WireGuardPeer,
};
pub use telegram::{
    tg_proxy_link, tg_proxy_link_from_hex, SecretHex32, TelegramBridgeState, TelegramConfig,
    TelegramOptions, TgWsProxyConfig,
};
