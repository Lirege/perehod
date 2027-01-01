//! Фоновый IPC-клиент UI к службе `perehod-daemon` через named pipe.
//!
//! Поток клиента подключается к каналу (с переподключением и backoff),
//! выполняет рукопожатие `hello` → `subscribe`, читает ответы и события,
//! обновляет общую [`UiModel`] и вызывает колбэк перерисовки egui.
//! UI-поток не блокируется: команды отправляются через канал
//! [`IpcCommandSender`], ответы обрабатываются в фоновом потоке.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::model::CustomSiteImportReport;
use perehod_common::ipc::{events, methods};
use perehod_common::{
    AppFilterMode, AppFilterSetParams, AppFilterSetResult, AppFilterStatusResult, ClientKind,
    CompareResult, CustomSiteAddParams, CustomSiteExportResult, CustomSiteImportParams,
    CustomSiteImportResult, CustomSiteKind, CustomSiteParams, CustomSitePresetsResult,
    CustomSiteResult, CustomSiteSetEnabledParams, CustomSiteUpdateParams, CustomSitesListResult,
    CustomSitesParams, DiagnoseParams, DiagnosisReport, DiagnosticsResult, DnsEnableParams,
    DnsFlushResult, DnsPoisonCheckResult, DnsStateEvent, DnsStatusResult, DnsStatusView,
    EmptyParams, Envelope, EnvelopeKind, ErrorBody, ErrorCode, ExportReportResult, GetStateResult,
    HelloParams, HelloResult, Ipv6Mode, Ipv6SetPolicyParams, Ipv6StateEvent, Ipv6StatusView,
    MeasurementKind, MetricsCompareParams, MetricsErrorEvent, MetricsGetStateResult,
    MetricsHistoryParams, MetricsHistoryResult, MetricsProgressEvent, MetricsResultEvent,
    MetricsRunParams, MetricsRunResult, MetricsSuite, MobileExportResult, Mode,
    NetworkProfilesResult, OkResult, OptimizeApplyParams, OptimizeApplyResult, OptimizePlanParams,
    OptimizePlanResult, OptimizeRecordParams, OptimizeRecordResult, OptimizeStateEvent,
    OptimizeStatusResult, PassportErrorEvent, PassportExportFormat, PassportExportParams,
    PassportExportResult, PassportGetResult, PassportInvalidateResult, PassportProgressEvent,
    PassportResultEvent, PassportScanParams, PassportScanResult, PauseParams, PickCancelParams,
    PickCancelResult, PickStrategyParams, PickStrategyResult, ProbeRecord, ProbeResult,
    ProbeResultEvent, ProbeServiceParams, ProbeServiceResult, QuicPolicy, ScenarioApplyResult,
    ScenarioIdParams, ScenarioPreviewResult, ScenariosListResult, ServiceRoute, ServiceStatusEvent,
    SetModeParams, SetQuicPolicyParams, SetQuicPolicyResult, SetServiceParams, SetServiceResult,
    StateEvent, StateResult, StrategyFragmentsResult, StrategyPreviewParams, StrategyPreviewResult,
    StrategyRecipe, StrategyRecomposeParams, StrategyRecomposeResult, SubscribeParams,
    SubscribeTopic, SubscriptionInput, TelegramGetLinkResult, TelegramSetCfDomainParams,
    TelegramSmartStatusResult, TelegramStateResult, ToastEvent, ToastLevel, PIPE_NAME,
};
use perehod_win::{PipeClient, PipeError};

use crate::model::{
    ConnectionState, DiagnoseRequest, MobileExportInfo, SiteCheckTarget, UiModel, MANUAL_PROBE_NAME,
};

/// Команда UI к службе (сериализуется в вызов IPC-метода).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCommand {
    /// `set_mode { mode }`.
    SetMode(Mode),
    /// `set_service { id, enabled?, route? }`.
    SetService {
        /// Идентификатор сервиса.
        id: String,
        /// Включить/выключить сервис.
        enabled: Option<bool>,
        /// Новый маршрут сервиса.
        route: Option<ServiceRoute>,
    },
    /// `pick_strategy { services? }`.
    PickStrategy {
        /// Подмножество сервисов (пусто — все активные).
        services: Option<Vec<String>>,
    },
    /// `cancel_pick {}` — отменить активный подбор, не меняя режим.
    CancelPick,
    /// `probe_service { id }`.
    ProbeService {
        /// Идентификатор сервиса.
        id: String,
    },
    /// `pause { minutes }` (`0` — снять паузу).
    Pause {
        /// Длительность паузы в минутах.
        minutes: u32,
    },
    /// `set_quic_policy { policy }`.
    SetQuicPolicy(QuicPolicy),
    /// `get_state {}`.
    GetState,
    /// `get_diagnostics {}`.
    GetDiagnostics,
    /// `export_report {}`.
    ExportReport,
    /// `stop_daemon { confirm: true }`.
    StopDaemon,
    /// `telegram.connect {}` (M2).
    TelegramConnect,
    /// `telegram.disconnect {}` (M2).
    TelegramDisconnect,
    /// `telegram.get_link {}` (M2; ссылка с секретом не сохраняется в модели).
    TelegramGetLink,
    /// `telegram.smart_status {}` — понятный статус Telegram Smart Mode (M6.2).
    TelegramSmartStatus,
    /// `telegram.health_check {}` — проверка доступности CF-фронтов (M6.2).
    TelegramHealthCheck,
    /// `telegram.set_cf_domain { domain? }` — смена своего CF-домена (M6.2).
    TelegramSetCfDomain {
        /// Новый домен (без схемы/пути); `None` — сброс на домен по умолчанию.
        domain: Option<String>,
    },
    /// `proxy.import_subscription { secret }` (M2; секрет передаётся только в службу).
    ProxyImport(SubscriptionInput),
    /// `proxy.refresh_subscription {}` (M2).
    ProxyRefreshSubscription,
    /// `proxy.remove_subscription {}` (M2).
    ProxyRemoveSubscription,
    /// `custom_sites.list {}` — список своих сайтов и приложений.
    CustomSitesList,
    /// `custom_sites.add { name, kind, domains, enabled? }`.
    CustomSiteAdd {
        /// Название записи.
        name: String,
        /// Тип записи (сайт/приложение).
        kind: CustomSiteKind,
        /// Домены или ссылки строкой (как ввёл пользователь).
        domains: String,
    },
    /// `custom_sites.remove { id }`.
    CustomSiteRemove {
        /// Идентификатор записи.
        id: String,
    },
    /// `custom_sites.set_enabled { id, enabled }`.
    CustomSiteSetEnabled {
        /// Идентификатор записи.
        id: String,
        /// Включить/выключить запись.
        enabled: bool,
    },
    /// `custom_sites.probe { id }`.
    CustomSiteProbe {
        /// Идентификатор записи.
        id: String,
    },
    /// `custom_sites.update { id, name?, kind?, domains?, enabled? }`.
    CustomSiteUpdate {
        /// Идентификатор записи.
        id: String,
        /// Новое название (если меняется).
        name: Option<String>,
        /// Новый вид записи (если меняется).
        kind: Option<CustomSiteKind>,
        /// Новые домены строкой (если меняются).
        domains: Option<String>,
        /// Новое состояние включённости (если меняется).
        enabled: Option<bool>,
    },
    /// `custom_sites.export {}` — экспорт записей (JSON и текст).
    CustomSitesExport,
    /// `custom_sites.import { data }` — импорт JSON/текста (опасный метод).
    CustomSiteImport {
        /// Данные импорта (JSON или текст).
        data: String,
    },
    /// `custom_sites.presets {}` — статические пресеты.
    CustomSitePresets,
    /// `diagnose { url }` — классификация проблемы своего сайта после провала пробы.
    DiagnoseSite {
        /// Идентификатор проверяемой записи.
        site_id: String,
        /// URL первого домена записи (`https://<домен>/`).
        url: String,
    },
    /// `diagnose { service? | url? }` — диагностика из Центра диагностики.
    DiagnosticsDiagnose {
        /// Идентификатор сервиса каталога (если цель — сервис).
        service: Option<String>,
        /// Произвольный URL (`http://`/`https://`).
        url: Option<String>,
    },
    /// `metrics.get_state {}` — последний замер и оценка качества.
    MetricsGetState,
    /// `metrics.history { kind?, limit? }` — история замеров.
    MetricsHistory {
        /// Фильтр по виду замера.
        kind: Option<MeasurementKind>,
        /// Сколько последних запусков вернуть.
        limit: Option<u32>,
    },
    /// `metrics.compare { a, b }` — сравнение двух замеров.
    MetricsCompare {
        /// Первый замер (id или `latest`).
        a: String,
        /// Второй замер (id или `latest`).
        b: String,
    },
    /// `metrics.run { suite, targets?, samples? }` — запуск замера в фоне.
    MetricsRun {
        /// Набор замера.
        suite: MetricsSuite,
        /// Пользовательские цели (только `ping`/`route`).
        targets: Option<Vec<String>>,
        /// Число замеров пинга (только `ping`).
        samples: Option<u32>,
    },
    /// `optimize.plan { run_id? }` — предложения оптимизации.
    OptimizePlan {
        /// Идентификатор замера (по умолчанию последний).
        run_id: Option<String>,
    },
    /// `optimize.apply { proposal_id, confirm: true }` — применить предложение.
    OptimizeApply {
        /// Идентификатор предложения из текущего плана.
        proposal_id: String,
        /// Явное подтверждение пользователя.
        confirm: bool,
    },
    /// `optimize.keep { record_id }` — оставить применённое изменение.
    OptimizeKeep {
        /// Идентификатор записи оптимизации.
        record_id: String,
    },
    /// `optimize.rollback { record_id }` — вернуть настройки как было.
    OptimizeRollback {
        /// Идентификатор записи оптимизации.
        record_id: String,
    },
    /// `optimize.status {}` — последняя/ожидающая запись оптимизации.
    OptimizeStatus,
    /// `scenarios.list {}` — список сценариев-пресетов, текущий и прошлый.
    ScenariosList,
    /// `scenarios.preview { id }` — предпросмотр изменений сценария.
    ScenariosPreview {
        /// Идентификатор сценария.
        id: String,
    },
    /// `scenarios.apply { id }` — применить сценарий.
    ScenariosApply {
        /// Идентификатор сценария.
        id: String,
    },
    /// `mobile.export_profile {}` — профиль для телефона (секреты не сохраняются в модели).
    MobileExportProfile,
    /// `network_profiles {}` — профили сетей (для Главной нужно название текущей).
    NetworkProfiles,
    /// `diagnose { service }` — диагностика встроенного сервиса (мастер/карточка чипа).
    DiagnoseService {
        /// Идентификатор сервиса.
        service: String,
        /// Запрос из мастера настройки (мягкие ошибки, без тоста).
        onboarding: bool,
    },
    /// `strategy.fragments {}` — библиотека фрагментов правил.
    StrategyFragments,
    /// `strategy.preview { recipe }` — предпросмотр композиции стратегии.
    StrategyPreview {
        /// Рецепт композиции.
        recipe: StrategyRecipe,
    },
    /// `strategy.recompose { targets? }` — пересборка стратегии в фоне.
    StrategyRecompose {
        /// Целевые сервисы (`None` — все активные не-protected).
        targets: Option<Vec<String>>,
    },
    /// `dns.status {}` — статус DNS-щита.
    DnsStatus,
    /// `dns.enable { upstreams?, prefer_ipv4_domains? }` — включить щит.
    DnsEnable {
        /// Апстримы DoH (id из seed; `None` — из конфига).
        upstreams: Option<Vec<String>>,
        /// Домены AAAA-политики (`None` — из конфига).
        prefer_ipv4_domains: Option<Vec<String>>,
    },
    /// `dns.disable {}` — выключить щит и вернуть прежние DNS.
    DnsDisable,
    /// `dns.flush {}` — очистить кэш DNS-щита.
    DnsFlush,
    /// `dns.poison_check {}` — проверить подмену DNS.
    DnsPoisonCheck,
    /// `ipv6.status {}` — статус IPv6 и политики AAAA.
    Ipv6Status,
    /// `ipv6.set_policy { mode, domains? }` — сменить IPv6-политику.
    Ipv6SetPolicy {
        /// Новый режим политики.
        mode: Ipv6Mode,
        /// Доп. домены (`None` — не менять).
        domains: Option<Vec<String>>,
    },
    /// `passport.get {}` — последний паспорт текущей сети и история.
    PassportGet,
    /// `passport.scan { fast, include_custom }` — запуск паспорта в фоне.
    PassportScan {
        /// Быстрый режим (ключевые цели, сокращённые таймауты).
        fast: bool,
        /// Включить цели из «Моих сайтов».
        include_custom: bool,
    },
    /// `passport.export { format }` — экспорт последнего паспорта.
    PassportExport {
        /// Формат экспорта (`json`/`txt`).
        format: PassportExportFormat,
    },
    /// `passport.invalidate {}` — очистить кэш паспорта текущей сети.
    PassportInvalidate,
    /// `app_filter.status {}` — статус per-app фильтра DPI (M6.2).
    AppFilterStatus,
    /// `app_filter.set { enabled?, mode?, processes?, preset_id? }` (M6.2).
    AppFilterSet {
        /// Новое значение `enabled`.
        enabled: Option<bool>,
        /// Новый режим (`exclude`/`only`).
        mode: Option<AppFilterMode>,
        /// Новый список процессов.
        processes: Option<Vec<String>>,
        /// Идентификатор пресета приложений.
        preset_id: Option<String>,
    },
}

impl IpcCommand {
    /// Имя IPC-метода.
    pub fn method(&self) -> &'static str {
        match self {
            Self::SetMode(_) => methods::SET_MODE,
            Self::SetService { .. } => methods::SET_SERVICE,
            Self::PickStrategy { .. } => methods::PICK_STRATEGY,
            Self::CancelPick => methods::CANCEL_PICK,
            Self::ProbeService { .. } => methods::PROBE_SERVICE,
            Self::Pause { .. } => methods::PAUSE,
            Self::SetQuicPolicy(_) => methods::SET_QUIC_POLICY,
            Self::GetState => methods::GET_STATE,
            Self::GetDiagnostics => methods::GET_DIAGNOSTICS,
            Self::ExportReport => methods::EXPORT_REPORT,
            Self::StopDaemon => methods::STOP_DAEMON,
            Self::TelegramConnect => methods::TELEGRAM_CONNECT,
            Self::TelegramDisconnect => methods::TELEGRAM_DISCONNECT,
            Self::TelegramGetLink => methods::TELEGRAM_GET_LINK,
            Self::TelegramSmartStatus => methods::TELEGRAM_SMART_STATUS,
            Self::TelegramHealthCheck => methods::TELEGRAM_HEALTH_CHECK,
            Self::TelegramSetCfDomain { .. } => methods::TELEGRAM_SET_CF_DOMAIN,
            Self::ProxyImport(_) => methods::PROXY_IMPORT_SUBSCRIPTION,
            Self::ProxyRefreshSubscription => methods::PROXY_REFRESH_SUBSCRIPTION,
            Self::ProxyRemoveSubscription => methods::PROXY_REMOVE_SUBSCRIPTION,
            Self::CustomSitesList => methods::CUSTOM_SITES_LIST,
            Self::CustomSiteAdd { .. } => methods::CUSTOM_SITES_ADD,
            Self::CustomSiteRemove { .. } => methods::CUSTOM_SITES_REMOVE,
            Self::CustomSiteSetEnabled { .. } => methods::CUSTOM_SITES_SET_ENABLED,
            Self::CustomSiteProbe { .. } => methods::CUSTOM_SITES_PROBE,
            Self::CustomSiteUpdate { .. } => methods::CUSTOM_SITES_UPDATE,
            Self::CustomSitesExport => methods::CUSTOM_SITES_EXPORT,
            Self::CustomSiteImport { .. } => methods::CUSTOM_SITES_IMPORT,
            Self::CustomSitePresets => methods::CUSTOM_SITES_PRESETS,
            Self::DiagnoseSite { .. } => methods::DIAGNOSE,
            Self::DiagnosticsDiagnose { .. } => methods::DIAGNOSE,
            Self::MetricsGetState => methods::METRICS_GET_STATE,
            Self::MetricsHistory { .. } => methods::METRICS_HISTORY,
            Self::MetricsCompare { .. } => methods::METRICS_COMPARE,
            Self::MetricsRun { .. } => methods::METRICS_RUN,
            Self::OptimizePlan { .. } => methods::OPTIMIZE_PLAN,
            Self::OptimizeApply { .. } => methods::OPTIMIZE_APPLY,
            Self::OptimizeKeep { .. } => methods::OPTIMIZE_KEEP,
            Self::OptimizeRollback { .. } => methods::OPTIMIZE_ROLLBACK,
            Self::OptimizeStatus => methods::OPTIMIZE_STATUS,
            Self::ScenariosList => methods::SCENARIOS_LIST,
            Self::ScenariosPreview { .. } => methods::SCENARIOS_PREVIEW,
            Self::ScenariosApply { .. } => methods::SCENARIOS_APPLY,
            Self::MobileExportProfile => methods::MOBILE_EXPORT_PROFILE,
            Self::NetworkProfiles => methods::NETWORK_PROFILES,
            Self::DiagnoseService { .. } => methods::DIAGNOSE,
            Self::StrategyFragments => methods::STRATEGY_FRAGMENTS,
            Self::StrategyPreview { .. } => methods::STRATEGY_PREVIEW,
            Self::StrategyRecompose { .. } => methods::STRATEGY_RECOMPOSE,
            Self::DnsStatus => methods::DNS_STATUS,
            Self::DnsEnable { .. } => methods::DNS_ENABLE,
            Self::DnsDisable => methods::DNS_DISABLE,
            Self::DnsFlush => methods::DNS_FLUSH,
            Self::DnsPoisonCheck => methods::DNS_POISON_CHECK,
            Self::Ipv6Status => methods::IPV6_STATUS,
            Self::Ipv6SetPolicy { .. } => methods::IPV6_SET_POLICY,
            Self::PassportGet => methods::PASSPORT_GET,
            Self::PassportScan { .. } => methods::PASSPORT_SCAN,
            Self::PassportExport { .. } => methods::PASSPORT_EXPORT,
            Self::PassportInvalidate => methods::PASSPORT_INVALIDATE,
            Self::AppFilterStatus => methods::APP_FILTER_STATUS,
            Self::AppFilterSet { .. } => methods::APP_FILTER_SET,
        }
    }

    /// Русская подпись команды для сообщений об ошибках/таймаутах.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::SetMode(_) => "смена режима",
            Self::SetService { .. } => "настройка сервиса",
            Self::PickStrategy { .. } => "подбор стратегии",
            Self::CancelPick => "отмена подбора",
            Self::ProbeService { .. } => "проверка сервиса",
            Self::Pause { .. } => "пауза",
            Self::SetQuicPolicy(_) => "смена политики QUIC",
            Self::GetState => "запрос состояния",
            Self::GetDiagnostics => "запрос диагностики",
            Self::ExportReport => "сбор отчёта",
            Self::StopDaemon => "остановка службы",
            Self::TelegramConnect => "подключение Telegram",
            Self::TelegramDisconnect => "отключение Telegram",
            Self::TelegramGetLink => "получение ссылки Telegram",
            Self::TelegramSmartStatus => "статус Telegram",
            Self::TelegramHealthCheck => "проверка CF-фронтов Telegram",
            Self::TelegramSetCfDomain { .. } => "сохранение домена Cloudflare",
            Self::ProxyImport(_) => "импорт подписки",
            Self::ProxyRefreshSubscription => "обновление подписки",
            Self::ProxyRemoveSubscription => "удаление подписки",
            Self::CustomSitesList => "загрузка своих сайтов",
            Self::CustomSiteAdd { .. } => "добавление сайта",
            Self::CustomSiteRemove { .. } => "удаление сайта",
            Self::CustomSiteSetEnabled { .. } => "переключение сайта",
            Self::CustomSiteProbe { .. } => "проверка сайта",
            Self::CustomSiteUpdate { .. } => "изменение сайта",
            Self::CustomSitesExport => "экспорт своих сайтов",
            Self::CustomSiteImport { .. } => "импорт своих сайтов",
            Self::CustomSitePresets => "загрузка пресетов",
            Self::DiagnoseSite { .. } => "уточнение причины блокировки",
            Self::DiagnosticsDiagnose { .. } => "диагностика",
            Self::MetricsGetState => "загрузка последних замеров",
            Self::MetricsHistory { .. } => "загрузка истории замеров",
            Self::MetricsCompare { .. } => "сравнение замеров",
            Self::MetricsRun { .. } => "запуск замера",
            Self::OptimizePlan { .. } => "подбор рекомендаций",
            Self::OptimizeApply { .. } => "применение оптимизации",
            Self::OptimizeKeep { .. } => "подтверждение изменения",
            Self::OptimizeRollback { .. } => "отмена изменения",
            Self::OptimizeStatus => "запрос статуса оптимизации",
            Self::ScenariosList => "загрузка сценариев",
            Self::ScenariosPreview { .. } => "предпросмотр сценария",
            Self::ScenariosApply { .. } => "применение сценария",
            Self::MobileExportProfile => "экспорт профиля для телефона",
            Self::NetworkProfiles => "загрузка сетевых профилей",
            Self::DiagnoseService { .. } => "диагностика сервиса",
            Self::StrategyFragments => "загрузка фрагментов стратегий",
            Self::StrategyPreview { .. } => "предпросмотр стратегии",
            Self::StrategyRecompose { .. } => "пересборка стратегии",
            Self::DnsStatus => "запрос статуса DNS-щита",
            Self::DnsEnable { .. } => "включение DNS-щита",
            Self::DnsDisable => "выключение DNS-щита",
            Self::DnsFlush => "очистка кэша DNS-щита",
            Self::DnsPoisonCheck => "проверка подмены DNS",
            Self::Ipv6Status => "запрос статуса IPv6",
            Self::Ipv6SetPolicy { .. } => "смена политики IPv6",
            Self::PassportGet => "загрузка паспорта сети",
            Self::PassportScan { .. } => "построение паспорта сети",
            Self::PassportExport { .. } => "экспорт паспорта сети",
            Self::PassportInvalidate => "очистка кэша паспорта",
            Self::AppFilterStatus => "запрос фильтра приложений",
            Self::AppFilterSet { .. } => "настройка фильтра приложений",
        }
    }

    /// Параметры запроса (`params` конверта).
    pub fn params(&self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::SetMode(mode) => serde_json::to_value(SetModeParams { mode: *mode }),
            Self::SetService { id, enabled, route } => serde_json::to_value(SetServiceParams {
                id: id.clone(),
                enabled: *enabled,
                route: *route,
            }),
            Self::PickStrategy { services } => serde_json::to_value(PickStrategyParams {
                services: services.clone(),
            }),
            Self::CancelPick => serde_json::to_value(PickCancelParams::default()),
            Self::ProbeService { id } => {
                serde_json::to_value(ProbeServiceParams { id: id.clone() })
            }
            Self::Pause { minutes } => serde_json::to_value(PauseParams { minutes: *minutes }),
            Self::SetQuicPolicy(policy) => {
                serde_json::to_value(SetQuicPolicyParams { policy: *policy })
            }
            Self::GetState
            | Self::GetDiagnostics
            | Self::ExportReport
            | Self::TelegramConnect
            | Self::TelegramDisconnect
            | Self::TelegramGetLink
            | Self::TelegramSmartStatus
            | Self::TelegramHealthCheck
            | Self::StrategyFragments
            | Self::DnsStatus
            | Self::DnsDisable
            | Self::DnsFlush
            | Self::DnsPoisonCheck
            | Self::Ipv6Status
            | Self::PassportGet
            | Self::PassportInvalidate
            | Self::AppFilterStatus => serde_json::to_value(EmptyParams {}),
            Self::AppFilterSet {
                enabled,
                mode,
                processes,
                preset_id,
            } => serde_json::to_value(AppFilterSetParams {
                enabled: *enabled,
                mode: *mode,
                processes: processes.clone(),
                preset_id: preset_id.clone(),
            }),
            Self::Ipv6SetPolicy { mode, domains } => serde_json::to_value(Ipv6SetPolicyParams {
                mode: *mode,
                domains: domains.clone(),
            }),
            Self::PassportScan {
                fast,
                include_custom,
            } => serde_json::to_value(PassportScanParams {
                include_custom: *include_custom,
                fast: *fast,
            }),
            Self::PassportExport { format } => {
                serde_json::to_value(PassportExportParams { format: *format })
            }
            Self::DnsEnable {
                upstreams,
                prefer_ipv4_domains,
            } => serde_json::to_value(DnsEnableParams {
                upstreams: upstreams.clone(),
                prefer_ipv4_domains: prefer_ipv4_domains.clone(),
            }),
            Self::StrategyPreview { recipe } => serde_json::to_value(StrategyPreviewParams {
                recipe: recipe.clone(),
            }),
            Self::StrategyRecompose { targets } => serde_json::to_value(StrategyRecomposeParams {
                targets: targets.clone(),
            }),
            Self::StopDaemon => {
                serde_json::to_value(perehod_common::StopDaemonParams { confirm: true })
            }
            Self::ProxyImport(secret) => {
                serde_json::to_value(perehod_common::ProxyImportSubscriptionParams {
                    secret: secret.clone(),
                })
            }
            Self::ProxyRefreshSubscription => {
                serde_json::to_value(perehod_common::ProxyRefreshSubscriptionParams { id: None })
            }
            Self::ProxyRemoveSubscription => {
                serde_json::to_value(perehod_common::ProxyRemoveSubscriptionParams { id: None })
            }
            Self::CustomSitesList => serde_json::to_value(CustomSitesParams::default()),
            Self::CustomSiteAdd {
                name,
                kind,
                domains,
            } => serde_json::to_value(CustomSiteAddParams {
                name: name.clone(),
                kind: *kind,
                domains: domains.clone(),
                enabled: None,
            }),
            Self::CustomSiteRemove { id } => {
                serde_json::to_value(CustomSiteParams { id: id.clone() })
            }
            Self::CustomSiteSetEnabled { id, enabled } => {
                serde_json::to_value(CustomSiteSetEnabledParams {
                    id: id.clone(),
                    enabled: *enabled,
                })
            }
            Self::CustomSiteProbe { id } => {
                serde_json::to_value(CustomSiteParams { id: id.clone() })
            }
            Self::CustomSiteUpdate {
                id,
                name,
                kind,
                domains,
                enabled,
            } => serde_json::to_value(CustomSiteUpdateParams {
                id: id.clone(),
                name: name.clone(),
                kind: *kind,
                domains: domains.clone(),
                enabled: *enabled,
            }),
            Self::CustomSitesExport => serde_json::to_value(CustomSitesParams::default()),
            Self::CustomSiteImport { data } => {
                serde_json::to_value(CustomSiteImportParams { data: data.clone() })
            }
            Self::CustomSitePresets => serde_json::to_value(CustomSitesParams::default()),
            Self::DiagnoseSite { url, .. } => serde_json::to_value(DiagnoseParams {
                service: None,
                url: Some(url.clone()),
            }),
            Self::DiagnosticsDiagnose { service, url } => serde_json::to_value(DiagnoseParams {
                service: service.clone(),
                url: url.clone(),
            }),
            Self::TelegramSetCfDomain { domain } => {
                serde_json::to_value(TelegramSetCfDomainParams {
                    domain: domain.clone(),
                })
            }
            Self::MetricsGetState => serde_json::to_value(EmptyParams {}),
            Self::MetricsHistory { kind, limit } => serde_json::to_value(MetricsHistoryParams {
                kind: *kind,
                limit: *limit,
            }),
            Self::MetricsCompare { a, b } => serde_json::to_value(MetricsCompareParams {
                a: a.clone(),
                b: b.clone(),
            }),
            Self::MetricsRun {
                suite,
                targets,
                samples,
            } => serde_json::to_value(MetricsRunParams {
                suite: *suite,
                targets: targets.clone(),
                samples: *samples,
            }),
            Self::OptimizePlan { run_id } => serde_json::to_value(OptimizePlanParams {
                run_id: run_id.clone(),
            }),
            Self::OptimizeApply {
                proposal_id,
                confirm,
            } => serde_json::to_value(OptimizeApplyParams {
                proposal_id: proposal_id.clone(),
                confirm: *confirm,
            }),
            Self::OptimizeKeep { record_id } | Self::OptimizeRollback { record_id } => {
                serde_json::to_value(OptimizeRecordParams {
                    record_id: record_id.clone(),
                })
            }
            Self::OptimizeStatus => serde_json::to_value(EmptyParams {}),
            Self::ScenariosList | Self::MobileExportProfile | Self::NetworkProfiles => {
                serde_json::to_value(EmptyParams {})
            }
            Self::ScenariosPreview { id } | Self::ScenariosApply { id } => {
                serde_json::to_value(ScenarioIdParams { id: id.clone() })
            }
            Self::DiagnoseService { service, .. } => serde_json::to_value(DiagnoseParams {
                service: Some(service.clone()),
                url: None,
            }),
        }
    }
}

/// Классифицирует введённый текст подписки для `proxy.import_subscription`
/// (URL/https, `incy://`, JSON sing-box или список share-ссылок).
pub fn classify_subscription_input(raw: &str) -> Result<SubscriptionInput, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("введите ключ или ссылку подписки".to_owned());
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Ok(SubscriptionInput::SingBoxJson(trimmed.to_owned()));
    }
    if trimmed.starts_with("incy://") {
        return Ok(SubscriptionInput::IncyKey(trimmed.to_owned()));
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(SubscriptionInput::SubscriptionUrl(trimmed.to_owned()));
    }
    let lines: Vec<String> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    const SCHEMES: &[&str] = &[
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria2://",
        "hy2://",
        "socks://",
        "socks5://",
        "wireguard://",
        "wg://",
    ];
    if !lines.is_empty()
        && lines
            .iter()
            .all(|line| SCHEMES.iter().any(|scheme| line.starts_with(scheme)))
    {
        return Ok(SubscriptionInput::Links(lines));
    }
    Err(
        "не удалось распознать формат: https://, incy://, JSON sing-box или share-ссылки"
            .to_owned(),
    )
}

/// Колбэк уведомления о перерисовке (обычно `egui::Context::request_repaint`).
pub type RepaintCallback = Arc<dyn Fn() + Send + Sync>;

/// Обработчик `telegram.get_link` (M2): получает ссылку с секретом во временное
/// владение; в [`UiModel`] и логи она не попадает.
pub type TelegramLinkCallback = Arc<dyn Fn(TelegramGetLinkResult) + Send + Sync>;

/// Настройки фонового IPC-клиента.
pub struct IpcClientConfig {
    /// Имя named pipe (полное `\\.\pipe\...` или короткое).
    pub pipe_name: String,
    /// Таймаут ожидания ответа на запрос.
    pub request_timeout: Duration,
    /// Таймаут одной попытки подключения к pipe.
    pub connect_timeout: Duration,
    /// Задержки переподключения (1→2→5 с по умолчанию; последняя повторяется).
    /// Пустой список — переподключаться без задержки.
    pub reconnect_delays: Vec<Duration>,
    /// Интервал опроса входящих сообщений и очереди команд.
    pub poll_interval: Duration,
    /// Темы подписки `subscribe`.
    pub subscribe_topics: Vec<SubscribeTopic>,
    /// Версия клиента в `hello`.
    pub client_version: String,
    /// Колбэк для `telegram.get_link` (ссылка с секретом не хранится в модели).
    pub on_telegram_link: Option<TelegramLinkCallback>,
    /// Каталог сохранения `perehod-mobile.json` (по умолчанию `%USERPROFILE%\Documents`).
    pub mobile_export_dir: Option<PathBuf>,
}

impl Default for IpcClientConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_millis(300),
            reconnect_delays: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(5),
            ],
            poll_interval: Duration::from_millis(50),
            subscribe_topics: vec![
                SubscribeTopic::State,
                SubscribeTopic::ServiceStatus,
                SubscribeTopic::ProbeResult,
                SubscribeTopic::Log,
                SubscribeTopic::Toast,
                SubscribeTopic::Metrics,
                SubscribeTopic::Optimize,
                SubscribeTopic::Dns,
                SubscribeTopic::Passport,
                SubscribeTopic::Ipv6,
            ],
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            on_telegram_link: None,
            mobile_export_dir: None,
        }
    }
}

impl fmt::Debug for IpcClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcClientConfig")
            .field("pipe_name", &self.pipe_name)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("reconnect_delays", &self.reconnect_delays)
            .field("poll_interval", &self.poll_interval)
            .field("subscribe_topics", &self.subscribe_topics)
            .field("client_version", &self.client_version)
            .field(
                "on_telegram_link",
                &self.on_telegram_link.as_ref().map(|_| "callback"),
            )
            .field("mobile_export_dir", &self.mobile_export_dir)
            .finish()
    }
}

/// Ошибка отправки команды в фоновый поток IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcClientError {
    /// Фоновый поток клиента уже остановлен.
    Stopped,
}

impl fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("фоновый IPC-поток остановлен"),
        }
    }
}

impl std::error::Error for IpcClientError {}

/// Клонируемая ручка отправки команд в IPC-клиент (для трея и UI).
#[derive(Clone)]
pub struct IpcCommandSender {
    commands: Sender<IpcCommand>,
}

impl IpcCommandSender {
    /// Ставит команду в очередь фонового потока (не блокирует UI).
    pub fn send(&self, command: IpcCommand) -> Result<(), IpcClientError> {
        self.commands
            .send(command)
            .map_err(|_| IpcClientError::Stopped)
    }
}

/// Фоновый IPC-клиент UI: владеет потоком и состоянием модели.
pub struct IpcClient {
    commands: IpcCommandSender,
    stop: Arc<AtomicBool>,
    reconnect: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    model: Arc<Mutex<UiModel>>,
}

impl IpcClient {
    /// Запускает фоновый поток IPC-клиента.
    ///
    /// Начальное состояние подключения — [`ConnectionState::Connecting`];
    /// при недоступности службы модель переходит в
    /// [`ConnectionState::Disconnected`] и клиент продолжает переподключаться.
    pub fn start(
        config: IpcClientConfig,
        model: Arc<Mutex<UiModel>>,
        repaint: Option<RepaintCallback>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let reconnect = Arc::new(AtomicBool::new(false));
        let thread_model = model.clone();
        let thread_stop = stop.clone();
        let thread_reconnect = reconnect.clone();
        let spawn_result = std::thread::Builder::new()
            .name("perehod-ui-ipc".to_owned())
            .spawn(move || {
                run_client_loop(
                    config,
                    receiver,
                    thread_model,
                    repaint,
                    thread_stop,
                    thread_reconnect,
                );
            });
        let thread = match spawn_result {
            Ok(handle) => Some(handle),
            Err(err) => {
                eprintln!("perehod-ui: не удалось запустить IPC-поток: {err}");
                None
            }
        };
        Self {
            commands: IpcCommandSender { commands: sender },
            stop,
            reconnect,
            thread,
            model,
        }
    }

    /// Отправляет команду службе (не блокирует вызывающий поток и не трогает
    /// модель — пометка pending происходит в фоновом IPC-потоке при получении
    /// команды, поэтому вызов безопасен и без удержания, и при удерживаемом
    /// `model.lock()`).
    pub fn send(&self, command: IpcCommand) -> Result<(), IpcClientError> {
        self.commands
            .send(command)
            .map_err(|_| IpcClientError::Stopped)
    }

    /// Отправляет команду смены политики QUIC (`set_quic_policy`).
    pub fn set_quic_policy(&self, policy: QuicPolicy) -> Result<(), IpcClientError> {
        self.send(IpcCommand::SetQuicPolicy(policy))
    }

    /// Инициирует немедленную повторную попытку подключения и рукопожатия
    /// (сбрасывает задержку переподключения; используется кнопкой «Повторить подключение»).
    pub fn reconnect(&self) -> Result<(), IpcClientError> {
        if self.stop.load(Ordering::SeqCst) || self.thread.is_none() {
            return Err(IpcClientError::Stopped);
        }
        self.reconnect.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Запрашивает отмену активного подбора (`cancel_pick`).
    ///
    /// Не блокирует UI-поток: результат [`PickCancelResult`] применяется в
    /// фоновом потоке (см. [`UiModel::apply_pick_cancel_result`]); при ошибке
    /// или таймауте появляется уведомление.
    pub fn cancel_pick(&self) -> Result<(), IpcClientError> {
        self.send(IpcCommand::CancelPick)
    }

    /// Клонируемая ручка отправки команд.
    pub fn sender(&self) -> IpcCommandSender {
        self.commands.clone()
    }

    /// Общая модель состояния, обновляемая фоновым потоком.
    pub fn model(&self) -> Arc<Mutex<UiModel>> {
        self.model.clone()
    }
}

impl Drop for IpcClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                eprintln!("perehod-ui: IPC-поток завершился с паникой");
            }
        }
    }
}

fn lock_model(model: &Arc<Mutex<UiModel>>) -> MutexGuard<'_, UiModel> {
    model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn notify(repaint: &Option<RepaintCallback>) {
    if let Some(callback) = repaint {
        callback();
    }
}

fn update_model<F>(model: &Arc<Mutex<UiModel>>, repaint: &Option<RepaintCallback>, update: F)
where
    F: FnOnce(&mut UiModel),
{
    {
        let mut guard = lock_model(model);
        update(&mut guard);
    }
    notify(repaint);
}

/// Отмечает в модели, что команда отправлена (для спиннеров/disabled-состояний).
pub(crate) fn mark_command_sent(model: &mut UiModel, command: &IpcCommand) {
    match command {
        IpcCommand::GetDiagnostics => model.diagnostics_loading = true,
        IpcCommand::ExportReport => model.report_loading = true,
        IpcCommand::ProbeService { id } => model.service_probing = Some(id.clone()),
        IpcCommand::SetQuicPolicy(_) => model.quic_pending = true,
        IpcCommand::TelegramConnect
        | IpcCommand::TelegramDisconnect
        | IpcCommand::TelegramGetLink => model.telegram_pending = true,
        IpcCommand::TelegramSmartStatus => model.telegram_smart.mark_status_sent(),
        IpcCommand::TelegramHealthCheck => model.telegram_smart.mark_health_sent(),
        IpcCommand::TelegramSetCfDomain { .. } => model.telegram_smart.mark_cf_sent(),
        IpcCommand::DiagnosticsDiagnose { service, url } => {
            if let Some(service) = service {
                model.mark_diagnose_sent(DiagnoseRequest::Service(service.clone()));
            } else if let Some(url) = url {
                model.mark_diagnose_sent(DiagnoseRequest::Url(url.clone()));
            }
        }
        IpcCommand::ProxyImport(_)
        | IpcCommand::ProxyRefreshSubscription
        | IpcCommand::ProxyRemoveSubscription => model.subscription_pending = true,
        IpcCommand::CustomSitesList => model.custom_sites_loading = true,
        IpcCommand::CustomSiteAdd { .. } => {
            model.custom_site_add_pending = true;
            model.custom_site_add_error = None;
        }
        IpcCommand::CustomSiteRemove { id } => model.custom_site_removing = Some(id.clone()),
        IpcCommand::CustomSiteSetEnabled { id, .. } => {
            model.custom_site_toggling = Some(id.clone());
        }
        IpcCommand::CustomSiteProbe { id } => model.custom_site_probing = Some(id.clone()),
        IpcCommand::CustomSiteUpdate { id, .. } => {
            model.custom_site_update_pending = Some(id.clone());
            model.custom_site_update_error = None;
        }
        IpcCommand::CustomSiteImport { .. } => {
            model.custom_site_import_pending = true;
            model.custom_site_import_error = None;
        }
        IpcCommand::CustomSitesExport => {
            model.custom_site_export_pending = true;
            model.custom_site_export_error = None;
        }
        IpcCommand::CustomSitePresets => {
            model.custom_site_presets_loading = true;
            model.custom_site_presets_error = None;
        }
        IpcCommand::DiagnoseSite { site_id, .. } => {
            model.custom_site_diagnosing = Some(site_id.clone());
        }
        IpcCommand::MetricsGetState => model.optimize.mark_metrics_get_state_sent(),
        IpcCommand::MetricsHistory { .. } => model.optimize.mark_metrics_history_sent(),
        IpcCommand::MetricsCompare { .. } => model.optimize.mark_metrics_compare_sent(),
        IpcCommand::MetricsRun {
            suite,
            targets,
            samples,
        } => {
            // Тик монитора не занимает hero-прогресс и не сбрасывает его ошибки.
            if model.optimize.monitor.active && model.optimize.monitor.tick_in_flight {
                // Отметка уже поставлена в monitor_tick; ничего не меняем.
            } else {
                model
                    .optimize
                    .mark_run_sent(*suite, targets.clone(), *samples);
            }
        }
        IpcCommand::OptimizePlan { .. } => model.optimize.mark_plan_sent(),
        IpcCommand::OptimizeApply { proposal_id, .. } => {
            model.optimize.mark_apply_sent(proposal_id)
        }
        IpcCommand::OptimizeKeep { .. } => model.optimize.mark_keep_sent(),
        IpcCommand::OptimizeRollback { .. } => model.optimize.mark_rollback_sent(),
        IpcCommand::OptimizeStatus => model.optimize.mark_status_sent(),
        IpcCommand::ScenariosList => {
            model.home.scenarios_loading = true;
            model.home.scenarios_error = None;
        }
        IpcCommand::ScenariosPreview { id } => model.home.mark_preview_sent(id),
        IpcCommand::ScenariosApply { id } => model.home.mark_scenario_apply_sent(id),
        IpcCommand::MobileExportProfile => model.mobile_export.mark_sent(),
        IpcCommand::NetworkProfiles => model.home.network_profiles_loading = true,
        IpcCommand::DiagnoseService {
            service,
            onboarding: false,
        } => {
            model.home.service_diagnose_pending = Some(service.clone());
        }
        IpcCommand::StrategyFragments => model.optimize.mark_strategy_fragments_sent(),
        IpcCommand::StrategyPreview { .. } => model.optimize.mark_strategy_preview_sent(),
        IpcCommand::StrategyRecompose { .. } => model.optimize.mark_strategy_recompose_sent(),
        IpcCommand::DnsStatus => model.optimize.mark_dns_status_sent(),
        IpcCommand::DnsEnable { .. }
        | IpcCommand::DnsDisable
        | IpcCommand::DnsFlush
        | IpcCommand::DnsPoisonCheck => model.optimize.mark_dns_action_sent(),
        IpcCommand::Ipv6Status => model.ipv6_loading = true,
        IpcCommand::Ipv6SetPolicy { .. } => {
            model.ipv6_pending = true;
            model.ipv6_error = None;
        }
        IpcCommand::PassportGet => model.passport.mark_get_sent(),
        IpcCommand::PassportScan {
            fast,
            include_custom,
        } => model.passport.mark_scan_sent(*fast, *include_custom),
        IpcCommand::PassportExport { format } => model.passport.mark_export_sent(*format),
        IpcCommand::PassportInvalidate => {}
        IpcCommand::AppFilterStatus => model.optimize.mark_app_filter_status_sent(),
        IpcCommand::AppFilterSet { .. } => model.optimize.mark_app_filter_action_sent(),
        _ => {}
    }
}

/// Снимает признак выполнения команды в модели (успех/ошибка/таймаут/обрыв).
pub(crate) fn clear_command_pending(model: &mut UiModel, command: &IpcCommand) {
    match command {
        IpcCommand::GetDiagnostics => model.diagnostics_loading = false,
        IpcCommand::ExportReport => model.report_loading = false,
        IpcCommand::ProbeService { .. } => model.service_probing = None,
        IpcCommand::SetQuicPolicy(_) => model.quic_pending = false,
        IpcCommand::TelegramConnect
        | IpcCommand::TelegramDisconnect
        | IpcCommand::TelegramGetLink => model.telegram_pending = false,
        IpcCommand::TelegramSmartStatus => model.telegram_smart.loading = false,
        IpcCommand::TelegramHealthCheck => model.telegram_smart.health_pending = false,
        IpcCommand::TelegramSetCfDomain { .. } => model.telegram_smart.cf_pending = false,
        IpcCommand::DiagnosticsDiagnose { .. } => model.diagnostics.running = false,
        IpcCommand::ProxyImport(_)
        | IpcCommand::ProxyRefreshSubscription
        | IpcCommand::ProxyRemoveSubscription => model.subscription_pending = false,
        IpcCommand::CustomSitesList => model.custom_sites_loading = false,
        IpcCommand::CustomSiteAdd { .. } => model.custom_site_add_pending = false,
        IpcCommand::CustomSiteRemove { .. } => model.custom_site_removing = None,
        IpcCommand::CustomSiteSetEnabled { .. } => model.custom_site_toggling = None,
        IpcCommand::CustomSiteProbe { .. } => model.custom_site_probing = None,
        IpcCommand::CustomSiteUpdate { .. } => model.custom_site_update_pending = None,
        IpcCommand::CustomSiteImport { .. } => model.custom_site_import_pending = false,
        IpcCommand::CustomSitesExport => model.custom_site_export_pending = false,
        IpcCommand::CustomSitePresets => model.custom_site_presets_loading = false,
        IpcCommand::DiagnoseSite { site_id, .. } => {
            model.clear_custom_site_diagnosing(site_id);
        }
        IpcCommand::MetricsGetState => model.optimize.metrics_loading = false,
        IpcCommand::MetricsHistory { .. } => model.optimize.history_loading = false,
        IpcCommand::MetricsCompare { .. } => model.optimize.compare_loading = false,
        IpcCommand::MetricsRun { .. } => model.optimize.run_pending = false,
        IpcCommand::OptimizePlan { .. } => model.optimize.plan_loading = false,
        IpcCommand::OptimizeApply { .. } => model.optimize.apply_pending = None,
        IpcCommand::OptimizeKeep { .. } => model.optimize.keep_pending = false,
        IpcCommand::OptimizeRollback { .. } => model.optimize.rollback_pending = false,
        IpcCommand::OptimizeStatus => model.optimize.optimize_loading = false,
        IpcCommand::ScenariosList => model.home.scenarios_loading = false,
        IpcCommand::ScenariosPreview { .. } => model.home.preview_loading_id = None,
        IpcCommand::ScenariosApply { .. } => model.home.apply_pending = None,
        IpcCommand::StrategyFragments => model.optimize.strategy_fragments_loading = false,
        IpcCommand::StrategyPreview { .. } => {
            model.optimize.strategy_builder.preview_loading = false
        }
        IpcCommand::StrategyRecompose { .. } => {
            model.optimize.strategy_builder.apply_pending = false;
        }
        IpcCommand::DnsStatus => model.optimize.dns_loading = false,
        IpcCommand::DnsEnable { .. }
        | IpcCommand::DnsDisable
        | IpcCommand::DnsFlush
        | IpcCommand::DnsPoisonCheck => model.optimize.dns_pending = false,
        IpcCommand::Ipv6Status => model.ipv6_loading = false,
        IpcCommand::Ipv6SetPolicy { .. } => model.ipv6_pending = false,
        IpcCommand::PassportGet => model.passport.loading = false,
        IpcCommand::PassportScan { .. } => model.passport.scan_pending = false,
        IpcCommand::PassportExport { .. } => model.passport.export_pending = None,
        IpcCommand::PassportInvalidate => {}
        IpcCommand::AppFilterStatus => model.optimize.app_filter_loading = false,
        IpcCommand::AppFilterSet { .. } => model.optimize.app_filter_pending = false,
        IpcCommand::MobileExportProfile => model.mobile_export.pending = false,
        IpcCommand::NetworkProfiles => model.home.network_profiles_loading = false,
        IpcCommand::DiagnoseService { service, .. }
            if model.home.service_diagnose_pending.as_deref() == Some(service.as_str()) =>
        {
            model.home.service_diagnose_pending = None;
        }
        _ => {}
    }
}

/// Вид ожидающего ответа запроса.
enum PendingKind {
    Hello,
    Subscribe,
    Command(IpcCommand),
}

struct PendingRequest {
    kind: PendingKind,
    deadline: Instant,
}

/// Итог сессии с подключённым pipe.
enum SessionEnd {
    Stopped,
    Disconnected { reason: String, was_connected: bool },
}

/// Контекст сессии (общий для обработчиков сообщений).
struct SessionContext<'a> {
    config: &'a IpcClientConfig,
    model: &'a Arc<Mutex<UiModel>>,
    repaint: &'a Option<RepaintCallback>,
    client: &'a mut PipeClient,
    next_request_id: &'a mut u64,
    connected: bool,
}

impl SessionContext<'_> {
    fn update<F: FnOnce(&mut UiModel)>(&self, update: F) {
        update_model(self.model, self.repaint, update);
    }
}

fn next_deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(3600))
}

fn send_request(
    client: &mut PipeClient,
    next_request_id: &mut u64,
    pending: &mut HashMap<String, PendingRequest>,
    method: &'static str,
    params: serde_json::Value,
    kind: PendingKind,
    timeout: Duration,
) -> Result<(), String> {
    let id = format!("ui-{}", *next_request_id);
    *next_request_id = next_request_id.wrapping_add(1);
    let envelope = Envelope::command(id.clone(), method, params);
    envelope
        .validate()
        .map_err(|err| format!("некорректный запрос {method}: {err}"))?;
    let line = serde_json::to_string(&envelope)
        .map_err(|err| format!("ошибка сериализации запроса {method}: {err}"))?;
    client
        .send_line(&line)
        .map_err(|err| format!("ошибка отправки запроса {method}: {err}"))?;
    pending.insert(
        id,
        PendingRequest {
            kind,
            deadline: next_deadline(timeout),
        },
    );
    Ok(())
}

fn next_delay(delays: &[Duration], index: &mut usize) -> Duration {
    if delays.is_empty() {
        return Duration::ZERO;
    }
    let delay = delays[(*index).min(delays.len() - 1)];
    *index = (*index + 1).min(delays.len() - 1);
    delay
}

fn connect_error_reason(error: &PipeError) -> String {
    match error {
        PipeError::Connect { .. } => "Служба не запущена".to_owned(),
        other => other.to_string(),
    }
}

/// Ожидание перед переподключением с обработкой входящих команд
/// (пока служба недоступна, команды сразу отклоняются уведомлением).
///
/// Возвращает `true`, если поступил запрос немедленного переподключения
/// ([`IpcClient::reconnect`]) — тогда задержку нужно сбросить.
fn wait_before_reconnect(
    delay: Duration,
    stop: &AtomicBool,
    reconnect: &AtomicBool,
    commands: &Receiver<IpcCommand>,
    model: &Arc<Mutex<UiModel>>,
    repaint: &Option<RepaintCallback>,
) -> bool {
    let deadline = Instant::now()
        .checked_add(delay)
        .unwrap_or_else(Instant::now);
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        if reconnect.swap(false, Ordering::SeqCst) {
            return true;
        }
        loop {
            match commands.try_recv() {
                Ok(command) => update_model(model, repaint, |state| {
                    clear_command_pending(state, &command);
                    let text = format!(
                        "Служба недоступна — команда «{}» не отправлена",
                        command.label_ru()
                    );
                    match command {
                        IpcCommand::CustomSiteAdd { .. } => {
                            state.custom_site_add_error = Some(text);
                        }
                        IpcCommand::CustomSiteUpdate { .. } => {
                            state.custom_site_update_error = Some(text);
                        }
                        IpcCommand::CustomSiteImport { .. } => {
                            state.custom_site_import_error = Some(text);
                        }
                        IpcCommand::CustomSitesExport => {
                            state.custom_site_export_error = Some(text);
                        }
                        IpcCommand::CustomSitePresets => {
                            state.custom_site_presets_error = Some(text);
                        }
                        IpcCommand::DiagnoseSite { .. } => {}
                        IpcCommand::CustomSitesList => {
                            state.custom_sites_error = Some(text);
                        }
                        _ => state.push_notice(ToastLevel::Error, text),
                    }
                }),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return false,
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn run_client_loop(
    config: IpcClientConfig,
    commands: Receiver<IpcCommand>,
    model: Arc<Mutex<UiModel>>,
    repaint: Option<RepaintCallback>,
    stop: Arc<AtomicBool>,
    reconnect: Arc<AtomicBool>,
) {
    let mut delay_index = 0usize;
    let mut next_request_id: u64 = 1;
    update_model(&model, &repaint, |state| {
        state.set_connection(ConnectionState::Connecting);
    });

    while !stop.load(Ordering::SeqCst) {
        let _ = reconnect.swap(false, Ordering::SeqCst);
        match PipeClient::connect_with_timeout(&config.pipe_name, config.connect_timeout) {
            Ok(mut client) => {
                let end = run_session(
                    &mut client,
                    &config,
                    &model,
                    &repaint,
                    &stop,
                    &commands,
                    &mut next_request_id,
                );
                match end {
                    SessionEnd::Stopped => break,
                    SessionEnd::Disconnected {
                        reason,
                        was_connected,
                    } => {
                        if was_connected {
                            delay_index = 0;
                        }
                        update_model(&model, &repaint, |state| {
                            state.set_connection(ConnectionState::Disconnected { reason });
                        });
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let delay = next_delay(&config.reconnect_delays, &mut delay_index);
                        if wait_before_reconnect(
                            delay, &stop, &reconnect, &commands, &model, &repaint,
                        ) {
                            delay_index = 0;
                        }
                    }
                }
            }
            Err(error) => {
                let reason = connect_error_reason(&error);
                update_model(&model, &repaint, |state| {
                    state.set_connection(ConnectionState::Disconnected { reason });
                });
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let delay = next_delay(&config.reconnect_delays, &mut delay_index);
                if wait_before_reconnect(delay, &stop, &reconnect, &commands, &model, &repaint) {
                    delay_index = 0;
                }
            }
        }
    }
}

fn fail_pending(pending: &mut HashMap<String, PendingRequest>, ctx: &SessionContext<'_>) {
    let requests: Vec<PendingRequest> = pending.drain().map(|(_, request)| request).collect();
    for request in requests {
        if let PendingKind::Command(command) = request.kind {
            ctx.update(|state| {
                clear_command_pending(state, &command);
                let text = format!(
                    "Связь со службой потеряна — команда «{}» не выполнена",
                    command.label_ru()
                );
                match command {
                    IpcCommand::CustomSiteAdd { .. } => {
                        state.custom_site_add_error = Some(text);
                    }
                    IpcCommand::CustomSiteUpdate { .. } => {
                        state.custom_site_update_error = Some(text);
                    }
                    IpcCommand::CustomSiteImport { .. } => {
                        state.custom_site_import_error = Some(text);
                    }
                    IpcCommand::CustomSitesExport => {
                        state.custom_site_export_error = Some(text);
                    }
                    IpcCommand::CustomSitePresets => {
                        state.custom_site_presets_error = Some(text);
                    }
                    IpcCommand::DiagnoseSite { .. } => {}
                    IpcCommand::CustomSitesList => {
                        state.custom_sites_error = Some(text);
                    }
                    IpcCommand::DiagnosticsDiagnose { .. } => {
                        state.apply_diagnose_error(&text);
                    }
                    IpcCommand::TelegramSmartStatus => {}
                    IpcCommand::TelegramHealthCheck => {
                        state.apply_telegram_health_error(&text);
                    }
                    IpcCommand::TelegramSetCfDomain { .. } => {
                        state.apply_telegram_cf_error(&text);
                        state.push_notice(ToastLevel::Error, text);
                    }
                    _ => state.push_notice(ToastLevel::Error, text),
                }
            });
        }
    }
}

/// Обрабатывает ошибку команды (ответ службы с `ok: false`).
fn handle_command_failure(
    command: &IpcCommand,
    message: &str,
    code: Option<ErrorCode>,
    ctx: &SessionContext<'_>,
) {
    let is_cancel_pick = matches!(command, IpcCommand::CancelPick);
    match command {
        IpcCommand::CustomSiteAdd { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_add_error = Some(message.to_owned());
            });
        }
        IpcCommand::CustomSiteUpdate { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_update_error = Some(message.to_owned());
            });
        }
        IpcCommand::CustomSiteImport { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_import_error = Some(message.to_owned());
            });
        }
        IpcCommand::CustomSitesExport => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_export_error = Some(message.to_owned());
            });
        }
        IpcCommand::CustomSitePresets => {
            // Старый демон без custom_sites.presets — тихо пустой список.
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if unsupported {
                    state.apply_custom_site_presets(Vec::new());
                } else {
                    state.apply_custom_site_presets_error(message.to_owned());
                }
            });
        }
        IpcCommand::DiagnoseSite { site_id, .. } => {
            // Диагностика после провала пробы — вспомогательная: ошибку не тостим.
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.clear_custom_site_diagnosing(site_id);
            });
        }
        IpcCommand::DiagnosticsDiagnose { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_diagnose_error(message);
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::TelegramSmartStatus => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if !unsupported {
                    state.apply_telegram_smart_error(message);
                }
            });
        }
        IpcCommand::TelegramHealthCheck => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_telegram_health_error(message);
                if !unsupported {
                    state.push_command_error(command.label_ru(), message);
                }
            });
        }
        IpcCommand::TelegramSetCfDomain { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_telegram_cf_error(message);
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::CustomSitesList => {
            // Старый демон без custom_sites.* не должен показывать ошибку/тост.
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if unsupported {
                    state.custom_sites_loaded = true;
                    state.custom_sites_error = None;
                } else {
                    state.apply_custom_sites_error(message.to_owned());
                }
            });
        }
        IpcCommand::MetricsGetState => {
            ctx.update(|state| {
                state.optimize.metrics_loading = false;
                state.optimize.metrics_loaded = true;
                state.optimize.metrics_error = Some(message.to_owned());
            });
        }
        IpcCommand::MetricsHistory { .. } => {
            ctx.update(|state| {
                state.optimize.history_loading = false;
                state.optimize.history_loaded = true;
                state.optimize.history_error = Some(message.to_owned());
            });
        }
        IpcCommand::MetricsCompare { .. } => {
            ctx.update(|state| {
                state.optimize.compare_loading = false;
                state.optimize.compare_error = Some(message.to_owned());
            });
        }
        IpcCommand::MetricsRun { .. } => {
            let conflict = code == Some(ErrorCode::Conflict);
            ctx.update(|state| {
                let monitor_tick =
                    state.optimize.monitor.active && state.optimize.monitor.tick_in_flight;
                state.optimize.apply_metrics_run_failure(message);
                if !monitor_tick {
                    if conflict {
                        let text = if message.trim().is_empty() {
                            "Замер уже идёт — дождитесь завершения".to_owned()
                        } else {
                            format!("Замер уже идёт — дождитесь завершения: {message}")
                        };
                        state.push_notice(ToastLevel::Info, text);
                    } else {
                        state.push_command_error(command.label_ru(), message);
                    }
                }
            });
        }
        IpcCommand::OptimizePlan { .. } => {
            ctx.update(|state| {
                state.optimize.plan_loading = false;
                state.optimize.plan_loaded = true;
                state.optimize.auto_plan = false;
                state.optimize.plan_error = Some(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::OptimizeApply { .. } => {
            ctx.update(|state| {
                state.optimize.apply_pending = None;
                state.optimize.optimize_error = Some(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::OptimizeKeep { .. } | IpcCommand::OptimizeRollback { .. } => {
            ctx.update(|state| {
                state.optimize.keep_pending = false;
                state.optimize.rollback_pending = false;
                state.optimize.optimize_error = Some(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::OptimizeStatus => {
            ctx.update(|state| {
                state.optimize.optimize_loading = false;
                if code != Some(ErrorCode::UnknownMethod) {
                    state.push_command_error(command.label_ru(), message);
                }
            });
        }
        IpcCommand::ScenariosList => {
            // Старый демон без scenarios.* — мягко пустой список, без тоста.
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if unsupported {
                    state.home.scenarios_loaded = true;
                    state.home.scenarios_error = None;
                } else {
                    state.apply_scenarios_error(message.to_owned());
                }
            });
        }
        IpcCommand::ScenariosPreview { .. } => {
            ctx.update(|state| state.apply_scenario_preview_error(message));
        }
        IpcCommand::ScenariosApply { .. } => {
            ctx.update(|state| state.apply_scenario_apply_error(message));
        }
        IpcCommand::DiagnoseService {
            service,
            onboarding,
        } => {
            ctx.update(|state| {
                state.apply_service_diagnose_error(service, *onboarding, message);
            });
        }
        IpcCommand::NetworkProfiles => {
            ctx.update(|state| state.apply_network_profiles_error());
        }
        IpcCommand::MobileExportProfile => {
            ctx.update(|state| state.apply_mobile_export_error(message));
        }
        IpcCommand::StrategyFragments => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if unsupported {
                    state.optimize.strategy_fragments_loaded = true;
                    state.optimize.strategy_fragments_error = None;
                } else {
                    state.apply_strategy_fragments_error(message.to_owned());
                }
            });
        }
        IpcCommand::StrategyPreview { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_strategy_preview_error(message);
            });
        }
        IpcCommand::StrategyRecompose { .. } => {
            let conflict = code == Some(ErrorCode::Conflict);
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_strategy_recompose_error(message, conflict);
            });
        }
        IpcCommand::DnsStatus => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if !unsupported {
                    state.optimize.dns_error = Some(message.to_owned());
                }
            });
        }
        IpcCommand::DnsEnable { .. }
        | IpcCommand::DnsDisable
        | IpcCommand::DnsFlush
        | IpcCommand::DnsPoisonCheck => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.optimize.apply_dns_error(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::Ipv6Status => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if !unsupported {
                    state.apply_ipv6_error(message.to_owned());
                }
            });
        }
        IpcCommand::Ipv6SetPolicy { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_ipv6_error(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::PassportGet => {
            ctx.update(|state| {
                state.apply_passport_get_error(message);
            });
        }
        IpcCommand::PassportScan { .. } => {
            let conflict = code == Some(ErrorCode::Conflict);
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_passport_scan_error(message);
                if conflict {
                    let text = if message.trim().is_empty() {
                        "Паспорт уже строится — дождитесь завершения".to_owned()
                    } else {
                        format!("Паспорт уже строится — дождитесь завершения: {message}")
                    };
                    state.push_notice(ToastLevel::Info, text);
                } else {
                    state.push_command_error(command.label_ru(), message);
                }
            });
        }
        IpcCommand::PassportExport { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_passport_export_error(message);
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::PassportInvalidate => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::AppFilterStatus => {
            let unsupported = code == Some(ErrorCode::UnknownMethod);
            ctx.update(|state| {
                clear_command_pending(state, command);
                if unsupported {
                    state.apply_app_filter_status(AppFilterStatusResult {
                        supported: false,
                        engine_version: None,
                        enabled: false,
                        mode: AppFilterMode::Exclude,
                        processes: Vec::new(),
                        presets: Vec::new(),
                    });
                } else {
                    state.optimize.apply_app_filter_error(message.to_owned());
                }
            });
        }
        IpcCommand::AppFilterSet { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.optimize.apply_app_filter_error(message.to_owned());
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::ProbeService { id } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_service_probe_error(id, message);
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::CustomSiteProbe { id } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                let target = SiteCheckTarget::CustomSite(id.clone());
                if state.home.site_check.pending.as_ref() == Some(&target) {
                    state.home.site_check.fail_pending(message);
                }
                state.push_command_error(command.label_ru(), message);
            });
        }
        IpcCommand::SetMode(_) => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.onboarding_on_mode_error(message);
                state.push_command_error(command.label_ru(), message);
            });
        }
        _ => {
            ctx.update(|state| {
                if is_cancel_pick {
                    state.pick_cancel_requested = false;
                }
                clear_command_pending(state, command);
                state.push_command_error(command.label_ru(), message);
            });
        }
    }
}

/// Обрабатывает таймаут команды (ответ не пришёл за `request_timeout`).
fn handle_command_timeout(command: &IpcCommand, ctx: &SessionContext<'_>) {
    let text = format!(
        "Служба не ответила на команду «{}» (таймаут)",
        command.label_ru()
    );
    match command {
        IpcCommand::CustomSiteAdd { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_add_error = Some(text);
            });
        }
        IpcCommand::CustomSiteUpdate { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_update_error = Some(text);
            });
        }
        IpcCommand::CustomSiteImport { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_import_error = Some(text);
            });
        }
        IpcCommand::CustomSitesExport => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_export_error = Some(text);
            });
        }
        IpcCommand::CustomSitePresets => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_site_presets_error = Some(text);
            });
        }
        IpcCommand::DiagnoseSite { site_id, .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.clear_custom_site_diagnosing(site_id);
            });
        }
        IpcCommand::DiagnosticsDiagnose { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_diagnose_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::TelegramSmartStatus => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_telegram_smart_error(&text);
            });
        }
        IpcCommand::TelegramHealthCheck => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_telegram_health_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::TelegramSetCfDomain { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_telegram_cf_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::CustomSitesList => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.custom_sites_loaded = true;
                state.custom_sites_error = Some(text);
            });
        }
        IpcCommand::MetricsGetState => {
            ctx.update(|state| {
                state.optimize.metrics_loading = false;
                state.optimize.metrics_loaded = true;
                state.optimize.metrics_error = Some(text);
            });
        }
        IpcCommand::MetricsHistory { .. } => {
            ctx.update(|state| {
                state.optimize.history_loading = false;
                state.optimize.history_loaded = true;
                state.optimize.history_error = Some(text);
            });
        }
        IpcCommand::MetricsCompare { .. } => {
            ctx.update(|state| {
                state.optimize.compare_loading = false;
                state.optimize.compare_error = Some(text);
            });
        }
        IpcCommand::MetricsRun { .. } => {
            ctx.update(|state| {
                let monitor_tick =
                    state.optimize.monitor.active && state.optimize.monitor.tick_in_flight;
                state.optimize.apply_metrics_run_failure(&text);
                if !monitor_tick {
                    state.push_notice(ToastLevel::Error, text);
                }
            });
        }
        IpcCommand::OptimizePlan { .. } => {
            ctx.update(|state| {
                state.optimize.plan_loading = false;
                state.optimize.plan_loaded = true;
                state.optimize.auto_plan = false;
                state.optimize.plan_error = Some(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::OptimizeApply { .. } => {
            ctx.update(|state| {
                state.optimize.apply_pending = None;
                state.optimize.optimize_error = Some(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::OptimizeKeep { .. } | IpcCommand::OptimizeRollback { .. } => {
            ctx.update(|state| {
                state.optimize.keep_pending = false;
                state.optimize.rollback_pending = false;
                state.optimize.optimize_error = Some(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::OptimizeStatus => {
            ctx.update(|state| {
                state.optimize.optimize_loading = false;
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::ScenariosList => {
            ctx.update(|state| state.apply_scenarios_error(text));
        }
        IpcCommand::ScenariosPreview { .. } => {
            ctx.update(|state| state.apply_scenario_preview_error(&text));
        }
        IpcCommand::ScenariosApply { .. } => {
            ctx.update(|state| state.apply_scenario_apply_error(&text));
        }
        IpcCommand::DiagnoseService {
            service,
            onboarding,
        } => {
            ctx.update(|state| state.apply_service_diagnose_error(service, *onboarding, &text));
        }
        IpcCommand::NetworkProfiles => {
            ctx.update(|state| state.apply_network_profiles_error());
        }
        IpcCommand::MobileExportProfile => {
            ctx.update(|state| state.apply_mobile_export_error(&text));
        }
        IpcCommand::StrategyFragments => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_strategy_fragments_error(
                    "Служба не ответила на запрос фрагментов стратегий".to_owned(),
                );
            });
        }
        IpcCommand::StrategyPreview { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_strategy_preview_error(&text);
            });
        }
        IpcCommand::StrategyRecompose { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_strategy_recompose_error(&text, false);
            });
        }
        IpcCommand::DnsStatus => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.optimize.dns_loading = false;
            });
        }
        IpcCommand::DnsEnable { .. }
        | IpcCommand::DnsDisable
        | IpcCommand::DnsFlush
        | IpcCommand::DnsPoisonCheck => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.optimize.apply_dns_error(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::Ipv6Status => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.ipv6_loading = false;
            });
        }
        IpcCommand::Ipv6SetPolicy { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_ipv6_error(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::PassportGet => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_passport_get_error(&text);
            });
        }
        IpcCommand::PassportScan { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_passport_scan_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::PassportExport { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_passport_export_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::PassportInvalidate => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::AppFilterStatus => {
            ctx.update(|state| {
                clear_command_pending(state, command);
            });
        }
        IpcCommand::AppFilterSet { .. } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.optimize.apply_app_filter_error(text.clone());
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::ProbeService { id } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.apply_service_probe_error(id, &text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::CustomSiteProbe { id } => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                let target = SiteCheckTarget::CustomSite(id.clone());
                if state.home.site_check.pending.as_ref() == Some(&target) {
                    state.home.site_check.fail_pending(&text);
                }
                state.push_notice(ToastLevel::Error, text);
            });
        }
        IpcCommand::SetMode(_) => {
            ctx.update(|state| {
                clear_command_pending(state, command);
                state.onboarding_on_mode_error(&text);
                state.push_notice(ToastLevel::Error, text);
            });
        }
        _ => {
            let is_cancel_pick = matches!(command, IpcCommand::CancelPick);
            ctx.update(|state| {
                if is_cancel_pick {
                    state.pick_cancel_requested = false;
                }
                clear_command_pending(state, command);
                state.push_notice(ToastLevel::Error, text);
            });
        }
    }
}

fn run_session(
    client: &mut PipeClient,
    config: &IpcClientConfig,
    model: &Arc<Mutex<UiModel>>,
    repaint: &Option<RepaintCallback>,
    stop: &AtomicBool,
    commands: &Receiver<IpcCommand>,
    next_request_id: &mut u64,
) -> SessionEnd {
    let mut ctx = SessionContext {
        config,
        model,
        repaint,
        client,
        next_request_id,
        connected: false,
    };
    let mut pending: HashMap<String, PendingRequest> = HashMap::new();
    let mut deferred: VecDeque<IpcCommand> = VecDeque::new();
    let mut sites_requested_in_session = false;

    let hello_params = match serde_json::to_value(HelloParams {
        client: ClientKind::Ui,
        version: config.client_version.clone(),
    }) {
        Ok(params) => params,
        Err(err) => {
            return SessionEnd::Disconnected {
                reason: format!("ошибка формирования hello: {err}"),
                was_connected: false,
            };
        }
    };
    if let Err(reason) = send_request(
        ctx.client,
        ctx.next_request_id,
        &mut pending,
        methods::HELLO,
        hello_params,
        PendingKind::Hello,
        config.request_timeout,
    ) {
        return SessionEnd::Disconnected {
            reason,
            was_connected: false,
        };
    }

    loop {
        if stop.load(Ordering::SeqCst) {
            fail_pending(&mut pending, &ctx);
            return SessionEnd::Stopped;
        }

        // 1. Таймауты ожидающих ответов.
        let now = Instant::now();
        let expired: Vec<String> = pending
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            let Some(request) = pending.remove(&id) else {
                continue;
            };
            match request.kind {
                PendingKind::Hello | PendingKind::Subscribe => {
                    fail_pending(&mut pending, &ctx);
                    return SessionEnd::Disconnected {
                        reason: "Служба не ответила на приветствие".to_owned(),
                        was_connected: false,
                    };
                }
                PendingKind::Command(command) => {
                    handle_command_timeout(&command, &ctx);
                }
            }
        }

        // 2. Исходящие команды UI. В работе одновременно не больше одной
        // команды: следующая берётся из очереди после ответа/таймаута
        // предыдущей (UI-поток при этом не блокируется). Это также исключает
        // пачку одновременных ответов сервера на несколько команд.
        loop {
            let command_in_flight = pending
                .values()
                .any(|request| matches!(request.kind, PendingKind::Command(_)));
            if command_in_flight {
                break;
            }
            // Сразу после подключения (и после каждого переподключения)
            // запрашиваем список своих сайтов и приложений.
            if ctx.connected && !sites_requested_in_session {
                sites_requested_in_session = true;
                let params = match serde_json::to_value(CustomSitesParams::default()) {
                    Ok(params) => params,
                    Err(_) => serde_json::Value::Object(Default::default()),
                };
                if let Err(reason) = send_request(
                    ctx.client,
                    ctx.next_request_id,
                    &mut pending,
                    methods::CUSTOM_SITES_LIST,
                    params,
                    PendingKind::Command(IpcCommand::CustomSitesList),
                    config.request_timeout,
                ) {
                    fail_pending(&mut pending, &ctx);
                    return SessionEnd::Disconnected {
                        reason,
                        was_connected: ctx.connected,
                    };
                }
                ctx.update(|state| state.custom_sites_loading = true);
                break;
            }
            // Внутренние follow-up команды (авто-проба после add/update/import,
            // диагностика после провала пробы) выполняются раньше команд UI.
            let next_command = match deferred.pop_front() {
                Some(command) => Ok(command),
                None => commands.try_recv(),
            };
            match next_command {
                Ok(command) => {
                    if !ctx.connected {
                        ctx.update(|state| {
                            state.push_notice(
                                ToastLevel::Error,
                                format!(
                                    "Служба недоступна — команда «{}» не отправлена",
                                    command.label_ru()
                                ),
                            );
                        });
                        continue;
                    }
                    // Пометка «команда отправлена» (спиннеры/disabled) — здесь,
                    // в фоновом потоке, а не в `IpcClient::send`, чтобы вызов
                    // `send` никогда не блокировался на мьютексе модели.
                    ctx.update(|state| mark_command_sent(state, &command));
                    let params = match command.params() {
                        Ok(params) => params,
                        Err(err) => {
                            ctx.update(|state| {
                                state.push_command_error(command.label_ru(), &err.to_string());
                            });
                            continue;
                        }
                    };
                    let method = command.method();
                    let timeout = if matches!(
                        command,
                        IpcCommand::DiagnoseSite { .. }
                            | IpcCommand::DiagnoseService { .. }
                            | IpcCommand::DiagnosticsDiagnose { .. }
                    ) {
                        config.request_timeout.max(DIAGNOSE_SITE_TIMEOUT)
                    } else if matches!(
                        command,
                        IpcCommand::DnsEnable { .. }
                            | IpcCommand::DnsDisable
                            | IpcCommand::DnsPoisonCheck
                    ) {
                        config.request_timeout.max(DNS_SHIELD_COMMAND_TIMEOUT)
                    } else if matches!(command, IpcCommand::TelegramHealthCheck) {
                        config.request_timeout.max(TELEGRAM_HEALTH_COMMAND_TIMEOUT)
                    } else if matches!(command, IpcCommand::TelegramSetCfDomain { .. }) {
                        config.request_timeout.max(TELEGRAM_SET_DOMAIN_TIMEOUT)
                    } else {
                        config.request_timeout
                    };
                    let label_kind = PendingKind::Command(command);
                    if let Err(reason) = send_request(
                        ctx.client,
                        ctx.next_request_id,
                        &mut pending,
                        method,
                        params,
                        label_kind,
                        timeout,
                    ) {
                        fail_pending(&mut pending, &ctx);
                        return SessionEnd::Disconnected {
                            reason,
                            was_connected: ctx.connected,
                        };
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    fail_pending(&mut pending, &ctx);
                    return SessionEnd::Stopped;
                }
            }
        }

        // 3. Ожидание очередной строки (не дольше poll_interval и ближайшего дедлайна).
        let mut wait = config.poll_interval;
        let now = Instant::now();
        for request in pending.values() {
            let remaining = request.deadline.saturating_duration_since(now);
            if remaining < wait {
                wait = remaining;
            }
        }
        if wait < Duration::from_millis(1) {
            wait = Duration::from_millis(1);
        }

        match ctx.client.recv_line(wait) {
            Ok(Some(line)) => {
                if let Some(end) = handle_line(&line, &mut pending, &mut deferred, &mut ctx) {
                    fail_pending(&mut pending, &ctx);
                    return end;
                }
            }
            Ok(None) => {}
            Err(PipeError::Disconnected) => {
                fail_pending(&mut pending, &ctx);
                return SessionEnd::Disconnected {
                    reason: "Связь со службой потеряна".to_owned(),
                    was_connected: ctx.connected,
                };
            }
            Err(error) => {
                fail_pending(&mut pending, &ctx);
                return SessionEnd::Disconnected {
                    reason: format!("Ошибка канала IPC: {error}"),
                    was_connected: ctx.connected,
                };
            }
        }
    }
}

fn handle_line(
    line: &str,
    pending: &mut HashMap<String, PendingRequest>,
    deferred: &mut VecDeque<IpcCommand>,
    ctx: &mut SessionContext<'_>,
) -> Option<SessionEnd> {
    let envelope: Envelope = match serde_json::from_str(line) {
        Ok(envelope) => envelope,
        Err(_) => return None,
    };
    if envelope.validate().is_err() {
        return None;
    }
    match envelope.kind {
        EnvelopeKind::Resp => handle_response(envelope, pending, deferred, ctx),
        EnvelopeKind::Evt => {
            handle_event(&envelope, ctx);
            None
        }
        EnvelopeKind::Cmd => None,
    }
}

fn handle_event(envelope: &Envelope, ctx: &mut SessionContext<'_>) {
    match envelope.method.as_str() {
        events::STATE => {
            if let Ok(event) = serde_json::from_value::<StateEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_state_event(event));
            }
        }
        events::SERVICE_STATUS => {
            if let Ok(event) = serde_json::from_value::<ServiceStatusEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_service_status(&event));
            }
        }
        events::PROBE_RESULT => {
            if let Ok(event) = serde_json::from_value::<ProbeResultEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_probe_event(event));
            }
        }
        events::LOG => {
            if let Ok(event) =
                serde_json::from_value::<perehod_common::LogEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.push_log(event));
            }
        }
        events::TOAST => {
            if let Ok(event) = serde_json::from_value::<ToastEvent>(envelope.params.clone()) {
                ctx.update(|state| state.push_toast(event));
            }
        }
        events::METRICS_PROGRESS => {
            if let Ok(event) =
                serde_json::from_value::<MetricsProgressEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_metrics_progress(event));
            }
        }
        events::METRICS_RESULT => {
            if let Ok(event) = serde_json::from_value::<MetricsResultEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_metrics_result(event.run));
            }
        }
        events::METRICS_ERROR => {
            if let Ok(event) = serde_json::from_value::<MetricsErrorEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_metrics_error(&event));
            }
        }
        events::OPTIMIZE_STATE => {
            if let Ok(event) = serde_json::from_value::<OptimizeStateEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_optimize_state_event(event.record));
            }
        }
        events::DNS_STATE => {
            if let Ok(event) = serde_json::from_value::<DnsStateEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_dns_status(event.status));
            }
        }
        events::IPV6_STATE => {
            if let Ok(event) = serde_json::from_value::<Ipv6StateEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_ipv6_status(event.status));
            }
        }
        events::PASSPORT_PROGRESS => {
            if let Ok(event) =
                serde_json::from_value::<PassportProgressEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_passport_progress(event));
            }
        }
        events::PASSPORT_RESULT => {
            if let Ok(event) =
                serde_json::from_value::<PassportResultEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_passport_result(event.report));
            }
        }
        events::PASSPORT_ERROR => {
            if let Ok(event) = serde_json::from_value::<PassportErrorEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_passport_error(&event));
            }
        }
        _ => {}
    }
}

fn response_error_text(params: &serde_json::Value) -> String {
    let Some(error_value) = params.get("error") else {
        return "ошибка службы".to_owned();
    };
    match serde_json::from_value::<ErrorBody>(error_value.clone()) {
        Ok(body) if !body.message.trim().is_empty() => body.message,
        Ok(body) => body.code.as_str().to_owned(),
        Err(_) => error_value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .filter(|message| !message.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "ошибка службы".to_owned()),
    }
}

fn response_error_code(params: &serde_json::Value) -> Option<ErrorCode> {
    let error_value = params.get("error")?;
    serde_json::from_value::<ErrorBody>(error_value.clone())
        .ok()
        .map(|body| body.code)
}

fn handle_response(
    envelope: Envelope,
    pending: &mut HashMap<String, PendingRequest>,
    deferred: &mut VecDeque<IpcCommand>,
    ctx: &mut SessionContext<'_>,
) -> Option<SessionEnd> {
    let request = pending.remove(&envelope.id)?;
    let ok = envelope
        .params
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !ok {
        let message = response_error_text(&envelope.params);
        let code = response_error_code(&envelope.params);
        match request.kind {
            PendingKind::Hello => {
                return Some(SessionEnd::Disconnected {
                    reason: format!("Служба отклонила подключение: {message}"),
                    was_connected: false,
                });
            }
            PendingKind::Subscribe => {
                return Some(SessionEnd::Disconnected {
                    reason: format!("Служба отклонила подписку на события: {message}"),
                    was_connected: false,
                });
            }
            PendingKind::Command(command) => {
                handle_command_failure(&command, &message, code, ctx);
                return None;
            }
        }
    }

    let result = envelope
        .params
        .get("result")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    match request.kind {
        PendingKind::Hello => {
            let hello = match serde_json::from_value::<HelloResult>(result) {
                Ok(hello) => hello,
                Err(_) => {
                    return Some(SessionEnd::Disconnected {
                        reason: "Некорректный ответ службы на hello".to_owned(),
                        was_connected: false,
                    });
                }
            };
            ctx.update(|state| state.apply_hello(hello));
            let subscribe = match serde_json::to_value(SubscribeParams {
                topics: ctx.config.subscribe_topics.clone(),
            }) {
                Ok(params) => params,
                Err(err) => {
                    return Some(SessionEnd::Disconnected {
                        reason: format!("ошибка формирования subscribe: {err}"),
                        was_connected: false,
                    });
                }
            };
            if let Err(reason) = send_request(
                ctx.client,
                ctx.next_request_id,
                pending,
                methods::SUBSCRIBE,
                subscribe,
                PendingKind::Subscribe,
                ctx.config.request_timeout,
            ) {
                return Some(SessionEnd::Disconnected {
                    reason,
                    was_connected: false,
                });
            }
        }
        PendingKind::Subscribe => {
            if serde_json::from_value::<OkResult>(result).is_err() {
                return Some(SessionEnd::Disconnected {
                    reason: "Некорректный ответ службы на subscribe".to_owned(),
                    was_connected: false,
                });
            }
            ctx.connected = true;
            ctx.update(|state| state.set_connection(ConnectionState::Connected));
            // Сразу запрашиваем снимок состояния, чтобы заполнить экраны.
            if let Err(reason) = send_request(
                ctx.client,
                ctx.next_request_id,
                pending,
                methods::GET_STATE,
                empty_params(),
                PendingKind::Command(IpcCommand::GetState),
                ctx.config.request_timeout,
            ) {
                return Some(SessionEnd::Disconnected {
                    reason,
                    was_connected: true,
                });
            }
        }
        PendingKind::Command(command) => {
            let mut follow_up = None;
            apply_command_result(command, result, ctx, &mut follow_up);
            if let Some(follow_up) = follow_up {
                deferred.push_back(follow_up);
            }
        }
    }
    None
}

fn empty_params() -> serde_json::Value {
    serde_json::to_value(EmptyParams {}).unwrap_or(serde_json::Value::Null)
}

fn apply_command_result(
    command: IpcCommand,
    result: serde_json::Value,
    ctx: &SessionContext<'_>,
    follow_up: &mut Option<IpcCommand>,
) {
    match command {
        IpcCommand::SetMode(mode) => match serde_json::from_value::<StateResult>(result) {
            Ok(response) => ctx.update(|state| {
                state.apply_core_state(response.state);
                if let Some(snapshot) = &mut state.snapshot {
                    snapshot.mode = mode;
                }
            }),
            Err(err) => ctx.update(|state| {
                state.push_command_error("смена состояния", &err.to_string());
            }),
        },
        IpcCommand::Pause { .. } => match serde_json::from_value::<StateResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_core_state(response.state)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("смена состояния", &err.to_string());
            }),
        },
        IpcCommand::SetQuicPolicy(_) => {
            match serde_json::from_value::<SetQuicPolicyResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.apply_quic_policy(response.policy);
                    state.push_notice(
                        ToastLevel::Info,
                        crate::view_model::quic_policy_changed_notice(response.policy),
                    );
                }),
                Err(err) => ctx.update(|state| {
                    state.quic_pending = false;
                    state.push_command_error("смена политики QUIC", &err.to_string());
                }),
            }
        }
        IpcCommand::SetService { .. } => match serde_json::from_value::<SetServiceResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_service(response.service)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("настройка сервиса", &err.to_string());
            }),
        },
        IpcCommand::PickStrategy { .. } => {
            match serde_json::from_value::<PickStrategyResult>(result) {
                Ok(response) => ctx.update(|state| state.set_job(response.job_id)),
                Err(err) => ctx.update(|state| {
                    state.push_command_error("подбор стратегии", &err.to_string());
                }),
            }
        }
        IpcCommand::CancelPick => match serde_json::from_value::<PickCancelResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_pick_cancel_result(response)),
            Err(err) => ctx.update(|state| {
                state.pick_cancel_requested = false;
                state.push_command_error("отмена подбора", &err.to_string());
            }),
        },
        IpcCommand::ProbeService { id } => {
            match serde_json::from_value::<ProbeServiceResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.apply_service_probe_result(&id, response.result);
                }),
                Err(err) => ctx.update(|state| {
                    state.push_command_error(
                        "проверка сервиса",
                        &format!("некорректный ответ службы: {err}"),
                    );
                }),
            }
        }
        IpcCommand::GetState => match serde_json::from_value::<GetStateResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_state(response)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("запрос состояния", &err.to_string());
            }),
        },
        IpcCommand::GetDiagnostics => match serde_json::from_value::<DiagnosticsResult>(result) {
            Ok(response) => ctx.update(|state| {
                state.diagnostics_loading = false;
                state.apply_diagnostics(response);
            }),
            Err(err) => ctx.update(|state| {
                state.diagnostics_loading = false;
                state.push_command_error("запрос диагностики", &err.to_string());
            }),
        },
        IpcCommand::ExportReport => match serde_json::from_value::<ExportReportResult>(result) {
            Ok(response) => ctx.update(|state| {
                state.report_loading = false;
                state.apply_export_report(response);
            }),
            Err(err) => ctx.update(|state| {
                state.report_loading = false;
                state.push_command_error("сбор отчёта", &err.to_string());
            }),
        },
        IpcCommand::StopDaemon => {
            if serde_json::from_value::<OkResult>(result).is_ok() {
                ctx.update(|state| {
                    state.push_notice(ToastLevel::Info, "Команда остановки службы выполнена");
                });
            } else {
                ctx.update(|state| {
                    state.push_command_error("остановка службы", "некорректный ответ службы");
                });
            }
        }
        IpcCommand::TelegramConnect | IpcCommand::TelegramDisconnect => {
            match serde_json::from_value::<TelegramStateResult>(result) {
                Ok(response) => {
                    ctx.update(|state| {
                        state.telegram_pending = false;
                        state.apply_telegram_state(response.state);
                    });
                    // Обновить понятный статус/подсказки после смены состояния моста.
                    *follow_up = Some(IpcCommand::TelegramSmartStatus);
                }
                Err(err) => ctx.update(|state| {
                    state.telegram_pending = false;
                    state.push_command_error("состояние Telegram", &err.to_string());
                }),
            }
        }
        IpcCommand::TelegramSmartStatus => {
            match serde_json::from_value::<TelegramSmartStatusResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_telegram_smart(response.status)),
                Err(err) => ctx.update(|state| {
                    state.apply_telegram_smart_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::TelegramHealthCheck => {
            match serde_json::from_value::<TelegramSmartStatusResult>(result) {
                Ok(response) => {
                    let line =
                        crate::view_model::telegram_cf_health_line(&response.status.cf_health);
                    ctx.update(|state| {
                        state.apply_telegram_smart(response.status);
                        state.push_notice(ToastLevel::Info, line);
                    });
                }
                Err(err) => ctx.update(|state| {
                    state.apply_telegram_health_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::TelegramSetCfDomain { ref domain } => {
            match serde_json::from_value::<TelegramSmartStatusResult>(result) {
                Ok(response) => {
                    let text = match domain {
                        Some(domain) => format!("Домен Cloudflare сохранён: {domain}"),
                        None => "Домен Cloudflare сброшен на домен по умолчанию".to_owned(),
                    };
                    ctx.update(|state| {
                        state.apply_telegram_smart(response.status);
                        state.push_notice(ToastLevel::Info, text);
                    });
                }
                Err(err) => ctx.update(|state| {
                    state.apply_telegram_cf_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::DiagnosticsDiagnose { .. } => {
            match serde_json::from_value::<DiagnosisReport>(result) {
                Ok(report) => ctx.update(|state| state.apply_diagnose_report(report)),
                Err(err) => ctx.update(|state| {
                    state.apply_diagnose_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::TelegramGetLink => {
            match serde_json::from_value::<TelegramGetLinkResult>(result) {
                Ok(response) => {
                    ctx.update(|state| state.telegram_pending = false);
                    // Ссылка содержит секрет: не сохраняем её в модели и не логируем.
                    if let Some(callback) = &ctx.config.on_telegram_link {
                        callback(response);
                    }
                }
                Err(err) => ctx.update(|state| {
                    state.telegram_pending = false;
                    state.push_command_error("получение ссылки Telegram", &err.to_string());
                }),
            }
        }
        IpcCommand::ProxyImport(_) | IpcCommand::ProxyRefreshSubscription => {
            match serde_json::from_value::<perehod_common::ProxySubscriptionResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.subscription_pending = false;
                    state.push_notice(
                        ToastLevel::Info,
                        format!(
                            "Подписка «{}»: серверов {}, пропущено {}",
                            response.view.display_name,
                            response.view.servers_count,
                            response.view.skipped.len()
                        ),
                    );
                }),
                Err(err) => ctx.update(|state| {
                    state.subscription_pending = false;
                    state.push_command_error("подписка", &err.to_string());
                }),
            }
        }
        IpcCommand::ProxyRemoveSubscription => match serde_json::from_value::<OkResult>(result) {
            Ok(_) => ctx.update(|state| {
                state.subscription_pending = false;
                state.push_notice(ToastLevel::Info, "Подписка удалена");
            }),
            Err(err) => ctx.update(|state| {
                state.subscription_pending = false;
                state.push_command_error("удаление подписки", &err.to_string());
            }),
        },
        IpcCommand::CustomSitesList => {
            match serde_json::from_value::<CustomSitesListResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_custom_sites(response.sites)),
                Err(err) => ctx.update(|state| {
                    state.apply_custom_sites_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::CustomSiteAdd { name, kind, .. } => {
            match serde_json::from_value::<CustomSiteResult>(result) {
                Ok(response) => {
                    let probe_id = response.site.id.clone();
                    ctx.update(|state| {
                        state.custom_site_probing = Some(probe_id.clone());
                        state.apply_custom_sites(response.sites);
                        state.apply_custom_site_added(name, kind);
                    });
                    // Авто-проба добавленной записи (классификация проблемы ниже).
                    *follow_up = Some(IpcCommand::CustomSiteProbe { id: probe_id });
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_add_pending = false;
                    state.custom_site_add_error = Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::CustomSiteUpdate { .. } => {
            match serde_json::from_value::<CustomSiteResult>(result) {
                Ok(response) => {
                    let updated = response.site.clone();
                    let probe_id = updated.id.clone();
                    ctx.update(|state| {
                        state.apply_custom_sites(response.sites);
                        state.apply_custom_site_updated(updated.id, updated.name, updated.kind);
                        state.custom_site_probing = Some(probe_id.clone());
                    });
                    *follow_up = Some(IpcCommand::CustomSiteProbe { id: probe_id });
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_update_pending = None;
                    state.custom_site_update_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::CustomSitesExport => {
            match serde_json::from_value::<CustomSiteExportResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_custom_site_export(response)),
                Err(err) => ctx.update(|state| {
                    state.custom_site_export_pending = false;
                    state.custom_site_export_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::CustomSiteImport { .. } => {
            match serde_json::from_value::<CustomSiteImportResult>(result) {
                Ok(response) => {
                    let mut first_new = None;
                    ctx.update(|state| {
                        let old_ids: std::collections::HashSet<String> = state
                            .custom_sites
                            .iter()
                            .map(|site| site.id.clone())
                            .collect();
                        first_new = response
                            .sites
                            .iter()
                            .find(|site| !old_ids.contains(&site.id))
                            .map(|site| site.id.clone());
                        if let Some(id) = &first_new {
                            state.custom_site_probing = Some(id.clone());
                        }
                        let report = CustomSiteImportReport {
                            added: response.added,
                            skipped: response.skipped,
                            reasons: response.reasons,
                        };
                        state.apply_custom_site_import(response.sites, report);
                    });
                    if let Some(id) = first_new {
                        *follow_up = Some(IpcCommand::CustomSiteProbe { id });
                    }
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_import_pending = false;
                    state.custom_site_import_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::CustomSitePresets => {
            match serde_json::from_value::<CustomSitePresetsResult>(result) {
                Ok(response) => {
                    ctx.update(|state| state.apply_custom_site_presets(response.presets))
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_presets_loading = false;
                    state.custom_site_presets_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::DiagnoseSite { site_id, .. } => {
            match serde_json::from_value::<DiagnosisReport>(result) {
                Ok(report) => {
                    ctx.update(|state| state.apply_custom_site_verdict(site_id, report.verdict))
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_diagnosing = None;
                    state.push_command_error("уточнение причины блокировки", &err.to_string());
                }),
            }
        }
        IpcCommand::MetricsGetState => {
            match serde_json::from_value::<MetricsGetStateResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_metrics_get_state(response)),
                Err(err) => ctx.update(|state| {
                    state.optimize.metrics_loading = false;
                    state.optimize.metrics_loaded = true;
                    state.optimize.metrics_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::MetricsHistory { .. } => {
            match serde_json::from_value::<MetricsHistoryResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_metrics_history(response)),
                Err(err) => ctx.update(|state| {
                    state.optimize.history_loading = false;
                    state.optimize.history_loaded = true;
                    state.optimize.history_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::MetricsCompare { a, b } => {
            match serde_json::from_value::<CompareResult>(result) {
                Ok(response) => {
                    ctx.update(|state| state.apply_metrics_compare(response, (a, b)));
                }
                Err(err) => ctx.update(|state| {
                    state.optimize.compare_loading = false;
                    state.optimize.compare_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::MetricsRun { suite, .. } => {
            match serde_json::from_value::<MetricsRunResult>(result) {
                Ok(response) => {
                    ctx.update(|state| state.apply_metrics_run_accepted(response.job_id, suite))
                }
                Err(err) => ctx.update(|state| {
                    state
                        .optimize
                        .apply_metrics_run_failure(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::OptimizePlan { .. } => {
            match serde_json::from_value::<OptimizePlanResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_optimize_plan(response)),
                Err(err) => ctx.update(|state| {
                    state.optimize.plan_loading = false;
                    state.optimize.plan_loaded = true;
                    state.optimize.auto_plan = false;
                    state.optimize.plan_error = Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::OptimizeApply { .. } => {
            match serde_json::from_value::<OptimizeApplyResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_optimize_apply(response)),
                Err(err) => ctx.update(|state| {
                    state.optimize.apply_pending = None;
                    state.optimize.optimize_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::OptimizeKeep { .. } | IpcCommand::OptimizeRollback { .. } => {
            match serde_json::from_value::<OptimizeRecordResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_optimize_record(response.record)),
                Err(err) => ctx.update(|state| {
                    state.optimize.keep_pending = false;
                    state.optimize.rollback_pending = false;
                    state.optimize.optimize_error =
                        Some(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::OptimizeStatus => {
            match serde_json::from_value::<OptimizeStatusResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_optimize_status(response)),
                Err(err) => ctx.update(|state| {
                    state.optimize.optimize_loading = false;
                    state.push_command_error("запрос статуса оптимизации", &err.to_string());
                }),
            }
        }
        IpcCommand::AppFilterStatus => {
            match serde_json::from_value::<AppFilterStatusResult>(result) {
                Ok(status) => ctx.update(|state| state.apply_app_filter_status(status)),
                Err(err) => ctx.update(|state| {
                    state
                        .optimize
                        .apply_app_filter_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::AppFilterSet { .. } => {
            match serde_json::from_value::<AppFilterSetResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.apply_app_filter_status(response.status);
                }),
                Err(err) => ctx.update(|state| {
                    state.optimize.app_filter_pending = false;
                    state
                        .optimize
                        .apply_app_filter_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::DnsStatus => match serde_json::from_value::<DnsStatusView>(result) {
            Ok(status) => ctx.update(|state| state.apply_dns_status(status)),
            Err(err) => ctx.update(|state| {
                state
                    .optimize
                    .apply_dns_error(format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::DnsEnable { .. } | IpcCommand::DnsDisable => {
            match serde_json::from_value::<DnsStatusResult>(result) {
                Ok(response) => {
                    let enabled = response.status.enabled;
                    let state_name = response.status.state;
                    ctx.update(|state| {
                        state.apply_dns_status(response.status);
                        let text = if enabled {
                            format!(
                                "DNS-щит включён ({})",
                                crate::view_model::dns_state_label(state_name)
                            )
                        } else if state_name == perehod_common::DnsShieldState::Error {
                            "DNS-щит выключен с ошибкой — проверьте статус".to_owned()
                        } else {
                            "DNS-щит выключен, прежние DNS возвращены".to_owned()
                        };
                        state.push_notice(ToastLevel::Info, text);
                    });
                }
                Err(err) => ctx.update(|state| {
                    state
                        .optimize
                        .apply_dns_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::DnsFlush => match serde_json::from_value::<DnsFlushResult>(result) {
            Ok(response) => ctx.update(|state| state.optimize.apply_dns_flush(response.cleared)),
            Err(err) => ctx.update(|state| {
                state
                    .optimize
                    .apply_dns_error(format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::DnsPoisonCheck => {
            match serde_json::from_value::<DnsPoisonCheckResult>(result) {
                Ok(response) => ctx.update(|state| {
                    let summary = crate::view_model::dns_poison_short(&response.result);
                    state.optimize.apply_dns_poison_check(response.result);
                    state.push_notice(ToastLevel::Info, summary);
                }),
                Err(err) => ctx.update(|state| {
                    state
                        .optimize
                        .apply_dns_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::Ipv6Status => match serde_json::from_value::<Ipv6StatusView>(result) {
            Ok(status) => ctx.update(|state| state.apply_ipv6_status(status)),
            Err(err) => ctx.update(|state| {
                state.apply_ipv6_error(format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::Ipv6SetPolicy { .. } => {
            match serde_json::from_value::<Ipv6StatusView>(result) {
                Ok(status) => {
                    let notice = crate::view_model::ipv6_policy_changed_notice(&status);
                    ctx.update(|state| {
                        state.apply_ipv6_status(status);
                        state.push_notice(ToastLevel::Info, notice);
                    });
                }
                Err(err) => ctx.update(|state| {
                    state.apply_ipv6_error(format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::PassportGet => match serde_json::from_value::<PassportGetResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_passport_get(response)),
            Err(err) => ctx.update(|state| {
                state.apply_passport_get_error(&format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::PassportScan {
            fast,
            include_custom,
        } => match serde_json::from_value::<PassportScanResult>(result) {
            Ok(response) => ctx.update(|state| {
                state.apply_passport_scan_accepted(response, fast, include_custom);
            }),
            Err(err) => ctx.update(|state| {
                state.apply_passport_scan_error(&format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::PassportExport { .. } => {
            match serde_json::from_value::<PassportExportResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_passport_export(response)),
                Err(err) => ctx.update(|state| {
                    state.apply_passport_export_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::PassportInvalidate => {
            match serde_json::from_value::<PassportInvalidateResult>(result) {
                Ok(response) => ctx.update(|state| {
                    if response.removed {
                        state.passport.report = None;
                        state.passport.history.clear();
                        state.passport.loaded = true;
                        state.push_notice(ToastLevel::Info, "Кэш паспорта очищен");
                    }
                }),
                Err(err) => ctx.update(|state| {
                    state.push_command_error(
                        "очистка кэша паспорта",
                        &format!("некорректный ответ службы: {err}"),
                    );
                }),
            }
        }
        IpcCommand::CustomSiteRemove { .. } => {
            match serde_json::from_value::<CustomSitesListResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.custom_site_removing = None;
                    state.apply_custom_sites(response.sites);
                }),
                Err(err) => ctx.update(|state| {
                    state.custom_site_removing = None;
                    state.push_command_error("удаление сайта", &err.to_string());
                }),
            }
        }
        IpcCommand::CustomSiteSetEnabled { .. } => {
            match serde_json::from_value::<CustomSiteResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.custom_site_toggling = None;
                    state.apply_custom_sites(response.sites);
                }),
                Err(err) => ctx.update(|state| {
                    state.custom_site_toggling = None;
                    state.push_command_error("переключение сайта", &err.to_string());
                }),
            }
        }
        IpcCommand::CustomSiteProbe { id } => {
            match serde_json::from_value::<ProbeServiceResult>(result) {
                Ok(response) => {
                    let failed = matches!(response.result, ProbeResult::Fail { .. });
                    let record = ProbeRecord {
                        service_id: id.clone(),
                        probe: MANUAL_PROBE_NAME.to_owned(),
                        result: response.result,
                        at: None,
                    };
                    let mut diagnose_url = None;
                    let site_id = id.clone();
                    ctx.update(|state| {
                        state.apply_custom_site_probe(site_id.clone(), record);
                        if failed {
                            if let Some(domain) = state
                                .custom_site(&site_id)
                                .and_then(|site| site.domains.first())
                                .cloned()
                            {
                                state.custom_site_diagnosing = Some(site_id.clone());
                                diagnose_url = Some(format!("https://{domain}/"));
                            }
                        }
                    });
                    // После провала пробы уточняем причину (IP-блок/SNI/…) через
                    // `diagnose` по URL первого домена; вердикт покажет подсказку.
                    if let Some(url) = diagnose_url {
                        *follow_up = Some(IpcCommand::DiagnoseSite { site_id: id, url });
                    }
                }
                Err(err) => ctx.update(|state| {
                    state.custom_site_probing = None;
                    state.push_command_error("проверка сайта", &err.to_string());
                }),
            }
        }
        IpcCommand::ScenariosList => match serde_json::from_value::<ScenariosListResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_scenarios_list(response)),
            Err(err) => ctx.update(|state| {
                state.apply_scenarios_error(format!("некорректный ответ службы: {err}"));
            }),
        },
        IpcCommand::ScenariosPreview { .. } => {
            match serde_json::from_value::<ScenarioPreviewResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_scenario_preview(response.preview)),
                Err(err) => ctx.update(|state| {
                    state
                        .apply_scenario_preview_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::ScenariosApply { .. } => {
            match serde_json::from_value::<ScenarioApplyResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_scenario_apply(response)),
                Err(err) => ctx.update(|state| {
                    state.apply_scenario_apply_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::DiagnoseService {
            service,
            onboarding,
        } => match serde_json::from_value::<DiagnosisReport>(result) {
            Ok(report) => ctx.update(|state| {
                let verdict_text = report.verdict_text_ru.clone();
                state.apply_service_diagnose(&service, report);
                if !onboarding {
                    state.push_notice(
                        ToastLevel::Info,
                        format!(
                            "{}: {}",
                            crate::view_model::service_title(&service),
                            verdict_text
                        ),
                    );
                }
            }),
            Err(err) => ctx.update(|state| {
                state.apply_service_diagnose_error(
                    &service,
                    onboarding,
                    &format!("некорректный ответ службы: {err}"),
                );
            }),
        },
        IpcCommand::NetworkProfiles => {
            match serde_json::from_value::<NetworkProfilesResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_network_profiles(response)),
                Err(_) => ctx.update(|state| state.apply_network_profiles_error()),
            }
        }
        IpcCommand::StrategyFragments => {
            match serde_json::from_value::<StrategyFragmentsResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_strategy_fragments(response)),
                Err(err) => ctx.update(|state| {
                    state.apply_strategy_fragments_error(format!(
                        "некорректный ответ службы: {err}"
                    ));
                }),
            }
        }
        IpcCommand::StrategyPreview { .. } => {
            match serde_json::from_value::<StrategyPreviewResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_strategy_preview(response)),
                Err(err) => ctx.update(|state| {
                    state
                        .apply_strategy_preview_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
        IpcCommand::StrategyRecompose { .. } => {
            match serde_json::from_value::<StrategyRecomposeResult>(result) {
                Ok(response) => {
                    ctx.update(|state| state.apply_strategy_recompose_accepted(response))
                }
                Err(err) => ctx.update(|state| {
                    state.apply_strategy_recompose_error(
                        &format!("некорректный ответ службы: {err}"),
                        false,
                    );
                }),
            }
        }
        IpcCommand::MobileExportProfile => {
            match serde_json::from_value::<MobileExportResult>(result) {
                Ok(response) => {
                    // config_json содержит секреты подписки: сразу пишем в файл и не
                    // сохраняем в модели/логах; в модель попадают только путь и метаданные.
                    let target_path = match &ctx.config.mobile_export_dir {
                        Some(directory) => {
                            Ok(crate::mobile_export::mobile_export_path_in(directory))
                        }
                        None => crate::mobile_export::default_mobile_export_path(),
                    };
                    let outcome = match target_path {
                        Ok(path) => {
                            crate::mobile_export::write_mobile_profile(&path, &response.config_json)
                                .map(|()| path)
                        }
                        Err(message) => Err(message),
                    };
                    match outcome {
                        Ok(path) => ctx.update(|state| {
                            state.apply_mobile_export_success(MobileExportInfo {
                                path: path.display().to_string(),
                                filename: response.filename,
                                servers_count: response.servers_count,
                                proxy_domains_count: response.proxy_domains_count,
                            });
                        }),
                        Err(message) => {
                            ctx.update(|state| state.apply_mobile_export_error(&message));
                        }
                    }
                }
                Err(err) => ctx.update(|state| {
                    state.apply_mobile_export_error(&format!("некорректный ответ службы: {err}"));
                }),
            }
        }
    }
}

/// Таймаут IPC-запроса `diagnose` для классификации проблемного своего сайта.
const DIAGNOSE_SITE_TIMEOUT: Duration = Duration::from_secs(20);
/// Таймаут команд DNS-щита (`enable`/`disable`/`poison_check`).
const DNS_SHIELD_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// Таймаут ручной проверки CF-фронтов Telegram (`telegram.health_check`).
const TELEGRAM_HEALTH_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// Таймаут смены CF-домена Telegram (запись конфига + перезапуск моста).
const TELEGRAM_SET_DOMAIN_TIMEOUT: Duration = Duration::from_secs(25);
