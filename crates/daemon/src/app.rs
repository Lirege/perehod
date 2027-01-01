//! Ядро демона: разделяемое состояние, фоновый цикл, очередь NetGuard,
//! persist `state.json`/`config.json`, шина событий IPC и запуск `run_daemon`.
//!
//! Потоки:
//! - главный поток (служба/консоль) ждёт завершения фонового цикла по
//!   [`ShutdownSignal`], затем выполняет graceful shutdown;
//! - фоновый цикл `perehod-daemon-loop` каждые 500 мс вызывает
//!   `network_tick` (watcher сети: лёгкий read-only опрос источника раз в 3 с,
//!   debounce 1 с, профиль сети из `network-profiles.json`, отмена активного
//!   подбора и автоподбор по профилю новой сети) и `tick_once` (health —
//!   оркестратор сам гейтит 45 с и в Off/Paused/SafeMode ничего не делает);
//!   при скачке системного времени > 90 с (сон/пробуждение) сеть проверяется
//!   немедленно;
//! - потоки IPC-клиентов (`perehod-win::pipe`) диспетчеризуют команды;
//! - поток задачи `pick_strategy` (возвращает `job_id` сразу).
//!
//! Мьютекс [`DaemonCore`] удерживается на время долгих операций (пробы,
//! автоподбор). `get_state`/`get_diagnostics` не блокируются: при занятом
//! мьютексе они отдают последний кэш [`CachedView`], обновляемый после каждой
//! мутации и каждого значимого тика.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use perehod_common::ipc::events;
use perehod_common::redact::redact_text;
use perehod_common::scenario::{
    apply_scenario_to_config, build_scenario_preview, scenario_changes_effective_config,
    scenario_services_differ,
};
use perehod_common::{
    build_telegram_smart_status, effective_ipv6_mode, effective_prefer_ipv4_domains,
    ipv6_status_hint, ipv6_target_domains, validate_app_filter_config, validate_cf_domain,
    validate_ipv6_policy_domains, AppFilterConfig, AppFilterPresetView, AppFilterSetParams,
    AppFilterSetResult, AppFilterStatusResult, AppPreset, BackupKind, CompareResult, Config,
    CoreState, CustomSiteExportResult, CustomSiteImportResult, CustomSiteKind,
    CustomSitePresetsResult, CustomSiteResult, CustomSitesListResult, DaemonPaths, DiagnosisReport,
    DiagnosticsResult, DnsBenchmarkResult, DnsEnableParams, DnsFlushResult, DnsGuardConfig,
    DnsPoisonCheckResult, DnsStateEvent, DnsStatusResult, DnsStatusView, EngineManifest,
    EngineProcessStatus, EngineStatus, Envelope, ErrorBody, ErrorCode, ExportReportResult,
    FragmentView, GetStateDnsGuard, GetStateResult, IncidentSummaryView, Ipv6SetPolicyParams,
    Ipv6StateEvent, Ipv6StatusView, LogEvent, LogLevel, MeasurementKind, MeasurementRunSummary,
    MeasurementSnapshot, MetricsErrorEvent, MetricsGetStateResult, MetricsHistoryResult,
    MetricsJobState, MetricsJobView, MetricsProgressEvent, MetricsResultEvent, MetricsRunParams,
    MetricsRunResult, MobileExportResult, Mode, NetworkObservation, NetworkProfilesResult,
    NetworkRenameProfileResult, PassportCustomTarget, PassportErrorEvent, PassportExportParams,
    PassportExportResult, PassportGetResult, PassportInvalidateResult, PassportJobState,
    PassportJobView, PassportProgressEvent, PassportReport, PassportResultEvent,
    PassportScanParams, PassportScanResult, PickCancelResult, PickProgress, PickProgressState,
    PickStrategyResult, ProbeDef, ProbeKind, ProbeRecord, ProbeResult, ProbeResultEvent,
    ProbeServiceResult, ProxyServer, ProxySubscriptionResult, QuicPolicy, RouteSnapshot,
    ScenarioApplyResult, ScenarioDef, ScenarioPreview, ScenariosListResult, ServiceDef,
    ServiceRoute, SetQuicPolicyResult, SetServiceResult, State, StateEvent, StateResult,
    StrategyFragmentsResult, StrategyPreviewResult, StrategyProfile, StrategyRecipe,
    StrategyRecomposeResult, SubscribeTopic, SubscriptionInput, SubscriptionStatusView,
    TelegramBridgeState, TelegramCfHealth, TelegramGetLinkResult, TelegramSmartStatusResult,
    TelegramStateResult, TelegramStatusView, ToastEvent, ToastLevel,
};
use perehod_core::dns_bench::DnsBenchOptions;
use perehod_core::orchestrator::{
    CanaryTickResult, CoreEvent, DpiEngine, HealthTickResult, NetGuardAction, Orchestrator,
    OrchestratorError, PickOutcome, PickProgressUpdate, ProbeExecutor, ProxyStub, StandbyOutcome,
};
use perehod_core::probes::ProbeEngine;
use perehod_core::scoring::probe_pass;
use perehod_core::SCORING_RUNS;
use perehod_engines::dpi::Winws2Capability;
use perehod_mobile_core::{build_mobile_config, normalized_options, MobileOptions};
use perehod_win::mutex::{AcquireError, SingleInstance};
use perehod_win::netguard::{
    capture_default_route, capture_dns_servers, capture_system_snapshot, cleanup_our_windivert,
    read_snapshot_file, remove_snapshot_file, restore_snapshot, save_snapshot_file, NetSnapshot,
};
use perehod_win::pipe::{ClientId, ClientIdentity, PipeServerHandle};
use perehod_win::preflight::{detect_conflicts_system, PreflightReport};
use perehod_win::process::SystemCommandRunner;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tracing_subscriber::filter::LevelFilter;

use crate::app_presets::load_app_presets;
use crate::cli::RunOptions;
use crate::config::{resolve_paths, ConfigStore};
use crate::custom_sites::{custom_site_presets_result, CustomSitesStore, UserListSyncOutcome};
use crate::diagnose_runtime::{DiagnoseRunner, SystemDiagnoseRunner};
use crate::dns_shield_runtime::{
    validate_listen_port, validate_prefer_ipv4_domains, validate_upstreams, DnsShieldRuntime,
    DnsSystemBackend, LiveShieldEngineFactory, ShieldEngineFactory, SystemDnsControl,
};
use crate::incidents::{count_incidents_24h, recent_incident_summaries, write_incident};
use crate::logging::{init_logging, parse_log_level, read_log_tail, LOG_LEVEL_ENV};
use crate::metrics_runtime::{
    execute_metrics_job, plan_from_params, MetricsBackend, MetricsRunPlan, SystemMetricsBackend,
    METRICS_JOB_THREAD_NAME, STAGE_DONE, STAGE_ERROR,
};
use crate::metrics_store::MetricsStore;
use crate::network_profiles::{
    system_ipv6_probe, Ipv6Probe, Ipv6ProbeOutcome, NetworkProfilesStore, NetworkSource,
    NetworkWatch, SystemNetworkSource, WatchOutcome,
};
use crate::optimize_runtime::{OptimizeRuntime, OptimizeSystemBackend, SystemOptimizeBackend};
use crate::passport_runtime::{
    execute_passport_job, PassportBackend, SystemPassportBackend, PASSPORT_JOB_THREAD_NAME,
    STAGE_CLASSIFY as PASSPORT_STAGE_CLASSIFY, STAGE_DONE as PASSPORT_STAGE_DONE,
    STAGE_ERROR as PASSPORT_STAGE_ERROR,
};
use crate::passport_store::PassportStore;
use crate::proxy_runtime::{ProxyAdmin, ProxyAdminError, RuntimeProxy};
use crate::reapply_queue::{ReapplyKind, ReapplyQueue, ReapplyRequest};
use crate::report::{engine_report_entries, write_report, ReportData, REPORT_LOG_TAIL_BYTES};
use crate::runtime::{load_fragment_library, load_seed, CoreDpiEngine, DpiEngineDiagnostics};
use crate::telegram_health::{
    health_check_due, health_hosts, health_log_line, load_health, normalize_probe_results,
    save_health, SystemTelegramCfProber, TelegramCfProber,
};
use crate::telegram_runtime::{TelegramAdmin, TelegramRuntime};
use crate::util::format_rfc3339;

/// Ёмкость кольцевого буфера последних проб для диагностики.
pub const PROBE_LOG_CAPACITY: usize = 200;
/// Период фонового цикла (health-тик и проверка shutdown).
pub const TICK_INTERVAL: Duration = Duration::from_millis(500);
/// Интервал проверок сервисов, идущих через VPN-фолбэк (сек).
pub const PROXY_HEALTH_INTERVAL_SECS: u64 = 45;
/// Каждый N-й цикл проверки VPN включает `youtube_video`.
pub const PROXY_HEALTH_VIDEO_EVERY: u32 = 3;
/// Интервал проверки процессов античитов (сек).
pub const ANTICHEAT_CHECK_INTERVAL_SECS: u64 = 5;
/// Период перепроверки рабочего IPv6 в сети (сек, не чаще 60–120 с).
pub const IPV6_PROBE_INTERVAL_SECS: u64 = 90;

/// Последний известный результат определения IPv6 в сети (in-memory).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Ipv6DetectedState {
    global: bool,
    working: Option<bool>,
}
/// Список процессов античитов/игровых защит (нижний регистр): при обнаружении
/// обход автоматически приостанавливается (Direct).
pub const ANTICHEAT_PROCESSES: &[&str] = &[
    "vgc.exe",
    "vgtray.exe",
    "faceitclient.exe",
    "faceit.exe",
    "esea.exe",
    "eseaclient.exe",
];

/// Ищет запущенный процесс античита в списке имён (нижний регистр).
pub fn detect_anticheat(process_names: &[String]) -> Option<String> {
    for name in process_names {
        let lower = name.to_ascii_lowercase();
        if ANTICHEAT_PROCESSES.contains(&lower.as_str()) {
            return Some(lower);
        }
    }
    None
}
/// Скачок системного времени между тиками, считающийся пробуждением после сна.
pub const WAKE_TIME_JUMP_THRESHOLD: Duration = Duration::from_secs(90);
/// Пауза перед остановкой IPC-сервера, чтобы клиентские потоки дописали очередь
/// ответов (в частности `stop_daemon`).
pub const SHUTDOWN_RESPONSE_GRACE: Duration = Duration::from_millis(100);
/// Задержка запроса shutdown после отправки ответа `stop_daemon`.
pub const STOP_DAEMON_DELAY: Duration = Duration::from_millis(80);
/// Таймаут HTTP-пробы пользовательского сайта/приложения (`custom_sites.probe`), мс.
pub const CUSTOM_SITE_PROBE_TIMEOUT_MS: u32 = 5000;
/// Ёмкость кольцевого буфера последних строк лога для инцидентов.
pub const INCIDENT_LOG_RING_CAPACITY: usize = 20;
/// Окно дедупликации одинаковых инцидентов (защита от шторма записи на диск), сек.
pub const INCIDENT_DEDUP_WINDOW_SECS: u64 = 30;

/// Имя файла, предлагаемое для экспортированного мобильного профиля.
pub const MOBILE_PROFILE_FILENAME: &str = "perehod-mobile.json";
/// Версия сохранённой подписки в DPAPI-хранилище (`RuntimeProxy`).
const STORED_SUBSCRIPTION_VERSION: u32 = 1;
/// Минимальный срез сохранённой подписки для экспорта (только серверы).
#[derive(Deserialize)]
struct StoredSubscriptionServers {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    servers: Vec<ProxyServer>,
}

/// Имя single-instance мьютекса для штатного режима службы.
pub const SERVICE_MUTEX_NAME: &str = "Global\\PerehodDaemon";

/// Ошибка запуска демона (`run_daemon`).
#[derive(Debug, Error)]
pub enum DaemonRunError {
    /// Другой экземпляр демона уже запущен.
    #[error("экземпляр perehod-daemon уже запущен")]
    AlreadyRunning,
    /// Не удалось инициализировать логирование или создать каталог логов.
    #[error("не удалось инициализировать логирование: {0}")]
    Logging(String),
    /// Не удалось запустить IPC-сервер.
    #[error("не удалось запустить IPC-сервер: {0}")]
    Ipc(String),
    /// Прочая ошибка запуска.
    #[error("ошибка запуска демона: {0}")]
    Startup(String),
}

/// Сигнал остановки (SCM Stop/Shutdown, Ctrl+C, `stop_daemon`).
#[derive(Debug, Clone)]
pub struct ShutdownSignal {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl ShutdownSignal {
    /// Создаёт сигнал в неактивном состоянии.
    pub fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    /// Запрашивает остановку и будит ожидающих.
    pub fn request(&self) {
        let (lock, condvar) = &*self.inner;
        let mut requested = lock_unpoisoned(lock);
        *requested = true;
        condvar.notify_all();
    }

    /// Был ли запрошен останов.
    pub fn is_requested(&self) -> bool {
        *lock_unpoisoned(&self.inner.0)
    }

    /// Ждёт запроса остановки не дольше `timeout`; возвращает `true`, если останов запрошен.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.inner;
        let guard = lock_unpoisoned(lock);
        if *guard {
            return true;
        }
        let (guard, _timeout_result) = condvar
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard
    }

    /// Блокирующе ждёт запроса остановки.
    pub fn wait(&self) {
        let (lock, condvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        while !*guard {
            guard = condvar
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Хуки жизненного цикла для режима службы Windows (обновление статуса SCM).
#[derive(Default)]
pub struct DaemonHooks {
    /// Вызывается после полной инициализации (IPC-сервер и фоновый цикл запущены).
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
    /// Вызывается в начале graceful shutdown (перед остановкой движка).
    pub on_stopping: Option<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for DaemonHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonHooks")
            .field("on_ready", &self.on_ready.is_some())
            .field("on_stopping", &self.on_stopping.is_some())
            .finish()
    }
}

/// Бэкенд NetGuard: снимок и восстановление сети/служб. Инъектируется для тестов.
pub trait NetGuardBackend: Send {
    /// Снимает снапшот (только чтение).
    fn capture(&mut self) -> Result<NetSnapshot, String>;
    /// Восстанавливает timestamps и удаляет наши службы WinDivert.
    fn restore(&mut self, snapshot: &NetSnapshot) -> Result<(), String>;
}

/// Реальный бэкенд NetGuard (`perehod-win::netguard`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNetGuard;

impl SystemNetGuard {
    /// Создаёт бэкенд.
    pub fn new() -> Self {
        Self
    }
}

impl NetGuardBackend for SystemNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        capture_system_snapshot().map_err(|error| error.to_string())
    }

    fn restore(&mut self, snapshot: &NetSnapshot) -> Result<(), String> {
        let runner = SystemCommandRunner::new(Duration::from_secs(10));
        let report = restore_snapshot(&runner, snapshot);
        if report.timestamps_restored {
            tracing::info!("NetGuard: TCP timestamps восстановлены по снапшоту");
        } else {
            tracing::debug!("NetGuard: TCP timestamps уже соответствуют снапшоту");
        }
        if !report.qos_removed.is_empty() {
            tracing::info!(
                "NetGuard: удалены наши QoS-политики: {}",
                report.qos_removed.join(", ")
            );
        }
        if !report.dns_restored.is_empty() {
            tracing::info!(
                "NetGuard: восстановлены DNS интерфейсов: {}",
                report.dns_restored.join(", ")
            );
        }
        if !report.mtu_restored.is_empty() {
            tracing::info!(
                "NetGuard: восстановлен MTU интерфейсов: {}",
                report.mtu_restored.join(", ")
            );
        }
        if !report.routes_removed.is_empty() || !report.routes_added.is_empty() {
            tracing::info!(
                "NetGuard: восстановлены маршруты по умолчанию (удалено {}, добавлено {})",
                report.routes_removed.len(),
                report.routes_added.len()
            );
        }
        let mut errors: Vec<String> = Vec::new();
        for error in &report.errors {
            tracing::warn!("NetGuard: ошибка восстановления: {error}");
            errors.push(error.clone());
        }
        match cleanup_our_windivert(&runner, snapshot, true) {
            Ok(report) => {
                let removed = report.removed_names();
                if removed.is_empty() {
                    tracing::info!("NetGuard: новых служб WinDivert для удаления нет");
                } else {
                    tracing::info!(
                        "NetGuard: удалены наши службы WinDivert: {}",
                        removed.join(", ")
                    );
                }
            }
            Err(error) => {
                tracing::warn!("NetGuard: ошибка очистки служб WinDivert: {error}");
                errors.push(format!("windivert: {error}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

/// Провайдер preflight-проверки конфликтов (инъектируется для тестов).
pub trait PreflightProvider: Send + Sync {
    /// Выполняет проверку и возвращает отчёт (без изменения системы).
    fn detect(&self) -> PreflightReport;
}

/// Системный провайдер preflight (`perehod_win::preflight::detect_conflicts_system`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPreflightProvider;

impl PreflightProvider for SystemPreflightProvider {
    fn detect(&self) -> PreflightReport {
        detect_conflicts_system()
    }
}

/// Провайдер идентичности IPC-клиента (по умолчанию — из handle named pipe).
pub type ClientIdentityProvider =
    Arc<dyn Fn(ClientId, &PipeServerHandle) -> Option<ClientIdentity> + Send + Sync>;

/// Состояние preflight-проверки демона (отчёт + дедупликация уведомлений).
#[derive(Default)]
struct PreflightState {
    report: Option<PreflightReport>,
    notified: HashSet<String>,
}

/// Человекочитаемая сводка снапшота NetGuard (без секретов).
pub fn summarize_netguard(snapshot: &NetSnapshot) -> String {
    let timestamps = match snapshot.tcp_timestamps_enabled {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    };
    let services = snapshot
        .win_divert_services
        .iter()
        .map(|service| format!("{}={}", service.name, service.state))
        .collect::<Vec<_>>()
        .join(", ");
    let hosts = snapshot
        .hosts_hash
        .as_deref()
        .map(|hash| hash.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "unknown".to_owned());
    let route = snapshot.default_route.as_deref().unwrap_or("unknown");
    let dns = if snapshot.dns_servers.is_empty() {
        "none".to_owned()
    } else {
        snapshot.dns_servers.join(",")
    };
    format!("timestamps={timestamps}; winDivert=[{services}]; hosts={hosts}; route={route}; dns=[{dns}]")
}

/// Возвращает URL для диагностики сервиса: HTTP-проба (приоритет `http`),
/// иначе любая проба с `url`, иначе `https://<первый_домен>/`.
pub fn service_diagnose_url(service: &ServiceDef) -> Option<String> {
    if let Some(url) = service
        .probes
        .iter()
        .find(|probe| probe.kind == ProbeKind::Http)
        .and_then(|probe| probe.url.clone())
    {
        return Some(url);
    }
    if let Some(url) = service.probes.iter().find_map(|probe| probe.url.clone()) {
        return Some(url);
    }
    service
        .domains
        .first()
        .map(|domain| format!("https://{domain}/"))
}

/// Лёгкий отпечаток сети для детекта смены: маршрут по умолчанию + DNS-серверы
/// (read-only WinAPI `GetIpForwardTable2`/`GetAdaptersAddresses`, без netsh/sc).
pub fn system_network_fingerprint() -> String {
    let route = capture_default_route().unwrap_or_else(|| "none".to_owned());
    let dns = capture_dns_servers();
    let dns_text = if dns.is_empty() {
        "none".to_owned()
    } else {
        dns.join(",")
    };
    format!("route:{route}|dns:{dns_text}")
}

/// Ожидаемый путь исполняемого файла нашего DPI-движка (`<engine_root>/bin/winws2.exe`).
pub fn dpi_engine_exe_path(engine_root: &Path) -> PathBuf {
    engine_root.join("bin").join("winws2.exe")
}

/// Завершает осиротевшие после аварийного завершения процессы нашего `winws2.exe`.
///
/// Использует только точный ожидаемый путь движка ([`dpi_engine_exe_path`]);
/// чужие процессы и другие копии `winws2.exe` не трогает. Возвращает PID
/// процессов, которые были завершены (для лога/теста).
pub fn cleanup_leftover_dpi_processes(engine_root: &Path) -> Vec<u32> {
    let exe = dpi_engine_exe_path(engine_root);
    if !exe.is_file() {
        return Vec::new();
    }
    let pids = match perehod_win::process::pids_for_executable(&exe) {
        Ok(pids) => pids,
        Err(error) => {
            tracing::warn!("грязный старт: не удалось перечислить процессы winws2.exe: {error}");
            return Vec::new();
        }
    };
    let mut killed = Vec::new();
    for pid in pids {
        match perehod_win::process::kill_pid(pid) {
            Ok(true) => {
                tracing::warn!(
                    "грязный старт: завершён оставшийся winws2.exe (pid {pid}, путь {})",
                    exe.display()
                );
                killed.push(pid);
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    "грязный старт: не удалось завершить winws2.exe (pid {pid}): {error}"
                );
            }
        }
    }
    killed
}

/// Шина событий IPC: подписки клиентов по темам и отправка только подписанным.
#[derive(Default)]
pub struct EventBus {
    subscriptions: Mutex<HashMap<ClientId, HashSet<SubscribeTopic>>>,
    handle: OnceLock<PipeServerHandle>,
    next_event_id: AtomicU64,
}

impl EventBus {
    /// Создаёт пустую шину.
    pub fn new() -> Self {
        Self::default()
    }

    /// Привязывает ручку pipe-сервера (вызывается после `PipeServer::start`).
    pub fn set_handle(&self, handle: PipeServerHandle) {
        let _ = self.handle.set(handle);
    }

    /// Регистрирует подключившегося клиента (пока без тем).
    pub fn client_connected(&self, client: ClientId) {
        lock_unpoisoned(&self.subscriptions)
            .entry(client)
            .or_default();
    }

    /// Удаляет подписки отключившегося клиента.
    pub fn client_disconnected(&self, client: ClientId) {
        lock_unpoisoned(&self.subscriptions).remove(&client);
    }

    /// Заменяет набор тем подписки клиента.
    pub fn subscribe(&self, client: ClientId, topics: &[SubscribeTopic]) {
        let mut map = lock_unpoisoned(&self.subscriptions);
        let set = map.entry(client).or_default();
        set.clear();
        for topic in topics {
            set.insert(*topic);
        }
    }

    /// Темы, на которые подписан клиент (для тестов/диагностики).
    pub fn topics(&self, client: ClientId) -> HashSet<SubscribeTopic> {
        lock_unpoisoned(&self.subscriptions)
            .get(&client)
            .cloned()
            .unwrap_or_default()
    }

    /// Следующий идентификатор события (`evt-N`).
    pub fn next_event_id(&self) -> String {
        let next = self.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;
        format!("evt-{next}")
    }

    /// Публикует событие только подписанным на `topic` клиентам.
    pub fn publish(&self, topic: SubscribeTopic, envelope: &Envelope) {
        let Some(handle) = self.handle.get() else {
            return;
        };
        let line = match serde_json::to_string(envelope) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события: {error}");
                return;
            }
        };
        let clients: Vec<ClientId> = {
            let map = lock_unpoisoned(&self.subscriptions);
            map.iter()
                .filter(|(_, topics)| topics.contains(&topic))
                .map(|(client, _)| *client)
                .collect()
        };
        for client in clients {
            if let Err(error) = handle.send_to(client, &line) {
                tracing::debug!(
                    "IPC: не удалось отправить событие {topic:?} клиенту {client}: {error}"
                );
            }
        }
    }

    /// Отправляет конверт конкретному клиенту.
    pub fn send_to(&self, client: ClientId, envelope: &Envelope) {
        let Some(handle) = self.handle.get() else {
            return;
        };
        let line = match serde_json::to_string(envelope) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события: {error}");
                return;
            }
        };
        if let Err(error) = handle.send_to(client, &line) {
            tracing::debug!("IPC: не удалось отправить событие клиенту {client}: {error}");
        }
    }

    /// Преобразует [`CoreEvent`] в конверт `evt` и публикует по его теме.
    pub fn publish_core_event(&self, event: &CoreEvent) {
        match event.to_envelope(self.next_event_id()) {
            Ok(envelope) => self.publish(event.topic(), &envelope),
            Err(error) => tracing::error!("IPC: ошибка сериализации события: {error}"),
        }
    }
}

/// Параметры инициализации [`DaemonShared`].
#[derive(Clone)]
pub struct DaemonInit {
    /// Пути службы.
    pub paths: DaemonPaths,
    /// Имя IPC-канала.
    pub pipe_name: String,
    /// Демон запущен как служба Windows (не `--console`).
    pub is_service: bool,
    /// Неизвестные поля `config.json`, сохраняемые при записи.
    pub config_extras: Map<String, Value>,
    /// Манифест движков из seed (для отчёта).
    pub engine_manifest: Option<EngineManifest>,
    /// Установлен ли DPI-движок (для отчёта/диагностики).
    pub engine_installed: bool,
    /// Корень DPI-движка (для реального `ValidationContext` фрагментов); `None` —
    /// структурная валидация (тесты/движок не установлен).
    pub engine_root: Option<PathBuf>,
    /// Сигнал остановки, общий с `run_daemon` (SCM/консоль/`stop_daemon`).
    pub shutdown: ShutdownSignal,
    /// Административные операции подписки (VPN-фолбэк, M2); `None` — M1-режим
    /// (методы `proxy.*` возвращают `NotAvailable`).
    pub proxy_admin: Option<Arc<dyn ProxyAdmin>>,
    /// Административные операции Telegram-моста (M2); `None` — методы
    /// `telegram.*` возвращают `NotAvailable`.
    pub telegram_admin: Option<Arc<dyn TelegramAdmin>>,
    /// Конкретный handle proxy-рантайма для управления фолбэком CIDR Telegram.
    pub proxy_runtime: Option<RuntimeProxy>,
    /// Разделяемый handle политики QUIC DPI-движка (`None` — движок без handle,
    /// например в тестах с mock-движком; демон создаст свой).
    pub quic_policy_handle: Option<Arc<Mutex<QuicPolicy>>>,
    /// Исполнитель диагностики `diagnose` (`None` — системный `SystemDiagnoseRunner`).
    pub diagnose_runner: Option<Arc<dyn DiagnoseRunner>>,
    /// Источник наблюдений сети (`None` — системный read-only WinAPI).
    pub network_source: Option<Arc<dyn NetworkSource>>,
    /// Провайдер preflight-проверки конфликтов (`None` — системный).
    pub preflight_provider: Option<Arc<dyn PreflightProvider>>,
    /// Провайдер идентичности IPC-клиентов (`None` — `PipeServerHandle::client_identity`).
    pub client_identity_provider: Option<ClientIdentityProvider>,
    /// Бэкенд замеров метрик `metrics.run` (`None` — системный [`SystemMetricsBackend`]).
    pub metrics_backend: Option<Arc<dyn MetricsBackend>>,
    /// Системный бэкенд действий оптимизатора (`None` — [`SystemOptimizeBackend`]).
    pub optimize_actions: Option<Arc<dyn OptimizeSystemBackend>>,
    /// DNS-бэкенд DNS-щита (`None` — [`SystemDnsControl`], netsh/ipconfig).
    pub dns_shield_backend: Option<Arc<dyn DnsSystemBackend>>,
    /// Фабрика движка DNS-щита (`None` — [`LiveShieldEngineFactory`]).
    pub dns_shield_engine_factory: Option<Arc<dyn ShieldEngineFactory>>,
    /// Бэкенд «Интернет-паспорта» (`None` — системная диагностика, M6.2).
    pub passport_backend: Option<Arc<dyn PassportBackend>>,
    /// Зонд IPv6 (M6.2; `None` — без зонда в тестах/по умолчанию).
    pub ipv6_probe: Option<Ipv6Probe>,
    /// Зонд health CF-фронтов Telegram (`None` — системный через `curl.exe`/TCP).
    pub telegram_cf_prober: Option<Arc<dyn TelegramCfProber>>,
    /// Разделяемый handle per-app фильтра DPI-движка (`None` — тесты/mock).
    pub app_filter_handle: Option<Arc<Mutex<AppFilterConfig>>>,
    /// Переопределение capability winws2 для тестов (`None` — проба/кэш движка).
    pub winws2_capability: Option<Winws2Capability>,
}

impl fmt::Debug for DaemonInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonInit")
            .field("paths", &self.paths)
            .field("pipe_name", &self.pipe_name)
            .field("is_service", &self.is_service)
            .field("engine_installed", &self.engine_installed)
            .field("engine_root", &self.engine_root)
            .field("proxy_admin", &self.proxy_admin.is_some())
            .field("telegram_admin", &self.telegram_admin.is_some())
            .field("quic_policy_handle", &self.quic_policy_handle.is_some())
            .field("diagnose_runner", &self.diagnose_runner.is_some())
            .field("network_source", &self.network_source.is_some())
            .field("preflight_provider", &self.preflight_provider.is_some())
            .field(
                "client_identity_provider",
                &self.client_identity_provider.is_some(),
            )
            .field("metrics_backend", &self.metrics_backend.is_some())
            .field("optimize_actions", &self.optimize_actions.is_some())
            .field("dns_shield_backend", &self.dns_shield_backend.is_some())
            .field(
                "dns_shield_engine_factory",
                &self.dns_shield_engine_factory.is_some(),
            )
            .field("passport_backend", &self.passport_backend.is_some())
            .field("ipv6_probe", &self.ipv6_probe.is_some())
            .field("telegram_cf_prober", &self.telegram_cf_prober.is_some())
            .field("app_filter_handle", &self.app_filter_handle.is_some())
            .field("winws2_capability", &self.winws2_capability)
            .finish_non_exhaustive()
    }
}

impl DaemonInit {
    /// Создаёт параметры с пустыми extras/манифестом и новым сигналом остановки.
    pub fn new(paths: DaemonPaths, pipe_name: impl Into<String>, is_service: bool) -> Self {
        Self {
            paths,
            pipe_name: pipe_name.into(),
            is_service,
            config_extras: Map::new(),
            engine_manifest: None,
            engine_installed: false,
            engine_root: None,
            shutdown: ShutdownSignal::new(),
            proxy_admin: None,
            telegram_admin: None,
            proxy_runtime: None,
            quic_policy_handle: None,
            diagnose_runner: None,
            network_source: None,
            preflight_provider: None,
            client_identity_provider: None,
            metrics_backend: None,
            optimize_actions: None,
            dns_shield_backend: None,
            dns_shield_engine_factory: None,
            passport_backend: None,
            ipv6_probe: None,
            telegram_cf_prober: None,
            app_filter_handle: None,
            winws2_capability: None,
        }
    }

    /// Привязывает внешний сигнал остановки (используется `run_daemon`).
    pub fn with_shutdown(mut self, shutdown: ShutdownSignal) -> Self {
        self.shutdown = shutdown;
        self
    }
}

/// Внутреннее состояние демона под общим мьютексом.
pub struct DaemonCore<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics,
    P: ProbeExecutor,
    X: ProxyStub,
{
    /// Оркестратор (единственный владелец DPI-движка и маршрутов).
    pub orchestrator: Orchestrator<D, P, X>,
    /// Загруженные seed-сервисы (для `probe_service`).
    pub services: Vec<ServiceDef>,
    /// Манифест движков из seed (для отчёта).
    pub engines_manifest: Option<EngineManifest>,
    /// Установлен ли DPI-движок.
    pub engine_installed: bool,
    /// Неизвестные поля `config.json`.
    pub config_extras: Map<String, Value>,
    /// Бэкенд NetGuard.
    pub netguard: Box<dyn NetGuardBackend>,
    /// Активный снапшот NetGuard (пока обход активен).
    pub netguard_snapshot: Option<NetSnapshot>,
    /// Хранилище config/state.
    pub store: ConfigStore,
}

/// Итог применения сетевого профиля watcher'ом/стартом службы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkChangeOutcome {
    /// Идентификатор профиля сети.
    pub profile_id: String,
    /// Название профиля (человеческое).
    pub label: String,
    /// Профиль создан впервые.
    pub is_new: bool,
    /// История стратегий мигрирована из legacy `state.json`.
    pub history_migrated: bool,
    /// Произошла смена сети (активный обход сброшен).
    pub switched: bool,
}

/// Снимок представления для неблокирующих `get_state`/`get_diagnostics`.
#[derive(Debug, Clone)]
struct CachedView {
    state: GetStateResult,
    engine_status: EngineStatus,
    netguard_summary: Option<String>,
}

struct ProbeLog {
    records: VecDeque<ProbeRecord>,
    capacity: usize,
}

impl ProbeLog {
    fn new(capacity: usize) -> Self {
        Self {
            records: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    fn push(&mut self, record: ProbeRecord) {
        if self.records.len() >= self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(record);
    }

    fn snapshot(&self) -> Vec<ProbeRecord> {
        self.records.iter().cloned().collect()
    }
}

/// Разделяемое состояние демона (оркестратор, шина событий, диагностика).
pub struct DaemonShared<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    pub(crate) core: Mutex<DaemonCore<D, P, X>>,
    pub(crate) bus: EventBus,
    paths: DaemonPaths,
    pipe_name: String,
    is_service: bool,
    shutdown: ShutdownSignal,
    pick_job: Mutex<Option<String>>,
    pick_cancel: AtomicBool,
    pick_progress: Mutex<Option<PickProgress>>,
    cached: Mutex<Option<CachedView>>,
    probe_log: Mutex<ProbeLog>,
    job_counter: AtomicU64,
    service_ids: Vec<String>,
    service_defs: Vec<ServiceDef>,
    scenarios: Vec<ScenarioDef>,
    daemon_version: String,
    proxy_admin: Option<Arc<dyn ProxyAdmin>>,
    telegram_admin: Option<Arc<dyn TelegramAdmin>>,
    proxy_runtime: Option<RuntimeProxy>,
    proxy_health: Mutex<ProxyProbeHealth>,
    anticheat: Mutex<AntiCheatState>,
    custom_sites: Mutex<CustomSitesStore>,
    quic_policy_handle: Arc<Mutex<QuicPolicy>>,
    diagnose_runner: Arc<dyn DiagnoseRunner>,
    pub(crate) metrics_store: Mutex<MetricsStore>,
    metrics_backend: Arc<dyn MetricsBackend>,
    metrics_job: Mutex<Option<MetricsJobView>>,
    pub(crate) optimize: Mutex<OptimizeRuntime>,
    pub(crate) optimize_actions: Arc<dyn OptimizeSystemBackend>,
    pub(crate) optimize_validation_in_progress: AtomicBool,
    pub(crate) network_profiles: Mutex<NetworkProfilesStore>,
    pub(crate) network_source: Arc<dyn NetworkSource>,
    network_watch: Mutex<NetworkWatch>,
    pending_network_pick: AtomicBool,
    /// Подтверждённая смена сети применяется/запускает автоподбор (защита очереди
    /// reapply от преждевременной очистки в гонке с завершением отменённого pick).
    network_apply_in_progress: AtomicBool,
    reapply_queue: Mutex<ReapplyQueue>,
    startup_notices: Mutex<Vec<String>>,
    standby_job: AtomicBool,
    log_ring: Mutex<VecDeque<String>>,
    last_incident: Mutex<Option<(String, SystemTime)>>,
    preflight_provider: Arc<dyn PreflightProvider>,
    preflight: Mutex<PreflightState>,
    client_identity_provider: ClientIdentityProvider,
    dns_shield: Mutex<DnsShieldRuntime>,
    dns_poison_in_progress: AtomicBool,
    pub(crate) passport_store: Mutex<PassportStore>,
    passport_backend: Arc<dyn PassportBackend>,
    passport_job: Mutex<Option<PassportJobView>>,
    ipv6_probe: Option<Ipv6Probe>,
    ipv6_state: Mutex<Ipv6DetectedState>,
    ipv6_last_probe_at: Mutex<Option<SystemTime>>,
    ipv6_probe_in_progress: AtomicBool,
    telegram_health: Mutex<Option<TelegramCfHealth>>,
    telegram_cf_prober: Arc<dyn TelegramCfProber>,
    telegram_health_in_progress: AtomicBool,
    telegram_health_last_attempt: Mutex<Option<SystemTime>>,
    engine_root: Option<PathBuf>,
    winws2_capability: Option<Winws2Capability>,
    app_filter_handle: Arc<Mutex<AppFilterConfig>>,
    app_presets: Vec<AppPreset>,
}

#[derive(Default)]
struct ProxyProbeHealth {
    last_check: Option<SystemTime>,
    cycle: u32,
}

#[derive(Default)]
struct AntiCheatState {
    last_check: Option<Instant>,
    paused_for: Option<String>,
}

/// Действие с активной DPI-стратегией после применения сценария (вне мьютекса ядра).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScenarioEngineAction {
    /// Ничего не делать (direct/нет изменений движка/нет кандидатов).
    None,
    /// Пере-применить активную стратегию через `ReapplyQueue`.
    Reapply,
    /// Запустить автоподбор (стратегии нет, ядро активно).
    Pick,
}

/// Итог применения сценария под мьютексом ядра (для побочных действий после).
struct ScenarioApplyOutcome {
    result: ScenarioApplyResult,
    engine_action: ScenarioEngineAction,
    telegram_flag_changed: bool,
    core_state_after: CoreState,
    mode_after: Mode,
}

/// Итог попытки выполнить отложенную очередь пере-применения после подбора.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReapplyDrain {
    /// Очередь пуста.
    Empty,
    /// Запущен `SingleCandidate` (job id).
    Started(String),
    /// Запуск не удался, запросы возвращены в очередь.
    Deferred,
    /// Ядро не `Active`/нет активной стратегии — очередь очищена.
    Cleared,
}

#[derive(Clone, Debug)]
pub(crate) enum PickRequest {
    All {
        targets: Vec<String>,
    },
    SingleCandidate {
        targets: Vec<String>,
        candidate_id: String,
        /// При неудаче кандидата автоматически запустить полный подбор
        /// (авто-старт службы: устаревшая «лучшая» стратегия не должна оставлять
        /// систему без обхода до ручного вмешательства).
        fallback_full: bool,
    },
    /// `strategy.recompose`: пересборка стратегии из текущей библиотеки
    /// фрагментов (свежие кандидаты-композиции + seed-профили).
    Recompose {
        targets: Vec<String>,
    },
}

#[derive(Clone, Copy)]
struct PersistFlags {
    state: bool,
    config: bool,
}

impl PersistFlags {
    const STATE: Self = Self {
        state: true,
        config: false,
    };
    const CONFIG: Self = Self {
        state: false,
        config: true,
    };
    const STATE_AND_CONFIG: Self = Self {
        state: true,
        config: true,
    };
}

impl<D, P, X> DaemonShared<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    /// Создаёт разделяемое состояние демона (без запуска IPC/фонового цикла).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        init: DaemonInit,
        config: Config,
        state: State,
        services: Vec<ServiceDef>,
        profiles: Vec<StrategyProfile>,
        engine: D,
        probes: P,
        proxy: X,
        netguard: Box<dyn NetGuardBackend>,
    ) -> Arc<Self> {
        let store = ConfigStore::new(init.paths.clone());
        let telegram_health_loaded = load_health(&init.paths.telegram_health_file());
        let dns_initial = config.dns_guard.clone();
        let dns_backend: Arc<dyn DnsSystemBackend> = init
            .dns_shield_backend
            .unwrap_or_else(|| Arc::new(SystemDnsControl::new()));
        let dns_factory: Arc<dyn ShieldEngineFactory> = init
            .dns_shield_engine_factory
            .unwrap_or_else(|| Arc::new(LiveShieldEngineFactory::new()));
        let dns_shield = DnsShieldRuntime::new(&init.paths, dns_factory, dns_backend, &dns_initial);
        let quic_policy_handle = match init.quic_policy_handle.clone() {
            Some(handle) => {
                *lock_unpoisoned(&handle) = config.quic_policy;
                handle
            }
            None => Arc::new(Mutex::new(config.quic_policy)),
        };
        let custom_sites = CustomSitesStore::open(&init.paths, init.engine_manifest.as_ref());
        for notice in custom_sites.notices() {
            tracing::warn!("{notice}");
        }
        let app_filter_handle = match init.app_filter_handle.clone() {
            Some(handle) => {
                *lock_unpoisoned(&handle) = config.app_filter.clone();
                handle
            }
            None => Arc::new(Mutex::new(config.app_filter.clone())),
        };
        let app_presets_load = load_app_presets(&init.paths);
        for notice in &app_presets_load.notices {
            tracing::warn!("{notice}");
        }
        let network_profiles = NetworkProfilesStore::open(&init.paths);
        let metrics_store = MetricsStore::open(&init.paths);
        let passport_store = PassportStore::open(&init.paths);
        let optimize = OptimizeRuntime::open(&init.paths);
        let optimize_actions: Arc<dyn OptimizeSystemBackend> = init
            .optimize_actions
            .clone()
            .unwrap_or_else(|| Arc::new(SystemOptimizeBackend::new(init.paths.clone())));
        let mut startup_notices: Vec<String> = Vec::new();
        for notice in network_profiles.notices() {
            startup_notices.push(notice.clone());
        }
        // После перезапуска/обновления hostlist должен соответствовать сохранённым
        // записям; если каталога списков ещё нет — синхронизация пропускается.
        match custom_sites.sync_user_list() {
            Ok(UserListSyncOutcome::Synced { path }) => {
                tracing::info!(
                    "custom_sites: hostlist синхронизирован при старте: {}",
                    path.display()
                );
            }
            Ok(UserListSyncOutcome::SkippedMissingDir { dir }) => {
                tracing::debug!(
                    "custom_sites: каталог списков не найден ({}), синхронизация при старте пропущена",
                    dir.display()
                );
            }
            Err(error) => {
                tracing::warn!(
                    "custom_sites: не удалось синхронизировать list-general-user.txt при старте: {error}"
                );
            }
        }
        let (fragments, fragment_validation, fragment_notices) = load_fragment_library(
            &init.paths,
            init.engine_root.as_deref(),
            init.engine_installed,
        );
        for notice in &fragment_notices {
            tracing::warn!("{notice}");
            startup_notices.push(notice.clone());
        }
        let mut orchestrator = Orchestrator::new(
            config,
            services.clone(),
            profiles,
            state,
            engine,
            probes,
            proxy,
        );
        orchestrator.set_fragments(fragments, fragment_validation);
        orchestrator.set_incident_count_24h(count_incidents_24h(
            &init.paths.incidents_dir(),
            SystemTime::now(),
        ));
        let service_ids = services.iter().map(|service| service.id.clone()).collect();
        let service_defs = services.clone();
        let scenarios_load =
            crate::scenarios::load_scenarios(&init.paths, &service_defs, &app_presets_load.presets);
        for notice in &scenarios_load.notices {
            tracing::warn!("{notice}");
        }
        let preflight_provider = init
            .preflight_provider
            .unwrap_or_else(|| Arc::new(SystemPreflightProvider));
        let client_identity_provider: ClientIdentityProvider = init
            .client_identity_provider
            .unwrap_or_else(|| Arc::new(|client, handle| handle.client_identity(client)));
        Arc::new(Self {
            core: Mutex::new(DaemonCore {
                orchestrator,
                services,
                engines_manifest: init.engine_manifest,
                engine_installed: init.engine_installed,
                config_extras: init.config_extras,
                netguard,
                netguard_snapshot: None,
                store,
            }),
            bus: EventBus::new(),
            paths: init.paths,
            pipe_name: init.pipe_name,
            is_service: init.is_service,
            shutdown: init.shutdown,
            pick_job: Mutex::new(None),
            pick_cancel: AtomicBool::new(false),
            pick_progress: Mutex::new(None),
            cached: Mutex::new(None),
            probe_log: Mutex::new(ProbeLog::new(PROBE_LOG_CAPACITY)),
            job_counter: AtomicU64::new(0),
            service_ids,
            service_defs,
            scenarios: scenarios_load.scenarios,
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            proxy_admin: init.proxy_admin,
            telegram_admin: init.telegram_admin,
            proxy_runtime: init.proxy_runtime,
            proxy_health: Mutex::new(ProxyProbeHealth::default()),
            anticheat: Mutex::new(AntiCheatState::default()),
            custom_sites: Mutex::new(custom_sites),
            quic_policy_handle,
            diagnose_runner: init
                .diagnose_runner
                .unwrap_or_else(|| Arc::new(SystemDiagnoseRunner::new())),
            metrics_store: Mutex::new(metrics_store),
            metrics_backend: init
                .metrics_backend
                .unwrap_or_else(|| Arc::new(SystemMetricsBackend::new())),
            metrics_job: Mutex::new(None),
            optimize: Mutex::new(optimize),
            optimize_actions,
            optimize_validation_in_progress: AtomicBool::new(false),
            network_profiles: Mutex::new(network_profiles),
            network_source: init
                .network_source
                .unwrap_or_else(|| Arc::new(SystemNetworkSource::new())),
            network_watch: Mutex::new(NetworkWatch::default()),
            pending_network_pick: AtomicBool::new(false),
            network_apply_in_progress: AtomicBool::new(false),
            reapply_queue: Mutex::new(ReapplyQueue::new()),
            startup_notices: Mutex::new(startup_notices),
            standby_job: AtomicBool::new(false),
            log_ring: Mutex::new(VecDeque::new()),
            last_incident: Mutex::new(None),
            preflight_provider,
            preflight: Mutex::new(PreflightState::default()),
            client_identity_provider,
            dns_shield: Mutex::new(dns_shield),
            dns_poison_in_progress: AtomicBool::new(false),
            passport_store: Mutex::new(passport_store),
            passport_backend: init
                .passport_backend
                .unwrap_or_else(|| Arc::new(SystemPassportBackend::new())),
            passport_job: Mutex::new(None),
            ipv6_probe: init.ipv6_probe,
            ipv6_state: Mutex::new(Ipv6DetectedState::default()),
            ipv6_last_probe_at: Mutex::new(None),
            ipv6_probe_in_progress: AtomicBool::new(false),
            telegram_health: Mutex::new(telegram_health_loaded),
            telegram_cf_prober: init
                .telegram_cf_prober
                .unwrap_or_else(|| Arc::new(SystemTelegramCfProber)),
            telegram_health_in_progress: AtomicBool::new(false),
            telegram_health_last_attempt: Mutex::new(None),
            engine_root: init.engine_root,
            winws2_capability: init.winws2_capability,
            app_filter_handle,
            app_presets: app_presets_load.presets,
        })
    }

    /// Capability установленного winws2 (applist/версия): переопределение тестов
    /// или проба `--help`/`--version` с кэшем в памяти.
    fn current_winws2_capability(&self) -> Winws2Capability {
        if let Some(capability) = &self.winws2_capability {
            return capability.clone();
        }
        self.engine_root
            .as_deref()
            .map(perehod_engines::dpi::detect_winws2_capability)
            .unwrap_or_default()
    }

    /// Статус per-app фильтра (`app_filter.status`).
    pub fn op_app_filter_status(&self) -> AppFilterStatusResult {
        let capability = self.current_winws2_capability();
        let cfg = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.config().app_filter.clone()
        };
        AppFilterStatusResult {
            supported: capability.applist,
            engine_version: capability.version,
            enabled: cfg.enabled,
            mode: cfg.mode,
            processes: cfg.processes,
            presets: self
                .app_presets
                .iter()
                .map(AppPreset::view)
                .collect::<Vec<AppFilterPresetView>>(),
        }
    }

    /// `app_filter.set`: частично меняет `config.app_filter`, валидирует имена
    /// процессов, сохраняет `config.json` и при активной DPI-стратегии ставит
    /// пере-применение через очередь (`ReapplyQueue`).
    ///
    /// Если установленный winws2 не поддерживает applist (`supported=false`) —
    /// `BadRequest` с понятным текстом; фича не применяется.
    pub fn op_app_filter_set(
        self: &Arc<Self>,
        params: &AppFilterSetParams,
    ) -> Result<AppFilterSetResult, ErrorBody> {
        let capability = self.current_winws2_capability();
        if !capability.applist {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "движок winws2 не поддерживает фильтр приложений — обновите движки",
            ));
        }
        let mut saved: Option<AppFilterConfig> = None;
        {
            let mut core = lock_unpoisoned(&self.core);
            let current = core.orchestrator.config().app_filter.clone();
            let mut next = current.clone();
            if let Some(preset_id) = &params.preset_id {
                let preset_id = preset_id.trim();
                let Some(preset) = self.app_presets.iter().find(|item| item.id == preset_id) else {
                    return Err(ErrorBody::new(
                        ErrorCode::BadRequest,
                        format!("пресет приложений «{preset_id}» не найден"),
                    ));
                };
                next.processes = preset.processes.clone();
            }
            if let Some(mode) = params.mode {
                next.mode = mode;
            }
            if let Some(processes) = &params.processes {
                next.processes = processes.clone();
            }
            if let Some(enabled) = params.enabled {
                next.enabled = enabled;
            }
            let next = validate_app_filter_config(&next)
                .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?;
            if next != current {
                core.orchestrator.set_app_filter(next.clone());
                *lock_unpoisoned(&self.app_filter_handle) = next.clone();
                let now = SystemTime::now();
                self.finish_mutation(&mut core, now, PersistFlags::CONFIG);
                saved = Some(next);
            }
        }
        if let Some(saved) = saved {
            tracing::info!(
                "фильтр приложений: enabled={}, mode={}, процессов={}",
                saved.enabled,
                saved.mode.as_str(),
                saved.processes.len()
            );
            self.reapply_active_dpi_if_needed("app_filter.set", ReapplyKind::AppFilter);
        }
        Ok(AppFilterSetResult {
            status: self.op_app_filter_status(),
        })
    }

    /// Пути службы.
    pub fn paths(&self) -> &DaemonPaths {
        &self.paths
    }

    /// Идентичность IPC-клиента (через инъецируемый провайдер).
    pub fn client_identity(
        &self,
        client: ClientId,
        handle: &PipeServerHandle,
    ) -> Option<ClientIdentity> {
        (self.client_identity_provider)(client, handle)
    }

    /// Политика доверия для опасных IPC-методов (текущий pipe, пути, сессии).
    pub fn client_trust_policy(&self) -> crate::ipc_handler::ClientTrustPolicy {
        crate::ipc_handler::ClientTrustPolicy {
            production_pipe: crate::ipc_handler::is_production_pipe_name(&self.pipe_name),
            allow_dev_ipc_env: std::env::var("PEREHOD_ALLOW_DEV_IPC")
                .map(|value| value == "1")
                .unwrap_or(false),
            program_data_exe: self.paths.program_data().join("bin").join("perehod.exe"),
            current_exe: std::env::current_exe().ok(),
            active_session_id: perehod_win::session::active_console_session_id(),
            current_process_session_id: perehod_win::session::current_session_id(),
        }
    }

    /// Имя IPC-канала.
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Работает ли демон как служба Windows.
    pub fn is_service(&self) -> bool {
        self.is_service
    }

    /// Версия демона.
    pub fn daemon_version(&self) -> &str {
        &self.daemon_version
    }

    /// Шина событий IPC.
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Сигнал остановки демона.
    pub fn shutdown_signal(&self) -> &ShutdownSignal {
        &self.shutdown
    }

    /// Текущее runtime-состояние ядра (из кэша/оркестратора).
    pub fn op_get_state(&self) -> GetStateResult {
        self.cached_view_or_compute().state
    }

    /// Диагностика: последние пробы, статус движка, сводка NetGuard, preflight,
    /// последние 5 инцидентов (сводки без секретов).
    pub fn op_get_diagnostics(&self) -> DiagnosticsResult {
        let last_probes = lock_unpoisoned(&self.probe_log).snapshot();
        let view = self.cached_view_or_compute();
        let preflight_warnings = self.preflight_warnings();
        let incidents_recent = recent_incident_summaries(&self.paths.incidents_dir(), 5)
            .into_iter()
            .map(incident_summary_view)
            .collect();
        DiagnosticsResult {
            last_probes,
            engine_status: view.engine_status,
            netguard_snapshot_summary: view.netguard_summary,
            preflight_warnings,
            incidents_recent,
        }
    }

    /// Текущий статус DNS-щита (`dns.status`/`get_state.dns_guard`).
    pub fn dns_status(&self) -> DnsStatusView {
        lock_unpoisoned(&self.dns_shield).status()
    }

    /// Краткая сводка DNS-щита для `get_state.dns_guard`.
    fn dns_guard_summary(&self) -> GetStateDnsGuard {
        let status = self.dns_status();
        GetStateDnsGuard {
            enabled: status.enabled,
            state: status.state,
            upstreams: status.upstreams,
            poison_spoofed: status.poison.as_ref().map(|poison| poison.spoofed),
        }
    }

    /// Публикует событие `dns.state` подписчикам темы `Dns`.
    fn publish_dns_state(&self, status: &DnsStatusView) {
        let payload = match serde_json::to_value(DnsStateEvent {
            status: status.clone(),
        }) {
            Ok(payload) => payload,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события dns.state: {error}");
                return;
            }
        };
        let envelope = Envelope::event(self.bus.next_event_id(), events::DNS_STATE, payload);
        self.bus.publish(SubscribeTopic::Dns, &envelope);
    }

    /// Публикует событие `ipv6.state` подписчикам темы `Ipv6`.
    fn publish_ipv6_state(&self, status: &Ipv6StatusView) {
        let payload = match serde_json::to_value(Ipv6StateEvent {
            status: status.clone(),
        }) {
            Ok(payload) => payload,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события ipv6.state: {error}");
                return;
            }
        };
        let envelope = Envelope::event(self.bus.next_event_id(), events::IPV6_STATE, payload);
        self.bus.publish(SubscribeTopic::Ipv6, &envelope);
    }

    /// Текущий известный результат определения IPv6 в сети.
    fn current_ipv6_detected(&self) -> Ipv6DetectedState {
        *lock_unpoisoned(&self.ipv6_state)
    }

    /// Эффективный `DnsGuardConfig` с учётом IPv6-политики (ручные домены
    /// `dns_guard.prefer_ipv4_domains` + домены политики/целей при prefer_ipv4).
    fn effective_dns_guard_for(&self, config: &Config, services: &[ServiceDef]) -> DnsGuardConfig {
        let custom_domains = lock_unpoisoned(&self.custom_sites).enabled_domains();
        let targets = ipv6_target_domains(config, services, &custom_domains);
        let detected = self.current_ipv6_detected();
        let effective = effective_prefer_ipv4_domains(
            &config.dns_guard.prefer_ipv4_domains,
            &config.ipv6_policy,
            detected.working,
            &targets,
        );
        DnsGuardConfig {
            enabled: config.dns_guard.enabled,
            upstreams: config.dns_guard.upstreams.clone(),
            prefer_ipv4_domains: effective,
            listen_port: config.dns_guard.listen_port,
        }
    }

    /// Статус IPv6 по снимку конфига/сервисов (без захвата мьютекса ядра,
    /// поэтому безопасно вызывать при уже удерживаемом core).
    fn ipv6_status_from_config(&self, config: &Config, services: &[ServiceDef]) -> Ipv6StatusView {
        let detected = self.current_ipv6_detected();
        let custom_domains = lock_unpoisoned(&self.custom_sites).enabled_domains();
        let targets = ipv6_target_domains(config, services, &custom_domains);
        let effective_mode = effective_ipv6_mode(&config.ipv6_policy, detected.working);
        let effective_domains = effective_prefer_ipv4_domains(
            &config.dns_guard.prefer_ipv4_domains,
            &config.ipv6_policy,
            detected.working,
            &targets,
        );
        let dns_shield_enabled = lock_unpoisoned(&self.dns_shield).status().enabled;
        let hint = ipv6_status_hint(&effective_domains, dns_shield_enabled);
        Ipv6StatusView {
            global: detected.global,
            working: detected.working,
            mode: config.ipv6_policy.mode,
            effective_mode,
            prefer_ipv4_domains: effective_domains,
            dns_shield_enabled,
            hint,
        }
    }

    /// Текущий статус IPv6/политики (`get_state.ipv6`, `ipv6.status`).
    pub fn ipv6_status_view(&self) -> Ipv6StatusView {
        let (config, services) = {
            let core = lock_unpoisoned(&self.core);
            (core.orchestrator.config().clone(), core.services.clone())
        };
        self.ipv6_status_from_config(&config, &services)
    }

    /// `ipv6.status`: статус IPv6 и применённой политики.
    pub fn op_ipv6_status(&self) -> Ipv6StatusView {
        self.ipv6_status_view()
    }

    /// `ipv6.set_policy`: сохраняет `config.ipv6_policy`, пересчитывает
    /// эффективные домены AAAA-политики/DNS-щит, публикует `ipv6.state` и
    /// возвращает новый статус. Ошибки валидации доменов — `BadRequest`.
    pub fn op_ipv6_set_policy(
        &self,
        params: Ipv6SetPolicyParams,
    ) -> Result<Ipv6StatusView, ErrorBody> {
        let domains = match params.domains {
            Some(list) => Some(
                validate_ipv6_policy_domains(&list)
                    .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?,
            ),
            None => None,
        };
        {
            let mut core = lock_unpoisoned(&self.core);
            let mut policy = core.orchestrator.config().ipv6_policy.clone();
            policy.mode = params.mode;
            if let Some(domains) = domains {
                policy.domains = domains;
            }
            core.orchestrator.set_ipv6_policy(policy);
            let now = SystemTime::now();
            self.finish_mutation(&mut core, now, PersistFlags::CONFIG);
        }
        tracing::info!("IPv6-политика: режим {}", params.mode.as_str());
        let status = self.sync_ipv6_dns_policy();
        self.publish_ipv6_state(&status);
        Ok(status)
    }

    /// Пересчитывает эффективные домены AAAA-политики и обновляет DNS-щит
    /// (без публикации события). Возвращает актуальный статус IPv6.
    fn sync_ipv6_dns_policy(&self) -> Ipv6StatusView {
        let (config, services) = {
            let core = lock_unpoisoned(&self.core);
            (core.orchestrator.config().clone(), core.services.clone())
        };
        self.sync_ipv6_dns_policy_for(&config, &services)
    }

    fn sync_ipv6_dns_policy_for(&self, config: &Config, services: &[ServiceDef]) -> Ipv6StatusView {
        let guard = self.effective_dns_guard_for(config, services);
        let changed = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.update_policy(&guard.upstreams, &guard.prefer_ipv4_domains)
        };
        let status = self.ipv6_status_from_config(config, services);
        if changed && status.dns_shield_enabled {
            let dns_status = self.dns_status_full();
            self.publish_dns_state(&dns_status);
        }
        status
    }

    /// Best-effort пересчёт AAAA-политики после изменения целей (свои сайты,
    /// маршруты сервисов) БЕЗ блокировки на занятом ядре (например, во время
    /// активного подбора): если core занят — пропускаем, список пересчитается
    /// при следующем штатном событии (смена сети/политики/dns.enable).
    fn try_sync_ipv6_policy(&self) {
        let Ok(core) = self.core.try_lock() else {
            return;
        };
        let guard = self.effective_dns_guard_for(core.orchestrator.config(), &core.services);
        let (changed, status) = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            let changed = runtime.update_policy(&guard.upstreams, &guard.prefer_ipv4_domains);
            (changed, runtime.status())
        };
        if changed && status.enabled {
            self.publish_dns_state(&status);
        }
    }

    /// Заполняет `DnsStatusView.ipv6_mode` по текущей политике и статусу IPv6
    /// (не вызывать с удерживаемым мьютексом ядра).
    fn fill_dns_ipv6_mode(&self, mut status: DnsStatusView) -> DnsStatusView {
        let detected = self.current_ipv6_detected();
        let policy = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.config().ipv6_policy.clone()
        };
        status.ipv6_mode = Some(effective_ipv6_mode(&policy, detected.working));
        status
    }

    /// Статус DNS-щита с заполненным `ipv6_mode` (не вызывать с удерживаемым
    /// мьютексом ядра: берёт core/ipv6_state кратко).
    pub fn dns_status_full(&self) -> DnsStatusView {
        let status = self.dns_status();
        self.fill_dns_ipv6_mode(status)
    }

    /// Запускает зонд IPv6 через инъектированный провайдер (без паник).
    fn run_ipv6_probe(&self) -> Ipv6ProbeOutcome {
        let Some(probe) = &self.ipv6_probe else {
            return Ipv6ProbeOutcome::default();
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| probe())).unwrap_or_default()
    }

    /// Применяет результат зонда IPv6 к профилю сети/контексту композитора/
    /// памяти (вызывается с удерживаемым мьютексом ядра). Возвращает `true`,
    /// если статус IPv6 изменился.
    fn apply_ipv6_outcome_locked(
        &self,
        core: &mut DaemonCore<D, P, X>,
        outcome: Ipv6ProbeOutcome,
    ) -> bool {
        let before = self.current_ipv6_detected();
        {
            let mut state = lock_unpoisoned(&self.ipv6_state);
            *state = Ipv6DetectedState {
                global: outcome.global,
                working: outcome.working,
            };
        }
        if let Err(error) = lock_unpoisoned(&self.network_profiles)
            .update_current_ipv6(outcome.global, outcome.working)
        {
            tracing::warn!("сеть: не удалось сохранить статус IPv6 в профиле: {error}");
        }
        let ctx_changed = core.orchestrator.set_ipv6_working(outcome.working);
        let changed =
            before.global != outcome.global || before.working != outcome.working || ctx_changed;
        if changed {
            let label = ipv6_working_label_ru(outcome.working);
            tracing::info!(
                "IPv6 в сети: {label} (глобальный адрес: {}, экспериментальные v6-фрагменты: {})",
                if outcome.global { "есть" } else { "нет" },
                if outcome.working == Some(true) {
                    "разрешены"
                } else {
                    "выключены"
                }
            );
        }
        changed
    }

    /// Применяет результат зонда IPv6, пересчитывает DNS-политику и публикует
    /// `ipv6.state`/`dns.state` при изменении статуса. Возвращает новый статус.
    pub fn apply_ipv6_probe(&self, outcome: Ipv6ProbeOutcome, _now: SystemTime) -> Ipv6StatusView {
        self.apply_ipv6_probe_inner(outcome).0
    }

    /// Применяет результат зонда без публикации события `ipv6.state`.
    fn apply_ipv6_probe_values(&self, outcome: Ipv6ProbeOutcome) -> Ipv6StatusView {
        {
            let mut core = lock_unpoisoned(&self.core);
            self.apply_ipv6_outcome_locked(&mut core, outcome);
        }
        self.sync_ipv6_dns_policy()
    }

    fn apply_ipv6_probe_inner(&self, outcome: Ipv6ProbeOutcome) -> (Ipv6StatusView, bool) {
        let before = self.ipv6_status_view();
        let after = self.apply_ipv6_probe_values(outcome);
        let changed = after != before;
        if changed {
            self.publish_ipv6_state(&after);
        }
        (after, changed)
    }

    /// Пора ли выполнить периодическую проверку IPv6 (не чаще 90 с).
    fn ipv6_probe_due(&self, now: SystemTime) -> bool {
        let last = *lock_unpoisoned(&self.ipv6_last_probe_at);
        match last {
            None => true,
            Some(last) => now
                .duration_since(last)
                .map(|elapsed| elapsed.as_secs() >= IPV6_PROBE_INTERVAL_SECS)
                .unwrap_or(true),
        }
    }

    /// Синхронно запускает зонд IPv6 (если настроен и срок пришёл или `force`),
    /// применяет результат и возвращает статус.
    pub fn refresh_ipv6_detection(&self, now: SystemTime, force: bool) -> Ipv6StatusView {
        self.refresh_ipv6_detection_inner(now, force, true)
    }

    fn refresh_ipv6_detection_inner(
        &self,
        now: SystemTime,
        force: bool,
        publish: bool,
    ) -> Ipv6StatusView {
        if self.ipv6_probe.is_none() {
            return self.ipv6_status_view();
        }
        if !force && !self.ipv6_probe_due(now) {
            return self.ipv6_status_view();
        }
        if self
            .ipv6_probe_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return self.ipv6_status_view();
        }
        *lock_unpoisoned(&self.ipv6_last_probe_at) = Some(now);
        let outcome = self.run_ipv6_probe();
        let status = if publish {
            self.apply_ipv6_probe_inner(outcome).0
        } else {
            self.apply_ipv6_probe_values(outcome)
        };
        self.ipv6_probe_in_progress.store(false, Ordering::SeqCst);
        status
    }

    /// Фоновая периодическая проверка IPv6 (раз в ~90 с, не блокирует тик).
    fn maybe_spawn_periodic_ipv6_probe(self: &Arc<Self>, now: SystemTime) {
        if self.ipv6_probe.is_none() || !self.ipv6_probe_due(now) {
            return;
        }
        if self
            .ipv6_probe_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(self);
        let spawn = thread::Builder::new()
            .name("perehod-ipv6-probe".to_owned())
            .spawn(move || {
                *lock_unpoisoned(&shared.ipv6_last_probe_at) = Some(SystemTime::now());
                let outcome = shared.run_ipv6_probe();
                let _ = shared.apply_ipv6_probe_inner(outcome);
                shared.ipv6_probe_in_progress.store(false, Ordering::SeqCst);
            });
        if spawn.is_err() {
            self.ipv6_probe_in_progress.store(false, Ordering::SeqCst);
        }
    }

    /// Обновляет `config.dns_guard` (enabled/upstreams/prefer) и сохраняет
    /// `config.json` (без удержания мьютекса DNS-рантайма).
    fn persist_dns_guard(&self, guard: DnsGuardConfig) {
        let mut core = lock_unpoisoned(&self.core);
        core.orchestrator.set_dns_guard(guard);
        let now = SystemTime::now();
        self.finish_mutation(&mut core, now, PersistFlags::CONFIG);
    }

    /// `dns.status`: статус DNS-щита.
    pub fn op_dns_status(&self) -> DnsStatusView {
        self.dns_status_full()
    }

    /// `dns.enable`: валидирует параметры, включает DNS-щит (смена DNS на
    /// 127.0.0.1 через бэкенд, flush, сохранение состояния), сохраняет
    /// `config.dns_guard`, публикует событие `dns.state`. При ошибке откатывает
    /// DNS и возвращает ошибку.
    pub fn op_dns_enable(&self, params: DnsEnableParams) -> Result<DnsStatusResult, ErrorBody> {
        let (config, services) = {
            let core = lock_unpoisoned(&self.core);
            (core.orchestrator.config().clone(), core.services.clone())
        };
        let mut next = config.dns_guard.clone();
        if let Some(upstreams) = params.upstreams {
            let seed = perehod_common::seed_dns_providers().map_err(|error| {
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("seed DoH-провайдеров недоступен: {error}"),
                )
            })?;
            next.upstreams = validate_upstreams(&upstreams, &seed)
                .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?;
        }
        if let Some(domains) = params.prefer_ipv4_domains {
            next.prefer_ipv4_domains = validate_prefer_ipv4_domains(&domains)
                .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?;
        }
        if let Err(message) = validate_listen_port(next.listen_port) {
            return Err(ErrorBody::new(ErrorCode::BadRequest, message));
        }
        next.enabled = true;
        // В DNS-щит передаём эффективный список: ручные домены + домены
        // IPv6-политики (proxy/custom/domains) при эффективном prefer_ipv4.
        let custom_domains = lock_unpoisoned(&self.custom_sites).enabled_domains();
        let targets = ipv6_target_domains(&config, &services, &custom_domains);
        let detected = self.current_ipv6_detected();
        let effective_domains = effective_prefer_ipv4_domains(
            &next.prefer_ipv4_domains,
            &config.ipv6_policy,
            detected.working,
            &targets,
        );
        let effective_guard = DnsGuardConfig {
            enabled: true,
            upstreams: next.upstreams.clone(),
            prefer_ipv4_domains: effective_domains,
            listen_port: next.listen_port,
        };
        let result = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.enable(&effective_guard)
        };
        match result {
            Ok(status) => {
                // В config.json сохраняем ручной список (без доменов политики),
                // чтобы смена сети/режима не закрепляла вычисленные домены.
                let persisted = DnsGuardConfig {
                    enabled: true,
                    upstreams: status.upstreams.clone(),
                    prefer_ipv4_domains: next.prefer_ipv4_domains.clone(),
                    listen_port: next.listen_port,
                };
                self.persist_dns_guard(persisted);
                let status = self.fill_dns_ipv6_mode(status);
                self.publish_dns_state(&status);
                let ipv6 = self.ipv6_status_view();
                self.publish_ipv6_state(&ipv6);
                tracing::info!(
                    "dns.enable: DNS-щит включён (апстримы [{}])",
                    status.upstreams.join(", ")
                );
                Ok(DnsStatusResult { status })
            }
            Err(message) => {
                let status = self.dns_status_full();
                self.publish_dns_state(&status);
                tracing::warn!("dns.enable: не удалось включить DNS-щит: {message}");
                Err(ErrorBody::new(ErrorCode::Internal, message))
            }
        }
    }

    /// `dns.disable`: останавливает резолвер и возвращает прежние DNS.
    pub fn op_dns_disable(&self) -> Result<DnsStatusResult, ErrorBody> {
        let current = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.config().dns_guard.clone()
        };
        let result = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.disable()
        };
        match result {
            Ok(status) => {
                let guard = DnsGuardConfig {
                    enabled: false,
                    upstreams: status.upstreams.clone(),
                    prefer_ipv4_domains: current.prefer_ipv4_domains.clone(),
                    listen_port: current.listen_port,
                };
                self.persist_dns_guard(guard);
                let status = self.fill_dns_ipv6_mode(status);
                self.publish_dns_state(&status);
                let ipv6 = self.ipv6_status_view();
                self.publish_ipv6_state(&ipv6);
                tracing::info!("dns.disable: DNS-щит выключен");
                Ok(DnsStatusResult { status })
            }
            Err(message) => {
                // Пользователь выключил щит: фиксируем enabled=false, даже если
                // вернуть DNS не удалось (статус error, файл состояния остаётся).
                let status = self.dns_status_full();
                self.persist_dns_guard(DnsGuardConfig {
                    enabled: false,
                    upstreams: status.upstreams.clone(),
                    prefer_ipv4_domains: current.prefer_ipv4_domains.clone(),
                    listen_port: current.listen_port,
                });
                self.publish_dns_state(&status);
                tracing::error!("dns.disable: {message}");
                Err(ErrorBody::new(ErrorCode::Internal, message))
            }
        }
    }

    /// `dns.flush`: очищает кэш ответов DNS-щита.
    pub fn op_dns_flush(&self) -> DnsFlushResult {
        let cleared = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.flush()
        };
        let status = self.dns_status_full();
        self.publish_dns_state(&status);
        DnsFlushResult { cleared }
    }

    /// `dns.poison_check`: проверка подмены DNS (или информационный результат
    /// при включённом щите).
    pub fn op_dns_poison_check(&self) -> DnsPoisonCheckResult {
        let result = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.poison_check()
        };
        let status = self.dns_status_full();
        self.publish_dns_state(&status);
        DnsPoisonCheckResult { result }
    }

    /// `dns.benchmark`: синхронный DNS-бенчмарк существующим бэкендом
    /// (`LiveDnsBenchBackend` в проде, ≤ 12–15 с бюджет).
    pub fn op_dns_benchmark(&self) -> Result<DnsBenchmarkResult, ErrorBody> {
        let seed = load_dns_seed_for_benchmark(&self.paths)?;
        let entries = self
            .metrics_backend
            .run_dns(&seed, &seed.test_domains, &DnsBenchOptions::default())
            .map_err(|message| {
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("DNS-бенчмарк не выполнен: {message}"),
                )
            })?;
        Ok(DnsBenchmarkResult { entries })
    }

    /// Выполняет preflight один раз (при старте/первом запросе диагностики):
    /// пишет `warn!` на каждый новый вид/имя и один toast-Warn (дедуп).
    fn run_preflight_once(&self) {
        if lock_unpoisoned(&self.preflight).report.is_some() {
            return;
        }
        let report = self.preflight_provider.detect();
        let mut state = lock_unpoisoned(&self.preflight);
        if state.report.is_some() {
            return;
        }
        let mut new_messages: Vec<String> = Vec::new();
        for warning in &report.warnings {
            let key = format!("{}:{}", warning.kind, warning.message_ru);
            if state.notified.insert(key) {
                tracing::warn!("preflight: {}", warning.message_ru);
                new_messages.push(warning.message_ru.clone());
            }
        }
        state.report = Some(report);
        drop(state);
        if !new_messages.is_empty() {
            let text = redact_text(&format!(
                "Обнаружены сторонние VPN/драйверы: {}",
                new_messages.join("; ")
            ));
            lock_unpoisoned(&self.startup_notices).push(text);
        }
    }

    /// Предупреждения preflight для `get_diagnostics`/отчёта (без повторного детекта).
    pub fn preflight_warnings(&self) -> Vec<String> {
        if let Some(messages) = lock_unpoisoned(&self.preflight)
            .report
            .as_ref()
            .map(PreflightReport::warning_messages)
        {
            return messages;
        }
        self.run_preflight_once();
        lock_unpoisoned(&self.preflight)
            .report
            .as_ref()
            .map(PreflightReport::warning_messages)
            .unwrap_or_default()
    }

    /// `set_mode`: меняет режим, выполняет NetGuard-действия, сохраняет state/config.
    ///
    /// Перед захватом мьютекса ядра запрашивает отмену идущего подбора стратегии,
    /// чтобы смена режима (в частности `Off`) не ждала завершения всех кандидатов.
    pub fn op_set_mode(self: &Arc<Self>, mode: Mode) -> StateResult {
        self.pick_cancel.store(true, Ordering::SeqCst);
        let (result, start_pick) = {
            let mut core = lock_unpoisoned(&self.core);
            core.orchestrator.set_mode(mode);
            let now = SystemTime::now();
            self.finish_mutation(&mut core, now, PersistFlags::STATE_AND_CONFIG);
            // Возврат в рабочий режим (Auto/Dpi) после «Выкл» не должен оставлять
            // ядро активным без движка: если стратегия не активна, запускаем
            // фоновое применение лучшей стратегии из истории (или полный подбор).
            let start_pick = matches!(mode, Mode::Auto | Mode::Dpi)
                && matches!(core.orchestrator.core_state(), CoreState::Active)
                && core.orchestrator.active_strategy().is_none()
                && !core.orchestrator.eligible_candidates(&[]).is_empty();
            let result = StateResult {
                state: core.orchestrator.core_state().clone(),
            };
            (result, start_pick)
        };
        if start_pick
            && lock_unpoisoned(&self.pick_job).is_none()
            && self.auto_apply_startup_best().is_none()
        {
            match self.launch_pick_job(PickRequest::All {
                targets: Vec::new(),
            }) {
                Ok(result) => {
                    tracing::info!(
                        "режим {}: запущен фоновый подбор стратегии ({})",
                        mode.as_str(),
                        result.job_id
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        "подбор стратегии после смены режима не запущен: {}",
                        redact_text(&error.message)
                    );
                }
            }
        }
        result
    }

    /// `set_service`: меняет включение/маршрут сервиса и сохраняет config/state.
    pub fn op_set_service(
        &self,
        id: &str,
        enabled: Option<bool>,
        route: Option<ServiceRoute>,
    ) -> Result<SetServiceResult, ErrorBody> {
        let mut core = lock_unpoisoned(&self.core);
        let service =
            core.orchestrator
                .set_service(id, enabled, route)
                .map_err(|error| match error {
                    OrchestratorError::UnknownService { id } => {
                        ErrorBody::new(ErrorCode::NotFound, format!("сервис «{id}» не найден"))
                    }
                })?;
        let now = SystemTime::now();
        self.finish_mutation(&mut core, now, PersistFlags::STATE_AND_CONFIG);
        let result = SetServiceResult { service };
        drop(core);
        self.try_sync_ipv6_policy();
        Ok(result)
    }

    /// `pause`: ставит/снимает паузу (`minutes = 0` — снять).
    pub fn op_pause(&self, minutes: u32) -> StateResult {
        let mut core = lock_unpoisoned(&self.core);
        let now = SystemTime::now();
        core.orchestrator.pause(minutes, now);
        self.finish_mutation(&mut core, now, PersistFlags::STATE);
        StateResult {
            state: core.orchestrator.core_state().clone(),
        }
    }

    /// `probe_service`: выполняет все пробы сервиса, пишет их в диагностику и
    /// публикует события `probe_result`. Агрегат: первый `Fail`; иначе `Unknown`,
    /// если он встретился; иначе `Ok` с максимальной задержкой.
    pub fn op_probe_service(&self, id: &str) -> Result<ProbeServiceResult, ErrorBody> {
        let mut core = lock_unpoisoned(&self.core);
        let Some(service) = core
            .services
            .iter()
            .find(|service| service.id == id)
            .cloned()
        else {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("сервис «{id}» не найден"),
            ));
        };
        if service.probes.is_empty() {
            return Ok(ProbeServiceResult {
                result: ProbeResult::Unknown,
            });
        }
        let mut aggregate: Option<ProbeResult> = None;
        for probe in &service.probes {
            let result = core
                .orchestrator
                .probe_executor_mut()
                .run(&service.id, probe);
            self.push_probe_record(ProbeRecord {
                service_id: service.id.clone(),
                probe: probe.name.clone(),
                result: result.clone(),
                at: Some(format_rfc3339(SystemTime::now())),
            });
            self.bus
                .publish_core_event(&CoreEvent::ProbeResult(ProbeResultEvent {
                    service_id: service.id.clone(),
                    probe: probe.name.clone(),
                    result: result.clone(),
                }));
            aggregate = Some(match aggregate {
                None => result,
                Some(previous) => merge_probe_results(previous, result),
            });
        }
        Ok(ProbeServiceResult {
            result: aggregate.unwrap_or(ProbeResult::Unknown),
        })
    }

    /// `diagnose`: пошаговая диагностика сервиса или URL (L0–L8).
    ///
    /// Ровно один из параметров `service`/`url` должен быть непустым; иначе
    /// `BadRequest`. Неизвестный сервис — `NotFound`. Мьютекс ядра удерживается
    /// только на чтение снимка сервиса/маршрута; сетевые шаги выполняются вне
    /// блокировки и ограничены бюджетом времени внутри ядра диагностики.
    pub fn op_diagnose(
        &self,
        service: Option<&str>,
        url: Option<&str>,
    ) -> Result<DiagnosisReport, ErrorBody> {
        let service = service.map(str::trim).filter(|value| !value.is_empty());
        let url = url.map(str::trim).filter(|value| !value.is_empty());
        let (service, url) = match (service, url) {
            (Some(service), None) => (Some(service), None),
            (None, Some(url)) => (None, Some(url)),
            _ => {
                return Err(ErrorBody::new(
                    ErrorCode::BadRequest,
                    "укажите ровно один параметр: service или url",
                ));
            }
        };

        let (target, active_strategy) = if let Some(id) = service {
            let core = lock_unpoisoned(&self.core);
            let Some(definition) = core
                .services
                .iter()
                .find(|service| service.id == id)
                .cloned()
            else {
                return Err(ErrorBody::new(
                    ErrorCode::NotFound,
                    format!("сервис «{id}» не найден"),
                ));
            };
            let Some(target_url) = service_diagnose_url(&definition) else {
                return Err(ErrorBody::new(
                    ErrorCode::BadRequest,
                    format!("у сервиса «{id}» нет URL или домена для диагностики"),
                ));
            };
            let target = perehod_core::diagnose::DiagnoseTarget::service(id, &target_url)
                .map_err(|error| ErrorBody::new(ErrorCode::BadRequest, error.to_string()))?;
            let strategy = core.orchestrator.active_strategy().map(str::to_owned);
            (target, strategy)
        } else {
            let raw_url = url.unwrap_or_default();
            let target = perehod_core::diagnose::DiagnoseTarget::url(raw_url)
                .map_err(|error| ErrorBody::new(ErrorCode::BadRequest, error.to_string()))?;
            let strategy = {
                let core = lock_unpoisoned(&self.core);
                core.orchestrator.active_strategy().map(str::to_owned)
            };
            (target, strategy)
        };

        let route = self.route_snapshot_for(active_strategy);

        // Сетевые шаги — без удержания мьютекса ядра (параллельные pick/health не блокируются).
        let report = self.diagnose_runner.run(&target, &route);
        tracing::info!(
            "diagnose: цель {} — вердикт {} ({} шагов)",
            report.target,
            report.verdict,
            report.steps.len()
        );
        Ok(report)
    }

    /// `set_quic_policy`: меняет политику QUIC, сохраняет `config.json` и при
    /// активной DPI-стратегии инициирует перезапуск движка с новой политикой.
    pub fn op_set_quic_policy(
        self: &Arc<Self>,
        policy: QuicPolicy,
    ) -> Result<SetQuicPolicyResult, ErrorBody> {
        {
            let mut core = lock_unpoisoned(&self.core);
            core.orchestrator.set_quic_policy(policy);
            *lock_unpoisoned(&self.quic_policy_handle) = policy;
            let now = SystemTime::now();
            self.finish_mutation(&mut core, now, PersistFlags::CONFIG);
        }
        let label = match policy {
            QuicPolicy::Fake => "fake",
            QuicPolicy::BlockUdp443 => "block_udp443",
        };
        tracing::info!("политика QUIC: {label}");
        self.reapply_active_dpi_if_needed("set_quic_policy", ReapplyKind::QuicPolicy);
        Ok(SetQuicPolicyResult { policy })
    }

    /// `scenarios.list`: все сценарии из seed, текущий и предыдущий (`config.json`).
    pub fn op_scenarios_list(&self) -> ScenariosListResult {
        let state = self.cached_view_or_compute().state;
        ScenariosListResult {
            scenarios: self.scenarios.iter().map(ScenarioDef::view).collect(),
            current: state.scenario,
            previous: state.previous_scenario,
        }
    }

    /// `scenarios.preview`: предпросмотр изменений сценария без мутации состояния.
    ///
    /// Неизвестный id → `NotFound`, пустой → `BadRequest`.
    pub fn op_scenarios_preview(&self, id: &str) -> Result<ScenarioPreview, ErrorBody> {
        let id = id.trim();
        if id.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "укажите идентификатор сценария",
            ));
        }
        let Some(def) = self.scenarios.iter().find(|scenario| scenario.id == id) else {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("сценарий «{id}» не найден"),
            ));
        };
        let config = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.config().clone()
        };
        Ok(build_scenario_preview(
            def,
            &config,
            &self.service_defs,
            &self.app_presets,
        ))
    }

    /// `scenarios.apply`: применяет сценарий к сервисам/режиму/QUIC/Telegram.
    ///
    /// Protected-сервисы, «свои сайты», подписка и секреты не меняются.
    /// «Напрямую» (`is_direct`) останавливает движок (`mode=off`) и запоминает
    /// предыдущий сценарий; обычный сценарий включает `mode=auto`, очищает
    /// `previous_scenario` и (при изменении сервисов/QUIC) пере-применяет
    /// активную DPI-стратегию или запускает подбор. Telegram-мост и подбор
    /// запускаются/останавливаются вне мьютекса ядра (без дедлоков).
    pub fn op_scenarios_apply(
        self: &Arc<Self>,
        id: &str,
    ) -> Result<ScenarioApplyResult, ErrorBody> {
        let raw = id.trim();
        if raw.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "укажите идентификатор сценария",
            ));
        }
        let Some(def) = self
            .scenarios
            .iter()
            .find(|scenario| scenario.id == raw)
            .cloned()
        else {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("сценарий «{raw}» не найден"),
            ));
        };
        // «Напрямую» останавливает обход: просим активный подбор отмениться до
        // захвата мьютекса ядра (как `op_set_mode`).
        if def.is_direct {
            self.pick_cancel.store(true, Ordering::SeqCst);
        }
        let app_filter_unsupported = def.app_filter.as_ref().is_some_and(|filter| filter.enabled)
            && !self.current_winws2_capability().applist;
        let outcome = {
            let mut core = lock_unpoisoned(&self.core);
            let current_config = core.orchestrator.config().clone();
            let preview = build_scenario_preview(
                &def,
                &current_config,
                &self.service_defs,
                &self.app_presets,
            );
            let next_config = apply_scenario_to_config(
                &def,
                &current_config,
                &self.service_defs,
                &self.app_presets,
            );
            let changed = scenario_changes_effective_config(
                &current_config,
                &next_config,
                &self.service_defs,
            );
            if !changed {
                return Ok(ScenarioApplyResult {
                    current: current_config.scenario,
                    previous: current_config.previous_scenario,
                    changed: false,
                    preview,
                });
            }
            let engine_changed = current_config.mode != next_config.mode
                || current_config.quic_policy != next_config.quic_policy
                || current_config.app_filter != next_config.app_filter
                || scenario_services_differ(&current_config, &next_config, &self.service_defs);
            let telegram_flag_changed =
                current_config.telegram.enabled != next_config.telegram.enabled;

            if next_config.mode != current_config.mode {
                core.orchestrator.set_mode(next_config.mode);
            }
            for service in &self.service_defs {
                if service.policy.protected {
                    continue;
                }
                let Some(desired) = next_config.services.get(&service.id) else {
                    continue;
                };
                if current_config.services.get(&service.id) != Some(desired) {
                    core.orchestrator
                        .set_service(&service.id, Some(desired.enabled), Some(desired.route))
                        .map_err(|error| match error {
                            OrchestratorError::UnknownService { id } => ErrorBody::new(
                                ErrorCode::Internal,
                                format!("сценарий: сервис «{id}» не найден"),
                            ),
                        })?;
                }
            }
            if next_config.quic_policy != current_config.quic_policy {
                core.orchestrator.set_quic_policy(next_config.quic_policy);
                *lock_unpoisoned(&self.quic_policy_handle) = next_config.quic_policy;
            }
            if next_config.app_filter != current_config.app_filter {
                core.orchestrator
                    .set_app_filter(next_config.app_filter.clone());
                *lock_unpoisoned(&self.app_filter_handle) = next_config.app_filter.clone();
            }
            if telegram_flag_changed {
                let port = core.orchestrator.config().telegram.port;
                let secret_configured = core.orchestrator.state().telegram.secret_configured;
                core.orchestrator.update_telegram_meta(
                    Some(next_config.telegram.enabled),
                    port,
                    secret_configured,
                );
            }
            core.orchestrator.set_scenario(
                next_config.scenario.clone(),
                next_config.previous_scenario.clone(),
            );
            let now = SystemTime::now();
            self.finish_mutation(&mut core, now, PersistFlags::STATE_AND_CONFIG);

            let core_active = matches!(core.orchestrator.core_state(), CoreState::Active);
            let active_strategy = core.orchestrator.active_strategy().map(str::to_owned);
            let eligible = !core.orchestrator.eligible_candidates(&[]).is_empty();
            let target_services: Vec<String> = self
                .service_defs
                .iter()
                .filter(|service| !service.policy.protected)
                .filter_map(|service| {
                    let cfg =
                        perehod_common::scenario::effective_service_config(&next_config, service);
                    (cfg.enabled && matches!(cfg.route, ServiceRoute::Auto | ServiceRoute::Dpi))
                        .then(|| service.id.clone())
                })
                .collect();
            let active_covers_targets = active_strategy
                .as_deref()
                .and_then(|id| core.orchestrator.strategy_profile(id))
                .is_some_and(|profile| {
                    profile.for_services.iter().any(|item| item == "general")
                        || target_services
                            .iter()
                            .all(|target| profile.for_services.iter().any(|item| item == target))
                });
            let engine_action = if def.mode == Mode::Auto && core_active && engine_changed {
                if active_strategy.is_some() && active_covers_targets {
                    ScenarioEngineAction::Reapply
                } else if eligible {
                    // Активная композиция не покрывает новые сервисы сценария —
                    // запускаем подбор/пересборку под актуальные цели.
                    ScenarioEngineAction::Pick
                } else if active_strategy.is_some() {
                    ScenarioEngineAction::Reapply
                } else {
                    ScenarioEngineAction::None
                }
            } else {
                ScenarioEngineAction::None
            };
            ScenarioApplyOutcome {
                result: ScenarioApplyResult {
                    current: next_config.scenario,
                    previous: next_config.previous_scenario,
                    changed: true,
                    preview,
                },
                engine_action,
                telegram_flag_changed,
                core_state_after: core.orchestrator.core_state().clone(),
                mode_after: core.orchestrator.mode(),
            }
        };

        self.try_sync_ipv6_policy();
        if app_filter_unsupported {
            tracing::warn!(
                "сценарий «{}»: фильтр приложений включён в конфиге, но winws2 не поддерживает applist — фильтр не применяется (обновите движки)",
                def.id
            );
        }
        tracing::info!(
            "сценарий применён: {} ({}) — режим {}, сервисов {}, Telegram {}",
            def.name,
            def.id,
            def.mode.as_str(),
            def.enabled_services.len(),
            if def.telegram_enabled {
                "вкл"
            } else {
                "выкл"
            }
        );
        // Telegram-мост запускаем/останавливаем вне мьютекса ядра: для сценария
        // с Telegram — запустить, если мост не Running; для остальных — остановить,
        // если он не Stopped (или флаг включённости изменился).
        if let Some(admin) = self.telegram_admin.clone() {
            let bridge_state = admin.status().state;
            let running = matches!(bridge_state, TelegramBridgeState::Running { .. });
            let stopped = matches!(bridge_state, TelegramBridgeState::Stopped);
            let action = if def.telegram_enabled {
                (!running).then_some(true)
            } else if !stopped || outcome.telegram_flag_changed {
                Some(false)
            } else {
                None
            };
            if let Some(enabled) = action {
                let result = if enabled {
                    admin.connect()
                } else {
                    admin.disconnect()
                };
                if let Err(error) = result {
                    tracing::warn!(
                        "scenarios.apply: Telegram-мост не {}: {}",
                        if enabled {
                            "запущен"
                        } else {
                            "остановлен"
                        },
                        redact_text(&error.to_string())
                    );
                }
                if let Some(proxy) = &self.proxy_runtime {
                    proxy.set_telegram_fallback(admin.cidr_fallback_enabled());
                }
            }
        }
        self.bus.publish_core_event(&CoreEvent::State(StateEvent {
            core_state: outcome.core_state_after,
            mode: outcome.mode_after,
        }));
        let toast_text = if def.is_direct {
            format!("Сценарий «{}» применён — обход остановлен", def.name)
        } else {
            format!("Сценарий «{}» применён", def.name)
        };
        self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
            level: ToastLevel::Info,
            text: redact_text(&toast_text),
        }));
        match outcome.engine_action {
            ScenarioEngineAction::None => {
                if def.is_direct {
                    let cleared = lock_unpoisoned(&self.reapply_queue).clear();
                    if !cleared.is_empty() {
                        tracing::debug!(
                            "сценарий {}: очередь переприменения очищена ({} запрос(ов))",
                            def.id,
                            cleared.len()
                        );
                    }
                }
            }
            ScenarioEngineAction::Reapply => {
                self.reapply_active_dpi_if_needed(
                    "scenario",
                    ReapplyKind::Other("scenario".to_owned()),
                );
            }
            ScenarioEngineAction::Pick => {
                let pick_free = lock_unpoisoned(&self.pick_job).is_none();
                if pick_free {
                    if self.auto_apply_startup_best().is_none() {
                        match self.launch_pick_job(PickRequest::All {
                            targets: Vec::new(),
                        }) {
                            Ok(result) => tracing::info!(
                                "сценарий {}: запущен фоновый подбор стратегии ({})",
                                def.id,
                                result.job_id
                            ),
                            Err(error) => tracing::warn!(
                                "сценарий {}: подбор стратегии не запущен: {}",
                                def.id,
                                redact_text(&error.message)
                            ),
                        }
                    }
                } else {
                    tracing::debug!(
                        "сценарий {}: подбор уже выполняется — автоподбор пропущен",
                        def.id
                    );
                }
            }
        }
        Ok(outcome.result)
    }

    /// `custom_sites.list`: список записей «Мои сайты и приложения».
    pub fn op_custom_sites_list(&self) -> CustomSitesListResult {
        lock_unpoisoned(&self.custom_sites).list()
    }

    /// `custom_sites.add`: добавляет запись, сохраняет JSON и синхронизирует hostlist.
    ///
    /// Если у оркестратора есть активная DPI-стратегия, в фоне запускается её
    /// повторное применение (движок перечитает `list-general-user.txt`).
    pub fn op_custom_sites_add(
        self: &Arc<Self>,
        name: &str,
        kind: CustomSiteKind,
        domains: &str,
        enabled: Option<bool>,
    ) -> Result<CustomSiteResult, ErrorBody> {
        let result = {
            let mut store = lock_unpoisoned(&self.custom_sites);
            store
                .add(name, kind, domains, enabled)
                .map_err(|error| error.to_error_body())?
        };
        tracing::info!(
            "custom_sites: добавлена запись «{}» ({}, доменов: {})",
            result.site.name,
            result.site.id,
            result.site.domains.len()
        );
        self.try_sync_ipv6_policy();
        self.reapply_active_dpi_if_needed("custom_sites.add", ReapplyKind::CustomSites);
        Ok(result)
    }

    /// `custom_sites.update`: частично обновляет запись (`name?`, `kind?`,
    /// `domains?`, `enabled?`), сохраняет JSON и синхронизирует hostlist.
    ///
    /// Если значения не изменились, файлы не переписываются и пере-применение
    /// не запускается. Иначе — persist + sync + фоновое пере-применение через
    /// очередь (`ReapplyQueue`).
    pub fn op_custom_sites_update(
        self: &Arc<Self>,
        id: &str,
        name: Option<&str>,
        kind: Option<CustomSiteKind>,
        domains: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<CustomSiteResult, ErrorBody> {
        let outcome = {
            let mut store = lock_unpoisoned(&self.custom_sites);
            store
                .update(id, name, kind, domains, enabled)
                .map_err(|error| error.to_error_body())?
        };
        if outcome.changed {
            tracing::info!(
                "custom_sites: изменена запись «{}» ({}, доменов: {})",
                outcome.result.site.name,
                outcome.result.site.id,
                outcome.result.site.domains.len()
            );
            self.try_sync_ipv6_policy();
            self.reapply_active_dpi_if_needed("custom_sites.update", ReapplyKind::CustomSites);
        } else {
            tracing::debug!("custom_sites: update {id} без изменений");
        }
        Ok(outcome.result)
    }

    /// `custom_sites.export`: экспорт всех записей в JSON и текст (без секретов).
    pub fn op_custom_sites_export(&self) -> CustomSiteExportResult {
        lock_unpoisoned(&self.custom_sites).export()
    }

    /// `custom_sites.import`: импорт записей из JSON/текста с отчётом о пропусках.
    ///
    /// Валидные новые записи добавляются одной мутацией; при `added > 0`
    /// запускается фоновое пере-применение через очередь.
    pub fn op_custom_sites_import(
        self: &Arc<Self>,
        data: &str,
    ) -> Result<CustomSiteImportResult, ErrorBody> {
        let result = {
            let mut store = lock_unpoisoned(&self.custom_sites);
            store.import(data).map_err(|error| error.to_error_body())?
        };
        if result.added > 0 {
            tracing::info!(
                "custom_sites: импорт добавлен {}/{} записей",
                result.added,
                result.added + result.skipped
            );
            self.try_sync_ipv6_policy();
            self.reapply_active_dpi_if_needed("custom_sites.import", ReapplyKind::CustomSites);
        }
        Ok(result)
    }

    /// `custom_sites.presets`: статические пресеты (только домены, без секретов).
    pub fn op_custom_sites_presets(&self) -> CustomSitePresetsResult {
        custom_site_presets_result()
    }

    /// `custom_sites.remove`: удаляет запись, сохраняет JSON и синхронизирует hostlist.
    pub fn op_custom_sites_remove(
        self: &Arc<Self>,
        id: &str,
    ) -> Result<CustomSitesListResult, ErrorBody> {
        let result = {
            let mut store = lock_unpoisoned(&self.custom_sites);
            store.remove(id).map_err(|error| error.to_error_body())?
        };
        tracing::info!("custom_sites: удалена запись «{id}»");
        self.try_sync_ipv6_policy();
        self.reapply_active_dpi_if_needed("custom_sites.remove", ReapplyKind::CustomSites);
        Ok(result)
    }

    /// `custom_sites.set_enabled`: включает/выключает запись и синхронизирует hostlist.
    pub fn op_custom_sites_set_enabled(
        self: &Arc<Self>,
        id: &str,
        enabled: bool,
    ) -> Result<CustomSiteResult, ErrorBody> {
        let result = {
            let mut store = lock_unpoisoned(&self.custom_sites);
            store
                .set_enabled(id, enabled)
                .map_err(|error| error.to_error_body())?
        };
        tracing::info!(
            "custom_sites: запись «{id}» {}",
            if enabled {
                "включена"
            } else {
                "выключена"
            }
        );
        self.try_sync_ipv6_policy();
        self.reapply_active_dpi_if_needed("custom_sites.set_enabled", ReapplyKind::CustomSites);
        Ok(result)
    }

    /// `network_profiles`: список профилей сетей и текущая сеть.
    pub fn op_network_profiles(&self) -> NetworkProfilesResult {
        lock_unpoisoned(&self.network_profiles).list_result()
    }

    /// `network_rename_profile`: переименовывает профиль сети и сохраняет файл.
    pub fn op_network_rename_profile(
        &self,
        id: &str,
        label: &str,
    ) -> Result<NetworkRenameProfileResult, ErrorBody> {
        let profile = {
            let mut store = lock_unpoisoned(&self.network_profiles);
            store
                .rename(id, label)
                .map_err(|error| error.to_error_body())?
        };
        tracing::info!(
            "сеть: профиль {} переименован в «{}»",
            profile.id,
            profile.label
        );
        self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
            level: ToastLevel::Info,
            text: redact_text(&format!("Сеть переименована: {}", profile.label)),
        }));
        Ok(NetworkRenameProfileResult { profile })
    }

    /// Записывает замер в хранилище метрик (для `metrics_runtime`/тестов).
    pub fn record_metrics_run(
        &self,
        run: MeasurementRunSummary,
    ) -> Result<MeasurementRunSummary, ErrorBody> {
        let mut store = lock_unpoisoned(&self.metrics_store);
        match store.record_run(run) {
            Ok(saved) => {
                tracing::info!("metrics: записан замер {}", saved.id);
                Ok(saved)
            }
            Err(error) => {
                tracing::warn!("metrics: не удалось записать замер: {error}");
                Err(error.to_error_body())
            }
        }
    }

    /// `metrics.get_state`: последний сохранённый замер и оценка качества
    /// (сохранённая в замере или вычисленная `quality_score_v2`).
    pub fn op_metrics_get_state(&self) -> MetricsGetStateResult {
        let mut store = lock_unpoisoned(&self.metrics_store);
        let latest = store.latest().map(|snapshot| snapshot.latest);
        let quality = latest.as_ref().and_then(|run| {
            run.quality
                .clone()
                .or_else(|| perehod_core::metrics::quality_score_v2(run))
        });
        MetricsGetStateResult { latest, quality }
    }

    /// `metrics.history`: история запусков (свежие первыми), фильтр по `kind`
    /// и лимит `1..=500` (по умолчанию 50; `0` → `BadRequest`, `> 500` → 500).
    pub fn op_metrics_history(
        &self,
        kind: Option<MeasurementKind>,
        limit: Option<u32>,
    ) -> Result<MetricsHistoryResult, ErrorBody> {
        if limit == Some(0) {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "limit должен быть в диапазоне 1..=500",
            ));
        }
        let max_limit = u32::try_from(perehod_common::MAX_HISTORY_LIMIT).unwrap_or(u32::MAX);
        let limit = limit.map(|value| (value.min(max_limit)) as usize);
        let runs = lock_unpoisoned(&self.metrics_store).history(kind, limit);
        Ok(MetricsHistoryResult { runs })
    }

    /// `metrics.compare`: сравнение двух запусков по id (`"latest"` — последний
    /// сохранённый замер). Неизвестный id → `NotFound`.
    pub fn op_metrics_compare(&self, a: &str, b: &str) -> Result<CompareResult, ErrorBody> {
        let a = a.trim();
        let b = b.trim();
        if a.is_empty() || b.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "укажите идентификаторы запусков a и b (или latest)",
            ));
        }
        let mut store = lock_unpoisoned(&self.metrics_store);
        let resolve =
            |store: &mut MetricsStore, id: &str| -> Result<MeasurementRunSummary, ErrorBody> {
                if id.eq_ignore_ascii_case("latest") {
                    store
                        .latest()
                        .map(|snapshot| snapshot.latest)
                        .ok_or_else(|| {
                            ErrorBody::new(ErrorCode::NotFound, "последний замер ещё не сохранён")
                        })
                } else {
                    store.get_run(id).ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, format!("замер «{id}» не найден"))
                    })
                }
            };
        let run_a = resolve(&mut store, a)?;
        let run_b = resolve(&mut store, b)?;
        Ok(perehod_core::metrics::compare_runs(&run_a, &run_b))
    }

    /// Снимок маршрута/обхода для диагностики (без секретов).
    fn route_snapshot_for(&self, active_strategy: Option<String>) -> RouteSnapshot {
        let state = self.cached_view_or_compute().state;
        let core_state = match &state.core_state {
            CoreState::Off => "off",
            CoreState::Active => "active",
            CoreState::Paused { .. } => "paused",
            CoreState::SafeMode => "safe_mode",
        }
        .to_owned();
        let telegram_state = match &state.telegram.state {
            TelegramBridgeState::Stopped => "stopped",
            TelegramBridgeState::Starting => "starting",
            TelegramBridgeState::Running { .. } => "running",
            TelegramBridgeState::Degraded { .. } => "degraded",
            TelegramBridgeState::Stopping => "stopping",
            TelegramBridgeState::Failed { .. } => "failed",
        }
        .to_owned();
        let engine_failed = matches!(state.core_state, CoreState::SafeMode)
            || (matches!(state.core_state, CoreState::Active) && active_strategy.is_none());
        RouteSnapshot {
            core_state: Some(core_state),
            mode: Some(state.mode.as_str().to_owned()),
            active_strategy,
            proxy_configured: state.subscription.configured,
            telegram_state: Some(telegram_state),
            quic_policy: Some(
                match state.quic_policy {
                    QuicPolicy::Fake => "fake",
                    QuicPolicy::BlockUdp443 => "block_udp443",
                }
                .to_owned(),
            ),
            engine_failed,
        }
    }

    /// Снимок маршрута/обхода для паспорта/диагностики на текущий момент.
    pub(crate) fn diagnose_route_snapshot(&self) -> RouteSnapshot {
        let active_strategy = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.active_strategy().map(str::to_owned)
        };
        self.route_snapshot_for(active_strategy)
    }

    /// Список seed-сервисов (для каталога паспорта).
    pub(crate) fn service_defs(&self) -> &[ServiceDef] {
        &self.service_defs
    }

    /// Бэкенд паспорта (системный или инъектированный в тестах).
    pub(crate) fn passport_backend(&self) -> Arc<dyn PassportBackend> {
        Arc::clone(&self.passport_backend)
    }

    /// Текущая сеть: `(id профиля или "unknown", название профиля)`.
    pub(crate) fn current_network_info(&self) -> (String, Option<String>) {
        let from_store = {
            let store = lock_unpoisoned(&self.network_profiles);
            store.current_id().map(|id| {
                (
                    id.to_owned(),
                    store.get(id).map(|profile| profile.label.clone()),
                )
            })
        };
        match from_store {
            Some((id, label)) => (id, label),
            None => (self.current_metrics_profile_id(), None),
        }
    }

    /// Цели из «Моих сайтов» для паспорта (первый домен каждой включённой записи).
    pub(crate) fn passport_custom_targets(&self) -> Vec<PassportCustomTarget> {
        let store = lock_unpoisoned(&self.custom_sites);
        store
            .sites()
            .iter()
            .filter(|site| site.enabled)
            .filter_map(|site| {
                site.domains.first().map(|domain| PassportCustomTarget {
                    id: site.id.clone(),
                    name: site.name.clone(),
                    domain: domain.clone(),
                })
            })
            .collect()
    }

    /// Сохраняет отчёт паспорта в кэш его сети.
    pub fn record_passport_report(&self, report: &PassportReport) -> Result<(), ErrorBody> {
        lock_unpoisoned(&self.passport_store)
            .save(&report.network_profile_id, report)
            .map_err(|error| error.to_error_body())
    }

    /// `passport.get`: последний паспорт текущей сети и история (сводки).
    pub fn op_passport_get(&self) -> PassportGetResult {
        let profile_id = self.current_metrics_profile_id();
        let store = lock_unpoisoned(&self.passport_store);
        PassportGetResult {
            report: store.latest(&profile_id),
            history: store.history(&profile_id),
        }
    }

    /// `passport.export`: экспорт последнего паспорта текущей сети (json/txt).
    pub fn op_passport_export(
        &self,
        params: &PassportExportParams,
    ) -> Result<PassportExportResult, ErrorBody> {
        let profile_id = self.current_metrics_profile_id();
        let report = lock_unpoisoned(&self.passport_store)
            .latest(&profile_id)
            .ok_or_else(|| {
                ErrorBody::new(
                    ErrorCode::NotFound,
                    "паспорт для текущей сети ещё не построен — запустите сканирование",
                )
            })?;
        let format = params.format;
        let content = match format {
            perehod_common::PassportExportFormat::Json => serde_json::to_string_pretty(&report)
                .map_err(|error| {
                    ErrorBody::new(
                        ErrorCode::Internal,
                        format!("не удалось сериализовать паспорт: {error}"),
                    )
                })?,
            perehod_common::PassportExportFormat::Txt => {
                perehod_common::render_passport_txt(&report)
            }
        };
        Ok(PassportExportResult {
            format,
            content,
            filename: perehod_common::passport_export_filename(&report, format),
        })
    }

    /// `passport.invalidate`: очищает кэш паспорта текущей сети.
    pub fn op_passport_invalidate(&self) -> Result<PassportInvalidateResult, ErrorBody> {
        let profile_id = self.current_metrics_profile_id();
        let removed = lock_unpoisoned(&self.passport_store)
            .invalidate(&profile_id)
            .map_err(|error| error.to_error_body())?;
        Ok(PassportInvalidateResult { removed })
    }

    /// Текущий идентификатор сетевого профиля для замеров (`np-…`).
    pub(crate) fn current_metrics_profile_id(&self) -> String {
        let id = {
            let store = lock_unpoisoned(&self.network_profiles);
            store.current_id().map(str::to_owned)
        };
        if let Some(id) = id.filter(|value| !value.is_empty()) {
            return id;
        }
        let fallback = match self.core.try_lock() {
            Ok(core) => Some(core.orchestrator.state().network.fingerprint.clone()),
            Err(TryLockError::Poisoned(poisoned)) => Some(
                poisoned
                    .into_inner()
                    .orchestrator
                    .state()
                    .network
                    .fingerprint
                    .clone(),
            ),
            Err(TryLockError::WouldBlock) => None,
        };
        if let Some(fingerprint) = fallback {
            if fingerprint.starts_with("np-")
                && fingerprint
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
            {
                return fingerprint;
            }
        }
        "unknown".to_owned()
    }

    /// Снимок маршрута/обхода на момент старта замера (без секретов).
    pub(crate) fn capture_metrics_route_snapshot(&self) -> perehod_common::MetricsRouteSnapshot {
        let proxy_running = self
            .proxy_admin
            .as_ref()
            .is_some_and(|admin| admin.proxy_engine_status().running);
        let dns_status = self.dns_status();
        let core = lock_unpoisoned(&self.core);
        let strategy_id = core.orchestrator.active_strategy().map(str::to_owned);
        let dpi =
            matches!(core.orchestrator.core_state(), CoreState::Active) && strategy_id.is_some();
        let quic_policy = core.orchestrator.config().quic_policy;
        perehod_common::MetricsRouteSnapshot {
            strategy_id,
            recipe_id: None,
            dpi,
            backup: if proxy_running {
                Some(BackupKind::Vpn)
            } else {
                None
            },
            quic_policy,
            dns_guard: dns_status.enabled,
            ipv6_mode: if dns_status.prefer_ipv4_domains.is_empty() {
                "system".to_owned()
            } else {
                "prefer_ipv4".to_owned()
            },
        }
    }

    /// Бэкенд замеров (системный или инъектированный в тестах).
    pub(crate) fn metrics_backend(&self) -> Arc<dyn MetricsBackend> {
        Arc::clone(&self.metrics_backend)
    }

    /// Читает эталон A/B для профиля сети из хранилища метрик.
    pub fn metrics_baseline(&self, profile_id: &str) -> Option<MeasurementSnapshot> {
        lock_unpoisoned(&self.metrics_store).baseline(profile_id)
    }

    /// Сохраняет эталон A/B для профиля сети (после записи замера).
    pub fn save_metrics_baseline(
        &self,
        profile_id: &str,
        snapshot: &MeasurementSnapshot,
    ) -> Result<(), ErrorBody> {
        lock_unpoisoned(&self.metrics_store)
            .save_baseline(profile_id, snapshot)
            .map_err(|error| error.to_error_body())
    }

    /// Снимок текущей/последней задачи замеров для `get_state.metrics_job`.
    fn metrics_job_snapshot(&self) -> Option<MetricsJobView> {
        lock_unpoisoned(&self.metrics_job).clone()
    }

    /// Снимок текущей/последней задачи паспорта для `get_state.passport_job`.
    fn passport_job_snapshot(&self) -> Option<PassportJobView> {
        lock_unpoisoned(&self.passport_job).clone()
    }

    /// Обновляет `get_state.passport_job` без публикации события.
    pub(crate) fn update_passport_job_progress(
        &self,
        job_id: &str,
        stage: &str,
        done: u32,
        total: u32,
        percent: u8,
    ) {
        let mut slot = lock_unpoisoned(&self.passport_job);
        let Some(job) = slot.as_mut() else {
            return;
        };
        if job.job_id != job_id || job.state != PassportJobState::Running {
            return;
        }
        job.stage = Some(stage.to_owned());
        job.done = done.min(total);
        job.total = total;
        job.percent = percent.min(100);
    }

    fn publish_passport_event<T: Serialize>(&self, method: &str, payload: &T) {
        let value = match serde_json::to_value(payload) {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события {method}: {error}");
                return;
            }
        };
        let envelope = Envelope::event(self.bus.next_event_id(), method, value);
        self.bus.publish(SubscribeTopic::Passport, &envelope);
    }

    /// Публикует событие `passport.progress` подписчикам темы `Passport`.
    pub(crate) fn publish_passport_progress(&self, event: &PassportProgressEvent) {
        self.publish_passport_event(events::PASSPORT_PROGRESS, event);
    }

    /// Завершает задачу паспорта успешно: `passport_job = done`, события
    /// `passport.progress (done, 100)` и `passport.result {report}`.
    pub(crate) fn complete_passport_job_ok(&self, job_id: &str, report: PassportReport) {
        let total = u32::try_from(report.targets.len()).unwrap_or(u32::MAX);
        {
            let mut slot = lock_unpoisoned(&self.passport_job);
            if let Some(job) = slot.as_mut() {
                if job.job_id == job_id {
                    job.state = PassportJobState::Done;
                    job.stage = Some(PASSPORT_STAGE_DONE.to_owned());
                    job.done = total;
                    job.total = total;
                    job.percent = 100;
                    job.finished_at = Some(format_rfc3339(SystemTime::now()));
                    job.message = Some(format!("паспорт готов: {}", report.id));
                }
            }
        }
        self.publish_passport_progress(&PassportProgressEvent {
            job_id: job_id.to_owned(),
            stage: PASSPORT_STAGE_DONE.to_owned(),
            done: total,
            total,
            percent: 100,
        });
        self.publish_passport_event(events::PASSPORT_RESULT, &PassportResultEvent { report });
    }

    /// Завершает задачу паспорта ошибкой: `passport_job = failed`, событие
    /// `passport.error {job_id, message}` (без секретов).
    pub(crate) fn complete_passport_job_err(&self, job_id: &str, message: &str) {
        let safe: String = redact_text(message).chars().take(200).collect();
        {
            let mut slot = lock_unpoisoned(&self.passport_job);
            if let Some(job) = slot.as_mut() {
                if job.job_id == job_id {
                    job.state = PassportJobState::Failed;
                    job.stage = Some(PASSPORT_STAGE_ERROR.to_owned());
                    job.finished_at = Some(format_rfc3339(SystemTime::now()));
                    job.message = Some(safe.clone());
                }
            }
        }
        self.publish_passport_event(
            events::PASSPORT_ERROR,
            &PassportErrorEvent {
                job_id: job_id.to_owned(),
                message: safe,
            },
        );
    }

    /// `passport.scan`: проверяет параметры, занимает единственный слот задачи
    /// и запускает паспорт в отдельном потоке `perehod-passport`.
    /// Повторный запуск во время активного — `Conflict`.
    pub fn op_passport_scan(
        self: &Arc<Self>,
        params: PassportScanParams,
    ) -> Result<PassportScanResult, ErrorBody> {
        let started_at = format_rfc3339(SystemTime::now());
        let job_id = {
            let mut slot = lock_unpoisoned(&self.passport_job);
            if let Some(existing) = slot
                .as_ref()
                .filter(|job| job.state == PassportJobState::Running)
            {
                return Err(ErrorBody::new(
                    ErrorCode::Conflict,
                    format!("паспорт уже строится ({})", existing.job_id),
                ));
            }
            let counter = self.job_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let job_id = format!("passport-{}-{counter}", std::process::id());
            *slot = Some(PassportJobView {
                job_id: job_id.clone(),
                state: PassportJobState::Running,
                fast: params.fast,
                include_custom: params.include_custom,
                stage: Some(PASSPORT_STAGE_CLASSIFY.to_owned()),
                done: 0,
                total: 0,
                percent: 0,
                started_at,
                finished_at: None,
                message: None,
            });
            job_id
        };
        let shared = Arc::clone(self);
        let reporter_shared = Arc::clone(&shared);
        let thread_job_id = job_id.clone();
        let report_job_id = job_id.clone();
        let spawn_result = thread::Builder::new()
            .name(PASSPORT_JOB_THREAD_NAME.to_owned())
            .spawn(move || {
                let started = Instant::now();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    execute_passport_job(&shared, &thread_job_id, params, started)
                }));
                match outcome {
                    Ok(Ok(report)) => {
                        reporter_shared.complete_passport_job_ok(&report_job_id, report)
                    }
                    Ok(Err(message)) => {
                        tracing::warn!(
                            "passport.scan {report_job_id}: паспорт не построен: {}",
                            redact_text(&message)
                        );
                        reporter_shared.complete_passport_job_err(&report_job_id, &message);
                    }
                    Err(_) => {
                        let message = "внутренняя ошибка паспорта (panic)";
                        tracing::error!("passport.scan {report_job_id}: {message}");
                        reporter_shared.complete_passport_job_err(&report_job_id, message);
                    }
                }
            });
        if let Err(error) = spawn_result {
            self.complete_passport_job_err(&job_id, "не удалось запустить задачу паспорта");
            tracing::error!("не удалось запустить поток паспорта: {error}");
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                "не удалось запустить задачу паспорта",
            ));
        }
        Ok(PassportScanResult { job_id })
    }

    /// Обновляет представление `get_state.metrics_job` без публикации события.
    pub(crate) fn update_metrics_job_progress(&self, job_id: &str, stage: &str, percent: u8) {
        let mut slot = lock_unpoisoned(&self.metrics_job);
        let Some(job) = slot.as_mut() else {
            return;
        };
        if job.job_id != job_id || job.state != MetricsJobState::Running {
            return;
        }
        job.stage = Some(stage.to_owned());
        job.percent = percent.min(100);
    }

    fn publish_metrics_event<T: Serialize>(&self, method: &str, payload: &T) {
        let value = match serde_json::to_value(payload) {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("IPC: ошибка сериализации события {method}: {error}");
                return;
            }
        };
        let envelope = Envelope::event(self.bus.next_event_id(), method, value);
        self.bus.publish(SubscribeTopic::Metrics, &envelope);
    }

    /// Публикует событие `metrics.progress` подписчикам темы `Metrics`.
    pub(crate) fn publish_metrics_progress(&self, event: &MetricsProgressEvent) {
        self.publish_metrics_event(events::METRICS_PROGRESS, event);
    }

    /// Завершает задачу замера успешно: `metrics_job = done`, события
    /// `metrics.progress (done, 100)` и `metrics.result {run}`.
    pub(crate) fn complete_metrics_job_ok(&self, job_id: &str, run: MeasurementRunSummary) {
        {
            let mut slot = lock_unpoisoned(&self.metrics_job);
            if let Some(job) = slot.as_mut() {
                if job.job_id == job_id {
                    job.state = MetricsJobState::Done;
                    job.stage = Some(STAGE_DONE.to_owned());
                    job.percent = 100;
                    job.finished_at = Some(format_rfc3339(SystemTime::now()));
                    job.message = Some(format!("замер сохранён: {}", run.id));
                }
            }
        }
        self.publish_metrics_progress(&MetricsProgressEvent {
            job_id: job_id.to_owned(),
            stage: STAGE_DONE.to_owned(),
            percent: 100,
        });
        self.publish_metrics_event(events::METRICS_RESULT, &MetricsResultEvent { run });
    }

    /// Завершает задачу замера ошибкой: `metrics_job = failed`, событие
    /// `metrics.error {job_id, message}` (без секретов).
    pub(crate) fn complete_metrics_job_err(&self, job_id: &str, message: &str) {
        let safe: String = redact_text(message).chars().take(200).collect();
        {
            let mut slot = lock_unpoisoned(&self.metrics_job);
            if let Some(job) = slot.as_mut() {
                if job.job_id == job_id {
                    job.state = MetricsJobState::Failed;
                    job.stage = Some(STAGE_ERROR.to_owned());
                    job.finished_at = Some(format_rfc3339(SystemTime::now()));
                    job.message = Some(safe.clone());
                }
            }
        }
        self.publish_metrics_event(
            events::METRICS_ERROR,
            &MetricsErrorEvent {
                job_id: job_id.to_owned(),
                message: safe,
            },
        );
    }

    /// `metrics.run`: проверяет параметры, занимает единственный слот задачи и
    /// запускает замер в отдельном потоке `perehod-metrics` (не блокирует IPC
    /// и `get_state`). Повторный запуск во время активного замера → `Conflict`.
    pub fn op_metrics_run(
        self: &Arc<Self>,
        params: MetricsRunParams,
    ) -> Result<MetricsRunResult, ErrorBody> {
        let plan: MetricsRunPlan = plan_from_params(&params)?;
        let suite = params.suite;
        let started_at = format_rfc3339(SystemTime::now());
        let job_id = {
            let mut slot = lock_unpoisoned(&self.metrics_job);
            if let Some(existing) = slot
                .as_ref()
                .filter(|job| job.state == MetricsJobState::Running)
            {
                return Err(ErrorBody::new(
                    ErrorCode::Conflict,
                    format!("замер уже выполняется ({})", existing.job_id),
                ));
            }
            let counter = self.job_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let job_id = format!("metrics-{}-{counter}", std::process::id());
            *slot = Some(MetricsJobView {
                job_id: job_id.clone(),
                state: MetricsJobState::Running,
                suite,
                percent: 0,
                started_at,
                finished_at: None,
                message: None,
                stage: None,
            });
            job_id
        };
        let shared = Arc::clone(self);
        let reporter_shared = Arc::clone(&shared);
        let thread_job_id = job_id.clone();
        let report_job_id = job_id.clone();
        let spawn_result = thread::Builder::new()
            .name(METRICS_JOB_THREAD_NAME.to_owned())
            .spawn(move || {
                let started = Instant::now();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    execute_metrics_job(&shared, &thread_job_id, suite, plan, started)
                }));
                match outcome {
                    Ok(Ok(saved)) => reporter_shared.complete_metrics_job_ok(&report_job_id, saved),
                    Ok(Err(message)) => {
                        tracing::warn!(
                            "metrics.run {report_job_id}: замер не выполнен: {}",
                            redact_text(&message)
                        );
                        reporter_shared.complete_metrics_job_err(&report_job_id, &message);
                    }
                    Err(_) => {
                        let message = "внутренняя ошибка замера (panic)";
                        tracing::error!("metrics.run {report_job_id}: {message}");
                        reporter_shared.complete_metrics_job_err(&report_job_id, message);
                    }
                }
            });
        if let Err(error) = spawn_result {
            self.complete_metrics_job_err(&job_id, "не удалось запустить задачу замера");
            tracing::error!("не удалось запустить поток замера: {error}");
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                "не удалось запустить задачу замера",
            ));
        }
        Ok(MetricsRunResult { job_id })
    }

    /// Отправляет клиенту предупреждения о пересоздании `network-profiles.json`
    /// (однократно, при подписке на тосты).
    pub fn send_startup_toasts_to(&self, client: ClientId) {
        let notices: Vec<String> = std::mem::take(&mut *lock_unpoisoned(&self.startup_notices));
        for notice in notices {
            let event = CoreEvent::Toast(ToastEvent {
                level: ToastLevel::Warn,
                text: redact_text(&notice),
            });
            if let Ok(envelope) = event.to_envelope(self.bus.next_event_id()) {
                self.bus.send_to(client, &envelope);
            }
        }
    }

    /// `custom_sites.probe`: HTTP GET `https://<первый_домен>/` активным исполнителем
    /// проб (учитывает текущий обход DPI).
    pub fn op_custom_sites_probe(&self, id: &str) -> Result<ProbeServiceResult, ErrorBody> {
        let site = {
            let store = lock_unpoisoned(&self.custom_sites);
            store.get(id).cloned()
        };
        let Some(site) = site else {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("запись «{id}» не найдена"),
            ));
        };
        let Some(domain) = site.domains.first() else {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "у записи нет доменов для проверки",
            ));
        };
        let probe = ProbeDef {
            kind: ProbeKind::Http,
            name: "web".to_owned(),
            url: Some(format!("https://{domain}/")),
            timeout_ms: Some(CUSTOM_SITE_PROBE_TIMEOUT_MS),
            min_mbps: None,
            host: None,
            port: None,
            family: perehod_common::ProbeFamily::Any,
        };
        let mut core = lock_unpoisoned(&self.core);
        let result = core
            .orchestrator
            .probe_executor_mut()
            .run(&format!("custom:{id}"), &probe);
        Ok(ProbeServiceResult { result })
    }

    /// Снимок очереди отложенного пере-применения (для тестов/диагностики).
    pub fn reapply_pending(&self) -> Vec<ReapplyRequest> {
        lock_unpoisoned(&self.reapply_queue).pending().to_vec()
    }

    /// Перезапускает активную DPI-стратегию после изменения пользовательского
    /// hostlist/политики (winws2 перечитывает `list-general-user.txt` только при старте).
    ///
    /// Использует существующий механизм одиночного кандидата (`pick_job` + прогресс):
    /// полный перебор не запускается.
    ///
    /// - Если подбор уже идёт (`pick_job` занят), запрос **не теряется**: кладётся
    ///   в [`ReapplyQueue`] с ключом `kind` (last wins) и выполнится после завершения
    ///   подбора (см. [`DaemonShared::run_pending_reapply`]).
    /// - Если ядро не `Active` или активной стратегии нет — очередь очищается
    ///   (следующий подбор/рестарт подхватит файл).
    /// - Если `pick_job` свободен — сразу запускается `SingleCandidate`.
    pub fn reapply_active_dpi_if_needed(self: &Arc<Self>, reason: &str, kind: ReapplyKind) {
        // Проверяем занятость подбора ДО захвата мьютекса ядра: во время pick поток
        // подбора держит core-мьютекс, а IPC-команда custom_sites.* должна отвечать сразу.
        if lock_unpoisoned(&self.pick_job).is_some() {
            let mut queue = lock_unpoisoned(&self.reapply_queue);
            let outcome = queue.enqueue(kind.clone(), reason);
            tracing::info!(
                "DPI: подбор уже выполняется — переприменение после {reason} отложено (ключ {}: {outcome:?}, в очереди: {})",
                kind.as_str(),
                queue.len()
            );
            return;
        }
        let candidate_id = {
            let core = lock_unpoisoned(&self.core);
            if !matches!(core.orchestrator.core_state(), CoreState::Active) {
                let cleared = lock_unpoisoned(&self.reapply_queue).clear();
                if !cleared.is_empty() {
                    tracing::debug!(
                        "DPI: ядро не активно — очередь переприменения очищена ({} запрос(ов))",
                        cleared.len()
                    );
                }
                return;
            }
            core.orchestrator.active_strategy().map(str::to_owned)
        };
        let Some(candidate_id) = candidate_id else {
            let cleared = lock_unpoisoned(&self.reapply_queue).clear();
            tracing::debug!(
                "DPI: активной стратегии нет — перезапуск движка после {reason} не требуется (очередь очищена: {})",
                cleared.len()
            );
            return;
        };
        match self.launch_pick_job(PickRequest::SingleCandidate {
            targets: Vec::new(),
            candidate_id: candidate_id.clone(),
            fallback_full: false,
        }) {
            Ok(result) => tracing::info!(
                "DPI: запущено фоновое применение стратегии «{candidate_id}» после {reason} (job {})",
                result.job_id
            ),
            Err(error) => {
                if error.code == ErrorCode::Conflict {
                    let mut queue = lock_unpoisoned(&self.reapply_queue);
                    queue.enqueue(kind.clone(), reason);
                    tracing::info!(
                        "DPI: подбор уже выполняется — переприменение стратегии «{candidate_id}» после {reason} отложено (ключ {})",
                        kind.as_str()
                    );
                } else {
                    tracing::warn!(
                        "DPI: не удалось перезапустить стратегию «{candidate_id}» после {reason}: {}",
                        redact_text(&error.message)
                    );
                }
            }
        }
    }

    /// Извлекает накопленную очередь пере-применения и, если ядро `Active` и есть
    /// активная стратегия, запускает один `SingleCandidate` (`fallback_full: false`).
    /// При `Conflict`/ошибке запуска запросы возвращаются в очередь.
    fn run_pending_reapply(self: &Arc<Self>, context: &str) -> ReapplyDrain {
        let requests = lock_unpoisoned(&self.reapply_queue).take_all();
        if requests.is_empty() {
            return ReapplyDrain::Empty;
        }
        let reasons = requests
            .iter()
            .map(|request| request.reason.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let candidate_id = {
            let core = lock_unpoisoned(&self.core);
            if !matches!(core.orchestrator.core_state(), CoreState::Active) {
                None
            } else {
                core.orchestrator.active_strategy().map(str::to_owned)
            }
        };
        let Some(candidate_id) = candidate_id else {
            // Если параллельно идёт другой подбор или применяется смена сети —
            // не теряем очередь: вернём её, следующий pick/сеть её подхватит.
            let deferred = self.is_pick_running()
                || self.pending_network_pick.load(Ordering::SeqCst)
                || self.network_apply_in_progress.load(Ordering::SeqCst);
            if deferred {
                tracing::debug!(
                    "DPI: отложенное переприменение ({reasons}) возвращено в очередь — идёт подбор/смена сети ({context})"
                );
                lock_unpoisoned(&self.reapply_queue).restore(requests);
                return ReapplyDrain::Deferred;
            }
            tracing::debug!(
                "DPI: отложенное переприменение ({reasons}) сброшено: ядро не активно или нет активной стратегии ({context})"
            );
            return ReapplyDrain::Cleared;
        };
        match self.launch_pick_job(PickRequest::SingleCandidate {
            targets: Vec::new(),
            candidate_id: candidate_id.clone(),
            fallback_full: false,
        }) {
            Ok(result) => {
                tracing::info!(
                    "DPI: выполнено отложенное переприменение стратегии «{candidate_id}» после {reasons} (job {}, {context})",
                    result.job_id
                );
                ReapplyDrain::Started(result.job_id)
            }
            Err(error) => {
                if error.code == ErrorCode::Conflict {
                    tracing::info!(
                        "DPI: отложенное переприменение возвращено в очередь (конфликт запуска, {context})"
                    );
                } else {
                    tracing::warn!(
                        "DPI: отложенное переприменение возвращено в очередь (ошибка запуска: {})",
                        redact_text(&error.message)
                    );
                }
                lock_unpoisoned(&self.reapply_queue).restore(requests);
                ReapplyDrain::Deferred
            }
        }
    }

    /// `pick_strategy`: запускает автоподбор в отдельном потоке и сразу
    /// возвращает `job_id`. Повторный вызов во время подбора → `Conflict`.
    ///
    /// Прогресс подбора хранится в `pick_progress` (отдельно от мьютекса ядра),
    /// поэтому `get_state` видит `pick.state = running` и текущую пробу, даже пока
    /// поток подбора удерживает мьютекс ядра.
    pub fn op_pick_strategy(
        self: &Arc<Self>,
        services: Option<Vec<String>>,
    ) -> Result<PickStrategyResult, ErrorBody> {
        let targets = services.unwrap_or_default();
        if let Some(unknown) = targets
            .iter()
            .find(|id| !self.service_ids.iter().any(|known| known == *id))
        {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("сервис «{unknown}» не найден"),
            ));
        }
        self.launch_pick_job(PickRequest::All { targets })
    }

    /// `strategy.fragments`: библиотека фрагментов правил (без внутренних фильтров).
    pub fn op_strategy_fragments(&self) -> StrategyFragmentsResult {
        let core = lock_unpoisoned(&self.core);
        StrategyFragmentsResult {
            fragments: core
                .orchestrator
                .strategy_fragments()
                .iter()
                .map(FragmentView::from_def)
                .collect(),
        }
    }

    /// `strategy.preview`: собирает профиль по рецепту без применения; ошибка
    /// рецепта/валидации → `BadRequest` с русским текстом.
    pub fn op_strategy_preview(
        &self,
        recipe: &StrategyRecipe,
    ) -> Result<StrategyPreviewResult, ErrorBody> {
        let core = lock_unpoisoned(&self.core);
        let preview = core
            .orchestrator
            .strategy_preview(recipe)
            .map_err(|error| ErrorBody::new(ErrorCode::BadRequest, error.to_string()))?;
        let profile_id = preview.profile.id.clone();
        Ok(StrategyPreviewResult {
            profile_id,
            profile: preview.profile,
            fragment_ids: preview.fragment_ids,
            warnings: preview.warnings,
            argv: preview.argv,
            best_score_v2: preview.best_score_v2,
        })
    }

    /// `strategy.recompose`: запускает фоновую пересборку стратегии из
    /// фрагментов (`PickRequest::Recompose`) через тот же `pick_job`, что и
    /// `pick_strategy`; конфликт при уже идущем подборе → `Conflict`.
    pub fn op_strategy_recompose(
        self: &Arc<Self>,
        targets: Option<Vec<String>>,
    ) -> Result<StrategyRecomposeResult, ErrorBody> {
        let targets = targets.unwrap_or_default();
        if let Some(unknown) = targets
            .iter()
            .find(|id| !self.service_ids.iter().any(|known| known == *id))
        {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("сервис «{unknown}» не найден"),
            ));
        }
        let result = self.launch_pick_job(PickRequest::Recompose { targets })?;
        Ok(StrategyRecomposeResult {
            job_id: result.job_id,
        })
    }

    /// Авто-применение `best_strategy` из истории текущей сети при старте службы.
    ///
    /// Срабатывает только в режиме `auto` и `CoreState::Active` (см.
    /// [`Orchestrator::startup_best_candidate`]): для целевых сервисов в истории
    /// текущей сети есть валидный `best_strategy` из seed, не помеченный плохим.
    /// Запускает фоновый подбор только этого кандидата через тот же механизм
    /// `pick_job`/прогресса/отмены, что и `op_pick_strategy`; если кандидат не
    /// прошёл проверку, автоматически запускается полный подбор (см.
    /// [`PickRequest::SingleCandidate`]). Возвращает `None`, если кандидата нет
    /// или задача уже идёт.
    pub fn auto_apply_startup_best(self: &Arc<Self>) -> Option<PickStrategyResult> {
        let candidate = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.startup_best_candidate()?
        };
        tracing::info!("авто-применение лучшей стратегии из истории текущей сети: «{candidate}»");
        match self.launch_pick_job(PickRequest::SingleCandidate {
            targets: Vec::new(),
            candidate_id: candidate,
            fallback_full: true,
        }) {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::warn!(
                    "авто-применение стратегии при старте не запущено: {}",
                    redact_text(&error.message)
                );
                None
            }
        }
    }

    /// Авто-старт при запуске службы: применяет `best_strategy` из истории; если
    /// её нет — запускает полный подбор (режим `auto`, ядро `Active`, есть
    /// покрывающие профили). Неудачный `best` автоматически переходит к полному
    /// подбору через [`PickRequest::SingleCandidate`].
    pub fn auto_start_on_boot(self: &Arc<Self>) -> Option<PickStrategyResult> {
        if let Some(pick) = self.auto_apply_startup_best() {
            return Some(pick);
        }
        let can_full_pick = {
            let core = lock_unpoisoned(&self.core);
            core.orchestrator.mode() == Mode::Auto
                && matches!(core.orchestrator.core_state(), CoreState::Active)
                && core.orchestrator.has_covering_candidates(&[])
        };
        if !can_full_pick || lock_unpoisoned(&self.pick_job).is_some() {
            return None;
        }
        tracing::info!("авто-старт: лучшей стратегии в истории нет — запускаю полный подбор");
        match self.launch_pick_job(PickRequest::All {
            targets: Vec::new(),
        }) {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::warn!(
                    "авто-старт: полный подбор не запущен: {}",
                    redact_text(&error.message)
                );
                None
            }
        }
    }

    pub(crate) fn launch_pick_job(
        self: &Arc<Self>,
        request: PickRequest,
    ) -> Result<PickStrategyResult, ErrorBody> {
        let job_id = {
            let mut slot = lock_unpoisoned(&self.pick_job);
            if let Some(existing) = slot.as_deref() {
                return Err(ErrorBody::new(
                    ErrorCode::Conflict,
                    format!("подбор стратегии уже выполняется ({existing})"),
                ));
            }
            let counter = self.job_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let job_id = format!("job-{}-{counter}", std::process::id());
            *slot = Some(job_id.clone());
            job_id
        };
        let started_at = format_rfc3339(SystemTime::now());
        *lock_unpoisoned(&self.pick_progress) = Some(PickProgress {
            job_id: job_id.clone(),
            state: PickProgressState::Running,
            candidate_id: None,
            candidate_index: 0,
            candidate_total: 0,
            run: 0,
            runs_total: SCORING_RUNS as u8,
            service_id: None,
            probe_name: None,
            started_at,
            finished_at: None,
            message: None,
            score: None,
            score_v2: None,
        });
        self.pick_cancel.store(false, Ordering::SeqCst);
        let shared = Arc::clone(self);
        let thread_job_id = job_id.clone();
        let spawn_result = thread::Builder::new()
            .name(format!("perehod-pick-{thread_job_id}"))
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut core = lock_unpoisoned(&shared.core);
                    // Снапшот NetGuard снимается ДО первого запуска движка (раньше он
                    // ставился в очередь и обрабатывался только после подбора).
                    if core.netguard_snapshot.is_none()
                        && matches!(core.orchestrator.core_state(), CoreState::Active)
                        && core.orchestrator.mode() != Mode::Off
                    {
                        shared.capture_netguard_snapshot(&mut core);
                    }
                    let now = SystemTime::now();
                    let outcome = {
                        let mut on_progress = |update: PickProgressUpdate| {
                            shared.apply_pick_progress_update(&thread_job_id, update);
                        };
                        match &request {
                            PickRequest::All { targets } => core
                                .orchestrator
                                .pick_and_enable_strategy_with_progress(
                                    targets,
                                    None,
                                    now,
                                    &shared.pick_cancel,
                                    &mut on_progress,
                                ),
                            PickRequest::SingleCandidate {
                                targets,
                                candidate_id,
                                ..
                            } => core.orchestrator.apply_candidate_with_progress(
                                targets,
                                candidate_id,
                                now,
                                &shared.pick_cancel,
                                &mut on_progress,
                            ),
                            PickRequest::Recompose { targets } => {
                                core.orchestrator.strategy_recompose_with_progress(
                                    targets,
                                    now,
                                    &shared.pick_cancel,
                                    &mut on_progress,
                                )
                            }
                        }
                    };
                    shared.finish_mutation(&mut core, SystemTime::now(), PersistFlags::STATE);
                    outcome
                }));
                // Авто-старт: если «лучшая» стратегия из истории не прошла проверку,
                // после освобождения слота задачи запускаем полный подбор.
                let fallback_full = matches!(
                    (&request, &outcome),
                    (
                        PickRequest::SingleCandidate {
                            fallback_full: true,
                            ..
                        },
                        Ok(PickOutcome::Failed { .. })
                    )
                );
                match outcome {
                    Ok(outcome) => {
                        let summary = describe_pick_outcome(&outcome);
                        tracing::info!("pick_strategy {thread_job_id}: итог: {summary}");
                        shared.finish_pick_progress(
                            &thread_job_id,
                            pick_outcome_state(&outcome),
                            &summary,
                        );
                    }
                    Err(_) => {
                        tracing::error!(
                            "pick_strategy {thread_job_id}: внутренняя ошибка (panic) — задача прервана"
                        );
                        shared.finish_pick_progress(
                            &thread_job_id,
                            PickProgressState::Failed,
                            "внутренняя ошибка подбора (panic)",
                        );
                    }
                }
                shared.pick_cancel.store(false, Ordering::SeqCst);
                *lock_unpoisoned(&shared.pick_job) = None;
                // Приоритет 1: смена сети (pending_network_pick) — запускаем
                // auto_start_on_boot; очередь reapply не трогаем, она выполнится
                // после завершения его подбора.
                let pending_network = shared.pending_network_pick.swap(false, Ordering::SeqCst);
                let mut network_pick_started = false;
                if pending_network {
                    match shared.auto_start_on_boot() {
                        Some(pick) => {
                            network_pick_started = true;
                            tracing::info!(
                                "сеть: запущен отложенный автоподбор после смены сети ({})",
                                pick.job_id
                            );
                        }
                        None => tracing::debug!("сеть: отложенный автоподбор не требуется"),
                    }
                }
                // Если автоподбор сети запущен — ждём его завершения, очередь
                // reapply выполнится после него (не трогаем её сейчас).
                if !network_pick_started {
                    // Приоритет 2: накопленные запросы пере-применения (last wins).
                    let drain = shared.run_pending_reapply("после завершения подбора");
                    let reapply_handled = matches!(
                        drain,
                        ReapplyDrain::Started(_) | ReapplyDrain::Deferred
                    );
                    // Приоритет 3: прежнее поведение — полный подбор, если очередь
                    // пуста/сброшена и это был авто-старт с провалом «лучшей» стратегии.
                    if !reapply_handled && fallback_full {
                        tracing::info!(
                            "авто-старт: лучшая стратегия из истории не прошла проверку — запускаю полный подбор"
                        );
                        match shared.launch_pick_job(PickRequest::All {
                            targets: Vec::new(),
                        }) {
                            Ok(result) => {
                                tracing::info!(
                                    "авто-старт: запущен полный подбор ({})",
                                    result.job_id
                                );
                            }
                            Err(error) => {
                                tracing::warn!(
                                    "авто-старт: полный подбор не запущен: {}",
                                    redact_text(&error.message)
                                );
                            }
                        }
                    }
                }
            });
        if let Err(error) = spawn_result {
            *lock_unpoisoned(&self.pick_job) = None;
            self.finish_pick_progress(
                &job_id,
                PickProgressState::Failed,
                "не удалось запустить задачу подбора стратегии",
            );
            tracing::error!("не удалось запустить поток подбора стратегии: {error}");
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                "не удалось запустить задачу подбора стратегии",
            ));
        }
        Ok(PickStrategyResult { job_id })
    }

    /// `cancel_pick`: запрашивает отмену активного автоподбора, не меняя режим.
    ///
    /// Возвращает `cancelled = true`, если задача подбора была активна (флаг отмены
    /// выставляется; поток подбора завершится откатом с итогом `Cancelled`), и
    /// `false`, если активного подбора нет (не ошибка).
    pub fn op_cancel_pick(&self) -> PickCancelResult {
        let active = lock_unpoisoned(&self.pick_job).is_some();
        if active {
            self.pick_cancel.store(true, Ordering::SeqCst);
            tracing::info!("cancel_pick: запрошена отмена активного подбора");
        } else {
            tracing::debug!("cancel_pick: активного подбора нет");
        }
        PickCancelResult { cancelled: active }
    }

    /// Снимок прогресса подбора для `get_state`/оптимизатора (не требует мьютекса ядра).
    pub(crate) fn pick_progress_snapshot(&self) -> Option<PickProgress> {
        lock_unpoisoned(&self.pick_progress).clone()
    }

    /// Идентификатор текущей задачи подбора (если идёт).
    pub(crate) fn pick_job_snapshot(&self) -> Option<String> {
        lock_unpoisoned(&self.pick_job).clone()
    }

    fn apply_pick_progress_update(&self, job_id: &str, update: PickProgressUpdate) {
        let mut slot = lock_unpoisoned(&self.pick_progress);
        let Some(progress) = slot.as_mut() else {
            return;
        };
        if progress.job_id != job_id {
            return;
        }
        progress.state = update.state;
        progress.candidate_id = update.candidate_id;
        progress.candidate_index = update.candidate_index;
        progress.candidate_total = update.candidate_total;
        progress.run = update.run;
        progress.runs_total = update.runs_total;
        progress.service_id = update.service_id;
        progress.probe_name = update.probe_name;
        progress.message = update.message;
        progress.score = update.score;
        progress.score_v2 = update.score_v2;
        if update.state != PickProgressState::Running && progress.finished_at.is_none() {
            progress.finished_at = Some(format_rfc3339(SystemTime::now()));
        }
    }

    fn finish_pick_progress(&self, job_id: &str, state: PickProgressState, message: &str) {
        let mut slot = lock_unpoisoned(&self.pick_progress);
        let Some(progress) = slot.as_mut() else {
            return;
        };
        if progress.job_id != job_id {
            return;
        }
        progress.state = state;
        progress.service_id = None;
        progress.probe_name = None;
        progress.message = Some(message.to_owned());
        if progress.finished_at.is_none() {
            progress.finished_at = Some(format_rfc3339(SystemTime::now()));
        }
    }

    /// `export_report`: собирает zip-отчёт в `reports/` (без секретов).
    pub fn op_export_report(&self) -> Result<ExportReportResult, ErrorBody> {
        let now = SystemTime::now();
        let last_measurements = lock_unpoisoned(&self.metrics_store).latest();
        let optimizations = self.optimize_history(20);
        let data = {
            let core = lock_unpoisoned(&self.core);
            let proxy_status = self
                .proxy_admin
                .as_ref()
                .map(|admin| admin.proxy_engine_status());
            let telegram_view = self.telegram_view(&core);
            let telegram_engine = self
                .telegram_admin
                .as_ref()
                .map(|admin| admin.engine_status());
            let view = build_cached_view(&core, proxy_status, telegram_view, telegram_engine);
            let diagnostics = DiagnosticsResult {
                last_probes: lock_unpoisoned(&self.probe_log).snapshot(),
                engine_status: view.engine_status,
                netguard_snapshot_summary: view.netguard_summary,
                preflight_warnings: self.preflight_warnings(),
                incidents_recent: recent_incident_summaries(&self.paths.incidents_dir(), 5)
                    .into_iter()
                    .map(incident_summary_view)
                    .collect(),
            };
            let engines = engine_report_entries(
                core.engines_manifest.as_ref(),
                self.paths.program_data(),
                core.engine_installed,
            );
            ReportData {
                generated_at: format_rfc3339(now),
                daemon_version: self.daemon_version.clone(),
                service: self.is_service,
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                state: core.orchestrator.state().clone(),
                config: core.orchestrator.config().clone(),
                diagnostics,
                engines,
                incidents: recent_incident_summaries(&self.paths.incidents_dir(), 20),
                last_measurements,
                optimizations,
            }
        };
        let log_tail = read_log_tail(&self.paths.daemon_log_file(), REPORT_LOG_TAIL_BYTES);
        let path =
            write_report(&self.paths.reports_dir(), &data, &log_tail, now).map_err(|error| {
                tracing::warn!("export_report: {error}");
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("не удалось собрать отчёт: {error}"),
                )
            })?;
        tracing::info!("отчёт собран: {}", path.display());
        Ok(ExportReportResult {
            path: path.to_string_lossy().into_owned(),
        })
    }

    /// `proxy.import_subscription`: импорт подписки (URL/INCY-ключ/ссылки/JSON).
    ///
    /// Сеть вызывается без удержания мьютекса ядра; секреты сохраняются в
    /// DPAPI-хранилище, наружу возвращается только `SubscriptionView` (маска).
    pub fn op_import_subscription(
        &self,
        input: &SubscriptionInput,
    ) -> Result<ProxySubscriptionResult, ErrorBody> {
        let admin = self.subscription_admin()?;
        let now = format_rfc3339(SystemTime::now());
        let view = admin
            .import_subscription(input, now)
            .map_err(|error| map_proxy_admin_error(&error))?;
        tracing::info!(
            "подписка импортирована: серверов {}, пропущено {}",
            view.servers_count,
            view.skipped.len()
        );
        self.after_subscription_change(&admin);
        Ok(ProxySubscriptionResult { view })
    }

    /// `proxy.refresh_subscription`: повторная загрузка подписки по сохранённому URL.
    pub fn op_refresh_subscription(&self) -> Result<ProxySubscriptionResult, ErrorBody> {
        let admin = self.subscription_admin()?;
        let now = format_rfc3339(SystemTime::now());
        let view = admin
            .refresh_subscription(now)
            .map_err(|error| map_proxy_admin_error(&error))?;
        tracing::info!(
            "подписка обновлена: серверов {}, пропущено {}",
            view.servers_count,
            view.skipped.len()
        );
        self.after_subscription_change(&admin);
        Ok(ProxySubscriptionResult { view })
    }

    /// `proxy.remove_subscription`: удаление подписки и остановка proxy.
    pub fn op_remove_subscription(&self) -> Result<perehod_common::OkResult, ErrorBody> {
        let admin = self.subscription_admin()?;
        let removed = admin
            .remove_subscription()
            .map_err(|error| map_proxy_admin_error(&error))?;
        tracing::info!(
            "подписка удалена: {}",
            if removed {
                "да"
            } else {
                "записи не было"
            }
        );
        self.after_subscription_change(&admin);
        Ok(perehod_common::OkResult::ok())
    }

    /// `mobile.export_profile`: собирает мобильный JSON-профиль sing-box 1.14.11
    /// из сохранённой подписки (DPAPI, только чтение), protected-сервисов seed,
    /// включённых сервисов и «Моих сайтов» (Phase 0, T8.0.2).
    ///
    /// Ответ содержит секреты подписки (`config_json`): метод опасный (только
    /// доверенный клиент), в лог пишутся только счётчики.
    pub fn op_mobile_export_profile(&self) -> Result<MobileExportResult, ErrorBody> {
        if self.proxy_admin.is_none() {
            return Err(ErrorBody::new(
                ErrorCode::NotAvailable,
                "подписка и VPN-фолбэк недоступны в этом режиме",
            ));
        }
        let servers = self.load_stored_subscription_servers()?;
        let options = self.mobile_profile_options();
        let normalized = normalized_options(&options).map_err(|error| {
            ErrorBody::new(
                ErrorCode::BadRequest,
                format!("не удалось собрать мобильный профиль: {error}"),
            )
        })?;
        let config = build_mobile_config(&servers, &options).map_err(|error| {
            ErrorBody::new(
                ErrorCode::BadRequest,
                format!("не удалось собрать мобильный профиль: {error}"),
            )
        })?;
        let config_json = serde_json::to_string_pretty(&config).map_err(|_| {
            ErrorBody::new(
                ErrorCode::Internal,
                "не удалось сериализовать мобильный профиль",
            )
        })?;
        let servers_count = u32::try_from(servers.len()).unwrap_or(u32::MAX);
        let proxy_domains_count = u32::try_from(normalized.proxy_domains.len()).unwrap_or(u32::MAX);
        tracing::info!(
            "mobile.export_profile: серверов {}, proxy-доменов {}",
            servers_count,
            proxy_domains_count
        );
        Ok(MobileExportResult {
            config_json,
            filename: MOBILE_PROFILE_FILENAME.to_owned(),
            servers_count,
            proxy_domains_count,
        })
    }

    /// Читает серверы сохранённой подписки из DPAPI-хранилища (только чтение).
    fn load_stored_subscription_servers(&self) -> Result<Vec<ProxyServer>, ErrorBody> {
        let store = perehod_win::secrets::SecretStore::new(self.paths.subscriptions_secret_file());
        let bytes = match store.get(crate::proxy_runtime::SUBSCRIPTION_RECORD_ID) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Err(ErrorBody::new(
                    ErrorCode::BadRequest,
                    "подписка не настроена — импортируйте подписку в Настройках",
                ))
            }
            Err(_) => {
                return Err(ErrorBody::new(
                    ErrorCode::Internal,
                    "не удалось прочитать сохранённую подписку — импортируйте подписку заново в Настройках",
                ))
            }
        };
        let stored: StoredSubscriptionServers = serde_json::from_slice(&bytes).map_err(|_| {
            ErrorBody::new(
                ErrorCode::BadRequest,
                "сохранённая подписка повреждена — импортируйте подписку заново в Настройках",
            )
        })?;
        if stored.version != STORED_SUBSCRIPTION_VERSION {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "сохранённая подписка не поддерживается — импортируйте подписку заново в Настройках",
            ));
        }
        if stored.servers.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "в подписке нет серверов — импортируйте подписку заново в Настройках",
            ));
        }
        Ok(stored.servers)
    }

    /// Опции мобильного профиля из текущих сервисов/маршрутов/«Моих сайтов».
    fn mobile_profile_options(&self) -> MobileOptions {
        let mut options = MobileOptions::default();
        let services_view = self.cached_view_or_compute().state.services;
        let mut direct_domains: Vec<String> = Vec::new();
        let mut proxy_domains: Vec<String> = Vec::new();
        for service in &self.service_defs {
            if service.policy.protected {
                direct_domains.extend(service.domains.iter().cloned());
                continue;
            }
            let state = services_view.iter().find(|view| view.id == service.id);
            let proxy = state
                .map(|view| view.enabled && view.route != ServiceRoute::Direct)
                .unwrap_or(false);
            if proxy {
                proxy_domains.extend(service.domains.iter().cloned());
            }
        }
        let custom_domains = lock_unpoisoned(&self.custom_sites).enabled_domains();
        options.direct_domains = direct_domains;
        options.proxy_domains = proxy_domains;
        options.custom_proxy_domains = custom_domains;
        options
    }

    /// `telegram.connect`: запускает мост в пользовательской сессии.
    pub fn op_telegram_connect(&self) -> Result<TelegramStateResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        let outcome = admin.connect();
        self.after_telegram_change(&admin, Some(true));
        outcome.map_err(|error| ErrorBody::from_telegram(&error))
    }

    /// `telegram.disconnect`: останавливает мост.
    pub fn op_telegram_disconnect(&self) -> Result<TelegramStateResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        let outcome = admin.disconnect();
        self.after_telegram_change(&admin, Some(false));
        outcome.map_err(|error| ErrorBody::from_telegram(&error))
    }

    /// `telegram.status`: состояние моста (без секретов).
    pub fn op_telegram_status(&self) -> Result<TelegramStateResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        Ok(TelegramStateResult {
            state: admin.status().state,
        })
    }

    /// `telegram.get_link`: ссылка `tg://proxy?...` (только для UI, пока мост запущен).
    pub fn op_telegram_get_link(&self) -> Result<TelegramGetLinkResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        admin.link().ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotAvailable,
                "Telegram-мост не запущен — сначала подключите его",
            )
        })
    }

    /// `telegram.smart_status`: понятный статус Telegram Smart Mode (без секретов).
    pub fn op_telegram_smart_status(&self) -> Result<TelegramSmartStatusResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        Ok(TelegramSmartStatusResult {
            status: self.telegram_smart_status_for(&admin),
        })
    }

    /// `telegram.health_check`: проверяет доступность CF-фронтов (2–3 хоста)
    /// и сохраняет результат в кэш `telegram_health.json` (без секретов).
    pub fn op_telegram_health_check(&self) -> Result<TelegramSmartStatusResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        let options = admin.telegram_options();
        let hosts = health_hosts(&options);
        *lock_unpoisoned(&self.telegram_health_last_attempt) = Some(SystemTime::now());
        let results = self.telegram_cf_prober.probe(&hosts);
        let results = normalize_probe_results(&hosts, results);
        let health = crate::telegram_health::sanitize_health(TelegramCfHealth::from_results(
            Some(format_rfc3339(SystemTime::now())),
            results,
        ));
        if let Err(error) = save_health(&self.paths.telegram_health_file(), &health) {
            tracing::warn!("Telegram health: не удалось сохранить кэш: {error}");
        }
        tracing::debug!("{}", health_log_line(&health));
        *lock_unpoisoned(&self.telegram_health) = Some(health);
        Ok(TelegramSmartStatusResult {
            status: self.telegram_smart_status_for(&admin),
        })
    }

    /// `telegram.set_cf_domain`: валидирует и применяет пользовательский
    /// CF-домен (пусто/`None` — сброс), сохраняя секрет и перезапуская мост,
    /// если он работал.
    pub fn op_telegram_set_cf_domain(
        &self,
        domain: Option<&str>,
    ) -> Result<TelegramSmartStatusResult, ErrorBody> {
        let admin = self.telegram_admin()?;
        let validated = match domain.map(str::trim).filter(|value| !value.is_empty()) {
            Some(raw) => Some(
                validate_cf_domain(raw)
                    .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?,
            ),
            None => None,
        };
        admin
            .set_cf_domain(validated.clone())
            .map_err(|error| ErrorBody::from_telegram(&error))?;
        // Кэш health относился к прежнему списку фронтов — сбрасываем.
        *lock_unpoisoned(&self.telegram_health) = None;
        *lock_unpoisoned(&self.telegram_health_last_attempt) = None;
        let _ = fs::remove_file(self.paths.telegram_health_file());
        self.after_telegram_change(&admin, None);
        match &validated {
            Some(domain) => {
                tracing::info!("Telegram: пользовательский CF-домен сохранён: {domain}")
            }
            None => {
                tracing::info!("Telegram: пользовательский CF-домен сброшен на домен по умолчанию")
            }
        }
        Ok(TelegramSmartStatusResult {
            status: self.telegram_smart_status_for(&admin),
        })
    }

    fn telegram_smart_status_for(
        &self,
        admin: &Arc<dyn TelegramAdmin>,
    ) -> perehod_common::TelegramSmartStatus {
        let status = admin.status();
        let options = admin.telegram_options();
        let cf_user_domain = if options.cfproxy_user_domain_enabled {
            options.cfproxy_user_domain.first().cloned()
        } else {
            None
        };
        let health = lock_unpoisoned(&self.telegram_health).clone();
        build_telegram_smart_status(
            &status,
            health.as_ref(),
            cf_user_domain,
            options.cfproxy_user_domain_enabled,
        )
    }

    fn telegram_admin(&self) -> Result<Arc<dyn TelegramAdmin>, ErrorBody> {
        self.telegram_admin.clone().ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotAvailable,
                "Telegram-мост недоступен в этом режиме",
            )
        })
    }

    fn after_telegram_change(&self, admin: &Arc<dyn TelegramAdmin>, enabled: Option<bool>) {
        if let Some(proxy) = &self.proxy_runtime {
            proxy.set_telegram_fallback(admin.cidr_fallback_enabled());
        }
        let status = admin.status();
        let toast = match &status.state {
            TelegramBridgeState::Running { .. } => Some((
                perehod_common::ToastLevel::Info,
                "Telegram-мост подключён — откройте ссылку в Telegram".to_owned(),
            )),
            TelegramBridgeState::Failed { reason } => Some((
                perehod_common::ToastLevel::Error,
                redact_text(&format!("Telegram-мост не запущен: {reason}")),
            )),
            TelegramBridgeState::Stopped => Some((
                perehod_common::ToastLevel::Info,
                "Telegram-мост остановлен".to_owned(),
            )),
            TelegramBridgeState::Degraded { .. } => Some((
                perehod_common::ToastLevel::Warn,
                "Telegram-мост перезапускается".to_owned(),
            )),
            _ => None,
        };
        {
            let mut core = lock_unpoisoned(&self.core);
            core.orchestrator
                .update_telegram_meta(enabled, status.port, status.secret_configured);
            let now = SystemTime::now();
            self.finish_mutation(
                &mut core,
                now,
                PersistFlags {
                    state: true,
                    config: enabled.is_some(),
                },
            );
        }
        if let Some((level, text)) = toast {
            self.bus
                .publish_core_event(&CoreEvent::Toast(ToastEvent { level, text }));
        }
    }

    fn subscription_admin(&self) -> Result<Arc<dyn ProxyAdmin>, ErrorBody> {
        self.proxy_admin.clone().ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotAvailable,
                "подписка и VPN-фолбэк недоступны в этом режиме",
            )
        })
    }

    fn after_subscription_change(&self, admin: &Arc<dyn ProxyAdmin>) {
        let mut core = lock_unpoisoned(&self.core);
        let status = admin.subscription_status();
        core.orchestrator.update_subscription_meta(
            status.configured,
            status.display_name,
            status.masked_source,
            status.updated_at,
            status.servers_count,
        );
        core.orchestrator.reload_proxy();
        let now = SystemTime::now();
        self.finish_mutation(&mut core, now, PersistFlags::STATE_AND_CONFIG);
    }

    /// Отправляет клиенту событие `state` с текущим состоянием (после `subscribe`).
    pub fn send_state_event_to(&self, client: ClientId) {
        let view = self.cached_view_or_compute();
        let event = CoreEvent::State(StateEvent {
            core_state: view.state.core_state,
            mode: view.state.mode,
        });
        if let Ok(envelope) = event.to_envelope(self.bus.next_event_id()) {
            self.bus.send_to(client, &envelope);
        }
    }

    /// Начальная инициализация после создания: метаданные подписки/Telegram,
    /// применение сетевого профиля (если передан `legacy_fingerprint` — обычный
    /// запуск службы), сброс событий в лог, сохранение state и заполнение кэша.
    pub fn initialize_startup(self: &Arc<Self>, legacy_fingerprint: Option<&str>) {
        let now = SystemTime::now();
        // Read-only зонд IPv6 до захвата мьютекса ядра (≤ ~2 с), чтобы не
        // блокировать IPC/ядро на время сетевой проверки.
        let ipv6_probe_outcome = if self.ipv6_probe.is_some() {
            *lock_unpoisoned(&self.ipv6_last_probe_at) = Some(now);
            Some(self.run_ipv6_probe())
        } else {
            None
        };
        let mut core = lock_unpoisoned(&self.core);
        // Crash-recovery: если прошлый запуск упал с активным снапшотом,
        // сначала восстанавливаем сеть по нему, и только потом продолжаем.
        self.recover_persisted_netguard(&mut core);
        core.orchestrator
            .set_incident_count_24h(count_incidents_24h(&self.paths.incidents_dir(), now));
        if let Some(admin) = &self.proxy_admin {
            let status = admin.subscription_status();
            core.orchestrator.update_subscription_meta(
                status.configured,
                status.display_name,
                status.masked_source,
                status.updated_at,
                status.servers_count,
            );
        }
        if let Some(admin) = &self.telegram_admin {
            let status = admin.status();
            core.orchestrator
                .update_telegram_meta(None, status.port, status.secret_configured);
        }
        if let Some(legacy_lightweight) = legacy_fingerprint {
            let observation = self.network_source.observation();
            let extra = self
                .network_source
                .legacy_fingerprint()
                .or_else(|| Some(legacy_lightweight.to_owned()));
            match self.apply_observation_locked(&mut core, &observation, now, extra.as_deref()) {
                Ok(outcome) => {
                    let key = observation.fingerprint_key();
                    lock_unpoisoned(&self.network_watch).mark_applied(&key);
                    tracing::debug!(
                        "сеть при старте: профиль {} (новый: {}, миграция истории: {})",
                        outcome.profile_id,
                        outcome.is_new,
                        outcome.history_migrated
                    );
                }
                Err(error) => {
                    tracing::warn!("сеть: не удалось применить профиль при старте: {error}");
                }
            }
        }
        self.process_netguard_actions(&mut core);
        if let Some(outcome) = ipv6_probe_outcome {
            self.apply_ipv6_outcome_locked(&mut core, outcome);
        }
        // DNS-щит при старте: если осталось состояние от краша — вернуть
        // прежние DNS (fail-open); затем, если config.dns_guard.enabled,
        // запустить щит заново с эффективным списком AAAA-политики.
        let dns_guard = self.effective_dns_guard_for(core.orchestrator.config(), &core.services);
        let dns_enabled = core.orchestrator.config().dns_guard.enabled;
        let dns_outcome = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.startup(&dns_guard)
        };
        let mut dns_config_changed = false;
        for notice in &dns_outcome.notices {
            tracing::warn!("{notice}");
            lock_unpoisoned(&self.startup_notices).push(notice.clone());
        }
        if dns_outcome.start_failed && dns_enabled {
            let mut next = core.orchestrator.config().dns_guard.clone();
            next.enabled = false;
            core.orchestrator.set_dns_guard(next);
            dns_config_changed = true;
        }
        self.flush_events(&mut core, now);
        self.persist_state(&core);
        if dns_config_changed {
            self.persist_config(&core);
        }
        self.refresh_cached_state(&core);
        drop(core);
        self.run_preflight_once();
        // Crash-recovery оптимизатора: после восстановления NetGuard откатываем
        // незавершённую настройку из optimization/pending.json.
        self.recover_optimize_pending(now);
    }

    /// Восстанавливает сеть по персистентному снапшоту прошлого запуска.
    fn recover_persisted_netguard(&self, core: &mut DaemonCore<D, P, X>) {
        let path = self.paths.netguard_snapshot_file();
        match read_snapshot_file(&path) {
            Ok(None) => {}
            Ok(Some(snapshot)) => match core.netguard.restore(&snapshot) {
                Ok(()) => {
                    tracing::info!("NetGuard: восстановлен снапшот прошлого запуска");
                    if let Err(error) = remove_snapshot_file(&path) {
                        tracing::warn!("NetGuard: {error}");
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        "NetGuard: не удалось восстановить снапшот прошлого запуска: {error}"
                    );
                }
            },
            Err(error) => {
                tracing::warn!(
                    "NetGuard: файл снапшота прошлого запуска повреждён ({error}) — удалён"
                );
                if let Err(remove_error) = remove_snapshot_file(&path) {
                    tracing::warn!("NetGuard: {remove_error}");
                }
            }
        }
    }

    /// Применяет наблюдение сети к профилям и оркестратору (вызывается с
    /// захваченным мьютексом ядра). Синхронизирует `state.network.fingerprint`
    /// (id профиля) и `state.network.history` из профиля.
    fn apply_observation_locked(
        &self,
        core: &mut DaemonCore<D, P, X>,
        observation: &NetworkObservation,
        now: SystemTime,
        extra_legacy: Option<&str>,
    ) -> Result<NetworkChangeOutcome, crate::network_profiles::NetworkProfilesError> {
        let previous_fingerprint = core.orchestrator.state().network.fingerprint.clone();
        let legacy_history = core.orchestrator.state().network.history.clone();
        let legacy_fingerprint = if previous_fingerprint.is_empty() {
            None
        } else {
            Some(previous_fingerprint.as_str())
        };
        let (
            profile_id,
            label,
            is_new,
            history_migrated,
            profile_history,
            ipv6_global,
            ipv6_working,
        ) = {
            let mut store = lock_unpoisoned(&self.network_profiles);
            let applied = store.apply_observation(
                observation,
                now,
                legacy_fingerprint,
                &legacy_history,
                extra_legacy,
            )?;
            let history = applied.profile.service_history();
            (
                applied.profile.id,
                applied.profile.label,
                applied.is_new,
                applied.history_migrated,
                history,
                applied.profile.capabilities.ipv6_global,
                applied.profile.capabilities.ipv6_working,
            )
        };
        {
            let mut state = lock_unpoisoned(&self.ipv6_state);
            *state = Ipv6DetectedState {
                global: ipv6_global,
                working: ipv6_working,
            };
        }
        core.orchestrator.set_ipv6_working(ipv6_working);
        let switched = previous_fingerprint != profile_id;
        if switched || core.orchestrator.state().network.history != profile_history {
            core.orchestrator
                .on_network_change_with_history(&profile_id, profile_history);
        }
        tracing::info!(
            "сеть: профиль «{}» ({}){} — {}",
            label,
            profile_id,
            if is_new { " создан" } else { "" },
            if switched {
                "активный обход сброшен"
            } else {
                "текущая сеть подтверждена"
            }
        );
        Ok(NetworkChangeOutcome {
            profile_id,
            label,
            is_new,
            history_migrated,
            switched,
        })
    }

    /// Сбрасывает таймер watcher'а сети (пробуждение после сна/скачок времени):
    /// следующий [`DaemonShared::network_tick`] опросит сеть немедленно.
    pub fn force_network_poll(&self) {
        lock_unpoisoned(&self.network_watch).force_poll();
    }

    /// Один шаг watcher'а сети: при наступлении срока опрашивает источник,
    /// выдерживает debounce и применяет профиль сети. Возвращает итог, если
    /// профиль был применён (создан/найден/обновлён).
    pub fn network_tick(
        self: &Arc<Self>,
        instant: Instant,
        now: SystemTime,
    ) -> Option<NetworkChangeOutcome> {
        self.optimize_tick(now);
        {
            let watch = lock_unpoisoned(&self.network_watch);
            if !watch.poll_due(instant) {
                return None;
            }
        }
        let fingerprint = self.network_source.fingerprint();
        let outcome = lock_unpoisoned(&self.network_watch).observe(instant, &fingerprint);
        match outcome {
            WatchOutcome::Unchanged | WatchOutcome::Pending => return None,
            WatchOutcome::Stable => {}
        }
        self.network_apply_in_progress.store(true, Ordering::SeqCst);
        // Смена подтверждена: активный подбор относится к старой сети —
        // запрашиваем его отмену до захвата мьютекса ядра.
        if self.is_pick_running() {
            self.pick_cancel.store(true, Ordering::SeqCst);
            tracing::info!("сеть: обнаружена смена сети — активный подбор отменяется");
        }
        let observation = self.network_source.observation();
        let extra_legacy = self.network_source.legacy_fingerprint();
        let before_ipv6 = self.ipv6_status_view();
        let applied = {
            let mut core = lock_unpoisoned(&self.core);
            match self.apply_observation_locked(
                &mut core,
                &observation,
                now,
                extra_legacy.as_deref(),
            ) {
                Ok(outcome) => {
                    self.process_netguard_actions(&mut core);
                    self.flush_events(&mut core, now);
                    self.persist_state(&core);
                    self.refresh_cached_state(&core);
                    Ok(outcome)
                }
                Err(error) => Err(error),
            }
        };
        match applied {
            Ok(outcome) => {
                lock_unpoisoned(&self.network_watch).mark_applied(&fingerprint);
                // Сеть подтверждена/сменилась: пересчитать IPv6-политику и,
                // если настроен зонд, сразу перепроверить рабочий IPv6.
                if self.ipv6_probe.is_some() {
                    let _ = self.refresh_ipv6_detection_inner(now, true, false);
                } else {
                    self.sync_ipv6_dns_policy();
                }
                let after_ipv6 = self.ipv6_status_view();
                if after_ipv6 != before_ipv6 {
                    self.publish_ipv6_state(&after_ipv6);
                }
                if outcome.switched {
                    self.trigger_network_auto_pick();
                }
                // Если автоподбор сети не запущен (например, режим Dpi или нет
                // кандидатов), отложенная очередь reapply выполнится здесь же.
                if !self.is_pick_running() {
                    self.run_pending_reapply("после смены сети");
                }
                self.network_apply_in_progress
                    .store(false, Ordering::SeqCst);
                Some(outcome)
            }
            Err(error) => {
                self.network_apply_in_progress
                    .store(false, Ordering::SeqCst);
                tracing::warn!("сеть: не удалось сохранить профиль сети: {error}");
                None
            }
        }
    }

    /// После смены сети в режиме `auto` при активном ядре запускает
    /// авто-применение `best_strategy` из профиля (single candidate) или полный
    /// подбор через существующий [`DaemonShared::auto_start_on_boot`]. Если
    /// отменённый подбор ещё освобождает слот, задача откладывается до его конца.
    fn trigger_network_auto_pick(self: &Arc<Self>) {
        if self.is_pick_running() {
            self.pending_network_pick.store(true, Ordering::SeqCst);
            if self.is_pick_running() {
                tracing::info!("сеть: автоподбор отложен до завершения отменённого подбора");
                return;
            }
        }
        match self.auto_start_on_boot() {
            Some(pick) => {
                self.pending_network_pick.store(false, Ordering::SeqCst);
                tracing::info!(
                    "сеть: запущен автоподбор по профилю новой сети ({})",
                    pick.job_id
                );
            }
            None => {
                if self.is_pick_running() {
                    self.pending_network_pick.store(true, Ordering::SeqCst);
                } else {
                    self.pending_network_pick.store(false, Ordering::SeqCst);
                }
            }
        }
    }

    /// Один тик фонового цикла: канарейка (каждые ~0.5 с гейтит сама), health,
    /// Telegram watchdog, proxy health, античит, NetGuard-очередь, события,
    /// persist; при стабильной сети запускает фоновую проверку warm standby.
    /// Смена сети обрабатывается отдельно через [`DaemonShared::network_tick`].
    pub fn tick_once(self: &Arc<Self>, now: SystemTime) {
        // Таймер оптимизатора (авто-откат pending по rollback_at) — до захвата
        // мьютекса ядра, т.к. откат QUIC-политики сам берёт core.
        self.optimize_tick(now);
        // Watchdog DNS-щита: проверка живости резолвера/перезапуск/fail-open —
        // до захвата мьютекса ядра (возврат DNS через netsh не блокирует ядро).
        let (dns_outcome, dns_status) = {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            let outcome = runtime.watchdog_tick(Instant::now());
            let status = if outcome.changed {
                Some(runtime.status())
            } else {
                None
            };
            (outcome, status)
        };
        if let Some(status) = &dns_status {
            self.publish_dns_state(status);
        }
        for notice in &dns_outcome.notices {
            self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
                level: ToastLevel::Warn,
                text: notice.clone(),
            }));
        }
        let mut core = lock_unpoisoned(&self.core);
        let mut dns_config_dirty = false;
        if dns_outcome.disabled_by_fail_open {
            let mut guard = core.orchestrator.config().dns_guard.clone();
            if guard.enabled {
                guard.enabled = false;
                core.orchestrator.set_dns_guard(guard);
                dns_config_dirty = true;
            }
        }
        let canary_result = core.orchestrator.canary_tick(now);
        let mut changed = !matches!(canary_result, CanaryTickResult::Skipped(_));
        match &canary_result {
            CanaryTickResult::Skipped(_) => {}
            CanaryTickResult::Healthy { interval_secs, .. } => {
                tracing::debug!("канарейка: зелёная (интервал {interval_secs} с)");
            }
            CanaryTickResult::RetryScheduled { class } => {
                tracing::debug!("канарейка: провал ({class}) — запланирован ретрай");
            }
            CanaryTickResult::Degraded { class } => {
                tracing::warn!("канарейка: подтверждённая деградация ({class})");
            }
            CanaryTickResult::NoInternet { class } => {
                tracing::warn!("канарейка: нет интернета ({class})");
            }
        }
        let tick_result = core.orchestrator.health_tick(now);
        if !matches!(tick_result, HealthTickResult::Skipped(_)) {
            changed = true;
        }
        if let HealthTickResult::Unhealthy { class } = &tick_result {
            tracing::debug!("health: провал ({class})");
        }
        if let Some(admin) = &self.telegram_admin {
            if admin.watchdog_tick(now) {
                changed = true;
                if let Some(proxy) = &self.proxy_runtime {
                    proxy.set_telegram_fallback(admin.cidr_fallback_enabled());
                }
                let status = admin.status();
                core.orchestrator
                    .update_telegram_meta(None, status.port, status.secret_configured);
                let text = match &status.state {
                    TelegramBridgeState::Running { .. } => "Telegram-мост работает",
                    TelegramBridgeState::Degraded { .. } => "Telegram-мост перезапускается",
                    TelegramBridgeState::Failed { .. } => "Telegram-мост недоступен",
                    _ => "Telegram-мост остановлен",
                };
                self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
                    level: perehod_common::ToastLevel::Warn,
                    text: text.to_owned(),
                }));
            }
        }
        if !core.orchestrator.check_proxy_health() {
            changed = true;
        }
        if core.orchestrator.ensure_proxy().is_err() {
            changed = true;
        }
        if self.proxy_health_tick(&mut core, now) {
            changed = true;
        }
        if self.anticheat_tick(&mut core) {
            changed = true;
        }
        self.process_netguard_actions(&mut core);
        let events = self.flush_events(&mut core, now);
        if changed || events > 0 || dns_outcome.changed {
            self.persist_state(&core);
            if dns_config_dirty {
                self.persist_config(&core);
            }
            self.refresh_cached_state(&core);
        }
        let want_standby = !self.standby_job.load(Ordering::SeqCst)
            && !self.is_pick_running()
            && core.orchestrator.standby_due(now);
        drop(core);
        if want_standby {
            self.spawn_standby_validation(now);
        }
        self.maybe_spawn_periodic_dns_poison_check(now);
        self.maybe_spawn_periodic_ipv6_probe(now);
        self.maybe_spawn_telegram_health_check(now);
    }

    /// Запускает фоновую проверку CF-фронтов Telegram-моста (при `Running`,
    /// не чаще раза в 2 минуты), не блокируя тик.
    fn maybe_spawn_telegram_health_check(self: &Arc<Self>, now: SystemTime) {
        let Some(admin) = &self.telegram_admin else {
            return;
        };
        if !matches!(admin.status().state, TelegramBridgeState::Running { .. }) {
            return;
        }
        if self.telegram_health_in_progress.load(Ordering::SeqCst) {
            return;
        }
        {
            let last = *lock_unpoisoned(&self.telegram_health_last_attempt);
            if !health_check_due(last, now) {
                return;
            }
        }
        if self
            .telegram_health_in_progress
            .swap(true, Ordering::SeqCst)
        {
            return;
        }
        *lock_unpoisoned(&self.telegram_health_last_attempt) = Some(now);
        let hosts = health_hosts(&admin.telegram_options());
        let prober = Arc::clone(&self.telegram_cf_prober);
        let shared = Arc::clone(self);
        let spawn = thread::Builder::new()
            .name("perehod-tg-health".to_owned())
            .spawn(move || {
                let results = prober.probe(&hosts);
                let results = normalize_probe_results(&hosts, results);
                let health =
                    crate::telegram_health::sanitize_health(TelegramCfHealth::from_results(
                        Some(format_rfc3339(SystemTime::now())),
                        results,
                    ));
                if let Err(error) = save_health(&shared.paths.telegram_health_file(), &health) {
                    tracing::warn!("Telegram health: не удалось сохранить кэш: {error}");
                }
                tracing::debug!("{}", health_log_line(&health));
                *lock_unpoisoned(&shared.telegram_health) = Some(health);
                shared
                    .telegram_health_in_progress
                    .store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawn {
            self.telegram_health_in_progress
                .store(false, Ordering::SeqCst);
            tracing::warn!("Telegram health: не удалось запустить поток проверки: {error}");
        }
    }

    /// Запускает фоновую периодическую проверку подмены DNS (не чаще раза в
    /// 10 минут и только при выключенном щите), не блокируя тик.
    fn maybe_spawn_periodic_dns_poison_check(self: &Arc<Self>, now: SystemTime) {
        let due = {
            let runtime = lock_unpoisoned(&self.dns_shield);
            runtime.periodic_poison_due(now)
        };
        if !due {
            return;
        }
        if self
            .dns_poison_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(self);
        let spawn = thread::Builder::new()
            .name("perehod-dns-poison".to_owned())
            .spawn(move || {
                let result = {
                    let mut runtime = lock_unpoisoned(&shared.dns_shield);
                    runtime.poison_check_if_due(now)
                };
                if result.is_some() {
                    let status = shared.dns_status();
                    shared.publish_dns_state(&status);
                }
                shared.dns_poison_in_progress.store(false, Ordering::SeqCst);
            });
        if spawn.is_err() {
            self.dns_poison_in_progress.store(false, Ordering::SeqCst);
        }
    }

    /// Запускает фоновую проверку warm standby в отдельном потоке (не блокируя
    /// фоновый цикл). Мьютекс ядра удерживается на время проверки (как в pick).
    fn spawn_standby_validation(self: &Arc<Self>, now: SystemTime) {
        if self.standby_job.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared = Arc::clone(self);
        let spawn = thread::Builder::new()
            .name("perehod-standby".to_owned())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut core = lock_unpoisoned(&shared.core);
                    let outcome = core.orchestrator.try_validate_standby(now);
                    shared.finish_mutation(
                        &mut core,
                        now,
                        PersistFlags {
                            state: false,
                            config: false,
                        },
                    );
                    outcome
                }));
                match outcome {
                    Ok(StandbyOutcome::Validated { strategy_id, score }) => tracing::info!(
                        "standby: проверен кандидат «{strategy_id}» (score {score:.3})"
                    ),
                    Ok(StandbyOutcome::Failed {
                        strategy_id,
                        reason,
                    }) => tracing::info!(
                        "standby: кандидат «{strategy_id}» не прошёл: {}",
                        redact_text(&reason)
                    ),
                    Ok(StandbyOutcome::NoCandidate) => {
                        tracing::debug!("standby: кандидатов нет");
                    }
                    Ok(StandbyOutcome::Skipped(_)) => {}
                    Err(_) => tracing::error!("standby: фоновая проверка прервана (panic)"),
                }
                shared.standby_job.store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawn {
            self.standby_job.store(false, Ordering::SeqCst);
            tracing::warn!("standby: не удалось запустить фоновый поток: {error}");
        }
    }

    /// Graceful shutdown: `stop_all()` (остановка движка + Restore NetGuard),
    /// сброс событий в лог, сохранение state.
    ///
    /// Перед захватом мьютекса ядра отменяет идущий подбор стратегии.
    pub fn shutdown(&self) {
        self.pick_cancel.store(true, Ordering::SeqCst);
        // DNS-щит: остановить резолвер и вернуть прежние DNS до выхода службы.
        {
            let mut runtime = lock_unpoisoned(&self.dns_shield);
            runtime.shutdown();
        }
        let dns_status = self.dns_status();
        self.publish_dns_state(&dns_status);
        // Останавливаем Telegram-мост до выхода службы: иначе процесс
        // TgWsProxy_windows.exe переживает перезапуск службы и занимает порт 1443.
        if let Some(admin) = &self.telegram_admin {
            if let Err(error) = admin.disconnect() {
                tracing::warn!(
                    "не удалось остановить Telegram-мост при выходе: {}",
                    redact_text(&error.to_string())
                );
            }
        }
        let now = SystemTime::now();
        let mut core = lock_unpoisoned(&self.core);
        core.orchestrator.stop_all();
        self.process_netguard_actions(&mut core);
        self.flush_events(&mut core, now);
        self.persist_state(&core);
        if let Err(error) = lock_unpoisoned(&self.metrics_store).flush() {
            tracing::warn!("metrics: не удалось синхронизировать runs.jsonl при выходе: {error}");
        }
        self.refresh_cached_state(&core);
    }

    /// Есть ли активная задача подбора стратегии (для логов shutdown).
    pub fn is_pick_running(&self) -> bool {
        lock_unpoisoned(&self.pick_job).is_some()
    }

    /// Запрошена ли отмена текущего подбора стратегии.
    pub fn is_pick_cancel_requested(&self) -> bool {
        self.pick_cancel.load(Ordering::SeqCst)
    }

    fn cached_view_or_compute(&self) -> CachedView {
        let proxy_status = self
            .proxy_admin
            .as_ref()
            .map(|admin| admin.proxy_engine_status());
        let telegram_engine = self
            .telegram_admin
            .as_ref()
            .map(|admin| admin.engine_status());
        let mut view = match self.core.try_lock() {
            Ok(core) => {
                let telegram_view = self.telegram_view(&core);
                let mut view =
                    build_cached_view(&core, proxy_status, telegram_view, telegram_engine);
                view.state.ipv6 =
                    Some(self.ipv6_status_from_config(core.orchestrator.config(), &core.services));
                view
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let core = poisoned.into_inner();
                let telegram_view = self.telegram_view(&core);
                let mut view =
                    build_cached_view(&core, proxy_status, telegram_view, telegram_engine);
                view.state.ipv6 =
                    Some(self.ipv6_status_from_config(core.orchestrator.config(), &core.services));
                view
            }
            Err(TryLockError::WouldBlock) => {
                if let Some(mut cached) = lock_unpoisoned(&self.cached).clone() {
                    // Прогресс подбора/замера и сводку оптимизатора берём из
                    // отдельных мьютексов, даже если ядро занято.
                    cached.state.pick = self.pick_progress_snapshot();
                    cached.state.metrics_job = self.metrics_job_snapshot();
                    cached.state.optimization = self.optimization_snapshot();
                    cached.state.dns_guard = Some(self.dns_guard_summary());
                    cached.state.passport_job = self.passport_job_snapshot();
                    return cached;
                }
                let core = lock_unpoisoned(&self.core);
                let telegram_view = self.telegram_view(&core);
                let mut view =
                    build_cached_view(&core, proxy_status, telegram_view, telegram_engine);
                view.state.ipv6 =
                    Some(self.ipv6_status_from_config(core.orchestrator.config(), &core.services));
                view
            }
        };
        view.state.pick = self.pick_progress_snapshot();
        view.state.metrics_job = self.metrics_job_snapshot();
        view.state.optimization = self.optimization_snapshot();
        view.state.dns_guard = Some(self.dns_guard_summary());
        view.state.passport_job = self.passport_job_snapshot();
        *lock_unpoisoned(&self.cached) = Some(view.clone());
        view
    }

    fn telegram_view(&self, core: &DaemonCore<D, P, X>) -> TelegramStatusView {
        match &self.telegram_admin {
            Some(admin) => admin.status(),
            None => TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: core.orchestrator.config().telegram.port,
                secret_configured: core.orchestrator.state().telegram.secret_configured,
                client_stats: None,
                client_seen: false,
            },
        }
    }

    fn finish_mutation(
        &self,
        core: &mut DaemonCore<D, P, X>,
        now: SystemTime,
        persist: PersistFlags,
    ) {
        // Согласуем proxy-движок с новыми маршрутами (start/stop/reconfigure).
        let _ = core.orchestrator.ensure_proxy();
        self.process_netguard_actions(core);
        self.flush_events(core, now);
        if persist.state {
            self.persist_state(core);
        }
        if persist.config {
            self.persist_config(core);
        }
        self.refresh_cached_state(core);
    }

    fn refresh_cached_state(&self, core: &DaemonCore<D, P, X>) {
        let proxy_status = self
            .proxy_admin
            .as_ref()
            .map(|admin| admin.proxy_engine_status());
        let telegram_view = self.telegram_view(core);
        let telegram_engine = self
            .telegram_admin
            .as_ref()
            .map(|admin| admin.engine_status());
        let mut view = build_cached_view(core, proxy_status, telegram_view, telegram_engine);
        view.state.pick = self.pick_progress_snapshot();
        view.state.metrics_job = self.metrics_job_snapshot();
        view.state.optimization = self.optimization_snapshot();
        view.state.dns_guard = Some(self.dns_guard_summary());
        view.state.passport_job = self.passport_job_snapshot();
        view.state.ipv6 =
            Some(self.ipv6_status_from_config(core.orchestrator.config(), &core.services));
        *lock_unpoisoned(&self.cached) = Some(view);
    }

    /// Проверяет сервисы, идущие через VPN-фолбэк: раз в 45 с прогоняет их
    /// пробы (видео — каждый 3-й цикл); при провале всех проб сервиса
    /// уведомляет orchestrator (сервисы → Failed + Direct). Возвращает `true`,
    /// если состояние изменилось.
    fn proxy_health_tick(&self, core: &mut DaemonCore<D, P, X>, now: SystemTime) -> bool {
        let proxy_ids = core.orchestrator.proxy_services();
        if proxy_ids.is_empty() {
            return false;
        }
        let cycle = {
            let mut health = lock_unpoisoned(&self.proxy_health);
            if let Some(last) = health.last_check {
                let elapsed = now
                    .duration_since(last)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                if elapsed < PROXY_HEALTH_INTERVAL_SECS {
                    return false;
                }
            }
            health.last_check = Some(now);
            health.cycle = health.cycle.wrapping_add(1);
            health.cycle
        };
        let include_video = cycle.is_multiple_of(PROXY_HEALTH_VIDEO_EVERY);
        let targets: Vec<ServiceDef> = core
            .services
            .iter()
            .filter(|service| proxy_ids.iter().any(|id| id == &service.id))
            .cloned()
            .collect();
        for service in &targets {
            if !core
                .orchestrator
                .proxy_services()
                .iter()
                .any(|id| id == &service.id)
            {
                continue;
            }
            let mut probe_failed = false;
            let mut fail_class = None;
            for probe in &service.probes {
                if probe.kind == ProbeKind::YoutubeVideo && !include_video {
                    continue;
                }
                let first = core
                    .orchestrator
                    .probe_executor_mut()
                    .run(&service.id, probe);
                let mut passed = probe_pass(probe, &first);
                let mut final_result = first;
                if !passed {
                    let retry = core
                        .orchestrator
                        .probe_executor_mut()
                        .run(&service.id, probe);
                    if probe_pass(probe, &retry) {
                        passed = true;
                    }
                    final_result = retry;
                }
                if let ProbeResult::Fail { class, .. } = &final_result {
                    if !passed {
                        fail_class = Some(*class);
                    }
                }
                self.push_probe_record(ProbeRecord {
                    service_id: service.id.clone(),
                    probe: probe.name.clone(),
                    result: final_result.clone(),
                    at: Some(format_rfc3339(now)),
                });
                self.bus
                    .publish_core_event(&CoreEvent::ProbeResult(ProbeResultEvent {
                        service_id: service.id.clone(),
                        probe: probe.name.clone(),
                        result: final_result,
                    }));
                if !passed {
                    probe_failed = true;
                }
            }
            if probe_failed {
                let reason = format!(
                    "пробы сервиса «{}» через VPN не проходят ({})",
                    service.id,
                    fail_class
                        .map(|class| format!("{class:?}"))
                        .unwrap_or_else(|| "fail".to_owned())
                );
                tracing::warn!("proxy health: {reason}");
                core.orchestrator.notify_proxy_failed(&reason);
                return true;
            }
        }
        false
    }

    /// Автопауза обхода при запуске античита (vgc/FACEIT/ESEA): раз в 5 с
    /// проверяет список процессов; при обнаружении античита и активном обходе
    /// останавливает движки и переводит всё в Direct (fail-open), уведомляет UI.
    /// Возвращает `true`, если состояние изменилось.
    fn anticheat_tick(&self, core: &mut DaemonCore<D, P, X>) -> bool {
        let should_check = {
            let mut state = lock_unpoisoned(&self.anticheat);
            let due = state
                .last_check
                .map(|last| last.elapsed().as_secs() >= ANTICHEAT_CHECK_INTERVAL_SECS)
                .unwrap_or(true);
            if due {
                state.last_check = Some(Instant::now());
            }
            due
        };
        if !should_check {
            return false;
        }
        let process_names = match perehod_win::running_process_names() {
            Ok(names) => names,
            Err(error) => {
                tracing::debug!("античиты: не удалось перечислить процессы: {error}");
                return false;
            }
        };
        let Some(found) = detect_anticheat(&process_names) else {
            lock_unpoisoned(&self.anticheat).paused_for = None;
            return false;
        };
        if lock_unpoisoned(&self.anticheat).paused_for.as_deref() == Some(found.as_str()) {
            return false;
        }
        let active = !matches!(core.orchestrator.core_state(), CoreState::Off);
        let has_proxy = !core.orchestrator.proxy_services().is_empty();
        if !active && !has_proxy {
            lock_unpoisoned(&self.anticheat).paused_for = Some(found);
            return false;
        }
        lock_unpoisoned(&self.anticheat).paused_for = Some(found.clone());
        core.orchestrator.force_direct();
        let text = format!(
            "Обнаружен античит «{found}» — обход приостановлен, трафик идёт напрямую (Direct)"
        );
        tracing::warn!("{text}");
        self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
            level: perehod_common::ToastLevel::Warn,
            text,
        }));
        true
    }

    fn persist_state(&self, core: &DaemonCore<D, P, X>) {
        if let Err(error) = core.store.save_state(core.orchestrator.state()) {
            tracing::warn!("не удалось сохранить state.json: {error}");
        }
        // История стратегий текущей сети хранится и в её профиле.
        let state = core.orchestrator.state();
        let current_id = state.network.fingerprint.as_str();
        if !current_id.is_empty() {
            let mut store = lock_unpoisoned(&self.network_profiles);
            match store.sync_history(current_id, &state.network.history) {
                Ok(true) => {
                    tracing::debug!("сеть: история профиля {current_id} синхронизирована");
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        "сеть: не удалось сохранить историю профиля {current_id}: {error}"
                    );
                }
            }
        }
    }

    fn persist_config(&self, core: &DaemonCore<D, P, X>) {
        if let Err(error) = core
            .store
            .save_config(core.orchestrator.config(), &core.config_extras)
        {
            tracing::warn!("не удалось сохранить config.json: {error}");
        }
    }

    fn push_probe_record(&self, record: ProbeRecord) {
        lock_unpoisoned(&self.probe_log).push(record);
    }

    fn flush_events(&self, core: &mut DaemonCore<D, P, X>, now: SystemTime) -> usize {
        let events = core.orchestrator.drain_events();
        let count = events.len();
        for event in events {
            match event {
                CoreEvent::Log(log_event) => {
                    let message = redact_text(&log_event.message);
                    let target = log_event.target.clone();
                    {
                        let mut ring = lock_unpoisoned(&self.log_ring);
                        if ring.len() >= INCIDENT_LOG_RING_CAPACITY {
                            ring.pop_front();
                        }
                        let level = match log_event.level {
                            LogLevel::Debug => "DEBUG",
                            LogLevel::Info => "INFO",
                            LogLevel::Warn => "WARN",
                            LogLevel::Error => "ERROR",
                        };
                        let mut line = format!("{level} {message}");
                        if line.len() > 512 {
                            let mut cut = 512;
                            while !line.is_char_boundary(cut) {
                                cut -= 1;
                            }
                            line.truncate(cut);
                        }
                        ring.push_back(line);
                    }
                    match log_event.level {
                        LogLevel::Debug => tracing::debug!(target: "perehod_core", "{message}"),
                        LogLevel::Info => tracing::info!(target: "perehod_core", "{message}"),
                        LogLevel::Warn => tracing::warn!(target: "perehod_core", "{message}"),
                        LogLevel::Error => tracing::error!(target: "perehod_core", "{message}"),
                    }
                    self.bus.publish_core_event(&CoreEvent::Log(LogEvent {
                        level: log_event.level,
                        target,
                        message,
                    }));
                }
                CoreEvent::Toast(toast) => {
                    self.bus.publish_core_event(&CoreEvent::Toast(ToastEvent {
                        level: toast.level,
                        text: redact_text(&toast.text),
                    }));
                }
                CoreEvent::ProbeResult(probe_event) => {
                    self.push_probe_record(ProbeRecord {
                        service_id: probe_event.service_id.clone(),
                        probe: probe_event.probe.clone(),
                        result: probe_event.result.clone(),
                        at: Some(format_rfc3339(now)),
                    });
                    self.bus
                        .publish_core_event(&CoreEvent::ProbeResult(probe_event));
                }
                other => self.bus.publish_core_event(&other),
            }
        }
        self.flush_incidents(core, now);
        count
    }

    /// Переносит черновики инцидентов оркестратора в «чёрный ящик»
    /// (`incidents/incident-<ts>.json`): обогащает профилем сети, версиями
    /// движков и хвостом лога (redaction), дедуплицирует шторм и обновляет
    /// `health.incident_count_24h`.
    fn flush_incidents(&self, core: &mut DaemonCore<D, P, X>, now: SystemTime) {
        let drafts = core.orchestrator.drain_incidents();
        let has_drafts = !drafts.is_empty();
        if has_drafts {
            let engine_versions = self.engine_versions(core);
            for draft in drafts {
                let mut record = perehod_common::IncidentRecord::from_draft(&draft);
                let network_label = {
                    let store = lock_unpoisoned(&self.network_profiles);
                    record
                        .network
                        .id
                        .as_deref()
                        .and_then(|id| store.get(id).map(|profile| profile.label.clone()))
                        .or_else(|| store.list_result().current_label)
                };
                record.network.label = network_label;
                record.engine_versions = engine_versions.clone();
                record.log_tail = lock_unpoisoned(&self.log_ring).iter().cloned().collect();
                let signature = format!(
                    "{}|{}|{:?}|{:?}|{:?}",
                    record.action.as_str(),
                    record.outcome.as_str(),
                    record.active_strategy,
                    record.candidate,
                    record.message
                );
                {
                    let last = lock_unpoisoned(&self.last_incident);
                    if let Some((last_signature, last_time)) = last.as_ref() {
                        let within_window = draft
                            .timestamp
                            .duration_since(*last_time)
                            .map(|elapsed| elapsed.as_secs() < INCIDENT_DEDUP_WINDOW_SECS)
                            .unwrap_or(false);
                        if *last_signature == signature && within_window {
                            tracing::debug!(
                                "инцидент: дедуп в окне {} с ({} / {})",
                                INCIDENT_DEDUP_WINDOW_SECS,
                                record.action.as_str(),
                                record.outcome.as_str()
                            );
                            continue;
                        }
                    }
                }
                match write_incident(&self.paths.incidents_dir(), &record, draft.timestamp) {
                    Ok(path) => {
                        tracing::info!(
                            "инцидент записан: {} ({} / {})",
                            path.file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                            record.action.as_str(),
                            record.outcome.as_str()
                        );
                        *lock_unpoisoned(&self.last_incident) = Some((signature, draft.timestamp));
                    }
                    Err(error) => {
                        tracing::warn!("инцидент не записан: {error}");
                    }
                }
            }
        }
        if has_drafts {
            let count = count_incidents_24h(&self.paths.incidents_dir(), now);
            core.orchestrator.set_incident_count_24h(count);
        }
    }

    fn engine_versions(
        &self,
        core: &DaemonCore<D, P, X>,
    ) -> std::collections::BTreeMap<String, String> {
        let mut versions = std::collections::BTreeMap::new();
        if let Some(manifest) = core.engines_manifest.as_ref() {
            for engine in &manifest.engines {
                versions.insert(engine.id.clone(), engine.version.clone());
            }
        }
        if !versions.contains_key("zapret") {
            if let Some(version) = core.orchestrator.dpi_engine().process_status().version {
                versions.insert("dpi".to_owned(), version);
            }
        }
        versions
    }

    fn capture_netguard_snapshot(&self, core: &mut DaemonCore<D, P, X>) {
        match core.netguard.capture() {
            Ok(snapshot) => {
                tracing::info!("NetGuard: снапшот снят ({})", summarize_netguard(&snapshot));
                let path = self.paths.netguard_snapshot_file();
                match save_snapshot_file(&path, &snapshot) {
                    Ok(()) => {
                        tracing::debug!("NetGuard: снапшот сохранён на диск ({})", path.display())
                    }
                    Err(error) => {
                        tracing::warn!("NetGuard: не удалось сохранить снапшот на диск: {error}");
                    }
                }
                core.netguard_snapshot = Some(snapshot);
            }
            Err(error) => {
                tracing::error!("NetGuard: не удалось снять снапшот: {error}");
            }
        }
    }

    fn process_netguard_actions(&self, core: &mut DaemonCore<D, P, X>) {
        let actions = core.orchestrator.drain_netguard_actions();
        for action in actions {
            match action {
                NetGuardAction::Snapshot => {
                    if core.netguard_snapshot.is_some() {
                        tracing::debug!("NetGuard: снапшот уже снят — повторный запрос пропущен");
                        continue;
                    }
                    self.capture_netguard_snapshot(core);
                }
                NetGuardAction::Restore => match core.netguard_snapshot.take() {
                    Some(snapshot) => match core.netguard.restore(&snapshot) {
                        Ok(()) => {
                            tracing::info!("NetGuard: состояние сети восстановлено");
                            let path = self.paths.netguard_snapshot_file();
                            if let Err(error) = remove_snapshot_file(&path) {
                                tracing::warn!("NetGuard: {error}");
                            }
                            // Если DNS-щит ещё включён, вернуть DNS на loopback
                            // после восстановления DNS интерфейсов NetGuard'ом.
                            let mut runtime = lock_unpoisoned(&self.dns_shield);
                            runtime.reapply_loopback_after_netguard_restore();
                        }
                        Err(error) => {
                            tracing::warn!(
                                "NetGuard: восстановление завершилось с ошибками: {error}"
                            );
                        }
                    },
                    None => {
                        tracing::debug!("NetGuard: restore без активного снапшота — пропуск");
                    }
                },
            }
        }
    }
}

/// Строит `GetStateResult` из текущего состояния оркестратора и статуса
/// Telegram-моста (без секретов).
pub fn build_get_state<D, P, X>(
    core: &DaemonCore<D, P, X>,
    telegram: TelegramStatusView,
) -> GetStateResult
where
    D: DpiEngine + DpiEngineDiagnostics,
    P: ProbeExecutor,
    X: ProxyStub,
{
    let config = core.orchestrator.config();
    let state = core.orchestrator.state();
    GetStateResult {
        core_state: core.orchestrator.core_state().clone(),
        mode: core.orchestrator.mode(),
        services: core.orchestrator.service_views(),
        health: core.orchestrator.health_summary(),
        telegram,
        subscription: SubscriptionStatusView {
            configured: config.subscription.configured,
            display_name: config.subscription.display_name.clone(),
            masked_source: config.subscription.masked_source.clone(),
            updated_at: state.subscription.updated_at.clone(),
            servers_count: state.subscription.servers_count,
        },
        quic_policy: config.quic_policy,
        pick: None,
        metrics_job: None,
        optimization: None,
        scenario: config.scenario.clone(),
        previous_scenario: config.previous_scenario.clone(),
        strategy_composition: core.orchestrator.strategy_composition(),
        dns_guard: None,
        passport_job: None,
        ipv6: None,
    }
}

fn map_proxy_admin_error(error: &ProxyAdminError) -> ErrorBody {
    match error {
        ProxyAdminError::Subscription(error) => ErrorBody::from_subscription(error),
        ProxyAdminError::Unsupported(message) => {
            ErrorBody::new(ErrorCode::BadRequest, (*message).to_owned())
        }
    }
}

/// Преобразует сводку инцидента демона в общую IPC-модель (без секретов).
fn incident_summary_view(summary: crate::incidents::IncidentSummary) -> IncidentSummaryView {
    IncidentSummaryView {
        id: summary.id,
        at: summary.at,
        action: summary.action,
        outcome: summary.outcome,
        active_strategy: summary.active_strategy,
        candidate: summary.candidate,
        network_id: summary.network_id,
    }
}

fn build_cached_view<D, P, X>(
    core: &DaemonCore<D, P, X>,
    proxy_status: Option<EngineProcessStatus>,
    telegram_view: TelegramStatusView,
    telegram_engine: Option<EngineProcessStatus>,
) -> CachedView
where
    D: DpiEngine + DpiEngineDiagnostics,
    P: ProbeExecutor,
    X: ProxyStub,
{
    CachedView {
        state: build_get_state(core, telegram_view),
        engine_status: EngineStatus {
            dpi: Some(core.orchestrator.dpi_engine().process_status()),
            proxy: proxy_status,
            telegram: telegram_engine,
        },
        netguard_summary: core.netguard_snapshot.as_ref().map(summarize_netguard),
    }
}

/// Агрегирует результаты нескольких проб сервиса: первый `Fail`; иначе первый
/// `Unknown`; иначе `Ok` с наибольшей задержкой.
pub fn merge_probe_results(previous: ProbeResult, next: ProbeResult) -> ProbeResult {
    let keep_previous = match (&previous, &next) {
        (ProbeResult::Fail { .. }, _) => true,
        (_, ProbeResult::Fail { .. }) => false,
        (ProbeResult::Unknown, _) => true,
        (_, ProbeResult::Unknown) => false,
        _ => previous.latency().unwrap_or(0) >= next.latency().unwrap_or(0),
    };
    if keep_previous {
        previous
    } else {
        next
    }
}

/// Человеческая подпись статуса рабочего IPv6 (для логов/статуса).
fn ipv6_working_label_ru(working: Option<bool>) -> &'static str {
    match working {
        Some(true) => "работает",
        Some(false) => "сломан (глобальный адрес без связи)",
        None => "не обнаружен",
    }
}

fn pick_outcome_state(outcome: &PickOutcome) -> PickProgressState {
    match outcome {
        PickOutcome::Dpi { .. } => PickProgressState::Done,
        PickOutcome::RolledBack { reason, .. } if reason == "подбор отменён" => {
            PickProgressState::Cancelled
        }
        _ => PickProgressState::Failed,
    }
}

fn describe_pick_outcome(outcome: &PickOutcome) -> String {
    match outcome {
        PickOutcome::Dpi {
            strategy_id,
            score,
            score_v2,
        } => match score_v2 {
            Some(value) => {
                format!("выбрана стратегия «{strategy_id}» (score {score:.3}, score_v2 {value:.3})")
            }
            None => format!("выбрана стратегия «{strategy_id}» (score {score:.3})"),
        },
        PickOutcome::ProxyFallback { services } => {
            format!("proxy-фолбэк для сервисов: {}", services.join(", "))
        }
        PickOutcome::Failed { services, reason } => {
            format!("DPI недоступно ({}): {reason}", services.join(", "))
        }
        PickOutcome::RolledBack {
            strategy_id,
            reason,
        } => {
            let strategy = strategy_id.as_deref().unwrap_or("нет");
            format!("откат (стратегия {strategy}): {reason}")
        }
        PickOutcome::Skipped { reason } => format!("пропущено: {reason}"),
    }
}

/// Загружает seed DoH-провайдеров для `dns.benchmark` (seed из
/// `%ProgramData%\Perehod\seed`, fallback — встроенный).
fn load_dns_seed_for_benchmark(
    paths: &DaemonPaths,
) -> Result<perehod_common::DnsProvidersFile, ErrorBody> {
    let path = paths
        .seed_dir()
        .join(perehod_common::DNS_PROVIDERS_FILE_NAME);
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(seed) = perehod_common::load_dns_providers(&text) {
            return Ok(seed);
        }
        tracing::warn!("dns.benchmark: seed провайдеров повреждён — используется встроенный");
    }
    perehod_common::seed_dns_providers().map_err(|error| {
        ErrorBody::new(
            ErrorCode::Internal,
            format!("seed DoH-провайдеров недоступен: {error}"),
        )
    })
}

fn single_instance_name(options: &RunOptions) -> String {
    let standard = options.pipe_name == perehod_common::PIPE_NAME
        && options.data_dir.is_none()
        && options.local_data_dir.is_none();
    if standard {
        return SERVICE_MUTEX_NAME.to_owned();
    }
    let mut tag = String::new();
    let data_text = options
        .data_dir
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    for ch in options
        .pipe_name
        .chars()
        .chain(std::iter::once('|'))
        .chain(data_text.chars())
    {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            tag.push(ch);
        } else {
            tag.push('_');
        }
        if tag.len() >= 80 {
            break;
        }
    }
    format!("Local\\PerehodDaemon-dev-{tag}")
}

/// Запускает демон: логирование, single instance, конфиг/состояние/seed, IPC,
/// фоновый цикл и ожидание остановки с graceful shutdown.
///
/// В консольном режиме (`options.console`) работает без SCM; в режиме службы
/// вызывается из `service::service_main`, а `hooks` обновляют статус SCM.
pub fn run_daemon(
    options: &RunOptions,
    shutdown: ShutdownSignal,
    mut hooks: DaemonHooks,
) -> Result<(), DaemonRunError> {
    let paths = resolve_paths(options);
    fs::create_dir_all(paths.logs_dir()).map_err(|error| {
        DaemonRunError::Logging(format!(
            "не удалось создать каталог логов {}: {error}",
            paths.logs_dir().display()
        ))
    })?;
    let store = ConfigStore::new(paths.clone());
    let level_text = options
        .log_level
        .clone()
        .or_else(|| std::env::var(LOG_LEVEL_ENV).ok())
        .or_else(|| store.peek_log_level());
    let mut invalid_level: Option<String> = None;
    let level = match level_text.as_deref() {
        Some(text) => match parse_log_level(text) {
            Some(level) => level,
            None => {
                invalid_level = Some(text.to_owned());
                LevelFilter::INFO
            }
        },
        None => LevelFilter::INFO,
    };
    init_logging(&paths.logs_dir(), level, options.console)
        .map_err(|error| DaemonRunError::Logging(error.to_string()))?;
    if let Some(text) = invalid_level {
        tracing::warn!("неизвестный уровень логирования «{text}» — используется info");
    }
    tracing::info!(
        "perehod-daemon {} запуск: {} (данные: {})",
        env!("CARGO_PKG_VERSION"),
        if options.console {
            "консольный режим"
        } else {
            "служба"
        },
        paths.program_data().display()
    );
    if options.pipe_name != perehod_common::PIPE_NAME {
        tracing::info!("IPC: используется dev-канал {}", options.pipe_name);
    }

    let instance_name = single_instance_name(options);
    let instance = match SingleInstance::acquire(&instance_name) {
        Ok(instance) => instance,
        Err(AcquireError::AlreadyRunning) => {
            tracing::warn!("perehod-daemon уже запущен (мьютекс {instance_name}) — выход");
            return Err(DaemonRunError::AlreadyRunning);
        }
        Err(AcquireError::CreateFailed { code }) => {
            tracing::error!(
                "не удалось захватить single-instance мьютекс {instance_name}: код Windows {code}"
            );
            return Err(DaemonRunError::Startup(format!(
                "single instance: код Windows {code}"
            )));
        }
    };

    let config_load = store.load_config();
    for notice in &config_load.notices {
        tracing::warn!("{notice}");
    }
    let state_load = store.load_state();
    for notice in &state_load.notices {
        tracing::warn!("{notice}");
    }
    let config = config_load.config;
    let state = state_load.state;
    tracing::debug!(
        "конфиг: mode={}, сервисов в config={}, сеть={:?}",
        config.mode.as_str(),
        config.services.len(),
        state.network.fingerprint
    );

    let seed = load_seed(&paths, &config);
    // «Грязный старт»: добиваем осиротевшие процессы нашего winws2.exe (только
    // точный ожидаемый путь движка); Job Object обычно уже убивает их при падении.
    let leftover = cleanup_leftover_dpi_processes(&seed.engine_root);
    if !leftover.is_empty() {
        tracing::warn!(
            "грязный старт: завершены оставшиеся процессы движка winws2.exe: {:?}",
            leftover
        );
    }
    let engine = CoreDpiEngine::new(
        &seed.engine_root,
        &seed.engine_version,
        seed.profiles.clone(),
    )
    .with_quic_policy(config.quic_policy)
    .with_app_filter(config.app_filter.clone());
    let quic_policy_handle = engine.quic_policy_handle();
    let app_filter_handle = engine.app_filter_handle();
    let probes = ProbeEngine::new(perehod_core::probes::SystemTransport::new());
    let proxy_runtime = RuntimeProxy::for_paths(&paths, seed.services.clone());
    let telegram_runtime =
        TelegramRuntime::for_runtime(&paths, config.telegram.port, !options.console);
    let telegram_admin: Arc<dyn TelegramAdmin> = Arc::new(telegram_runtime);
    if config.telegram.enabled {
        match telegram_admin.connect() {
            Ok(result) => tracing::info!("Telegram-мост автозапуск: {:?}", result.state),
            Err(error) => tracing::warn!(
                "Telegram-мост не запущен при старте ({}): {}",
                error.code(),
                redact_text(&error.to_string())
            ),
        }
    }
    proxy_runtime.set_telegram_fallback(telegram_admin.cidr_fallback_enabled());
    let proxy_admin: Arc<dyn ProxyAdmin> = Arc::new(proxy_runtime.clone());
    let init = DaemonInit {
        paths: paths.clone(),
        pipe_name: options.pipe_name.clone(),
        is_service: !options.console,
        config_extras: config_load.extras,
        engine_manifest: seed.engine_manifest.clone(),
        engine_installed: seed.engine_installed,
        engine_root: Some(seed.engine_root.clone()),
        shutdown: shutdown.clone(),
        proxy_admin: Some(proxy_admin),
        telegram_admin: Some(telegram_admin),
        proxy_runtime: Some(proxy_runtime.clone()),
        quic_policy_handle: Some(quic_policy_handle),
        app_filter_handle: Some(app_filter_handle),
        diagnose_runner: None,
        network_source: None,
        preflight_provider: None,
        client_identity_provider: None,
        metrics_backend: None,
        optimize_actions: None,
        dns_shield_backend: None,
        dns_shield_engine_factory: None,
        passport_backend: None,
        ipv6_probe: Some(system_ipv6_probe()),
        telegram_cf_prober: None,
        winws2_capability: None,
    };
    let shared = DaemonShared::new(
        init,
        config,
        state,
        seed.services.clone(),
        seed.profiles.clone(),
        engine,
        probes,
        proxy_runtime,
        Box::new(SystemNetGuard::new()),
    );
    let fingerprint = system_network_fingerprint();
    shared.initialize_startup(Some(&fingerprint));

    let pipe_server = match crate::ipc_handler::start_ipc_server(&options.pipe_name, shared.clone())
    {
        Ok(server) => server,
        Err(error) => {
            tracing::error!(
                "не удалось запустить IPC-сервер на {}: {error}",
                options.pipe_name
            );
            return Err(DaemonRunError::Ipc(error.to_string()));
        }
    };
    tracing::info!("IPC-сервер запущен: {}", options.pipe_name);
    let mut pipe_server = Some(pipe_server);

    // Авто-режим: если в истории текущей сети есть рабочий best_strategy, применяем
    // только его в фоновом потоке (при неудаче — автоматический полный подбор);
    // если best нет — запускаем полный подбор, чтобы обход поднялся без команд.
    if let Some(pick) = shared.auto_start_on_boot() {
        tracing::info!(
            "авто-старт: запущен фоновый подбор стратегии ({})",
            pick.job_id
        );
    }

    let loop_shared = shared.clone();
    let loop_shutdown = shutdown.clone();
    let loop_thread = thread::Builder::new()
        .name("perehod-daemon-loop".to_owned())
        .spawn(move || {
            tracing::debug!("фоновый цикл запущен");
            let mut last_system_now = SystemTime::now();
            while !loop_shutdown.is_requested() {
                let now_system = SystemTime::now();
                if now_system
                    .duration_since(last_system_now)
                    .is_ok_and(|elapsed| elapsed > WAKE_TIME_JUMP_THRESHOLD)
                {
                    tracing::info!(
                        "обнаружен скачок времени (> {} с): немедленная проверка сети",
                        WAKE_TIME_JUMP_THRESHOLD.as_secs()
                    );
                    loop_shared.force_network_poll();
                }
                last_system_now = now_system;
                loop_shared.network_tick(Instant::now(), now_system);
                loop_shared.tick_once(now_system);
                if loop_shutdown.wait_timeout(TICK_INTERVAL) {
                    break;
                }
            }
            tracing::debug!("фоновый цикл остановлен");
        });
    let loop_thread = match loop_thread {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!("не удалось запустить фоновый поток: {error}");
            if let Some(mut server) = pipe_server.take() {
                server.stop();
            }
            return Err(DaemonRunError::Startup(format!("фоновый поток: {error}")));
        }
    };

    if let Some(on_ready) = hooks.on_ready.take() {
        on_ready();
    }
    if loop_thread.join().is_err() {
        tracing::error!("фоновый цикл завершился с ошибкой (panic)");
    }
    if let Some(on_stopping) = hooks.on_stopping.take() {
        on_stopping();
    }
    tracing::info!("остановка perehod-daemon: остановка движка и восстановление сети");
    if shared.is_pick_running() {
        tracing::warn!("подбор стратегии ещё выполняется — shutdown дождётся завершения задачи");
    }
    shared.shutdown();
    // Даём клиентским потокам IPC дописать очередь ответов (например, stop_daemon).
    thread::sleep(SHUTDOWN_RESPONSE_GRACE);
    if let Some(mut server) = pipe_server.take() {
        server.stop();
    }
    tracing::info!("perehod-daemon остановлен");
    drop(instance);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::ProbeClass;

    #[test]
    fn merge_probe_results_prefers_fail_then_unknown_then_latency() {
        let ok_fast = ProbeResult::Ok {
            latency_ms: 10,
            mbps: None,
            timings: None,
        };
        let ok_slow = ProbeResult::Ok {
            latency_ms: 90,
            mbps: Some(5.0),
            timings: None,
        };
        let fail = ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 4000,
        };
        let unknown = ProbeResult::Unknown;
        assert_eq!(
            merge_probe_results(ok_fast.clone(), ok_slow.clone()),
            ok_slow
        );
        assert_eq!(
            merge_probe_results(ok_slow.clone(), ok_fast.clone()),
            ok_slow
        );
        assert_eq!(merge_probe_results(fail.clone(), ok_slow.clone()), fail);
        assert_eq!(merge_probe_results(ok_fast.clone(), fail.clone()), fail);
        assert_eq!(
            merge_probe_results(unknown.clone(), ok_fast.clone()),
            unknown
        );
        assert_eq!(
            merge_probe_results(ok_fast.clone(), unknown.clone()),
            unknown
        );
        assert_eq!(merge_probe_results(fail.clone(), unknown.clone()), fail);
    }

    #[test]
    fn shutdown_signal_requests_and_wakes() {
        let signal = ShutdownSignal::new();
        assert!(!signal.is_requested());
        assert!(!signal.wait_timeout(Duration::from_millis(10)));
        let clone = signal.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            clone.request();
        });
        assert!(signal.wait_timeout(Duration::from_secs(2)));
        assert!(signal.is_requested());
        handle.join().unwrap();
    }

    #[test]
    fn summarize_netguard_has_no_secrets() {
        use perehod_win::netguard::{ScState, ServiceSnapshot};
        let snapshot = NetSnapshot {
            tcp_timestamps_enabled: Some(false),
            win_divert_services: vec![ServiceSnapshot {
                name: "WinDivert".to_owned(),
                state: ScState::Absent,
            }],
            hosts_hash: Some("abcdef0123456789".to_owned()),
            default_route: Some("0.0.0.0/0 via 192.168.1.1".to_owned()),
            dns_servers: vec!["1.1.1.1".to_owned()],
            ..NetSnapshot::default()
        };
        let summary = summarize_netguard(&snapshot);
        assert!(summary.contains("timestamps=disabled"));
        assert!(summary.contains("WinDivert=отсутствует"));
        assert!(summary.contains("hosts=abcdef012345"));
        assert!(summary.contains("dns=[1.1.1.1]"));
    }

    #[test]
    fn detect_anticheat_matches_case_insensitively() {
        let names = vec![
            "explorer.exe".to_owned(),
            "VGC.EXE".to_owned(),
            "chrome.exe".to_owned(),
        ];
        assert_eq!(detect_anticheat(&names).as_deref(), Some("vgc.exe"));
        assert_eq!(detect_anticheat(&["notepad.exe".to_owned()]), None);
        assert_eq!(
            detect_anticheat(&["faceitclient.exe".to_owned()]).as_deref(),
            Some("faceitclient.exe")
        );
        assert!(ANTICHEAT_PROCESSES.contains(&"esea.exe"));
    }

    #[test]
    fn leftover_dpi_cleanup_is_scoped_to_expected_engine_path() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "perehod-dirty-start-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let exe = dpi_engine_exe_path(&base);
        assert_eq!(
            exe.file_name().and_then(|name| name.to_str()),
            Some("winws2.exe")
        );
        assert_eq!(
            exe.parent().and_then(|path| path.file_name()),
            Some(std::ffi::OsStr::new("bin"))
        );
        // Нет файла движка — перечисление не запускается, ничего не убивается.
        assert!(cleanup_leftover_dpi_processes(&base).is_empty());
        std::fs::create_dir_all(exe.parent().expect("bin dir")).expect("temp bin dir");
        std::fs::write(&exe, b"").expect("dummy winws2.exe");
        // Процессов с этим точным путём нет — список пуст, чужие не трогаются.
        assert!(cleanup_leftover_dpi_processes(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}
