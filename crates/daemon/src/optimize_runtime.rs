//! Рантайм оптимизатора M6.1 (T6.1.7b): план по замеру, применение действий
//! через [`OptimizeSystemBackend`] (QUIC/MTU/TCP/стратегия), фоновая проверка
//! эффекта, «Оставить»/ручной откат/авто-откат по таймеру 60/120 с и
//! crash-recovery незавершённой записи из `optimization/pending.json`.
//!
//! # Поток
//!
//! `optimize.plan` читает сохранённый замер/сеть/TCP-параметры, вызывает
//! `core::optimize::plan_proposals` и запоминает `last_plan` + маппинг
//! `proposal_id → before_run_id` (система не меняется). `optimize.apply`
//! (после `confirm=true` и проверки доверия клиента) применяет действие:
//! - `SetQuicPolicy` — обновляет `config.quic_policy` и пере-применяет
//!   активную стратегию (`ReapplyKind::QuicPolicy`);
//! - `SetInterfaceMtu` — снимает/обновляет NetGuard-снимок до изменения,
//!   применяет MTU активного интерфейса (`netsh ... store=persistent`);
//! - `ResetTcpParameter` — только `autotuninglevel=normal`;
//! - `ReapplyStrategy` — запускает `pick_job` (`SingleCandidate`/`All`) и
//!   возвращает запись `Applying`; фоновый поток ждёт завершения до 30 с,
//!   при успехе переводит в `PendingKeep` и запускает проверку эффекта, при
//!   провале/таймауте откатывает стратегию и пишет `RolledBack/error`;
//! - при синхронной ошибке `apply` движок сам вызывает откат, запись
//!   возвращается как `RolledBack/RolledBackError` (или `RollbackFailed`) —
//!   это результат в записи, не IPC-ошибка.
//!
//! После успешного apply запускается фоновый проверочный замер `quick`
//! (пинг 4 целей + DNS 3 + PMTU/маршрут, `kind = Quick`, заметка
//! «проверочный замер оптимизации <id>»), сохраняется в `MetricsStore`;
//! `OptimizeEngine::validate` сравнивает «до/после» по анти-плацебо порогам.
//! Эффект подтверждён → `PendingKeep` (ждём `keep` или таймер); не подтверждён
//! → движок откатывает действие (`RolledBackNoEffect`). Ошибка/паника/таймаут
//! проверочного замера (45 с) → откат с `RolledBackError`. На время
//! применения/проверки флаг `validation_in_progress` запрещает повторный
//! `apply`/`keep`/`rollback` (`Conflict`) и откладывает авто-откат по таймеру.
//!
//! `keep` оставляет `PendingKeep` (`Kept/Kept`), для MTU дополнительно
//! пере-снимает NetGuard-снимок (новый MTU становится эталоном и не
//! откатывается при остановке). `rollback` возвращает настройки
//! (`RolledBackByUser`/`RollbackFailed`). `optimize_tick` (вызывается из
//! `tick_once`/`network_tick`/старта) откатывает pending по истечении
//! `rollback_at` (`RolledBackTimeout`). `initialize_startup` после
//! восстановления NetGuard подхватывает `pending.json` и безопасно откатывает
//! его через `OptimizeEngine::recover` (`RolledBackTimeout`/`RollbackFailed`),
//! добавляет запись в историю и очищает `pending.json`.
//!
//! # Ограничения
//!
//! - `timestamp`/`rss`/`ecn` и QoS не изменяются (S5 No-Go); NetGuard
//!   `restore_snapshot` по-прежнему возвращает только timestamps/MTU/DNS/
//!   маршруты, а `autotuninglevel` при незавершённой оптимизации возвращает
//!   `pending.json`-recovery/таймер (при `keep` значение остаётся `normal`).
//! - MTU меняется только для IPv4 активного интерфейса (`store=persistent`);
//!   перед изменением и при `keep` пере-снимается NetGuard-снимок, чтобы
//!   восстановление при остановке/краше соответствовало эталону.
//! - Секреты не логируются; тексты ошибок — безопасные русские строки.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::ipc::events;
use perehod_common::redact::redact_text;
use perehod_common::{
    format_rfc3339_utc, DaemonPaths, Envelope, ErrorBody, ErrorCode, GetStateOptimization,
    MeasurementRunSummary, OptimizeAction, OptimizeApplyResult, OptimizeOutcome,
    OptimizePlanResult, OptimizeProposal, OptimizeRecord, OptimizeRecordResult, OptimizeState,
    OptimizeStateEvent, OptimizeStatusResult, PickProgressState, QuicPolicy, SubscribeTopic,
    ToastEvent, ToastLevel,
};
use perehod_core::optimize::{
    plan_proposals, OptimizeActionBackend, OptimizeEngine, OptimizeError, PlanContext,
    StrategyAlternative,
};
use perehod_core::orchestrator::{CoreEvent, DpiEngine, ProbeExecutor, ProxyStub};
use perehod_win::netguard::read_snapshot_file;
use perehod_win::process::SystemCommandRunner;

use crate::app::{lock_unpoisoned, DaemonShared, PickRequest};
use crate::optimize_store::{OptimizeStore, OptimizeStoreError};
use crate::runtime::DpiEngineDiagnostics;

/// Имя фонового потока проверки эффекта оптимизации.
pub const OPTIMIZE_VALIDATE_THREAD_NAME: &str = "perehod-optimize-validate";
/// Имя фонового потока сопровождения применения стратегии.
pub const OPTIMIZE_STRATEGY_THREAD_NAME: &str = "perehod-optimize-strategy";
/// Имя потока проверочного замера.
pub const OPTIMIZE_MEASURE_THREAD_NAME: &str = "perehod-optimize-measure";
/// Таймаут ожидания завершения подбора стратегии при `ReapplyStrategy`, сек.
pub const OPTIMIZE_STRATEGY_PICK_TIMEOUT_SECS: u64 = 30;
/// Таймаут проверочного замера оптимизации, сек (quick ≤ 25 с + запас).
pub const OPTIMIZE_VALIDATION_TIMEOUT_SECS: u64 = 45;
/// Текстовое ограничение длины безопасного сообщения об ошибке (символов).
pub const MAX_OPTIMIZE_ERROR_CHARS: usize = 200;

/// Системный бэкенд действий оптимизатора (инъектируется через
/// `DaemonInit.optimize_actions`; в тестах — mock без реальных netsh/MTU).
///
/// QUIC-политика и стратегия выполняются существующими механизмами daemon
/// (`op_set_quic_policy`, `launch_pick_job`), а системные изменения MTU/TCP и
/// обновление NetGuard-снимка вынесены в этот trait.
pub trait OptimizeSystemBackend: Send + Sync {
    /// Устанавливает глобальный TCP-параметр (`autotuninglevel=...`).
    fn set_tcp_global(&self, name: &str, value: &str) -> Result<(), String>;
    /// Текущее значение `autotuninglevel` (read-only; `None` при недоступности).
    fn current_autotuninglevel(&self) -> Option<String>;
    /// Применяет MTU активного интерфейса (`mtu` байт).
    fn apply_mtu(&self, iface_alias: &str, mtu: u16) -> Result<(), String>;
    /// Возвращает MTU интерфейса к прежнему значению.
    fn restore_mtu(&self, iface_alias: &str, mtu: u32) -> Result<(), String>;
    /// Снимает и сохраняет свежий NetGuard-снимок (эталон для crash-recovery).
    fn refresh_netguard_snapshot(&self) -> Result<(), String>;
}

/// Системная реализация [`OptimizeSystemBackend`]: `win::netguard` через
/// `SystemCommandRunner` (`netsh`) и `capture_system_snapshot`.
pub struct SystemOptimizeBackend {
    paths: DaemonPaths,
}

impl SystemOptimizeBackend {
    /// Создаёт системный бэкенд с путями службы.
    pub fn new(paths: DaemonPaths) -> Self {
        Self { paths }
    }

    fn runner() -> SystemCommandRunner {
        SystemCommandRunner::new(Duration::from_secs(10))
    }
}

impl std::fmt::Debug for SystemOptimizeBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemOptimizeBackend")
            .finish_non_exhaustive()
    }
}

impl OptimizeSystemBackend for SystemOptimizeBackend {
    fn set_tcp_global(&self, name: &str, value: &str) -> Result<(), String> {
        if !name.trim().eq_ignore_ascii_case("autotuninglevel") {
            return Err(format!(
                "изменение TCP-параметра «{name}» не поддерживается (только autotuninglevel)"
            ));
        }
        let runner = Self::runner();
        perehod_win::netguard::set_tcp_autotuning(&runner, value).map_err(|error| error.to_string())
    }

    fn current_autotuninglevel(&self) -> Option<String> {
        let runner = Self::runner();
        perehod_win::netguard::query_tcp_globals(&runner)
            .and_then(|globals| globals.autotuninglevel)
            .filter(|value| !value.trim().is_empty())
    }

    fn apply_mtu(&self, iface_alias: &str, mtu: u16) -> Result<(), String> {
        let runner = Self::runner();
        perehod_win::netguard::set_interface_mtu(&runner, iface_alias, u32::from(mtu))
            .map_err(|error| error.to_string())
    }

    fn restore_mtu(&self, iface_alias: &str, mtu: u32) -> Result<(), String> {
        let runner = Self::runner();
        perehod_win::netguard::set_interface_mtu(&runner, iface_alias, mtu)
            .map_err(|error| error.to_string())
    }

    fn refresh_netguard_snapshot(&self) -> Result<(), String> {
        let snapshot = perehod_win::netguard::capture_system_snapshot()
            .map_err(|error| format!("не удалось снять снимок NetGuard: {error}"))?;
        perehod_win::netguard::save_snapshot_file(&self.paths.netguard_snapshot_file(), &snapshot)
            .map_err(|error| format!("не удалось сохранить снимок NetGuard: {error}"))
    }
}

/// Состояние рантайма оптимизатора под мьютексом `DaemonShared.optimize`.
pub struct OptimizeRuntime {
    /// Чистая state machine применения/подтверждения/отката.
    pub engine: OptimizeEngine,
    /// Хранилище истории и pending-записи.
    pub store: OptimizeStore,
    /// Предложения последнего `optimize.plan`.
    pub last_plan: Vec<OptimizeProposal>,
    /// Маппинг `proposal_id → before_run_id` для последнего плана.
    pub before_run_ids: HashMap<String, String>,
}

impl OptimizeRuntime {
    /// Открывает хранилище и восстанавливает последнюю терминальную запись в
    /// движок (для `optimize.status`/`get_state` после рестарта).
    pub fn open(paths: &DaemonPaths) -> Self {
        let store = OptimizeStore::open(paths);
        let mut engine = OptimizeEngine::new();
        if let Some(last) = store.history(1).into_iter().next() {
            engine.restore(last);
        }
        Self {
            engine,
            store,
            last_plan: Vec::new(),
            before_run_ids: HashMap::new(),
        }
    }
}

fn unix_ms_now() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

fn safe_error_text(message: &str) -> String {
    redact_text(message)
        .chars()
        .take(MAX_OPTIMIZE_ERROR_CHARS)
        .collect()
}

fn map_optimize_error(error: OptimizeError) -> ErrorBody {
    let code = match &error {
        OptimizeError::ConfirmationRequired
        | OptimizeError::InvalidProposal(_)
        | OptimizeError::Unsupported(_) => ErrorCode::BadRequest,
        OptimizeError::Conflict(_) => ErrorCode::Conflict,
        OptimizeError::NotFound(_) => ErrorCode::NotFound,
    };
    ErrorBody::new(code, error.to_string())
}

fn parse_before_quic(before: &serde_json::Value) -> Result<QuicPolicy, String> {
    match before.get("quic_policy").and_then(|value| value.as_str()) {
        Some("fake") => Ok(QuicPolicy::Fake),
        Some("block_udp443") => Ok(QuicPolicy::BlockUdp443),
        other => Err(format!(
            "в снимке before нет корректной политики QUIC ({other:?})"
        )),
    }
}

fn parse_before_mtu(before: &serde_json::Value) -> Result<u32, String> {
    before
        .get("interface_mtu")
        .and_then(|value| value.as_u64())
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| (576..=9000).contains(value))
        .ok_or_else(|| "в снимке before нет корректного MTU интерфейса".to_owned())
}

fn parse_before_autotune(before: &serde_json::Value) -> Result<String, String> {
    let value = before
        .get("autotuninglevel")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "в снимке before нет значения autotuninglevel".to_owned())?;
    Ok(value.to_owned())
}

fn parse_before_strategy(before: &serde_json::Value) -> Option<String> {
    before
        .get("strategy_id")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Текущие поля активного интерфейса: алиас, хэш LUID, MTU.
struct ActiveIface {
    alias: Option<String>,
    luid_hash: Option<String>,
    mtu: Option<u32>,
}

fn active_iface<D, P, X>(shared: &DaemonShared<D, P, X>) -> ActiveIface
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let profile = {
        let store = lock_unpoisoned(&shared.network_profiles);
        store.current_id().and_then(|id| store.get(id).cloned())
    };
    let observation = shared.network_source.observation();
    let alias = observation
        .iface_alias
        .clone()
        .or_else(|| profile.as_ref().and_then(|p| p.iface_alias.clone()));
    let luid_hash = profile
        .as_ref()
        .and_then(|p| p.iface_luid_hash.clone())
        .or(observation.iface_luid_hash.clone());
    let mtu = observation
        .mtu
        .or_else(|| profile.as_ref().and_then(|p| p.mtu));
    ActiveIface {
        alias,
        luid_hash,
        mtu,
    }
}

/// Синхронизирует in-memory NetGuard-снимок с файлом после
/// `refresh_netguard_snapshot` (системный бэкенд пишет `run/netguard-snapshot.json`).
fn sync_netguard_snapshot_from_file<D, P, X>(shared: &DaemonShared<D, P, X>)
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let path = shared.paths().netguard_snapshot_file();
    match read_snapshot_file(&path) {
        Ok(Some(snapshot)) => {
            let mut core = lock_unpoisoned(&shared.core);
            core.netguard_snapshot = Some(snapshot);
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!("optimize: не удалось перечитать NetGuard-снимок: {error}");
        }
    }
}

/// Мост `core::optimize::OptimizeActionBackend` к daemon: применяет и
/// откатывает QUIC/MTU/TCP/стратегию через существующие механизмы службы и
/// инъектируемый [`OptimizeSystemBackend`].
struct DaemonOptimizeBackend<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    shared: Arc<DaemonShared<D, P, X>>,
    pick_job_id: Option<String>,
    apply_failed_noop: bool,
}

impl<D, P, X> DaemonOptimizeBackend<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    fn new(shared: &Arc<DaemonShared<D, P, X>>) -> Self {
        Self {
            shared: Arc::clone(shared),
            pick_job_id: None,
            apply_failed_noop: false,
        }
    }

    fn rollback_mtu(
        &mut self,
        action: &OptimizeAction,
        before: &serde_json::Value,
    ) -> Result<(), String> {
        let old_mtu = parse_before_mtu(before)?;
        if self.apply_failed_noop {
            return Ok(());
        }
        let iface = active_iface(&self.shared);
        let Some(alias) = iface.alias else {
            return Err("активный интерфейс не определён — невозможно вернуть MTU".to_owned());
        };
        let _ = action;
        self.shared
            .optimize_actions
            .restore_mtu(&alias, old_mtu)
            .map_err(|error| format!("не удалось вернуть MTU {old_mtu} на «{alias}»: {error}"))
    }

    fn restore_strategy(&mut self, before: &serde_json::Value) -> Result<(), String> {
        let Some(before_id) = parse_before_strategy(before) else {
            return Ok(());
        };
        let current = {
            let core = lock_unpoisoned(&self.shared.core);
            core.orchestrator.active_strategy().map(str::to_owned)
        };
        if current.as_deref() == Some(before_id.as_str()) {
            return Ok(());
        }
        if self.shared.is_pick_running() {
            return Err("подбор стратегии уже выполняется — откат стратегии невозможен".to_owned());
        }
        let result = self
            .shared
            .launch_pick_job(PickRequest::SingleCandidate {
                targets: Vec::new(),
                candidate_id: before_id.clone(),
                fallback_full: false,
            })
            .map_err(|error| {
                format!(
                    "не удалось вернуть стратегию «{before_id}»: {}",
                    error.message
                )
            })?;
        tracing::info!(
            "optimize: откат стратегии — запущено возвращение «{before_id}» (job {})",
            result.job_id
        );
        Ok(())
    }
}

impl<D, P, X> OptimizeActionBackend for DaemonOptimizeBackend<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    fn apply(&mut self, proposal: &OptimizeProposal) -> Result<(), String> {
        match &proposal.action {
            OptimizeAction::SetQuicPolicy { policy } => self
                .shared
                .op_set_quic_policy(*policy)
                .map(|_| ())
                .map_err(|error| format!("не удалось установить политику QUIC: {}", error.message)),
            OptimizeAction::ReapplyStrategy {
                strategy_id,
                recompose: _,
            } => {
                if self.shared.is_pick_running() {
                    return Err("подбор стратегии уже выполняется".to_owned());
                }
                let request = match strategy_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    Some(candidate_id) => PickRequest::SingleCandidate {
                        targets: Vec::new(),
                        candidate_id: candidate_id.to_owned(),
                        fallback_full: false,
                    },
                    None => PickRequest::All {
                        targets: Vec::new(),
                    },
                };
                let result = self.shared.launch_pick_job(request).map_err(|error| {
                    format!(
                        "не удалось запустить применение стратегии: {}",
                        error.message
                    )
                })?;
                self.pick_job_id = Some(result.job_id);
                Ok(())
            }
            OptimizeAction::SetInterfaceMtu {
                interface_luid_hash,
                mtu,
            } => {
                if *mtu < 1280 {
                    self.apply_failed_noop = true;
                    return Err(format!("MTU {mtu} ниже допустимого минимума 1280 (IPv6)"));
                }
                let iface = active_iface(&self.shared);
                let Some(alias) = iface.alias else {
                    self.apply_failed_noop = true;
                    return Err("активный интерфейс не определён".to_owned());
                };
                let expected_hash = interface_luid_hash.trim();
                if !expected_hash.is_empty()
                    && !expected_hash.eq_ignore_ascii_case("active")
                    && iface.luid_hash.as_deref() != Some(expected_hash)
                {
                    self.apply_failed_noop = true;
                    return Err(
                        "активный интерфейс изменился с момента планирования — обновите план"
                            .to_owned(),
                    );
                }
                if let Err(error) = self.shared.optimize_actions.refresh_netguard_snapshot() {
                    self.apply_failed_noop = true;
                    return Err(format!(
                        "не удалось зафиксировать снимок NetGuard перед изменением MTU: {error}"
                    ));
                }
                sync_netguard_snapshot_from_file(&self.shared);
                self.shared
                    .optimize_actions
                    .apply_mtu(&alias, *mtu)
                    .map_err(|error| {
                        format!("не удалось применить MTU {mtu} на «{alias}»: {error}")
                    })
            }
            OptimizeAction::ResetTcpParameter { name, value } => {
                if !name.trim().eq_ignore_ascii_case("autotuninglevel")
                    || !value.trim().eq_ignore_ascii_case("normal")
                {
                    self.apply_failed_noop = true;
                    return Err(format!(
                        "поддерживается только сброс autotuninglevel=normal (получено {name}={value})"
                    ));
                }
                self.shared
                    .optimize_actions
                    .set_tcp_global("autotuninglevel", "normal")
                    .map_err(|error| format!("не удалось вернуть autotuninglevel=normal: {error}"))
            }
            _ => Err(format!(
                "действие {} не поддерживается в M6.1",
                proposal.kind
            )),
        }
    }

    fn rollback(&mut self, record: &OptimizeRecord) -> Result<(), String> {
        let before = &record.proposal.before;
        match &record.proposal.action {
            OptimizeAction::SetQuicPolicy { .. } => {
                let previous = parse_before_quic(before)?;
                let current = {
                    let core = lock_unpoisoned(&self.shared.core);
                    core.orchestrator.config().quic_policy
                };
                if current == previous {
                    return Ok(());
                }
                self.shared
                    .op_set_quic_policy(previous)
                    .map(|_| ())
                    .map_err(|error| format!("не удалось вернуть политику QUIC: {}", error.message))
            }
            OptimizeAction::SetInterfaceMtu { .. } => {
                self.rollback_mtu(&record.proposal.action, before)
            }
            OptimizeAction::ResetTcpParameter { name, .. } => {
                if !name.trim().eq_ignore_ascii_case("autotuninglevel") {
                    return Err(format!("откат TCP-параметра «{name}» не поддерживается"));
                }
                let previous = parse_before_autotune(before)?;
                self.shared
                    .optimize_actions
                    .set_tcp_global("autotuninglevel", &previous)
                    .map_err(|error| {
                        format!("не удалось вернуть autotuninglevel={previous}: {error}")
                    })
            }
            OptimizeAction::ReapplyStrategy { .. } => self.restore_strategy(before),
            _ => Err("откат действия не поддерживается в M6.1".to_owned()),
        }
    }
}

fn store_log_error(context: &str, result: Result<(), OptimizeStoreError>) {
    if let Err(error) = result {
        tracing::warn!("optimize: {context}: {error}");
    }
}

impl<D, P, X> DaemonShared<D, P, X>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    /// Публикует событие `optimize.state {record}` подписчикам темы `Optimize`.
    pub(crate) fn publish_optimize_state(&self, record: &OptimizeRecord) {
        let payload = OptimizeStateEvent {
            record: record.clone(),
        };
        match serde_json::to_value(&payload) {
            Ok(value) => {
                let envelope =
                    Envelope::event(self.bus().next_event_id(), events::OPTIMIZE_STATE, value);
                self.bus().publish(SubscribeTopic::Optimize, &envelope);
            }
            Err(error) => tracing::error!("IPC: ошибка сериализации optimize.state: {error}"),
        }
    }

    /// Публикует уведомление `toast` (текст проходит redaction).
    pub(crate) fn publish_optimize_toast(&self, level: ToastLevel, text: &str) {
        self.bus().publish_core_event(&CoreEvent::Toast(ToastEvent {
            level,
            text: redact_text(text),
        }));
    }

    /// Сводка оптимизатора для `get_state.optimization` (без секретов).
    ///
    /// Использует `try_lock`: вызывается также из `refresh_cached_state`
    /// внутри мутаций ядра, которые могут выполняться под мьютексом
    /// `optimize` (применение/откат QUIC-политики), поэтому блокировка здесь
    /// привела бы к взаимной блокировке.
    pub(crate) fn optimization_snapshot(&self) -> Option<GetStateOptimization> {
        let (active_record, pending) = match self.optimize.try_lock() {
            Ok(runtime) => (
                runtime.engine.record().cloned(),
                runtime.engine.pending().cloned(),
            ),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                let runtime = poisoned.into_inner();
                (
                    runtime.engine.record().cloned(),
                    runtime.engine.pending().cloned(),
                )
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        let last_quality = {
            let mut store = lock_unpoisoned(&self.metrics_store);
            store
                .latest()
                .map(|snapshot| snapshot.latest)
                .and_then(|run| {
                    run.quality
                        .clone()
                        .or_else(|| perehod_core::metrics::quality_score_v2(&run))
                })
        };
        if active_record.is_none() && pending.is_none() && last_quality.is_none() {
            None
        } else {
            Some(GetStateOptimization {
                active_record,
                pending,
                last_quality,
            })
        }
    }

    /// Последние `limit` записей истории оптимизаций (свежие первыми).
    pub fn optimize_history(&self, limit: usize) -> Vec<OptimizeRecord> {
        lock_unpoisoned(&self.optimize).store.last_records(limit)
    }

    /// `optimize.plan`: строит предложения по замеру (по id или последнему) и
    /// запоминает `last_plan`/`before_run_id`; систему не меняет.
    pub fn op_optimize_plan(&self, run_id: Option<&str>) -> Result<OptimizePlanResult, ErrorBody> {
        let run = {
            let mut store = lock_unpoisoned(&self.metrics_store);
            match run_id {
                Some(raw) => {
                    let id = raw.trim();
                    if id.is_empty() {
                        return Err(ErrorBody::new(
                            ErrorCode::BadRequest,
                            "run_id не должен быть пустым",
                        ));
                    }
                    store.get_run(id).ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, format!("замер «{id}» не найден"))
                    })?
                }
                None => store
                    .latest()
                    .map(|snapshot| snapshot.latest)
                    .ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, "нет замеров — выполните metrics.run")
                    })?,
            }
        };

        let (quic_policy, active_strategy, active_score_v2, alternatives) = {
            let core = lock_unpoisoned(&self.core);
            let quic_policy = core.orchestrator.config().quic_policy;
            let active_strategy = core.orchestrator.active_strategy().map(str::to_owned);
            let mut active_score: Option<f64> = None;
            let mut alt_scores: BTreeMap<String, f64> = BTreeMap::new();
            for history in core.orchestrator.state().network.history.values() {
                let Some(best) = history
                    .best_strategy
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                let Some(score) = history.best_score_v2.filter(|value| value.is_finite()) else {
                    continue;
                };
                if active_strategy.as_deref() == Some(best) {
                    active_score = Some(active_score.map_or(score, |current| current.max(score)));
                } else if active_strategy.is_some() && score > 0.0 {
                    alt_scores
                        .entry(best.to_owned())
                        .and_modify(|current| {
                            if score > *current {
                                *current = score;
                            }
                        })
                        .or_insert(score);
                }
            }
            let alternatives = alt_scores
                .into_iter()
                .map(|(id, score_v2)| StrategyAlternative { id, score_v2 })
                .collect::<Vec<_>>();
            (quic_policy, active_strategy, active_score, alternatives)
        };

        let iface = active_iface(self);
        let iface_mtu = run.mtu.as_ref().and_then(|mtu| mtu.iface_mtu).or(iface.mtu);
        let snapshot_auto = match read_snapshot_file(&self.paths().netguard_snapshot_file()) {
            Ok(Some(snapshot)) => snapshot
                .tcp_globals
                .and_then(|globals| globals.autotuninglevel)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            Ok(None) => None,
            Err(error) => {
                tracing::debug!("optimize: снимок NetGuard не прочитан при планировании: {error}");
                None
            }
        };
        let tcp_autotuninglevel = snapshot_auto
            .or_else(|| self.optimize_actions.current_autotuninglevel())
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());

        let now_ms = unix_ms_now();
        let context = PlanContext {
            run: Some(&run),
            quic_policy,
            active_strategy: active_strategy.as_deref(),
            active_score_v2,
            alternative_strategies: alternatives,
            iface_luid_hash: iface.luid_hash.as_deref(),
            iface_mtu,
            tcp_autotuninglevel: tcp_autotuninglevel.as_deref(),
            now_ms,
            run_id: Some(run.id.as_str()),
        };
        let proposals = plan_proposals(&context);
        let mut runtime = lock_unpoisoned(&self.optimize);
        runtime.last_plan = proposals.clone();
        runtime.before_run_ids = proposals
            .iter()
            .map(|proposal| (proposal.id.clone(), run.id.clone()))
            .collect();
        Ok(OptimizePlanResult { proposals })
    }

    /// `optimize.apply`: применяет предложение из текущего плана.
    ///
    /// Ошибки контракта — IPC-ошибки (`BadRequest` без `confirm`, `NotFound`
    /// для чужого `proposal_id`, `Conflict` при pending/проверке/подборе);
    /// ошибка самого действия возвращается в `record.state/outcome` с
    /// `rollback_at = None`.
    pub fn op_optimize_apply(
        self: &Arc<Self>,
        proposal_id: &str,
        confirm: bool,
    ) -> Result<OptimizeApplyResult, ErrorBody> {
        if !confirm {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "требуется подтверждение действия (confirm=true)",
            ));
        }
        let proposal_id = proposal_id.trim();
        if proposal_id.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "proposal_id не должен быть пустым",
            ));
        }
        if self.optimize_validation_in_progress.load(Ordering::SeqCst) {
            return Err(ErrorBody::new(
                ErrorCode::Conflict,
                "идёт применение или проверка эффекта оптимизации — дождитесь завершения",
            ));
        }
        let now = SystemTime::now();
        let mut runtime = lock_unpoisoned(&self.optimize);
        if let Some(pending) = runtime.engine.pending() {
            return Err(ErrorBody::new(
                ErrorCode::Conflict,
                format!(
                    "уже есть незавершённая оптимизация {} ({})",
                    pending.id, pending.state
                ),
            ));
        }
        let proposal = runtime
            .last_plan
            .iter()
            .find(|item| item.id == proposal_id)
            .cloned()
            .ok_or_else(|| {
                ErrorBody::new(
                    ErrorCode::NotFound,
                    format!(
                        "предложение «{proposal_id}» не найдено в текущем плане — выполните optimize.plan"
                    ),
                )
            })?;
        let before_run_id = runtime
            .before_run_ids
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| {
                ErrorBody::new(
                    ErrorCode::Internal,
                    "не найден замер «до» для предложения — повторите optimize.plan",
                )
            })?;
        let is_strategy = matches!(proposal.action, OptimizeAction::ReapplyStrategy { .. });
        if is_strategy && self.is_pick_running() {
            return Err(ErrorBody::new(
                ErrorCode::Conflict,
                "подбор стратегии уже выполняется",
            ));
        }
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = runtime
            .engine
            .apply(&proposal, &before_run_id, true, &mut backend, now)
            .map_err(map_optimize_error)?;
        let pick_job_id = backend.pick_job_id.clone();
        if record.state == OptimizeState::PendingKeep {
            let mut applied = record;
            if is_strategy {
                applied.state = OptimizeState::Applying;
                runtime.engine.restore(applied.clone());
            }
            store_log_error("pending.json", runtime.store.save_pending(&applied));
            self.optimize_validation_in_progress
                .store(true, Ordering::SeqCst);
            let rollback_at = applied.rollback_at.clone();
            let record_id = applied.id.clone();
            drop(runtime);
            self.publish_optimize_state(&applied);
            tracing::info!(
                "optimize: применено «{}» ({}, запись {})",
                proposal_id,
                applied.proposal.title,
                applied.id
            );
            if is_strategy {
                self.spawn_strategy_apply_followup(record_id, pick_job_id);
            } else {
                self.spawn_optimize_validation(record_id);
            }
            Ok(OptimizeApplyResult {
                record: applied,
                rollback_at,
            })
        } else {
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(record.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            drop(runtime);
            self.publish_optimize_state(&record);
            tracing::warn!(
                "optimize: применение «{proposal_id}» не удалось ({}): {}",
                record.state,
                record.error.as_deref().unwrap_or("неизвестная ошибка")
            );
            let text = if record.state == OptimizeState::RollbackFailed {
                "Не удалось применить настройки и вернуть исходные — проверьте сеть"
            } else {
                "Не удалось применить настройки — изменения возвращены"
            };
            self.publish_optimize_toast(ToastLevel::Error, text);
            Ok(OptimizeApplyResult {
                record,
                rollback_at: None,
            })
        }
    }

    /// `optimize.keep`: оставляет применённое изменение (`PendingKeep` → `Kept`).
    pub fn op_optimize_keep(
        self: &Arc<Self>,
        record_id: &str,
    ) -> Result<OptimizeRecordResult, ErrorBody> {
        if self.optimize_validation_in_progress.load(Ordering::SeqCst) {
            return Err(ErrorBody::new(
                ErrorCode::Conflict,
                "идёт проверка эффекта — дождитесь её завершения",
            ));
        }
        let record_id = record_id.trim();
        if record_id.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "record_id не должен быть пустым",
            ));
        }
        let now = SystemTime::now();
        let (record, is_mtu) = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let record = runtime
                .engine
                .keep(record_id, now)
                .map_err(map_optimize_error)?;
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(record.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            let is_mtu = matches!(
                record.proposal.action,
                OptimizeAction::SetInterfaceMtu { .. }
            );
            (record, is_mtu)
        };
        if is_mtu {
            match self.optimize_actions.refresh_netguard_snapshot() {
                Ok(()) => {
                    sync_netguard_snapshot_from_file(self);
                    tracing::info!(
                        "optimize: MTU оставлен — NetGuard-снимок обновлён (новый MTU эталон)"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        "optimize: не удалось обновить NetGuard-снимок после keep MTU: {error}"
                    );
                }
            }
        }
        self.publish_optimize_state(&record);
        tracing::info!("optimize: изменение оставлено (запись {})", record.id);
        self.publish_optimize_toast(ToastLevel::Info, "Изменение оставлено");
        Ok(OptimizeRecordResult { record })
    }

    /// `optimize.rollback`: ручной откат `PendingKeep` (`RolledBackByUser`).
    pub fn op_optimize_rollback(
        self: &Arc<Self>,
        record_id: &str,
    ) -> Result<OptimizeRecordResult, ErrorBody> {
        if self.optimize_validation_in_progress.load(Ordering::SeqCst) {
            return Err(ErrorBody::new(
                ErrorCode::Conflict,
                "идёт проверка эффекта — дождитесь её завершения",
            ));
        }
        let record_id = record_id.trim();
        if record_id.is_empty() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "record_id не должен быть пустым",
            ));
        }
        let now = SystemTime::now();
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let record = runtime
                .engine
                .rollback(record_id, &mut backend, now)
                .map_err(map_optimize_error)?;
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(record.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            record
        };
        self.publish_optimize_state(&record);
        if record.state == OptimizeState::RollbackFailed {
            tracing::warn!(
                "optimize: ручной откат не удался ({}): {}",
                record.id,
                record.error.as_deref().unwrap_or("неизвестная ошибка")
            );
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Не удалось вернуть настройки — проверьте сеть",
            );
        } else {
            tracing::info!(
                "optimize: настройки возвращены вручную (запись {})",
                record.id
            );
            self.publish_optimize_toast(ToastLevel::Warn, "Настройки возвращены");
        }
        Ok(OptimizeRecordResult { record })
    }

    /// `optimize.status`: последняя/текущая и ожидающая записи.
    pub fn op_optimize_status(&self) -> OptimizeStatusResult {
        let runtime = lock_unpoisoned(&self.optimize);
        OptimizeStatusResult {
            record: runtime.engine.record().cloned(),
            pending: runtime.engine.pending().cloned(),
        }
    }

    /// Авто-откат pending-записи по истечении `rollback_at` (таймер 60/120 с).
    ///
    /// Пока идёт применение/проверка эффекта (`validation_in_progress`),
    /// тик откладывается до её завершения. Возвращает запись при откате.
    pub fn optimize_tick(self: &Arc<Self>, now: SystemTime) -> Option<OptimizeRecord> {
        if self.optimize_validation_in_progress.load(Ordering::SeqCst) {
            return None;
        }
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let record = runtime.engine.tick(now, &mut backend)?;
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(record.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            record
        };
        self.publish_optimize_state(&record);
        match record.state {
            OptimizeState::RollbackFailed => {
                tracing::error!(
                    "optimize: авто-откат по таймауту не удался ({}): {}",
                    record.id,
                    record.error.as_deref().unwrap_or("неизвестная ошибка")
                );
                self.publish_optimize_toast(
                    ToastLevel::Error,
                    "Не удалось вернуть настройки после таймаута — проверьте сеть",
                );
            }
            _ => {
                tracing::info!(
                    "optimize: таймаут ожидания — настройки возвращены (запись {})",
                    record.id
                );
                self.publish_optimize_toast(
                    ToastLevel::Warn,
                    "Время ожидания истекло — настройки возвращены",
                );
            }
        }
        Some(record)
    }

    /// Crash-recovery незавершённой оптимизации при старте службы (после
    /// восстановления NetGuard): `pending.json` → откат/`RollbackFailed`,
    /// запись в историю, очистка pending, событие/тост/лог.
    pub fn recover_optimize_pending(self: &Arc<Self>, now: SystemTime) {
        let pending = { lock_unpoisoned(&self.optimize).store.load_pending() };
        let Some(record) = pending else {
            return;
        };
        let mut backend = DaemonOptimizeBackend::new(self);
        let recovered = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let recovered = runtime.engine.recover(record, &mut backend, now);
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(recovered.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            recovered
        };
        tracing::warn!(
            "оптимизация: незавершённая настройка возвращена после перезапуска (запись {}, состояние {}, исход {})",
            recovered.id,
            recovered.state,
            recovered
                .outcome
                .map(|outcome| outcome.as_str())
                .unwrap_or("нет")
        );
        self.publish_optimize_state(&recovered);
        if recovered.state == OptimizeState::RollbackFailed {
            self.publish_optimize_toast(
                ToastLevel::Error,
                "После перезапуска не удалось вернуть незавершённые настройки — проверьте сеть",
            );
        } else {
            self.publish_optimize_toast(
                ToastLevel::Warn,
                "Незавершённая оптимизация возвращена после перезапуска",
            );
        }
    }

    fn spawn_optimize_validation(self: &Arc<Self>, record_id: String) {
        let shared = Arc::clone(self);
        let thread_record = record_id.clone();
        let inner_fail = record_id.clone();
        let outer_fail = record_id;
        let spawn = thread::Builder::new()
            .name(OPTIMIZE_VALIDATE_THREAD_NAME.to_owned())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    shared.run_optimize_validation(&thread_record)
                }));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(message)) => shared.fail_optimize_validation(&inner_fail, &message),
                    Err(_) => shared.fail_optimize_validation(
                        &inner_fail,
                        "внутренняя ошибка проверки эффекта (panic)",
                    ),
                }
                shared
                    .optimize_validation_in_progress
                    .store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawn {
            tracing::error!("optimize: не удалось запустить поток проверки эффекта: {error}");
            self.optimize_validation_in_progress
                .store(false, Ordering::SeqCst);
            self.fail_optimize_validation(&outer_fail, "не удалось запустить проверку эффекта");
        }
    }

    fn spawn_strategy_apply_followup(
        self: &Arc<Self>,
        record_id: String,
        pick_job_id: Option<String>,
    ) {
        let shared = Arc::clone(self);
        let outer_record = record_id.clone();
        let spawn = thread::Builder::new()
            .name(OPTIMIZE_STRATEGY_THREAD_NAME.to_owned())
            .spawn(move || {
                let deadline =
                    Instant::now() + Duration::from_secs(OPTIMIZE_STRATEGY_PICK_TIMEOUT_SECS);
                let mut timed_out = false;
                loop {
                    if !shared.is_pick_running() {
                        break;
                    }
                    if let Some(job) = pick_job_id.as_deref() {
                        if shared.pick_job_snapshot().as_deref() != Some(job) {
                            break;
                        }
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                if timed_out {
                    shared.op_cancel_pick();
                    let cancel_deadline = Instant::now() + Duration::from_secs(5);
                    while shared.is_pick_running() && Instant::now() < cancel_deadline {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
                let progress = shared.pick_progress_snapshot();
                let progress_state = match (&pick_job_id, progress) {
                    (Some(job), Some(progress)) if &progress.job_id == job => Some(progress.state),
                    (None, Some(progress)) => Some(progress.state),
                    _ => None,
                };
                let succeeded =
                    !timed_out && matches!(progress_state, Some(PickProgressState::Done));
                if succeeded {
                    let transitioned = {
                        let mut runtime = lock_unpoisoned(&shared.optimize);
                        let pending = runtime.engine.pending().cloned();
                        match pending {
                            Some(mut pending)
                                if pending.id == record_id
                                    && pending.state == OptimizeState::Applying =>
                            {
                                pending.state = OptimizeState::PendingKeep;
                                runtime.engine.restore(pending.clone());
                                store_log_error(
                                    "pending.json",
                                    runtime.store.save_pending(&pending),
                                );
                                Some(pending)
                            }
                            _ => None,
                        }
                    };
                    let Some(pending) = transitioned else {
                        shared
                            .optimize_validation_in_progress
                            .store(false, Ordering::SeqCst);
                        return;
                    };
                    shared.publish_optimize_state(&pending);
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        shared.run_optimize_validation(&record_id)
                    }));
                    match outcome {
                        Ok(Ok(())) => {}
                        Ok(Err(message)) => {
                            shared.fail_optimize_validation(&record_id, &message)
                        }
                        Err(_) => shared.fail_optimize_validation(
                            &record_id,
                            "внутренняя ошибка проверки эффекта (panic)",
                        ),
                    }
                } else {
                    let message = if timed_out {
                        format!(
                            "подбор стратегии не завершился за {OPTIMIZE_STRATEGY_PICK_TIMEOUT_SECS} с"
                        )
                    } else {
                        match progress_state {
                            Some(PickProgressState::Cancelled) => {
                                "подбор стратегии отменён".to_owned()
                            }
                            Some(PickProgressState::Failed) => {
                                "подбор стратегии не удался (нет подходящей стратегии)".to_owned()
                            }
                            _ => "подбор стратегии не завершился".to_owned(),
                        }
                    };
                    shared.fail_strategy_apply(&record_id, &message);
                }
                shared
                    .optimize_validation_in_progress
                    .store(false, Ordering::SeqCst);
            });
        if let Err(error) = spawn {
            tracing::error!("optimize: не удалось запустить поток стратегии: {error}");
            self.optimize_validation_in_progress
                .store(false, Ordering::SeqCst);
            self.fail_strategy_apply(
                &outer_record,
                "не удалось запустить фоновое применение стратегии",
            );
        }
    }

    fn fail_strategy_apply(self: &Arc<Self>, record_id: &str, message: &str) {
        let now = SystemTime::now();
        let safe = safe_error_text(message);
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let Some(pending) = runtime.engine.pending().cloned() else {
                return;
            };
            if pending.id != record_id {
                return;
            }
            let mut recovered = runtime.engine.recover(pending, &mut backend, now);
            if recovered.state == OptimizeState::RollbackFailed {
                let existing = recovered.error.take().unwrap_or_default();
                recovered.outcome = Some(OptimizeOutcome::RollbackFailed);
                recovered.error = Some(format!("применение стратегии: {safe}; {existing}"));
            } else {
                recovered.state = OptimizeState::RolledBack;
                recovered.outcome = Some(OptimizeOutcome::RolledBackError);
                recovered.error = Some(format!("применение стратегии: {safe}"));
            }
            runtime.engine.restore(recovered.clone());
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(recovered.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            recovered
        };
        self.publish_optimize_state(&record);
        tracing::warn!(
            "optimize: применение стратегии не удалось ({}): {}",
            record.id,
            record.error.as_deref().unwrap_or("неизвестная ошибка")
        );
        if record.state == OptimizeState::RollbackFailed {
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Не удалось применить стратегию и вернуть исходную — проверьте сеть",
            );
        } else {
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Не удалось применить стратегию — изменения возвращены",
            );
        }
    }

    /// Фоновая проверка эффекта: замер `quick` → `OptimizeEngine::validate`.
    fn run_optimize_validation(self: &Arc<Self>, record_id: &str) -> Result<(), String> {
        let before_run_id = {
            let runtime = lock_unpoisoned(&self.optimize);
            let pending = runtime
                .engine
                .pending()
                .filter(|record| {
                    record.id == record_id && record.state == OptimizeState::PendingKeep
                })
                .ok_or_else(|| format!("запись ожидания «{record_id}» не найдена"))?;
            pending.before_run_id.clone()
        };
        let before = lock_unpoisoned(&self.metrics_store)
            .get_run(&before_run_id)
            .ok_or_else(|| format!("замер «до» «{before_run_id}» не найден в хранилище"))?;
        let note = format!("проверочный замер оптимизации {record_id}");
        let after = self.measure_optimize_validation(&note)?;
        let now = SystemTime::now();
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let record = runtime
                .engine
                .validate(record_id, &before, &after, &mut backend, now)
                .map_err(|error| error.to_string())?;
            if record.state == OptimizeState::PendingKeep {
                store_log_error("pending.json", runtime.store.save_pending(&record));
            } else {
                store_log_error(
                    "добавление в историю",
                    runtime.store.append_finished(record.clone()),
                );
                store_log_error("очистка pending.json", runtime.store.clear_pending());
            }
            record
        };
        // Снимаем флаг проверки ДО публикации финального события: иначе
        // подписчик, получив событие, может сразу вызвать optimize_tick и
        // получить пропуск из-за ещё установленного флага (гонка в тестах/UI).
        self.optimize_validation_in_progress
            .store(false, Ordering::SeqCst);
        self.publish_optimize_state(&record);
        if record.state == OptimizeState::PendingKeep {
            tracing::info!(
                "optimize: эффект подтверждён ({}) — {}",
                record.id,
                record.effect_summary.as_deref().unwrap_or("без пояснения")
            );
            self.publish_optimize_toast(
                ToastLevel::Info,
                "Эффект подтверждён: оставьте изменение или верните как было",
            );
        } else if record.state == OptimizeState::RollbackFailed {
            tracing::warn!(
                "optimize: эффект не подтверждён, но откат не удался ({}): {}",
                record.id,
                record.error.as_deref().unwrap_or("неизвестная ошибка")
            );
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Эффект не подтверждён, но вернуть настройки не удалось — проверьте сеть",
            );
        } else {
            tracing::info!(
                "optimize: эффект не подтверждён — настройки возвращены ({})",
                record.id
            );
            self.publish_optimize_toast(
                ToastLevel::Warn,
                "Эффект не подтверждён — настройки возвращены",
            );
        }
        Ok(())
    }

    fn measure_optimize_validation(
        self: &Arc<Self>,
        note: &str,
    ) -> Result<MeasurementRunSummary, String> {
        let (sender, receiver) = mpsc::channel();
        let shared = Arc::clone(self);
        let note_text = note.to_owned();
        let spawn = thread::Builder::new()
            .name(OPTIMIZE_MEASURE_THREAD_NAME.to_owned())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    crate::metrics_runtime::run_optimize_validation_measurement(&shared, &note_text)
                }));
                let result = match outcome {
                    Ok(result) => result,
                    Err(_) => Err("внутренняя ошибка проверочного замера (panic)".to_owned()),
                };
                let _ = sender.send(result);
            });
        if let Err(error) = spawn {
            return Err(format!("не удалось запустить проверочный замер: {error}"));
        }
        match receiver.recv_timeout(Duration::from_secs(OPTIMIZE_VALIDATION_TIMEOUT_SECS)) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!(
                "проверочный замер превысил таймаут {OPTIMIZE_VALIDATION_TIMEOUT_SECS} с"
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("проверочный замер аварийно завершился".to_owned())
            }
        }
    }

    /// Не удалось выполнить проверку эффекта (ошибка/паника/таймаут замера) —
    /// откатывает действие с `RolledBackError` (или `RollbackFailed`).
    fn fail_optimize_validation(self: &Arc<Self>, record_id: &str, message: &str) {
        let now = SystemTime::now();
        let safe = safe_error_text(message);
        let mut backend = DaemonOptimizeBackend::new(self);
        let record = {
            let mut runtime = lock_unpoisoned(&self.optimize);
            let Some(pending) = runtime.engine.pending().cloned() else {
                return;
            };
            if pending.id != record_id {
                return;
            }
            let record = match runtime.engine.rollback(record_id, &mut backend, now) {
                Ok(mut record) => {
                    if record.state == OptimizeState::RollbackFailed {
                        let existing = record.error.take().unwrap_or_default();
                        record.outcome = Some(OptimizeOutcome::RollbackFailed);
                        record.error =
                            Some(format!("проверка эффекта не выполнена: {safe}; {existing}"));
                    } else {
                        record.state = OptimizeState::RolledBack;
                        record.outcome = Some(OptimizeOutcome::RolledBackError);
                        record.error = Some(format!("проверка эффекта не выполнена: {safe}"));
                    }
                    record
                }
                Err(error) => {
                    let mut record = pending;
                    record.state = OptimizeState::RollbackFailed;
                    record.outcome = Some(OptimizeOutcome::RollbackFailed);
                    record.error = Some(format!(
                        "проверка эффекта не выполнена: {safe}; откат не запущен: {error}"
                    ));
                    record.finished_at = Some(format_rfc3339_utc(now));
                    record
                }
            };
            runtime.engine.restore(record.clone());
            store_log_error(
                "добавление в историю",
                runtime.store.append_finished(record.clone()),
            );
            store_log_error("очистка pending.json", runtime.store.clear_pending());
            record
        };
        self.publish_optimize_state(&record);
        tracing::warn!(
            "optimize: проверка эффекта не выполнена ({}): {}",
            record.id,
            record.error.as_deref().unwrap_or("неизвестная ошибка")
        );
        if record.state == OptimizeState::RollbackFailed {
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Проверка эффекта не выполнена, и вернуть настройки не удалось — проверьте сеть",
            );
        } else {
            self.publish_optimize_toast(
                ToastLevel::Error,
                "Проверка эффекта не выполнена — настройки возвращены",
            );
        }
    }
}
