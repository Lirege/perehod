//! Проводка рантайма: загрузка seed, DPI-адаптер поверх Job Object, заготовка
//! proxy и диагностика движка.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use perehod_common::{
    seed_services, AppFilterConfig, Config, DaemonPaths, EngineManifest, EngineProcessStatus,
    FragmentDef, QuicPolicy, ServicesManifest, StrategyProfile,
};
use perehod_core::dpi::{validate_with_stem, ValidationContext, PROTECTED_DOMAINS};
use perehod_core::fragments::{load_fragments_dir, seed_fragments};
use perehod_core::orchestrator::{DpiEngine, EngineError as CoreEngineError, ProxyStub};
use perehod_engines::dpi::{
    detect_winws2_capability, validation_context_from_engine, DpiAdapter,
    EngineError as DpiEngineError, LaunchError, LaunchSpec, ProcessLauncher, Winws2Capability,
    REQUIRED_DPI_FILES,
};
use perehod_engines::profile_pack::{ProfilePackStore, PROFILE_PACKS_DIR};
use perehod_win::job::{JobSupervisor, ManagedProcess};
use perehod_win::process::{ProcessSpec, WaitStatus};

/// Идентификатор DPI-движка в `engines.json`.
pub const ZAPRET_ENGINE_ID: &str = "zapret";
/// Версия DPI-движка по умолчанию (если манифест seed недоступен).
pub const DEFAULT_ZAPRET_VERSION: &str = "2.0.0";
/// Идентификатор proxy-движка в `engines.json`.
pub const SING_BOX_ENGINE_ID: &str = "sing-box";
/// Версия proxy-движка по умолчанию (если манифест seed недоступен).
pub const DEFAULT_SINGBOX_VERSION: &str = "1.14.11";

/// Разрешает каталог установки `sing-box` по манифесту движков (или путь по
/// умолчанию `%ProgramData%\Perehod\engines\sing-box\1.14.11`).
pub fn resolve_singbox_engine_root(
    paths: &DaemonPaths,
    manifest: Option<&EngineManifest>,
) -> PathBuf {
    let entry = manifest.and_then(|m| m.find(SING_BOX_ENGINE_ID));
    let version = entry
        .map(|e| e.version.clone())
        .unwrap_or_else(|| DEFAULT_SINGBOX_VERSION.to_owned());
    match entry {
        Some(entry) if !entry.install_dir.trim().is_empty() => {
            paths.program_data().join(&entry.install_dir)
        }
        _ => paths.engine_dir(SING_BOX_ENGINE_ID, &version),
    }
}

/// Загруженные данные seed для запуска демона.
#[derive(Debug, Clone)]
pub struct SeedData {
    /// Сервисы из `seed/services.json` (или встроенные [`seed_services`]).
    pub services: Vec<perehod_common::ServiceDef>,
    /// Валидные профили стратегий из `seed/profiles/*.json` в порядке имён файлов.
    pub profiles: Vec<StrategyProfile>,
    /// Манифест движков `seed/engines.json` (если прочитан).
    pub engine_manifest: Option<EngineManifest>,
    /// Корень установленного DPI-движка (или путь, где он ожидается).
    pub engine_root: PathBuf,
    /// Ожидаемая версия DPI-движка.
    pub engine_version: String,
    /// Все обязательные файлы движка присутствуют в `engine_root`.
    pub engine_installed: bool,
}

/// Загружает seed-сервисы, профили и манифест движков.
///
/// - `seed/services.json` отсутствует или повреждён → встроенные [`seed_services`]
///   с предупреждением в лог;
/// - `seed/profiles/*.json` отсутствует → пустой список профилей (автоподбор DPI
///   недоступен) с предупреждением;
/// - профили валидируются через `core::dpi::validate_with_stem`: если движок
///   установлен — с [`ValidationContext`] из `validation_context_from_engine`
///   (проверка файлов списков и protected-доменов), иначе — только структурно
///   (списки движка считаются доступными без проверки содержимого).
pub fn load_seed(paths: &DaemonPaths, config: &Config) -> SeedData {
    let engine_manifest = load_engine_manifest(paths);
    let zapret_entry = engine_manifest
        .as_ref()
        .and_then(|manifest| manifest.find(ZAPRET_ENGINE_ID))
        .cloned();
    let engine_version = zapret_entry
        .as_ref()
        .map(|entry| entry.version.clone())
        .unwrap_or_else(|| DEFAULT_ZAPRET_VERSION.to_owned());
    let engine_root = resolve_engine_root(paths, config, zapret_entry.as_ref(), &engine_version);
    let engine_installed = REQUIRED_DPI_FILES
        .iter()
        .all(|relative| engine_root.join(relative).is_file());

    let services = load_services(paths);
    let mut profiles = load_profiles(paths, &engine_root, engine_installed);
    append_profile_pack_profiles(paths, &engine_root, engine_installed, &mut profiles);
    tracing::info!(
        "seed: сервисов {}, профилей {}, движок {} {}: {}",
        services.len(),
        profiles.len(),
        ZAPRET_ENGINE_ID,
        engine_version,
        if engine_installed {
            "установлен"
        } else {
            "не установлен"
        }
    );
    SeedData {
        services,
        profiles,
        engine_manifest,
        engine_root,
        engine_version,
        engine_installed,
    }
}

fn load_engine_manifest(paths: &DaemonPaths) -> Option<EngineManifest> {
    let path = paths.seed_engines_manifest();
    if !path.is_file() {
        tracing::warn!(
            "seed/engines.json не найден ({}) — список движков пуст",
            path.display()
        );
        return None;
    }
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            tracing::warn!("не удалось прочитать {}: {error}", path.display());
            return None;
        }
    };
    match serde_json::from_str::<EngineManifest>(&text) {
        Ok(manifest) => {
            if let Err(error) = manifest.validate() {
                tracing::warn!(
                    "seed/engines.json не прошёл проверку ({error}) — используются записи как есть"
                );
            }
            Some(manifest)
        }
        Err(error) => {
            tracing::warn!("seed/engines.json повреждён ({error}) — пропущен");
            None
        }
    }
}

fn resolve_engine_root(
    paths: &DaemonPaths,
    config: &Config,
    zapret_entry: Option<&perehod_common::EngineEntry>,
    engine_version: &str,
) -> PathBuf {
    if let Some(override_path) = config.dev.engine_root_override.as_deref() {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            tracing::info!("движок DPI: используется dev.engine_root_override={trimmed}");
            return PathBuf::from(trimmed);
        }
    }
    match zapret_entry {
        Some(entry) if !entry.install_dir.trim().is_empty() => {
            paths.program_data().join(&entry.install_dir)
        }
        _ => paths.engine_dir(ZAPRET_ENGINE_ID, engine_version),
    }
}

fn load_services(paths: &DaemonPaths) -> Vec<perehod_common::ServiceDef> {
    let path = paths.seed_services_file();
    if !path.is_file() {
        tracing::warn!(
            "seed/services.json не найден ({}) — используются встроенные seed-сервисы",
            path.display()
        );
        return seed_services();
    }
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            tracing::error!(
                "не удалось прочитать seed/services.json ({error}) — используются встроенные seed-сервисы"
            );
            return seed_services();
        }
    };
    match serde_json::from_str::<ServicesManifest>(&text) {
        Ok(manifest) => match manifest.validate() {
            Ok(()) => manifest.services,
            Err(error) => {
                tracing::error!(
                    "seed/services.json не прошёл валидацию ({error}) — используются встроенные seed-сервисы"
                );
                seed_services()
            }
        },
        Err(error) => {
            tracing::error!(
                "seed/services.json повреждён ({error}) — используются встроенные seed-сервисы"
            );
            seed_services()
        }
    }
}

fn load_profiles(
    paths: &DaemonPaths,
    engine_root: &Path,
    engine_installed: bool,
) -> Vec<StrategyProfile> {
    let dir = paths.seed_profiles_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(
                "каталог seed-профилей не найден ({}) — автоподбор DPI будет недоступен",
                dir.display()
            );
            return Vec::new();
        }
        Err(error) => {
            tracing::warn!(
                "не удалось прочитать каталог seed-профилей ({}): {error} — профили не загружены",
                dir.display()
            );
            return Vec::new();
        }
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    // Детерминированный порядок seed: по имени файла без расширения
    // (general, general-alt, general-alt2, ...).
    files.sort_by(|left, right| left.file_stem().cmp(&right.file_stem()));

    let engine_ctx = engine_validation_context(engine_root, engine_installed);

    let mut profiles = Vec::new();
    for path in files {
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            tracing::warn!(
                "пропущен профиль с некорректным именем файла: {}",
                path.display()
            );
            continue;
        };
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!("не удалось прочитать профиль {stem}.json: {error}");
                continue;
            }
        };
        let profile: StrategyProfile = match serde_json::from_str(&text) {
            Ok(profile) => profile,
            Err(error) => {
                tracing::warn!("профиль {stem}.json повреждён ({error}) — пропущен");
                continue;
            }
        };
        let validation = match &engine_ctx {
            Some(ctx) => validate_with_stem(&profile, stem, ctx),
            None => {
                let ctx = structural_context(&profile);
                validate_with_stem(&profile, stem, &ctx)
            }
        };
        match validation {
            Ok(()) => profiles.push(profile),
            Err(error) => {
                tracing::warn!("профиль {stem}.json отклонён валидацией: {error}");
            }
        }
    }
    if profiles.is_empty() {
        tracing::warn!(
            "не загружено ни одного валидного профиля стратегий — автоподбор DPI недоступен"
        );
    }
    profiles
}

/// Контекст валидации из реальных списков движка (если движок установлен).
fn engine_validation_context(
    engine_root: &Path,
    engine_installed: bool,
) -> Option<ValidationContext<'static>> {
    if !engine_installed {
        return None;
    }
    match validation_context_from_engine(engine_root) {
        Ok(ctx) => Some(ctx),
        Err(error) => {
            tracing::warn!(
                "не удалось прочитать списки движка для валидации профилей ({error}) — только структурная проверка"
            );
            None
        }
    }
}

/// Подмешивает профили активного профильного пака к базовым seed-профилям.
///
/// Пак читается из `<program_data>/profile-packs` (A/B-слот + `active.json`).
/// При повреждённом/невалидном паке или дубликате id с базовым профилем пак
/// пропускается с предупреждением в лог — базовые профили продолжают работать.
fn append_profile_pack_profiles(
    paths: &DaemonPaths,
    engine_root: &Path,
    engine_installed: bool,
    profiles: &mut Vec<StrategyProfile>,
) {
    let store = ProfilePackStore::new(paths.program_data().join(PROFILE_PACKS_DIR));
    let pack = match store.read_active() {
        Ok(Some(pack)) => pack,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(
                "активный профильный пак не загружен ({error}) — используются базовые профили"
            );
            return;
        }
    };
    let base_ids: Vec<&str> = profiles.iter().map(|profile| profile.id.as_str()).collect();
    let validation = match engine_validation_context(engine_root, engine_installed) {
        Some(ctx) => pack.validate_with_forbidden(&ctx, &base_ids),
        None => pack.validate_structural_with_forbidden(&base_ids),
    };
    if let Err(error) = validation {
        tracing::warn!(
            "профильный пак {} {} отклонён ({error}) — используются базовые профили",
            pack.id,
            pack.version
        );
        return;
    }
    let added = pack.profiles.len();
    let id = pack.id.clone();
    let version = pack.version.clone();
    profiles.extend(pack.profiles);
    tracing::info!("профильный пак {id} {version}: добавлено профилей {added}");
}

/// Структурный контекст валидации без проверки реальных файлов движка: все
/// списки, на которые ссылается профиль, считаются доступными (содержимое не
/// проверяется).
fn structural_context(profile: &StrategyProfile) -> ValidationContext<'static> {
    let mut ctx = ValidationContext::new(PROTECTED_DOMAINS);
    for filter in &profile.filters {
        for path in filter
            .hostlist
            .iter()
            .flatten()
            .chain(filter.hostlist_exclude.iter().flatten())
        {
            ctx.available_lists.insert(path.clone());
        }
    }
    ctx
}

/// Структурный контекст для библиотеки фрагментов: все списки, упомянутые в
/// фрагментах, считаются доступными без проверки файлов на диске.
fn structural_fragment_context(fragments: &[FragmentDef]) -> ValidationContext<'static> {
    let mut ctx = ValidationContext::new(PROTECTED_DOMAINS);
    for fragment in fragments {
        for filter in &fragment.filters {
            for path in filter
                .hostlist
                .iter()
                .flatten()
                .chain(filter.hostlist_exclude.iter().flatten())
            {
                ctx.available_lists.insert(path.clone());
            }
        }
    }
    ctx
}

/// Дочитывает ссылки на списки из файлов каталога фрагментов (best-effort,
/// до строгой валидации `load_fragments_dir`): нужно только для структурного
/// контекста, когда движок не установлен.
fn collect_dir_list_refs(dir: &Path, fragments: &mut Vec<FragmentDef>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(fragment) = serde_json::from_str::<FragmentDef>(&text) {
            fragments.push(fragment);
        }
    }
}

/// Загружает библиотеку фрагментов для демона и контекст валидации.
///
/// - базовый источник — встроенные [`seed_fragments`];
/// - если существует `<seed>/fragments/`, используется он (строгая загрузка
///   [`load_fragments_dir`] с реальными списками установленного движка);
/// - при ошибке/пустом каталоге — откат на встроенные фрагменты с
///   предупреждением в лог и возвращаемым уведомлением;
/// - без установленного движка — структурная валидация (списки фрагментов
///   считаются доступными без чтения файлов).
pub fn load_fragment_library(
    paths: &DaemonPaths,
    engine_root: Option<&Path>,
    engine_installed: bool,
) -> (Vec<FragmentDef>, ValidationContext<'static>, Vec<String>) {
    let mut notices: Vec<String> = Vec::new();
    let builtin = match seed_fragments() {
        Ok(fragments) => fragments,
        Err(error) => {
            let notice = format!(
                "встроенные фрагменты стратегий не загружены: {error} — конструктор недоступен"
            );
            tracing::warn!("{notice}");
            notices.push(notice);
            Vec::new()
        }
    };
    let real_ctx = if engine_installed {
        engine_root.and_then(|root| match validation_context_from_engine(root) {
            Ok(ctx) => Some(ctx),
            Err(error) => {
                let notice = format!(
                    "не удалось прочитать списки движка для валидации фрагментов ({error}) — структурная проверка"
                );
                tracing::warn!("{notice}");
                notices.push(notice);
                None
            }
        })
    } else {
        None
    };
    let dir = paths.seed_dir().join("fragments");
    let fragments = if dir.is_dir() {
        let ctx = match &real_ctx {
            Some(ctx) => ctx.clone(),
            None => {
                let mut scan = builtin.clone();
                collect_dir_list_refs(&dir, &mut scan);
                structural_fragment_context(&scan)
            }
        };
        match load_fragments_dir(&dir, &ctx) {
            Ok(loaded) if !loaded.is_empty() => loaded,
            Ok(_) => {
                let notice = format!(
                    "каталог фрагментов {} пуст — используются встроенные фрагменты",
                    dir.display()
                );
                tracing::warn!("{notice}");
                notices.push(notice);
                builtin
            }
            Err(error) => {
                let notice = format!(
                    "фрагменты из {} не загружены ({error}) — используются встроенные",
                    dir.display()
                );
                tracing::warn!("{notice}");
                notices.push(notice);
                builtin
            }
        }
    } else {
        builtin
    };
    let validation = match real_ctx {
        Some(ctx) => ctx,
        None => structural_fragment_context(&fragments),
    };
    tracing::info!(
        "seed: фрагментов {} (валидация: {})",
        fragments.len(),
        if engine_installed && engine_root.is_some() {
            "списки движка"
        } else {
            "структурная"
        }
    );
    (fragments, validation, notices)
}

/// Ошибки настройки движка (безопасные строки для логов/IPC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSetupError(pub String);

impl fmt::Display for EngineSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EngineSetupError {}

/// Диагностика DPI-движка для `get_diagnostics`/`export_report`.
pub trait DpiEngineDiagnostics {
    /// Текущий статус процесса движка (без секретов).
    fn process_status(&self) -> EngineProcessStatus;
}

/// Процесс движка, запущенный в Job Object с `KILL_ON_JOB_CLOSE`.
pub struct JobProcess {
    managed: ManagedProcess,
}

impl JobProcess {
    /// PID корневого процесса.
    pub fn pid(&self) -> u32 {
        self.managed.pid()
    }

    /// Жив ли корневой процесс.
    pub fn is_alive(&self) -> bool {
        self.managed.is_alive()
    }
}

impl fmt::Debug for JobProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobProcess")
            .field("pid", &self.managed.pid())
            .field("alive", &self.managed.is_alive())
            .finish_non_exhaustive()
    }
}

/// Реализация [`ProcessLauncher`] поверх `JobSupervisor` (`perehod-win`):
/// каждый движок запускается в собственном Job Object с `KILL_ON_JOB_CLOSE`,
/// остановка завершает всё дерево процессов.
#[derive(Debug, Default, Clone, Copy)]
pub struct JobLauncher;

impl JobLauncher {
    /// Создаёт launcher.
    pub fn new() -> Self {
        Self
    }
}

impl ProcessLauncher for JobLauncher {
    type Handle = JobProcess;

    fn launch(&mut self, spec: &LaunchSpec) -> Result<Self::Handle, LaunchError> {
        let process_spec = ProcessSpec::new(&spec.program)
            .args(spec.args.clone())
            .cwd(&spec.cwd);
        let managed = JobSupervisor::spawn(&process_spec).map_err(|error| LaunchError::Spawn {
            reason: error.to_string(),
        })?;
        Ok(JobProcess { managed })
    }

    fn is_alive(&self, handle: &Self::Handle) -> bool {
        handle.managed.is_alive()
    }

    fn terminate(&mut self, handle: &Self::Handle) -> Result<(), LaunchError> {
        handle
            .managed
            .kill_tree()
            .map_err(|error| LaunchError::Terminate {
                reason: error.to_string(),
            })
    }

    fn wait_exit(&mut self, handle: &Self::Handle, timeout: Duration) -> bool {
        matches!(handle.managed.wait(timeout), Ok(WaitStatus::Exited(_)))
    }

    fn pid(&self, handle: &Self::Handle) -> Option<u32> {
        Some(handle.managed.pid())
    }
}

fn lock_quic_policy(mutex: &Mutex<QuicPolicy>) -> MutexGuard<'_, QuicPolicy> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_app_filter(mutex: &Mutex<AppFilterConfig>) -> MutexGuard<'_, AppFilterConfig> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// DPI-движок оркестратора поверх [`DpiAdapter`] и [`JobLauncher`].
pub struct CoreDpiEngine {
    adapter: DpiAdapter<JobLauncher>,
    profiles: Vec<StrategyProfile>,
    engine_version: String,
    quic_policy: Arc<Mutex<QuicPolicy>>,
    app_filter: Arc<Mutex<AppFilterConfig>>,
    applist_warning_logged: AtomicBool,
}

impl CoreDpiEngine {
    /// Создаёт движок для `engine_root` с набором валидных профилей.
    pub fn new(
        engine_root: impl Into<PathBuf>,
        engine_version: impl Into<String>,
        profiles: Vec<StrategyProfile>,
    ) -> Self {
        Self {
            adapter: DpiAdapter::new(JobLauncher::new(), engine_root),
            profiles,
            engine_version: engine_version.into(),
            quic_policy: Arc::new(Mutex::new(QuicPolicy::default())),
            app_filter: Arc::new(Mutex::new(AppFilterConfig::default())),
            applist_warning_logged: AtomicBool::new(false),
        }
    }

    /// Задаёт начальную политику QUIC (`Fake` — профили как есть, `BlockUdp443` —
    /// UDP/443 QUIC Initial заменяется на `drop`, см.
    /// [`perehod_core::dpi::apply_quic_policy`]).
    pub fn with_quic_policy(self, policy: QuicPolicy) -> Self {
        *lock_quic_policy(&self.quic_policy) = policy;
        self
    }

    /// Задаёт начальный per-app фильтр (из `config.app_filter`).
    pub fn with_app_filter(self, app_filter: AppFilterConfig) -> Self {
        *lock_app_filter(&self.app_filter) = app_filter;
        self
    }

    /// Разделяемый handle актуальной политики QUIC: daemon обновляет его через
    /// `set_quic_policy`, а [`DpiEngine::start`] читает при каждом запуске движка.
    pub fn quic_policy_handle(&self) -> Arc<Mutex<QuicPolicy>> {
        Arc::clone(&self.quic_policy)
    }

    /// Разделяемый handle per-app фильтра: daemon обновляет его через
    /// `app_filter.set`/`scenarios.apply`, а старт движка читает актуальное значение.
    pub fn app_filter_handle(&self) -> Arc<Mutex<AppFilterConfig>> {
        Arc::clone(&self.app_filter)
    }

    /// Профиль стратегии с применённой текущей политикой QUIC и per-app
    /// фильтром (читает handle; capability определяется по установленному движку).
    #[cfg(test)]
    fn effective_profile(&self, strategy_id: &str) -> Result<StrategyProfile, CoreEngineError> {
        let capability = detect_winws2_capability(self.adapter.engine_root());
        self.effective_profile_with_capability(strategy_id, &capability)
    }

    fn effective_profile_with_capability(
        &self,
        strategy_id: &str,
        capability: &Winws2Capability,
    ) -> Result<StrategyProfile, CoreEngineError> {
        let Some(profile) = self
            .profiles
            .iter()
            .find(|profile| profile.id == strategy_id)
            .cloned()
        else {
            return Err(CoreEngineError::Unavailable(format!(
                "профиль стратегии «{strategy_id}» не найден"
            )));
        };
        let policy = *lock_quic_policy(&self.quic_policy);
        let mut effective = perehod_core::dpi::apply_quic_policy(&profile, policy)
            .map_err(|error| CoreEngineError::Start(error.to_string()))?;
        if effective.app_filter.is_none() {
            let app_filter = lock_app_filter(&self.app_filter).clone();
            if app_filter.enabled {
                if capability.applist {
                    if let Some(profile_filter) = app_filter.to_profile_app_filter() {
                        if effective.schema_version < 2 {
                            effective.schema_version = 2;
                        }
                        effective.app_filter = Some(profile_filter);
                    }
                } else if !self.applist_warning_logged.load(Ordering::Relaxed) {
                    self.applist_warning_logged.store(true, Ordering::Relaxed);
                    tracing::warn!(
                        "фильтр приложений включён, но winws2 {} не поддерживает applist — фильтр не применяется (обновите движки)",
                        capability.version.as_deref().unwrap_or("(версия неизвестна)")
                    );
                }
            }
        }
        Ok(effective)
    }

    /// Корень установленного движка.
    pub fn engine_root(&self) -> &Path {
        self.adapter.engine_root()
    }

    /// Установлен ли движок (все обязательные файлы на месте).
    pub fn is_installed(&self) -> bool {
        REQUIRED_DPI_FILES
            .iter()
            .all(|relative| self.adapter.engine_root().join(relative).is_file())
    }

    /// Используется ли профиль движком.
    pub fn has_profile(&self, strategy_id: &str) -> bool {
        self.profiles
            .iter()
            .any(|profile| profile.id == strategy_id)
    }
}

fn map_engine_error(error: DpiEngineError) -> CoreEngineError {
    match error {
        DpiEngineError::NotInstalled { path } => {
            CoreEngineError::Unavailable(format!("движок winws2 не установлен (нет {path})"))
        }
        DpiEngineError::AlreadyRunning { strategy_id } => {
            CoreEngineError::Start(format!("движок уже запущен со стратегией «{strategy_id}»"))
        }
        other => CoreEngineError::Start(other.to_string()),
    }
}

impl DpiEngine for CoreDpiEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), CoreEngineError> {
        let capability = detect_winws2_capability(self.adapter.engine_root());
        let profile = self.effective_profile_with_capability(strategy_id, &capability)?;
        let result = self
            .adapter
            .start_with_capability(&profile, &capability)
            .map(|_| ())
            .map_err(map_engine_error);
        if let Some(warning) = self.adapter.take_app_filter_warning() {
            tracing::warn!("{warning}");
        }
        result
    }

    fn stop(&mut self) -> Result<(), CoreEngineError> {
        self.adapter
            .stop()
            .map_err(|error| CoreEngineError::Stop(error.to_string()))
    }

    fn running_strategy(&self) -> Option<&str> {
        self.adapter.running_strategy()
    }

    fn register_profile(&mut self, profile: &StrategyProfile) {
        if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            *existing = profile.clone();
        } else {
            self.profiles.push(profile.clone());
        }
    }
}

impl DpiEngineDiagnostics for CoreDpiEngine {
    fn process_status(&self) -> EngineProcessStatus {
        let running = self.adapter.is_running();
        let installed = self.is_installed();
        let detail = if running {
            self.adapter
                .running_strategy()
                .map(|strategy| format!("стратегия «{strategy}»"))
        } else if installed {
            None
        } else {
            Some("движок не установлен".to_owned())
        };
        EngineProcessStatus {
            running,
            pid: if running {
                self.adapter.running_pid()
            } else {
                None
            },
            version: Some(self.engine_version.clone()),
            detail,
        }
    }
}

/// Заготовка proxy-подсистемы M1: VPN-фолбэк недоступен.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProxy;

impl ProxyStub for NoProxy {
    fn available(&self) -> bool {
        false
    }

    fn group(&self) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::paths::DaemonPaths;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-seed-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }

        fn paths(&self) -> DaemonPaths {
            DaemonPaths::from_bases(&self.path, &self.path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn copy_asset_seed(paths: &DaemonPaths) {
        let repo_seed = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed");
        let seed_dir = paths.seed_dir();
        fs::create_dir_all(seed_dir.join("profiles")).unwrap();
        fs::copy(
            repo_seed.join("services.json"),
            seed_dir.join("services.json"),
        )
        .unwrap();
        fs::copy(
            repo_seed.join("engines.json"),
            seed_dir.join("engines.json"),
        )
        .unwrap();
        for entry in fs::read_dir(repo_seed.join("profiles")).unwrap() {
            let entry = entry.unwrap();
            if entry.path().extension().and_then(|e| e.to_str()) == Some("json") {
                fs::copy(
                    entry.path(),
                    seed_dir.join("profiles").join(entry.file_name()),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn load_seed_without_files_uses_builtin_services_and_no_profiles() {
        let dir = TempDir::new("empty");
        let paths = dir.paths();
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.services, seed_services());
        assert!(seed.profiles.is_empty());
        assert!(seed.engine_manifest.is_none());
        assert!(!seed.engine_installed);
        assert_eq!(seed.engine_version, DEFAULT_ZAPRET_VERSION);
        assert_eq!(
            seed.engine_root,
            paths.engine_dir("zapret", DEFAULT_ZAPRET_VERSION)
        );
    }

    #[test]
    fn load_seed_reads_real_assets_and_validates_profiles() {
        let dir = TempDir::new("assets");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.services.len(), 19);
        assert_eq!(seed.services, seed_services());
        let ids: Vec<&str> = seed.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "general",
                "general-alt",
                "general-alt2",
                "general-alt3",
                "general-fake-tls-auto",
                "general-fake-tls-auto-alt",
                "general-mixed",
                "general-simple-fake",
                "general-simple-fake-alt",
            ]
        );
        let manifest = seed.engine_manifest.expect("engines.json");
        assert_eq!(manifest.engines.len(), 4);
        assert!(!seed.engine_installed);
    }

    #[test]
    fn invalid_profile_is_skipped_without_breaking_others() {
        let dir = TempDir::new("badprofile");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        fs::write(
            paths.seed_profiles_dir().join("broken.json"),
            br#"{"id":"broken","engine":"winws2","raw_args":["x"]}"#,
        )
        .unwrap();
        fs::write(paths.seed_profiles_dir().join("garbage.json"), b"{oops").unwrap();
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.profiles.len(), 9);
        assert!(seed.profiles.iter().all(|p| p.id != "broken"));
    }

    fn pack_json_with_profiles(ids: &[&str]) -> String {
        let mut profiles = Vec::new();
        for id in ids {
            let mut profile: StrategyProfile = serde_json::from_str(include_str!(
                "../../../assets/seed/profiles/general-simple-fake.json"
            ))
            .expect("seed profile");
            profile.id = (*id).to_owned();
            profiles.push(profile);
        }
        let pack = perehod_engines::profile_pack::ProfilePack {
            schema_version: 1,
            id: "runtime-pack".to_owned(),
            version: "1.0.0".to_owned(),
            created_at: Some("2026-12-31T00:00:00Z".to_owned()),
            notes: None,
            profiles,
        };
        serde_json::to_string_pretty(&pack).expect("pack json")
    }

    #[test]
    fn load_seed_merges_active_profile_pack_and_ignores_broken_pack() {
        use perehod_engines::profile_pack::PackSlot;
        use sha2::{Digest, Sha256};

        let dir = TempDir::new("pack");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let base = load_seed(&paths, &Config::default());
        assert_eq!(base.profiles.len(), 9);

        let store = ProfilePackStore::new(paths.program_data().join(PROFILE_PACKS_DIR));
        store
            .stage_and_activate(&pack_json_with_profiles(&["pack-a", "pack-b"]))
            .expect("активация пака");
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.profiles.len(), 11);
        let merged_ids: Vec<&str> = seed.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(merged_ids[9], "pack-a");
        assert_eq!(merged_ids[10], "pack-b");
        assert!(merged_ids.starts_with(&[
            "general",
            "general-alt",
            "general-alt2",
            "general-alt3",
            "general-fake-tls-auto",
            "general-fake-tls-auto-alt",
            "general-mixed",
            "general-simple-fake",
            "general-simple-fake-alt",
        ]));

        // Пак с id базового профиля отклоняется хранилищем и не меняет активный.
        assert!(store
            .stage_and_activate(&pack_json_with_profiles(&["general"]))
            .is_err());
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::A));

        // Битый файл активного слота → пак игнорируется, базовые 9 профилей живы.
        fs::write(store.slot_path(PackSlot::A), b"{broken").unwrap();
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.profiles.len(), 9);
        assert_eq!(
            seed.profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            base.profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>()
        );

        // Валидная по целостности, но невалидная по профилю (raw_args) запись
        // активного слота тоже игнорируется.
        let mut value: serde_json::Value =
            serde_json::from_str(&pack_json_with_profiles(&["pack-c"])).unwrap();
        value["profiles"][0]["raw_args"] = serde_json::json!(["--wf-tcp-out=443"]);
        let bytes = serde_json::to_vec(&value).unwrap();
        let meta = serde_json::json!({
            "sha256": hex_encode(Sha256::digest(&bytes).as_slice()),
            "size": bytes.len(),
        });
        fs::write(store.slot_path(PackSlot::A), &bytes).unwrap();
        let meta_path = paths
            .program_data()
            .join(PROFILE_PACKS_DIR)
            .join("slots")
            .join("a")
            .join("meta.json");
        fs::write(meta_path, serde_json::to_string(&meta).unwrap()).unwrap();
        assert!(store.read_active().is_err());
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.profiles.len(), 9);
        assert!(seed.profiles.iter().all(|profile| profile.id != "pack-c"));
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn corrupt_services_file_falls_back_to_builtin() {
        let dir = TempDir::new("badservices");
        let paths = dir.paths();
        fs::create_dir_all(paths.seed_dir()).unwrap();
        fs::write(paths.seed_services_file(), b"{broken").unwrap();
        let seed = load_seed(&paths, &Config::default());
        assert_eq!(seed.services, seed_services());
    }

    #[test]
    fn engine_root_override_is_used() {
        let dir = TempDir::new("override");
        let paths = dir.paths();
        let mut config = Config::default();
        config.dev.engine_root_override = Some(r"C:\custom\zapret".to_owned());
        let seed = load_seed(&paths, &config);
        assert_eq!(seed.engine_root, PathBuf::from(r"C:\custom\zapret"));
    }

    #[test]
    fn quic_policy_handle_changes_effective_profile_for_next_start() {
        use perehod_common::{Protocol, QuicPolicy};
        let dir = TempDir::new("quic");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let seed = load_seed(&paths, &Config::default());
        let engine = CoreDpiEngine::new(&seed.engine_root, "2.0.0", seed.profiles)
            .with_quic_policy(QuicPolicy::Fake);
        let fake = engine
            .effective_profile("general")
            .expect("general profile");
        assert!(!fake.filters.iter().any(|filter| {
            filter.proto == Protocol::Udp && filter.desync.iter().any(|step| step.r#type == "drop")
        }));

        let handle = engine.quic_policy_handle();
        *handle.lock().unwrap_or_else(|p| p.into_inner()) = QuicPolicy::BlockUdp443;
        let blocked = engine
            .effective_profile("general")
            .expect("general profile");
        let udp_drop = blocked
            .filters
            .iter()
            .filter(|filter| filter.proto == Protocol::Udp)
            .flat_map(|filter| filter.desync.iter())
            .any(|step| step.r#type == "drop");
        assert!(udp_drop, "BlockUdp443 должен давать drop в UDP-фильтре");
        assert!(
            !blocked
                .filters
                .iter()
                .filter(|filter| filter.proto == Protocol::Tcp)
                .any(|filter| filter.desync.iter().any(|step| step.r#type == "drop")),
            "TCP-фильтры не должны заменяться на drop"
        );

        // with_quic_policy задаёт начальное значение через тот же handle.
        let engine = engine.with_quic_policy(QuicPolicy::Fake);
        assert_eq!(
            *engine
                .quic_policy_handle()
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
            QuicPolicy::Fake
        );
    }

    #[test]
    fn core_engine_not_installed_reports_unavailable() {
        let dir = TempDir::new("engine");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let seed = load_seed(&paths, &Config::default());
        let mut engine = CoreDpiEngine::new(&seed.engine_root, "2.0.0", seed.profiles);
        assert!(!engine.is_installed());
        let status = engine.process_status();
        assert!(!status.running);
        assert_eq!(status.version.as_deref(), Some("2.0.0"));
        assert!(status.detail.is_some());
        let error = engine.start("general").unwrap_err();
        assert!(matches!(error, CoreEngineError::Unavailable(_)));
        assert_eq!(engine.running_strategy(), None);
        assert!(engine.stop().is_ok());
        let error = engine.start("no-such-profile").unwrap_err();
        assert!(matches!(error, CoreEngineError::Unavailable(_)));
    }

    fn copy_asset_fragments(paths: &DaemonPaths) {
        let repo_fragments =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/fragments");
        let target = paths.seed_dir().join("fragments");
        fs::create_dir_all(&target).unwrap();
        for entry in fs::read_dir(repo_fragments).unwrap() {
            let entry = entry.unwrap();
            if entry.path().extension().and_then(|e| e.to_str()) == Some("json") {
                fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
            }
        }
    }

    #[test]
    fn load_fragment_library_uses_builtin_and_seed_dir_with_fallback() {
        // Без каталога seed/fragments — встроенная библиотека и структурная валидация.
        let dir = TempDir::new("fragments-builtin");
        let paths = dir.paths();
        let (fragments, validation, notices) = load_fragment_library(&paths, None, false);
        assert_eq!(fragments.len(), 32);
        assert!(notices.is_empty(), "{notices:?}");
        assert!(fragments
            .iter()
            .any(|fragment| fragment.id == "youtube-tls-zero-multidisorder"));
        assert!(validation
            .available_lists
            .contains("lists/list-general.txt"));
        assert!(validation
            .available_lists
            .contains("lists/list-exclude.txt"));

        // Каталог seed/fragments читается строго и заменяет встроенный набор.
        let dir = TempDir::new("fragments-seed");
        let paths = dir.paths();
        copy_asset_fragments(&paths);
        let (fragments, _validation, notices) = load_fragment_library(&paths, None, false);
        assert_eq!(fragments.len(), 32);
        assert!(notices.is_empty(), "{notices:?}");

        // Битый файл в каталоге → откат на встроенные фрагменты + уведомление.
        let broken = paths.seed_dir().join("fragments").join("broken.json");
        fs::write(&broken, "{not json").unwrap();
        let (fragments, _validation, notices) = load_fragment_library(&paths, None, false);
        assert_eq!(fragments.len(), 32);
        assert!(
            notices
                .iter()
                .any(|notice| notice.contains("используются встроенные")),
            "{notices:?}"
        );
    }

    #[test]
    fn register_profile_registers_and_updates_composed_profile() {
        let dir = TempDir::new("register-profile");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let seed = load_seed(&paths, &Config::default());
        let general = seed
            .profiles
            .iter()
            .find(|profile| profile.id == "general")
            .cloned()
            .expect("general profile");
        let mut engine = CoreDpiEngine::new(&seed.engine_root, "2.0.0", seed.profiles);
        let before = engine.profiles.len();
        let mut composed = general.clone();
        composed.id = "composed-test".to_owned();
        composed.title = "Композиция: youtube".to_owned();
        engine.register_profile(&composed);
        assert!(engine.has_profile("composed-test"));
        assert_eq!(engine.profiles.len(), before + 1);
        assert_eq!(
            engine
                .effective_profile("composed-test")
                .expect("зарегистрированный профиль")
                .title,
            "Композиция: youtube"
        );
        // Повторная регистрация обновляет профиль по id, не дублируя его.
        let mut updated = composed.clone();
        updated.title = "Композиция v2".to_owned();
        engine.register_profile(&updated);
        assert_eq!(engine.profiles.len(), before + 1);
        assert_eq!(
            engine
                .effective_profile("composed-test")
                .expect("обновлённый профиль")
                .title,
            "Композиция v2"
        );
        // Seed-профиль тоже обновляется по id.
        engine.register_profile(&general);
        assert_eq!(engine.profiles.len(), before + 1);
    }

    #[test]
    fn app_filter_handle_applies_to_effective_profile_only_when_supported() {
        use perehod_common::{AppFilterConfig, AppFilterMode};
        let dir = TempDir::new("app-filter-effective");
        let paths = dir.paths();
        copy_asset_seed(&paths);
        let seed = load_seed(&paths, &Config::default());
        let cfg = AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["CS2.EXE".to_owned()],
        };
        let engine = CoreDpiEngine::new(&seed.engine_root, "2.0.0", seed.profiles)
            .with_app_filter(cfg.clone());

        let unsupported = Winws2Capability {
            applist: false,
            version: Some("1.0.7".to_owned()),
        };
        let profile = engine
            .effective_profile_with_capability("general", &unsupported)
            .expect("general");
        assert!(profile.app_filter.is_none());

        let supported = Winws2Capability {
            applist: true,
            version: Some("1.0.9".to_owned()),
        };
        let profile = engine
            .effective_profile_with_capability("general", &supported)
            .expect("general");
        let app = profile.app_filter.expect("app_filter из конфига");
        assert_eq!(app.mode, "exclude");
        assert_eq!(app.processes, vec!["cs2.exe"]);
        assert_eq!(app.unknown, None);
        assert_eq!(profile.schema_version, 2);

        // only из handle: unknown=skip.
        let handle = engine.app_filter_handle();
        *lock_app_filter(&handle) = AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Only,
            processes: vec!["Firefox.exe".to_owned()],
        };
        let profile = engine
            .effective_profile_with_capability("general", &supported)
            .expect("general");
        let app = profile.app_filter.expect("app_filter only");
        assert_eq!(app.mode, "only");
        assert_eq!(app.processes, vec!["firefox.exe"]);
        assert_eq!(app.unknown.as_deref(), Some("skip"));

        // Выключенный фильтр не добавляется, даже если движок поддерживает.
        *lock_app_filter(&handle) = AppFilterConfig {
            enabled: false,
            ..cfg
        };
        let profile = engine
            .effective_profile_with_capability("general", &supported)
            .expect("general");
        assert!(profile.app_filter.is_none());
    }
}
