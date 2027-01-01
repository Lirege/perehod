//! Сетевые профили v2: хранилище `network-profiles.json`, источник наблюдений
//! сети и watcher смены сети с debounce.
//!
//! Файл `%ProgramData%\Perehod\network-profiles.json` (`schema_version: 2`,
//! `profiles: [...]`, ACL каталога SYSTEM+Administrators) пишет только daemon
//! атомарно (временный файл в том же каталоге + `sync_all` + `rename`).
//! При отсутствии/повреждении/несовместимой версии файл пересоздаётся пустым,
//! а предупреждение попадает в [`NetworkProfilesStore::notices`] (лог/тост).
//!
//! Watcher сети опрашивает лёгкий отпечаток источника (read-only WinAPI, без
//! сети/`curl`) раз в [`NETWORK_CHECK_INTERVAL`], выдерживает стабилизацию
//! [`NETWORK_DEBOUNCE`], чтобы не реагировать на промежуточные состояния, и
//! только затем применяет профиль.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use std::sync::Arc;

use perehod_common::{
    DaemonPaths, ErrorBody, ErrorCode, NetworkObservation, NetworkProfile, NetworkProfilesResult,
    ServiceHistory, MAX_PROFILE_LABEL_CHARS, NETWORK_PROFILES_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::util::format_rfc3339;

/// Период лёгкой проверки сети watcher'ом (≤ 5 с по требованию).
pub const NETWORK_CHECK_INTERVAL: Duration = Duration::from_secs(3);
/// Время стабилизации новой сети перед применением профиля.
pub const NETWORK_DEBOUNCE: Duration = Duration::from_millis(1000);
/// Период опроса во время ожидания стабилизации (pending).
pub const NETWORK_PENDING_POLL_INTERVAL: Duration = Duration::from_millis(250);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка операций с сетевыми профилями.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkProfilesError {
    /// Пустое или слишком длинное название сети.
    #[error("Название сети должно содержать от 1 до {max} символов")]
    InvalidLabel {
        /// Максимальная длина названия.
        max: usize,
    },
    /// Название содержит управляющие символы.
    #[error("Название сети содержит недопустимые символы")]
    InvalidLabelChars,
    /// Профиль сети не найден.
    #[error("Профиль сети «{id}» не найден")]
    NotFound {
        /// Искомый идентификатор.
        id: String,
    },
    /// Ошибка файловой системы.
    #[error("Ошибка файловой системы ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки без секретов.
        reason: String,
    },
    /// Ошибка сериализации/десериализации JSON.
    #[error("Ошибка JSON: {0}")]
    Json(String),
}

impl NetworkProfilesError {
    /// Код ошибки IPC: `bad_request` для валидации, `not_found` для неизвестного id,
    /// `internal` для файловых/JSON-ошибок.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::NotFound { .. } => ErrorCode::NotFound,
            Self::Io { .. } | Self::Json(_) => ErrorCode::Internal,
            Self::InvalidLabel { .. } | Self::InvalidLabelChars => ErrorCode::BadRequest,
        }
    }

    /// Преобразует ошибку в безопасное тело ошибки IPC (русское сообщение).
    pub fn to_error_body(&self) -> ErrorBody {
        ErrorBody::new(self.error_code(), self.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredNetworkProfiles {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    profiles: Vec<NetworkProfile>,
}

/// Результат read-only проверки IPv6 в сети (глобальный адрес + зонд).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ipv6ProbeOutcome {
    /// Есть ли глобальный IPv6-адрес (2000::/3, включая Teredo/туннели).
    pub global: bool,
    /// Работает ли IPv6: `None` — нет глобального адреса/не проверялось.
    pub working: Option<bool>,
}

/// Инъектируемый зонд IPv6 (в проде — системный `detect_ipv6_working`).
pub type Ipv6Probe = Arc<dyn Fn() -> Ipv6ProbeOutcome + Send + Sync>;

/// Системный зонд IPv6 (read-only WinAPI + быстрый TCP/ICMPv6).
pub fn system_ipv6_probe() -> Ipv6Probe {
    Arc::new(|| {
        let (global, working) = perehod_win::detect_ipv6_working();
        Ipv6ProbeOutcome { global, working }
    })
}

/// Результат применения наблюдения сети к хранилищу.
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationApply {
    /// Итоговый профиль сети (созданный или обновлённый).
    pub profile: NetworkProfile,
    /// Профиль создан впервые.
    pub is_new: bool,
    /// История мигрирована из legacy `state.json`.
    pub history_migrated: bool,
    /// Файл профилей был изменён (и перезаписан).
    pub changed: bool,
}

/// Хранилище сетевых профилей (`network-profiles.json`).
#[derive(Debug, Clone)]
pub struct NetworkProfilesStore {
    path: PathBuf,
    profiles: Vec<NetworkProfile>,
    current_id: Option<String>,
    notices: Vec<String>,
}

impl NetworkProfilesStore {
    /// Открывает хранилище в `%ProgramData%\Perehod\network-profiles.json`.
    pub fn open(paths: &DaemonPaths) -> Self {
        Self::open_at(paths.network_profiles_file())
    }

    /// Открывает хранилище по явному пути (для тестов).
    pub fn open_at(path: impl Into<PathBuf>) -> Self {
        let mut store = Self {
            path: path.into(),
            profiles: Vec::new(),
            current_id: None,
            notices: Vec::new(),
        };
        store.load();
        store
    }

    fn push_notice(&mut self, notice: String) {
        tracing::warn!("{notice}");
        self.notices.push(notice);
    }

    fn load(&mut self) {
        let path = self.path.clone();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Отсутствие файла — нормальный первый запуск; создаём пустой
                // валидный файл, чтобы схема была явной.
                if let Err(write_error) = self.persist() {
                    self.push_notice(format!(
                        "network-profiles.json: не удалось создать пустой файл ({}): {write_error}",
                        path.display()
                    ));
                }
                return;
            }
            Err(error) => {
                self.push_notice(format!(
                    "не удалось прочитать network-profiles.json ({}): {error} — используется пустой список профилей",
                    path.display()
                ));
                if let Err(write_error) = self.persist() {
                    self.push_notice(format!(
                        "network-profiles.json: не удалось пересоздать файл ({}): {write_error}",
                        path.display()
                    ));
                }
                return;
            }
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let stored: StoredNetworkProfiles = match serde_json::from_str(text) {
            Ok(stored) => stored,
            Err(error) => {
                self.push_notice(format!(
                    "network-profiles.json повреждён ({error}) — файл пересоздан пустым"
                ));
                if let Err(write_error) = self.persist() {
                    self.push_notice(format!(
                        "network-profiles.json: не удалось пересоздать файл ({}): {write_error}",
                        path.display()
                    ));
                }
                return;
            }
        };
        if stored.schema_version != NETWORK_PROFILES_SCHEMA_VERSION {
            self.push_notice(format!(
                "network-profiles.json: неподдерживаемая версия schema_version={} (ожидается {NETWORK_PROFILES_SCHEMA_VERSION}) — файл пересоздан пустым",
                stored.schema_version
            ));
            if let Err(write_error) = self.persist() {
                self.push_notice(format!(
                    "network-profiles.json: не удалось пересоздать файл ({}): {write_error}",
                    path.display()
                ));
            }
            return;
        }
        self.profiles = stored.profiles;
    }

    /// Путь к файлу `network-profiles.json`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Предупреждения, возникшие при загрузке/пересоздании файла (для лога/тоста).
    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    /// Загруженные профили.
    pub fn profiles(&self) -> &[NetworkProfile] {
        &self.profiles
    }

    /// Идентификатор текущего профиля сети.
    pub fn current_id(&self) -> Option<&str> {
        self.current_id.as_deref()
    }

    /// Профиль по идентификатору.
    pub fn get(&self, id: &str) -> Option<&NetworkProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    /// Результат для IPC `network_profiles`.
    pub fn list_result(&self) -> NetworkProfilesResult {
        let current_profile = self
            .current_id
            .as_deref()
            .and_then(|id| self.profiles.iter().find(|profile| profile.id == id));
        NetworkProfilesResult {
            profiles: self.profiles.clone(),
            current_id: self.current_id.clone(),
            current_label: current_profile.map(|profile| profile.label.clone()),
        }
    }

    /// Применяет наблюдение сети: находит профиль по детерминированному id или
    /// создаёт новый, обновляет поля и `last_seen_at`, делает его текущим и при
    /// совпадении legacy-отпечатка мигрирует историю из старого `state.json`.
    ///
    /// `legacy_fingerprint` — старое значение `state.network.fingerprint`;
    /// `extra_legacy_fingerprint` — дополнительный legacy-отпечаток текущей сети
    /// (например `route:…|dns:…`), если он известен источнику.
    pub fn apply_observation(
        &mut self,
        observation: &NetworkObservation,
        now: SystemTime,
        legacy_fingerprint: Option<&str>,
        legacy_history: &BTreeMap<String, ServiceHistory>,
        extra_legacy_fingerprint: Option<&str>,
    ) -> Result<ObservationApply, NetworkProfilesError> {
        let profile_id = observation.profile_id();
        let now_text = format_rfc3339(now);
        // Пустой legacy-отпечаток при первом создании профиля — как в старой
        // логике (`current.is_empty()`), история относится к первой сети.
        let legacy_matches = legacy_fingerprint_matches(
            legacy_fingerprint,
            &profile_id,
            observation,
            extra_legacy_fingerprint,
        ) || (self.profiles.is_empty()
            && legacy_fingerprint.map(str::trim).unwrap_or("").is_empty());
        let previous_profiles = self.profiles.clone();
        let previous_current = self.current_id.clone();
        let result = (|| -> Result<ObservationApply, NetworkProfilesError> {
            if let Some(index) = self.profiles.iter().position(|p| p.id == profile_id) {
                let old = self.profiles[index].clone();
                let mut updated = old.clone();
                updated.last_seen_at = now_text;
                updated.update_from_observation(observation);
                let mut history_migrated = false;
                if updated.history.service_history.is_empty()
                    && !legacy_history.is_empty()
                    && legacy_matches
                {
                    let mut history =
                        perehod_common::NetworkHistory::from_service_history(legacy_history);
                    history.best_fragments = updated.history.best_fragments.clone();
                    updated.history = history;
                    history_migrated = true;
                }
                let changed = updated != old;
                if changed {
                    self.profiles[index] = updated.clone();
                    self.persist()?;
                }
                self.current_id = Some(profile_id);
                Ok(ObservationApply {
                    profile: updated,
                    is_new: false,
                    history_migrated,
                    changed,
                })
            } else {
                let mut profile = observation.to_profile(now);
                let mut history_migrated = false;
                if !legacy_history.is_empty() && legacy_matches {
                    profile.history =
                        perehod_common::NetworkHistory::from_service_history(legacy_history);
                    history_migrated = true;
                }
                self.profiles.push(profile.clone());
                self.persist()?;
                self.current_id = Some(profile_id);
                Ok(ObservationApply {
                    profile,
                    is_new: true,
                    history_migrated,
                    changed: true,
                })
            }
        })();
        if result.is_err() {
            self.profiles = previous_profiles;
            self.current_id = previous_current;
        }
        result
    }

    /// Переименовывает профиль сети (trim, 1..=64 символа, без управляющих
    /// символов) и сохраняет файл.
    pub fn rename(
        &mut self,
        id: &str,
        label: &str,
    ) -> Result<NetworkProfile, NetworkProfilesError> {
        let label = validate_label(label)?;
        let Some(index) = self.profiles.iter().position(|profile| profile.id == id) else {
            return Err(NetworkProfilesError::NotFound { id: id.to_owned() });
        };
        let old = self.profiles[index].clone();
        self.profiles[index].label = label;
        let updated = self.profiles[index].clone();
        if let Err(error) = self.persist() {
            self.profiles[index] = old;
            return Err(error);
        }
        Ok(updated)
    }

    /// Обновляет `capabilities.ipv6_global`/`ipv6_working` текущего профиля
    /// сети (если он есть) и сохраняет `network-profiles.json` при изменении.
    /// Возвращает `true`, если профиль изменён.
    pub fn update_current_ipv6(
        &mut self,
        ipv6_global: bool,
        ipv6_working: Option<bool>,
    ) -> Result<bool, NetworkProfilesError> {
        let Some(id) = self.current_id.clone() else {
            return Ok(false);
        };
        let Some(index) = self.profiles.iter().position(|profile| profile.id == id) else {
            return Ok(false);
        };
        let old = self.profiles[index].clone();
        let mut updated = old.clone();
        updated.capabilities.ipv6_global = ipv6_global;
        updated.capabilities.ipv6_working = ipv6_working;
        if updated == old {
            return Ok(false);
        }
        self.profiles[index] = updated;
        if let Err(error) = self.persist() {
            self.profiles[index] = old;
            return Err(error);
        }
        Ok(true)
    }

    /// Синхронизирует историю профиля с `state.network.history` (сохраняет файл
    /// при изменении). Возвращает `true`, если история изменилась.
    pub fn sync_history(
        &mut self,
        profile_id: &str,
        history: &BTreeMap<String, ServiceHistory>,
    ) -> Result<bool, NetworkProfilesError> {
        let Some(index) = self.profiles.iter().position(|p| p.id == profile_id) else {
            return Ok(false);
        };
        let old = self.profiles[index].clone();
        if !self.profiles[index].sync_history_from_state(history) {
            return Ok(false);
        }
        if let Err(error) = self.persist() {
            self.profiles[index] = old;
            return Err(error);
        }
        Ok(true)
    }

    fn persist(&self) -> Result<(), NetworkProfilesError> {
        let stored = StoredNetworkProfiles {
            schema_version: NETWORK_PROFILES_SCHEMA_VERSION,
            profiles: self.profiles.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|error| NetworkProfilesError::Json(error.to_string()))?;
        bytes.push(b'\n');
        write_atomic(&self.path, &bytes)
    }
}

fn validate_label(label: &str) -> Result<String, NetworkProfilesError> {
    let trimmed = label.trim();
    let length = trimmed.chars().count();
    if length == 0 || length > MAX_PROFILE_LABEL_CHARS {
        return Err(NetworkProfilesError::InvalidLabel {
            max: MAX_PROFILE_LABEL_CHARS,
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(NetworkProfilesError::InvalidLabelChars);
    }
    Ok(trimmed.to_owned())
}

fn legacy_fingerprint_matches(
    legacy_fingerprint: Option<&str>,
    profile_id: &str,
    observation: &NetworkObservation,
    extra_legacy_fingerprint: Option<&str>,
) -> bool {
    let Some(legacy) = legacy_fingerprint.map(str::trim).filter(|v| !v.is_empty()) else {
        return false;
    };
    legacy == profile_id
        || legacy == observation.legacy_fingerprint()
        || extra_legacy_fingerprint.is_some_and(|extra| !extra.is_empty() && legacy == extra)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), NetworkProfilesError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| NetworkProfilesError::Io {
            path: parent.display().to_string(),
            reason: error.to_string(),
        })?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path =
        path.with_file_name(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
    let result = (|| -> Result<(), NetworkProfilesError> {
        let mut file = File::create(&temp_path).map_err(|error| NetworkProfilesError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        file.write_all(bytes)
            .map_err(|error| NetworkProfilesError::Io {
                path: temp_path.display().to_string(),
                reason: error.to_string(),
            })?;
        file.sync_all().map_err(|error| NetworkProfilesError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        drop(file);
        // На Windows `std::fs::rename` заменяет существующий файл (MoveFileExW).
        fs::rename(&temp_path, path).map_err(|error| NetworkProfilesError::Io {
            path: path.display().to_string(),
            reason: error.to_string(),
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

/// Источник наблюдений сети. В тестах подменяется mock-реализацией.
pub trait NetworkSource: Send + Sync {
    /// Лёгкий отпечаток текущей сети для частого polling (без сети/`curl`).
    fn fingerprint(&self) -> String;
    /// Полное наблюдение сети для построения/поиска профиля.
    fn observation(&self) -> NetworkObservation;
    /// Legacy-отпечаток текущей сети (`route:…|dns:…`) для миграции истории.
    fn legacy_fingerprint(&self) -> Option<String> {
        None
    }
}

/// Системный источник: read-only WinAPI (`GetAdaptersAddresses`,
/// `GetIpForwardTable2`, `GetIpNetTable2`, `WlanQueryInterface`), без сети.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNetworkSource;

impl SystemNetworkSource {
    /// Создаёт системный источник наблюдений сети.
    pub fn new() -> Self {
        Self
    }
}

impl NetworkSource for SystemNetworkSource {
    fn fingerprint(&self) -> String {
        let info = perehod_win::netdiag::system_network_info();
        NetworkObservation::from_system_info(&info).fingerprint_key()
    }

    fn observation(&self) -> NetworkObservation {
        let info = perehod_win::netdiag::system_network_info();
        NetworkObservation::from_system_info(&info)
    }

    fn legacy_fingerprint(&self) -> Option<String> {
        Some(crate::app::system_network_fingerprint())
    }
}

/// Итог одного наблюдения watcher'а.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOutcome {
    /// Сеть не изменилась (отпечаток совпал с применённым).
    Unchanged,
    /// Изменение обнаружено, но ещё не стабилизировалось (debounce).
    Pending,
    /// Новая сеть стабильна дольше `debounce` — можно применять профиль.
    Stable,
}

/// Состояние watcher'а сети: периоды опроса, debounce и ожидающее изменение.
#[derive(Debug, Clone)]
pub struct NetworkWatch {
    poll_interval: Duration,
    debounce: Duration,
    pending_poll_interval: Duration,
    committed: Option<String>,
    pending: Option<(String, Instant)>,
    last_poll: Option<Instant>,
}

impl Default for NetworkWatch {
    fn default() -> Self {
        Self::new(
            NETWORK_CHECK_INTERVAL,
            NETWORK_DEBOUNCE,
            NETWORK_PENDING_POLL_INTERVAL,
        )
    }
}

impl NetworkWatch {
    /// Создаёт watcher с заданными периодами (для тестов с fake clock).
    pub fn new(
        poll_interval: Duration,
        debounce: Duration,
        pending_poll_interval: Duration,
    ) -> Self {
        Self {
            poll_interval,
            debounce,
            pending_poll_interval,
            committed: None,
            pending: None,
            last_poll: None,
        }
    }

    /// Фиксирует применённый отпечаток (после стартовой инициализации или
    /// успешного применения смены сети).
    pub fn mark_applied(&mut self, fingerprint: &str) {
        self.committed = Some(fingerprint.to_owned());
        self.pending = None;
    }

    /// Сбрасывает таймер опроса и ожидающее изменение (пробуждение/скачок
    /// времени): следующий `poll_due` вернёт `true`.
    pub fn force_poll(&mut self) {
        self.last_poll = None;
        self.pending = None;
    }

    /// Пора ли опрашивать источник (обычный период или период pending).
    pub fn poll_due(&self, now: Instant) -> bool {
        let Some(last) = self.last_poll else {
            return true;
        };
        let interval = if self.pending.is_some() {
            self.pending_poll_interval
        } else {
            self.poll_interval
        };
        now.checked_duration_since(last)
            .is_none_or(|elapsed| elapsed >= interval)
    }

    /// Учитывает свежий отпечаток источника и возвращает итог наблюдения.
    /// Для `Stable` вызывающий применяет профиль и затем вызывает
    /// [`NetworkWatch::mark_applied`].
    pub fn observe(&mut self, now: Instant, fingerprint: &str) -> WatchOutcome {
        self.last_poll = Some(now);
        if self.committed.as_deref() == Some(fingerprint) {
            self.pending = None;
            return WatchOutcome::Unchanged;
        }
        match &self.pending {
            Some((pending_fingerprint, since)) if pending_fingerprint == fingerprint => {
                if now
                    .checked_duration_since(*since)
                    .is_some_and(|elapsed| elapsed >= self.debounce)
                {
                    WatchOutcome::Stable
                } else {
                    WatchOutcome::Pending
                }
            }
            _ => {
                self.pending = Some((fingerprint.to_owned(), now));
                WatchOutcome::Pending
            }
        }
    }

    /// Применённый (подтверждённый) отпечаток сети.
    pub fn committed(&self) -> Option<&str> {
        self.committed.as_deref()
    }

    /// Отпечаток, ожидающий стабилизации.
    pub fn pending_fingerprint(&self) -> Option<&str> {
        self.pending
            .as_ref()
            .map(|(fingerprint, _)| fingerprint.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{
        iface_luid_hash, ipv4_subnet, NetworkCapabilities, NetworkKind, ServiceHistory,
    };
    use std::sync::atomic::AtomicU64;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "perehod-daemon-netprof-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("Perehod")).expect("temp dir");
            Self { path: root }
        }

        fn store_path(&self) -> PathBuf {
            self.path.join("Perehod").join("network-profiles.json")
        }

        fn store(&self) -> NetworkProfilesStore {
            NetworkProfilesStore::open_at(self.store_path())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn wifi_obs(ssid: &str, dns: &str) -> NetworkObservation {
        NetworkObservation {
            kind: NetworkKind::Wifi,
            ssid: Some(ssid.to_owned()),
            bssid_hash: Some("sha256:router".to_owned()),
            gateway_oui: Some("aa-bb-cc".to_owned()),
            gateway_ip: Some("192.168.1.1".to_owned()),
            subnet: Some("192.168.1.0/24".to_owned()),
            dns_v4: vec![dns.to_owned()],
            dns_v6: Vec::new(),
            mtu: Some(1500),
            iface_alias: Some("Wi-Fi".to_owned()),
            iface_luid_hash: Some("sha256:luid".to_owned()),
            capabilities: NetworkCapabilities {
                ipv4: true,
                ipv6_global: false,
                ipv6_working: None,
            },
        }
    }

    fn ethernet_obs() -> NetworkObservation {
        NetworkObservation {
            kind: NetworkKind::Ethernet,
            ssid: None,
            bssid_hash: None,
            gateway_oui: Some("11-22-33".to_owned()),
            gateway_ip: Some("10.0.0.1".to_owned()),
            subnet: Some("10.0.0.0/24".to_owned()),
            dns_v4: vec!["10.0.0.1".to_owned()],
            dns_v6: Vec::new(),
            mtu: Some(1500),
            iface_alias: Some("Ethernet".to_owned()),
            iface_luid_hash: iface_luid_hash(Some(7), Some("Ethernet")),
            capabilities: NetworkCapabilities {
                ipv4: true,
                ipv6_global: true,
                ipv6_working: None,
            },
        }
    }

    fn sample_time(secs: u64) -> SystemTime {
        std::time::UNIX_EPOCH + Duration::from_secs(1_798_365_600 + secs)
    }

    #[test]
    fn missing_file_creates_valid_empty_and_roundtrips_profiles() {
        let dir = TempDir::new("roundtrip");
        let mut store = dir.store();
        assert!(store.notices().is_empty());
        assert!(store.profiles().is_empty());
        // Отсутствующий файл пересоздан валидным пустым документом.
        let raw = fs::read_to_string(dir.store_path()).expect("файл создан");
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["profiles"].as_array().unwrap().len(), 0);

        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let first = store
            .apply_observation(&wifi, sample_time(0), None, &BTreeMap::new(), None)
            .unwrap();
        assert!(first.is_new);
        assert!(first.changed);
        assert_eq!(first.profile.id, wifi.profile_id());
        assert_eq!(first.profile.label, "Wi-Fi HomeNet");
        assert_eq!(first.profile.last_seen_at, "2026-12-27T10:00:00Z");
        assert_eq!(store.current_id(), Some(wifi.profile_id().as_str()));

        // Повторное наблюдение той же сети: профиль тот же, last_seen обновлён.
        let second = store
            .apply_observation(&wifi, sample_time(60), None, &BTreeMap::new(), None)
            .unwrap();
        assert!(!second.is_new);
        assert!(second.changed);
        assert_eq!(second.profile.id, first.profile.id);
        assert_eq!(second.profile.last_seen_at, "2026-12-27T10:01:00Z");
        assert_eq!(store.profiles().len(), 1);

        // Вторая сеть (Ethernet) создаёт свой профиль, первый сохраняется.
        let eth = ethernet_obs();
        let third = store
            .apply_observation(&eth, sample_time(120), None, &BTreeMap::new(), None)
            .unwrap();
        assert!(third.is_new);
        assert_eq!(third.profile.label, "Ethernet");
        assert_eq!(store.profiles().len(), 2);
        assert_eq!(store.current_id(), Some(eth.profile_id().as_str()));

        // Перечитывание с диска даёт те же профили.
        let reopened = dir.store();
        assert!(reopened.notices().is_empty());
        assert_eq!(reopened.profiles(), store.profiles());
        let list = reopened.list_result();
        assert_eq!(list.profiles.len(), 2);
        assert_eq!(list.current_id, None);

        // Атомарная запись не оставляет временных файлов.
        let names: Vec<String> = fs::read_dir(dir.path.join("Perehod"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["network-profiles.json".to_owned()]);
        // BSSID хранится только хэшем, не открытым MAC.
        let persisted = fs::read_to_string(dir.store_path()).unwrap();
        assert!(!persisted.contains("aa:bb:cc"));
    }

    #[test]
    fn corrupt_json_and_unsupported_version_are_recreated_with_notice() {
        let dir = TempDir::new("corrupt");
        fs::write(dir.store_path(), b"{not json").unwrap();
        let store = dir.store();
        assert!(store.profiles().is_empty());
        assert_eq!(store.notices().len(), 1);
        assert!(store.notices()[0].contains("повреждён"));
        let raw = fs::read_to_string(dir.store_path()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["profiles"].as_array().unwrap().len(), 0);

        // Несовместимая версия → пустой файл + notice.
        let dir2 = TempDir::new("version");
        fs::write(
            dir2.store_path(),
            br#"{"schema_version": 1, "profiles": [{"id": "np-old"}]}"#,
        )
        .unwrap();
        let store2 = dir2.store();
        assert!(store2.profiles().is_empty());
        assert_eq!(store2.notices().len(), 1);
        assert!(store2.notices()[0].contains("schema_version=1"));
        let raw = fs::read_to_string(dir2.store_path()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["profiles"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn legacy_history_is_migrated_only_for_matching_network() {
        let dir = TempDir::new("migrate");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: vec!["bad-a".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        history.insert(
            "discord".to_owned(),
            ServiceHistory {
                best_strategy: Some("general-alt".to_owned()),
                bad_strategies: vec!["bad-b".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );

        // Старый state.json: fingerprint формата route:…|dns:… не совпадает с
        // legacy-полями, но передан как extra (источник текущей сети).
        let applied = store
            .apply_observation(
                &wifi,
                sample_time(0),
                Some("route:0.0.0.0/0 via 192.168.1.1|dns:192.168.1.1"),
                &history,
                Some("route:0.0.0.0/0 via 192.168.1.1|dns:192.168.1.1"),
            )
            .unwrap();
        assert!(applied.is_new);
        assert!(applied.history_migrated);
        assert_eq!(applied.profile.history.service_history, history);
        assert_eq!(
            applied.profile.history.best_strategy.as_deref(),
            Some("general")
        );
        assert_eq!(
            applied.profile.history.bad_strategies,
            vec!["bad-a".to_owned(), "bad-b".to_owned()]
        );
        assert_eq!(applied.profile.service_history(), history);

        // Другая сеть с тем же (чужим) legacy-отпечатком не наследует историю.
        let eth = ethernet_obs();
        let other = store
            .apply_observation(&eth, sample_time(10), Some("np-deadbeef"), &history, None)
            .unwrap();
        assert!(other.is_new);
        assert!(!other.history_migrated);
        assert!(other.profile.history.service_history.is_empty());
        // И первая сеть сохранила свою историю.
        let reopened = dir.store();
        let wifi_id = wifi.profile_id();
        let wifi_profile = reopened.get(&wifi_id).expect("профиль Wi-Fi сохранён");
        assert_eq!(wifi_profile.history.service_history, history);
        assert!(reopened
            .get(&eth.profile_id())
            .unwrap()
            .history
            .service_history
            .is_empty());
    }

    #[test]
    fn legacy_history_with_empty_fingerprint_migrates_on_first_profile() {
        let dir = TempDir::new("migrate-empty-fp");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: Vec::new(),
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        let applied = store
            .apply_observation(&wifi, sample_time(0), None, &history, None)
            .unwrap();
        assert!(applied.history_migrated);
        assert_eq!(applied.profile.history.service_history, history);
    }

    #[test]
    fn legacy_history_matches_documented_gw_oui_fingerprint() {
        let dir = TempDir::new("migrate-gw");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: Vec::new(),
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        let legacy = wifi.legacy_fingerprint();
        assert_eq!(
            legacy,
            "gw-oui:aa-bb-cc|subnet:192.168.1.0/24|dns:192.168.1.1|mtu:1500"
        );
        let applied = store
            .apply_observation(&wifi, sample_time(0), Some(&legacy), &history, None)
            .unwrap();
        assert!(applied.history_migrated);
        assert_eq!(applied.profile.history.service_history, history);
    }

    #[test]
    fn rename_validates_length_chars_and_not_found() {
        let dir = TempDir::new("rename");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let applied = store
            .apply_observation(&wifi, sample_time(0), None, &BTreeMap::new(), None)
            .unwrap();
        let id = applied.profile.id;

        let renamed = store.rename(&id, "  Домашний Wi-Fi  ").unwrap();
        assert_eq!(renamed.label, "Домашний Wi-Fi");
        assert_eq!(dir.store().get(&id).unwrap().label, "Домашний Wi-Fi");

        assert_eq!(
            store.rename(&id, "   ").unwrap_err(),
            NetworkProfilesError::InvalidLabel {
                max: MAX_PROFILE_LABEL_CHARS
            }
        );
        assert_eq!(
            store
                .rename(&id, &"x".repeat(MAX_PROFILE_LABEL_CHARS + 1))
                .unwrap_err(),
            NetworkProfilesError::InvalidLabel {
                max: MAX_PROFILE_LABEL_CHARS
            }
        );
        assert_eq!(
            store.rename(&id, "bad\nlabel").unwrap_err(),
            NetworkProfilesError::InvalidLabelChars
        );
        let not_found = store.rename("np-missing", "Сеть").unwrap_err();
        assert_eq!(not_found.error_code(), ErrorCode::NotFound);
        assert!(matches!(not_found, NetworkProfilesError::NotFound { .. }));
        assert_eq!(
            NetworkProfilesError::InvalidLabel {
                max: MAX_PROFILE_LABEL_CHARS
            }
            .error_code(),
            ErrorCode::BadRequest
        );
        // После ошибок название не изменилось.
        assert_eq!(store.get(&id).unwrap().label, "Домашний Wi-Fi");
    }

    #[test]
    fn sync_history_updates_file_and_preserves_fragments() {
        let dir = TempDir::new("sync");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let applied = store
            .apply_observation(&wifi, sample_time(0), None, &BTreeMap::new(), None)
            .unwrap();
        let id = applied.profile.id;

        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: vec!["bad-1".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        assert!(store.sync_history(&id, &history).unwrap());
        assert!(!store.sync_history(&id, &history).unwrap());
        assert!(!store.sync_history("np-missing", &history).unwrap());

        let reopened = dir.store();
        let profile = reopened.get(&id).unwrap();
        assert_eq!(profile.history.service_history, history);
        assert_eq!(profile.history.best_strategy.as_deref(), Some("general"));
        assert_eq!(profile.history.bad_strategies, vec!["bad-1".to_owned()]);
    }

    #[test]
    fn observation_update_refreshes_fields_without_touching_label_or_history() {
        let dir = TempDir::new("update-fields");
        let mut store = dir.store();
        let wifi = wifi_obs("HomeNet", "192.168.1.1");
        let applied = store
            .apply_observation(&wifi, sample_time(0), None, &BTreeMap::new(), None)
            .unwrap();
        let id = applied.profile.id;
        store.rename(&id, "Дом").unwrap();
        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: Vec::new(),
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        store.sync_history(&id, &history).unwrap();

        // MTU и IPv6 не входят в id: профиль тот же, поля обновляются.
        let mut changed = wifi.clone();
        changed.mtu = Some(1400);
        changed.capabilities.ipv6_global = true;
        let updated = store
            .apply_observation(&changed, sample_time(1), None, &BTreeMap::new(), None)
            .unwrap();
        assert!(!updated.is_new);
        assert!(updated.changed);
        assert_eq!(updated.profile.id, id);
        assert_eq!(updated.profile.mtu, Some(1400));
        assert!(updated.profile.capabilities.ipv6_global);
        assert_eq!(updated.profile.label, "Дом");
        assert_eq!(updated.profile.history.service_history, history);
        assert_eq!(store.profiles().len(), 1);
    }

    #[test]
    fn watch_requires_debounce_and_handles_unchanged_and_poll_schedule() {
        let base = Instant::now();
        let mut watch = NetworkWatch::new(
            Duration::from_secs(3),
            Duration::from_secs(1),
            Duration::from_millis(250),
        );
        assert!(watch.poll_due(base));
        watch.mark_applied("net-a");
        assert_eq!(watch.committed(), Some("net-a"));
        // Повторный отпечаток текущей сети — без изменений.
        assert_eq!(watch.observe(base, "net-a"), WatchOutcome::Unchanged);
        assert_eq!(watch.pending_fingerprint(), None);

        let t0 = base + Duration::from_secs(3);
        assert_eq!(watch.observe(t0, "net-b"), WatchOutcome::Pending);
        assert_eq!(watch.pending_fingerprint(), Some("net-b"));
        // Во время pending опрос чаще (шкала pending), а не 3 с.
        assert!(!watch.poll_due(t0 + Duration::from_millis(100)));
        assert!(watch.poll_due(t0 + Duration::from_millis(250)));
        // Через 500 мс сеть ещё не стабильна (debounce 1 с).
        assert_eq!(
            watch.observe(t0 + Duration::from_millis(500), "net-b"),
            WatchOutcome::Pending
        );
        // Промежуточное состояние (сеть «мигнула» на net-c) сбрасывает таймер.
        assert_eq!(
            watch.observe(t0 + Duration::from_millis(900), "net-c"),
            WatchOutcome::Pending
        );
        assert_eq!(
            watch.observe(t0 + Duration::from_millis(1500), "net-c"),
            WatchOutcome::Pending
        );
        assert_eq!(
            watch.observe(t0 + Duration::from_millis(1900), "net-c"),
            WatchOutcome::Stable
        );
        watch.mark_applied("net-c");
        assert_eq!(watch.committed(), Some("net-c"));
        assert_eq!(
            watch.observe(t0 + Duration::from_secs(5), "net-c"),
            WatchOutcome::Unchanged
        );

        // Возврат к прежнему отпечатку до подтверждения отменяет pending.
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(watch.observe(t1, "net-d"), WatchOutcome::Pending);
        assert_eq!(
            watch.observe(t1 + Duration::from_millis(500), "net-c"),
            WatchOutcome::Unchanged
        );
        assert_eq!(watch.pending_fingerprint(), None);

        // force_poll сбрасывает таймер (пробуждение/скачок времени).
        let t2 = t1 + Duration::from_secs(5);
        watch.observe(t2, "net-c");
        assert!(!watch.poll_due(t2 + Duration::from_millis(100)));
        watch.force_poll();
        assert!(watch.poll_due(t2 + Duration::from_millis(100)));
    }

    #[test]
    fn default_watch_detects_change_within_five_seconds() {
        // Worst case: смена сети сразу после опроса; симулируем цикл тиков 500 мс.
        let base = Instant::now();
        let mut watch = NetworkWatch::default();
        watch.mark_applied("net-a");
        let mut now = base;
        // Первый опрос фиксирует текущую сеть.
        assert_eq!(watch.observe(now, "net-a"), WatchOutcome::Unchanged);
        // Смена сети происходит сразу после опроса.
        let changed_at = now + Duration::from_millis(1);
        let mut applied_at: Option<Duration> = None;
        for step in 1..=20 {
            now = base + Duration::from_millis(step * 500);
            if !watch.poll_due(now) {
                continue;
            }
            if watch.observe(now, "net-b") == WatchOutcome::Stable {
                watch.mark_applied("net-b");
                applied_at = Some(now.duration_since(changed_at));
                break;
            }
        }
        let latency = applied_at.expect("смена сети должна примениться");
        assert!(
            latency <= Duration::from_secs(5),
            "обнаружение+стабилизация заняли {latency:?} (> 5 с)"
        );
        // Заодно проверим, что подпрограммы подсети/хэшей доступны из common.
        assert_eq!(
            ipv4_subnet("192.168.1.5", 24).as_deref(),
            Some("192.168.1.0/24")
        );
        assert!(iface_luid_hash(Some(1), None).is_some());
    }

    #[test]
    fn update_current_ipv6_persists_and_reports_changes() {
        let dir = TempDir::new("ipv6-status");
        let mut store = dir.store();
        let obs = wifi_obs("HomeNet", "192.168.1.1");
        store
            .apply_observation(&obs, sample_time(0), None, &BTreeMap::new(), None)
            .unwrap();
        // Нет изменений — false.
        assert!(!store.update_current_ipv6(false, None).unwrap());
        // Глобальный IPv6 есть, но зонд не прошёл → Some(false) сохраняется.
        assert!(store.update_current_ipv6(true, Some(false)).unwrap());
        let loaded = dir.store();
        let profile = loaded.profiles().first().expect("профиль сохранён");
        assert!(profile.capabilities.ipv6_global);
        assert_eq!(profile.capabilities.ipv6_working, Some(false));
        // Повторное применение того же — false; обновление до Some(true) — true.
        assert!(!store.update_current_ipv6(true, Some(false)).unwrap());
        assert!(store.update_current_ipv6(true, Some(true)).unwrap());
        // Новое наблюдение без результата зонда сохраняет ipv6_working
        // (глобальный IPv6 в наблюдении есть).
        let mut refreshed = obs;
        refreshed.capabilities.ipv6_global = true;
        refreshed.mtu = Some(1400);
        store
            .apply_observation(&refreshed, sample_time(5), None, &BTreeMap::new(), None)
            .unwrap();
        assert_eq!(store.profiles()[0].capabilities.ipv6_working, Some(true));
        // Нет текущего профиля — false без ошибки.
        let mut empty = NetworkProfilesStore::open_at(dir.path.join("empty.json"));
        assert!(!empty.update_current_ipv6(true, Some(false)).unwrap());
    }
}
