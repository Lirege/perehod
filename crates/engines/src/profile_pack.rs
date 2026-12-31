//! Профильные паки (T6.0.8, M6.0): аддитивные наборы `StrategyProfile` для
//! подписанного feed v2, их валидация и A/B-хранилище с откатом.
//!
//! Формат пака (`pack.json`, `docs/formats.md` §6.1):
//! ```json
//! {
//!   "schema_version": 1,
//!   "id": "flowseal-2026-12",
//!   "version": "1.0.0",
//!   "created_at": "2026-12-31T00:00:00Z",
//!   "notes": "Новые профили",
//!   "profiles": [StrategyProfile, ...]
//! }
//! ```
//! Пак добавляет новые профили к базовым seed-профилям: дубликат id внутри
//! пака или совпадение с базовым seed-профилем — ошибка. Каждый профиль
//! проходит семантический валидатор/компилятор `perehod_core::dpi` (запрет
//! `raw_args`, ipset, protected-доменов и т.п.).
//!
//! A/B-хранилище: `<root>/slots/{a,b}/pack.json` (+ `meta.json` с sha256 и
//! размером), указатель `<root>/active.json` (`{"active":"a","previous":"b"}`).
//! Новая версия пишется в неактивный слот и активируется атомарной заменой
//! указателя; битый/невалидный пак активный слот не меняет.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use perehod_common::StrategyProfile;
use perehod_core::dpi::{ValidationContext, PROTECTED_DOMAINS};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Версия схемы профильного пака.
pub const PROFILE_PACK_SCHEMA_VERSION: u32 = 1;
/// Максимальный размер файла пака, байт (2 МиБ).
pub const PROFILE_PACK_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Максимум профилей в одном паке.
pub const PROFILE_PACK_MAX_PROFILES: usize = 32;
/// Максимум ссылок `profile_packs[]` в `FeedPayload`.
pub const FEED_MAX_PROFILE_PACKS: usize = 32;
/// Максимальная длина id пака/профиля.
pub const PROFILE_PACK_ID_MAX_LEN: usize = 64;
/// Максимальная длина строки версии.
pub const PROFILE_PACK_VERSION_MAX_LEN: usize = 64;
/// Максимальная длина примечаний пака/ссылки.
pub const PROFILE_PACK_NOTES_MAX_LEN: usize = 4096;
/// Максимальная длина HTTPS URL пака.
pub const PROFILE_PACK_URL_MAX_LEN: usize = 2048;
/// Имя каталога хранилища паков относительно `%ProgramData%\Perehod`.
pub const PROFILE_PACKS_DIR: &str = "profile-packs";

/// Базовые seed-профили (должны совпадать с `assets/seed/profiles/*.json`):
/// пак не вправе переопределять их id.
pub const SEED_PROFILE_IDS: [&str; 9] = [
    "general",
    "general-alt",
    "general-alt2",
    "general-alt3",
    "general-fake-tls-auto",
    "general-fake-tls-auto-alt",
    "general-mixed",
    "general-simple-fake",
    "general-simple-fake-alt",
];

/// Ссылка на профильный пак в `FeedPayload.profile_packs[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePackRef {
    /// Идентификатор пака (`[a-z0-9-]{1,64}`).
    pub id: String,
    /// Версия пака (`[A-Za-z0-9._+-]{1,64}`, например `1.0.0`).
    pub version: String,
    /// Pinned HTTPS URL загрузки пака.
    pub url: String,
    /// Точный размер файла пака, байт (1..=2 МиБ).
    pub size: u64,
    /// SHA-256 файла пака (64 hex-символа нижнего регистра).
    pub sha256: String,
    /// Минимальная версия приложения (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_app_version: Option<String>,
    /// Примечания/оговорки (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl ProfilePackRef {
    /// Проверяет поля ссылки (`id`, `version`, HTTPS URL, размер, sha256, лимиты).
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_pack_id(&self.id) {
            return Err(format!(
                "id пака должен быть [a-z0-9-]{{1,{PROFILE_PACK_ID_MAX_LEN}}}"
            ));
        }
        if !is_valid_version(&self.version) {
            return Err(format!(
                "version пака должен быть [A-Za-z0-9._+-]{{1,{PROFILE_PACK_VERSION_MAX_LEN}}}"
            ));
        }
        if !is_valid_https_url(&self.url) {
            return Err(format!(
                "url пака должен быть https:// (без пробелов/учётных данных, ≤ {PROFILE_PACK_URL_MAX_LEN})"
            ));
        }
        if self.size == 0 || self.size > PROFILE_PACK_MAX_BYTES {
            return Err(format!(
                "size пака должен быть 1..={PROFILE_PACK_MAX_BYTES} байт"
            ));
        }
        if !is_valid_sha256_hex(&self.sha256) {
            return Err("sha256 пака должен быть 64 hex-символа нижнего регистра".to_owned());
        }
        if let Some(min_app_version) = &self.min_app_version {
            if !is_valid_version(min_app_version) {
                return Err("min_app_version должен быть [A-Za-z0-9._+-]{1,64}".to_owned());
            }
        }
        if let Some(notes) = &self.notes {
            validate_notes("notes", notes)?;
        }
        Ok(())
    }
}

/// Профильный пак (`pack.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfilePack {
    /// Версия схемы пака (1).
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: u32,
    /// Идентификатор пака (`[a-z0-9-]{1,64}`).
    pub id: String,
    /// Версия пака.
    pub version: String,
    /// Дата формирования (RFC3339/ISO, необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Примечания (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Профили стратегий (1..=32, уникальные id, не совпадают с базовыми seed).
    pub profiles: Vec<StrategyProfile>,
}

fn default_pack_schema_version() -> u32 {
    PROFILE_PACK_SCHEMA_VERSION
}

impl ProfilePack {
    /// Валидирует пак и все его профили с переданным контекстом валидации.
    pub fn validate(&self, ctx: &ValidationContext<'_>) -> Result<(), ProfilePackError> {
        self.validate_with_forbidden(ctx, &[])
    }

    /// То же, что [`Self::validate`], плюс запрет указанных id профилей
    /// (например, фактически загруженных базовых seed-профилей).
    pub fn validate_with_forbidden(
        &self,
        ctx: &ValidationContext<'_>,
        forbidden_ids: &[&str],
    ) -> Result<(), ProfilePackError> {
        if self.schema_version != PROFILE_PACK_SCHEMA_VERSION {
            return Err(ProfilePackError::UnsupportedVersion(format!(
                "schema_version={}",
                self.schema_version
            )));
        }
        if !is_valid_pack_id(&self.id) {
            return Err(ProfilePackError::InvalidPack(format!(
                "некорректный id пака «{}»",
                self.id
            )));
        }
        if !is_valid_version(&self.version) {
            return Err(ProfilePackError::InvalidPack(format!(
                "некорректная версия пака «{}»",
                self.version
            )));
        }
        if let Some(created_at) = &self.created_at {
            validate_short_text("created_at", created_at)?;
        }
        if let Some(notes) = &self.notes {
            validate_notes("notes", notes).map_err(ProfilePackError::InvalidPack)?;
        }
        if self.profiles.is_empty() || self.profiles.len() > PROFILE_PACK_MAX_PROFILES {
            return Err(ProfilePackError::InvalidPack(format!(
                "в паке должно быть 1..={PROFILE_PACK_MAX_PROFILES} профилей (сейчас {})",
                self.profiles.len()
            )));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for profile in &self.profiles {
            if !seen.insert(profile.id.as_str()) {
                return Err(ProfilePackError::InvalidPack(format!(
                    "дубликат id профиля «{}» внутри пака",
                    profile.id
                )));
            }
            if SEED_PROFILE_IDS.contains(&profile.id.as_str())
                || forbidden_ids.contains(&profile.id.as_str())
            {
                return Err(ProfilePackError::InvalidPack(format!(
                    "профиль «{}» совпадает с базовым seed-профилем",
                    profile.id
                )));
            }
            perehod_core::dpi::validate(profile, ctx).map_err(|error| {
                ProfilePackError::InvalidProfile(format!("{}: {error}", profile.id))
            })?;
        }
        Ok(())
    }

    /// Структурная валидация без реальных файлов движка: все списки, на которые
    /// ссылаются профили пака, считаются доступными (содержимое не проверяется).
    pub fn validate_structural(&self) -> Result<(), ProfilePackError> {
        let ctx = structural_context_for_profiles(&self.profiles);
        self.validate(&ctx)
    }

    /// То же, что [`Self::validate_structural`], с дополнительным списком
    /// запрещённых id профилей (например, фактических базовых seed-профилей).
    pub fn validate_structural_with_forbidden(
        &self,
        forbidden_ids: &[&str],
    ) -> Result<(), ProfilePackError> {
        let ctx = structural_context_for_profiles(&self.profiles);
        self.validate_with_forbidden(&ctx, forbidden_ids)
    }
}

/// Ошибка профильного пака/хранилища (`Display` без секретов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfilePackError {
    /// Ошибка чтения/записи файлов хранилища.
    Io(String),
    /// Некорректный JSON пака/указателя/метаданных.
    InvalidJson(String),
    /// Неподдерживаемая версия схемы пака.
    UnsupportedVersion(String),
    /// Некорректная структура пака (id/версия/число профилей/дубликаты).
    InvalidPack(String),
    /// Профиль пака не прошёл валидатор `perehod_core`.
    InvalidProfile(String),
    /// Ссылка `ProfilePackRef` некорректна.
    InvalidReference(String),
    /// Файл пака превышает лимит.
    TooLarge {
        /// Фактический размер.
        size: u64,
        /// Лимит.
        max: u64,
    },
    /// Не совпали размер/SHA-256 или повреждены метаданные слота.
    IntegrityMismatch(String),
    /// Активный пак не установлен.
    NoActivePack,
    /// Нет предыдущего слота для отката.
    NothingToRollback,
    /// Предыдущий слот повреждён/не прошёл проверку.
    RollbackInvalid(String),
}

impl fmt::Display for ProfilePackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(reason) => write!(f, "ошибка файловой системы: {reason}"),
            Self::InvalidJson(reason) => write!(f, "некорректный JSON пака: {reason}"),
            Self::UnsupportedVersion(reason) => {
                write!(f, "неподдерживаемая версия пака: {reason}")
            }
            Self::InvalidPack(reason) => write!(f, "некорректный профильный пак: {reason}"),
            Self::InvalidProfile(reason) => write!(f, "профиль пака отклонён: {reason}"),
            Self::InvalidReference(reason) => write!(f, "некорректная ссылка на пак: {reason}"),
            Self::TooLarge { size, max } => {
                write!(f, "файл пака слишком большой: {size} байт (лимит {max})")
            }
            Self::IntegrityMismatch(reason) => write!(f, "нарушена целостность пака: {reason}"),
            Self::NoActivePack => f.write_str("активный профильный пак не установлен"),
            Self::NothingToRollback => f.write_str("нет предыдущего профильного пака для отката"),
            Self::RollbackInvalid(reason) => write!(f, "откат пака невозможен: {reason}"),
        }
    }
}

impl std::error::Error for ProfilePackError {}

/// Слот A/B хранилища профильных паков.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackSlot {
    /// Слот `a`.
    A,
    /// Слот `b`.
    B,
}

impl PackSlot {
    /// Имя каталога слота.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// Противоположный слот.
    pub fn other(&self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PackPointer {
    active: PackSlot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<PackSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PackSlotMeta {
    sha256: String,
    size: u64,
}

/// A/B-хранилище профильных паков (`<root>/slots/{a,b}/pack.json`,
/// `meta.json`, указатель `<root>/active.json`).
#[derive(Debug, Clone)]
pub struct ProfilePackStore {
    root: PathBuf,
}

impl ProfilePackStore {
    /// Создаёт хранилище в `root` (каталоги создаются при записи).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Корень хранилища.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Путь к файлу пака слота.
    pub fn slot_path(&self, slot: PackSlot) -> PathBuf {
        self.root
            .join("slots")
            .join(slot.as_str())
            .join("pack.json")
    }

    fn slot_meta_path(&self, slot: PackSlot) -> PathBuf {
        self.root
            .join("slots")
            .join(slot.as_str())
            .join("meta.json")
    }

    fn pointer_path(&self) -> PathBuf {
        self.root.join("active.json")
    }

    fn read_pointer(&self) -> Result<Option<PackPointer>, ProfilePackError> {
        let path = self.pointer_path();
        match fs::read_to_string(&path) {
            Ok(text) => {
                let pointer: PackPointer = serde_json::from_str(&text).map_err(|error| {
                    ProfilePackError::InvalidJson(format!("active.json: {error}"))
                })?;
                Ok(Some(pointer))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ProfilePackError::Io(error.to_string())),
        }
    }

    fn write_pointer(&self, pointer: &PackPointer) -> Result<(), ProfilePackError> {
        let text = serde_json::to_string_pretty(pointer)
            .map_err(|error| ProfilePackError::InvalidJson(error.to_string()))?;
        write_atomic(&self.pointer_path(), text.as_bytes())
    }

    /// Активный слот (по указателю `active.json`).
    pub fn active_slot(&self) -> Result<Option<PackSlot>, ProfilePackError> {
        Ok(self.read_pointer()?.map(|pointer| pointer.active))
    }

    /// Предыдущий слот (для отката).
    pub fn previous_slot(&self) -> Result<Option<PackSlot>, ProfilePackError> {
        Ok(self.read_pointer()?.and_then(|pointer| pointer.previous))
    }

    fn read_slot(&self, slot: PackSlot) -> Result<ProfilePack, ProfilePackError> {
        let path = self.slot_path(slot);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ProfilePackError::NoActivePack)
            }
            Err(error) => return Err(ProfilePackError::Io(error.to_string())),
        };
        if bytes.len() as u64 > PROFILE_PACK_MAX_BYTES {
            return Err(ProfilePackError::TooLarge {
                size: bytes.len() as u64,
                max: PROFILE_PACK_MAX_BYTES,
            });
        }
        let meta_path = self.slot_meta_path(slot);
        let meta_text = fs::read_to_string(&meta_path).map_err(|error| {
            ProfilePackError::IntegrityMismatch(format!(
                "нет или нечитаем meta.json слота {}: {error}",
                slot.as_str()
            ))
        })?;
        let meta: PackSlotMeta = serde_json::from_str(&meta_text).map_err(|error| {
            ProfilePackError::IntegrityMismatch(format!(
                "meta.json слота {} повреждён: {error}",
                slot.as_str()
            ))
        })?;
        let digest = sha256_hex(&bytes);
        if meta.size != bytes.len() as u64 || meta.sha256 != digest {
            return Err(ProfilePackError::IntegrityMismatch(format!(
                "размер/SHA-256 слота {} не совпадает с метаданными",
                slot.as_str()
            )));
        }
        let pack: ProfilePack = serde_json::from_slice(&bytes).map_err(|error| {
            ProfilePackError::InvalidJson(format!("слот {}: {error}", slot.as_str()))
        })?;
        pack.validate_structural()?;
        Ok(pack)
    }

    /// Читает и проверяет активный пак (`None`, если пак ещё не установлен).
    pub fn read_active(&self) -> Result<Option<ProfilePack>, ProfilePackError> {
        let Some(pointer) = self.read_pointer()? else {
            return Ok(None);
        };
        self.read_slot(pointer.active).map(Some)
    }

    fn activate_validated(
        &self,
        bytes: &[u8],
        pack: ProfilePack,
    ) -> Result<ProfilePack, ProfilePackError> {
        let pointer = self.read_pointer()?;
        let target = match &pointer {
            Some(pointer) => pointer.active.other(),
            None => PackSlot::A,
        };
        let meta = PackSlotMeta {
            sha256: sha256_hex(bytes),
            size: bytes.len() as u64,
        };
        let meta_text = serde_json::to_string_pretty(&meta)
            .map_err(|error| ProfilePackError::InvalidJson(error.to_string()))?;
        write_atomic(&self.slot_path(target), bytes)?;
        write_atomic(&self.slot_meta_path(target), meta_text.as_bytes())?;
        let new_pointer = PackPointer {
            active: target,
            previous: pointer.map(|pointer| pointer.active),
        };
        self.write_pointer(&new_pointer)?;
        Ok(pack)
    }

    /// Проверяет пак из строки JSON и активирует его в неактивном слоте (A/B).
    /// При ошибке проверки указатель и активный слот не меняются.
    pub fn stage_and_activate(&self, pack_json: &str) -> Result<ProfilePack, ProfilePackError> {
        let bytes = pack_json.as_bytes();
        if bytes.len() as u64 > PROFILE_PACK_MAX_BYTES {
            return Err(ProfilePackError::TooLarge {
                size: bytes.len() as u64,
                max: PROFILE_PACK_MAX_BYTES,
            });
        }
        let pack: ProfilePack = serde_json::from_str(pack_json)
            .map_err(|error| ProfilePackError::InvalidJson(error.to_string()))?;
        pack.validate_structural()?;
        self.activate_validated(bytes, pack)
    }

    /// Проверяет байты пака по ссылке из feed (`size`, `sha256`, `id`, `version`,
    /// валидатор профилей) и активирует пак в неактивном слоте.
    pub fn stage_and_activate_verified(
        &self,
        bytes: &[u8],
        reference: &ProfilePackRef,
    ) -> Result<ProfilePack, ProfilePackError> {
        let pack = verify_profile_pack_bytes(bytes, reference)?;
        self.activate_validated(bytes, pack)
    }

    /// Откатывает активный пак на предыдущий слот. Предыдущий слот обязан
    /// пройти проверку целостности/валидации; иначе указатель не меняется.
    pub fn rollback(&self) -> Result<ProfilePack, ProfilePackError> {
        let Some(pointer) = self.read_pointer()? else {
            return Err(ProfilePackError::NoActivePack);
        };
        let Some(previous) = pointer.previous else {
            return Err(ProfilePackError::NothingToRollback);
        };
        let pack = self.read_slot(previous).map_err(|error| match error {
            ProfilePackError::NoActivePack => {
                ProfilePackError::RollbackInvalid("нет файла предыдущего слота".to_owned())
            }
            other => ProfilePackError::RollbackInvalid(other.to_string()),
        })?;
        self.write_pointer(&PackPointer {
            active: previous,
            previous: Some(pointer.active),
        })?;
        Ok(pack)
    }
}

/// Проверяет байты пака по ссылке `ProfilePackRef` (размер, SHA-256, id/version,
/// валидатор профилей) без записи в хранилище.
pub fn verify_profile_pack_bytes(
    bytes: &[u8],
    reference: &ProfilePackRef,
) -> Result<ProfilePack, ProfilePackError> {
    reference
        .validate()
        .map_err(ProfilePackError::InvalidReference)?;
    let size = bytes.len() as u64;
    if size > PROFILE_PACK_MAX_BYTES {
        return Err(ProfilePackError::TooLarge {
            size,
            max: PROFILE_PACK_MAX_BYTES,
        });
    }
    if size != reference.size {
        return Err(ProfilePackError::IntegrityMismatch(format!(
            "размер {size} не совпадает с ожидаемым {}",
            reference.size
        )));
    }
    let digest = sha256_hex(bytes);
    if digest != reference.sha256 {
        return Err(ProfilePackError::IntegrityMismatch(format!(
            "sha256 {digest} не совпадает с ожидаемым {}",
            reference.sha256
        )));
    }
    let pack: ProfilePack = serde_json::from_slice(bytes)
        .map_err(|error| ProfilePackError::InvalidJson(error.to_string()))?;
    if pack.id != reference.id || pack.version != reference.version {
        return Err(ProfilePackError::InvalidPack(format!(
            "id/version пака ({} {}) не совпадают со ссылкой ({} {})",
            pack.id, pack.version, reference.id, reference.version
        )));
    }
    pack.validate_structural()?;
    Ok(pack)
}

/// Проверяет, что строка — корректный id пака/профиля (`[a-z0-9-]{1,64}`).
pub fn is_valid_pack_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= PROFILE_PACK_ID_MAX_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Проверяет строку версии (`[A-Za-z0-9._+-]{1,64}`).
pub fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= PROFILE_PACK_VERSION_MAX_LEN
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Проверяет HTTPS URL без пробелов/управляющих символов и без `user@` в authority.
pub fn is_valid_https_url(url: &str) -> bool {
    if url.is_empty() || url.len() > PROFILE_PACK_URL_MAX_LEN {
        return false;
    }
    if !url.starts_with("https://") {
        return false;
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '<' || c == '>')
    {
        return false;
    }
    let rest = &url["https://".len()..];
    if rest.is_empty() {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@') && !authority.contains('\\')
}

/// Проверяет sha256: 64 hex-символа нижнего регистра.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_short_text(field: &str, value: &str) -> Result<(), ProfilePackError> {
    if value.is_empty()
        || value.len() > PROFILE_PACK_VERSION_MAX_LEN
        || value.chars().any(|c| c.is_control())
    {
        return Err(ProfilePackError::InvalidPack(format!(
            "некорректное поле {field}"
        )));
    }
    Ok(())
}

fn validate_notes(field: &str, value: &str) -> Result<(), String> {
    if value.chars().count() > PROFILE_PACK_NOTES_MAX_LEN
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(format!(
            "{field}: не более {PROFILE_PACK_NOTES_MAX_LEN} символов, без управляющих символов"
        ));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ProfilePackError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| ProfilePackError::Io(error.to_string()))?;
    }
    let temp = path.with_extension("tmp");
    fs::write(&temp, bytes).map_err(|error| ProfilePackError::Io(error.to_string()))?;
    fs::rename(&temp, path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        ProfilePackError::Io(error.to_string())
    })
}

fn structural_context_for_profiles(profiles: &[StrategyProfile]) -> ValidationContext<'static> {
    let mut available_lists = BTreeSet::new();
    for profile in profiles {
        for filter in &profile.filters {
            for path in filter
                .hostlist
                .iter()
                .flatten()
                .chain(filter.hostlist_exclude.iter().flatten())
            {
                available_lists.insert(path.clone());
            }
        }
    }
    let mut ctx = ValidationContext::new(PROTECTED_DOMAINS);
    ctx.available_lists = available_lists;
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("perehod-pack-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn profile(id: &str) -> StrategyProfile {
        let mut profile: StrategyProfile = serde_json::from_str(include_str!(
            "../../../assets/seed/profiles/general-simple-fake.json"
        ))
        .unwrap();
        profile.id = id.to_owned();
        profile
    }

    fn pack(id: &str, version: &str, profiles: Vec<StrategyProfile>) -> ProfilePack {
        ProfilePack {
            schema_version: 1,
            id: id.to_owned(),
            version: version.to_owned(),
            created_at: Some("2026-12-31T00:00:00Z".to_owned()),
            notes: Some("тест".to_owned()),
            profiles,
        }
    }

    fn pack_json(pack: &ProfilePack) -> String {
        serde_json::to_string_pretty(pack).unwrap()
    }

    fn reference_for(pack: &ProfilePack, bytes: &[u8]) -> ProfilePackRef {
        ProfilePackRef {
            id: pack.id.clone(),
            version: pack.version.clone(),
            url: format!("https://example.invalid/{}-{}.json", pack.id, pack.version),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            min_app_version: Some("0.3.0".to_owned()),
            notes: None,
        }
    }

    #[test]
    fn validates_pack_and_rejects_duplicates_base_ids_and_limits() {
        let valid = pack(
            "flowseal-new",
            "1.0.0",
            vec![profile("pack-a"), profile("pack-b")],
        );
        valid.validate_structural().unwrap();

        let duplicate = pack("dup", "1.0.0", vec![profile("pack-a"), profile("pack-a")]);
        assert!(matches!(
            duplicate.validate_structural().unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let base_collision = pack("base", "1.0.0", vec![profile("general")]);
        assert!(matches!(
            base_collision.validate_structural().unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let forbidden = pack("extra", "1.0.0", vec![profile("custom-x")]);
        let ctx = structural_context_for_profiles(&forbidden.profiles);
        assert!(matches!(
            forbidden
                .validate_with_forbidden(&ctx, &["custom-x"])
                .unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let empty = pack("empty", "1.0.0", Vec::new());
        assert!(matches!(
            empty.validate_structural().unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let mut too_many = Vec::new();
        for index in 0..=PROFILE_PACK_MAX_PROFILES {
            too_many.push(profile(&format!("pack-{index}")));
        }
        let too_many = pack("many", "1.0.0", too_many);
        assert!(matches!(
            too_many.validate_structural().unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let mut bad_schema = pack("schema", "1.0.0", vec![profile("pack-a")]);
        bad_schema.schema_version = 2;
        assert!(matches!(
            bad_schema.validate_structural().unwrap_err(),
            ProfilePackError::UnsupportedVersion(_)
        ));

        for bad_id in ["BAD", "with space", "", "a/b"] {
            let candidate = pack(bad_id, "1.0.0", vec![profile("pack-a")]);
            assert!(
                matches!(
                    candidate.validate_structural().unwrap_err(),
                    ProfilePackError::InvalidPack(_)
                ),
                "id={bad_id}"
            );
        }
        let bad_version = pack("ok", "1 0", vec![profile("pack-a")]);
        assert!(matches!(
            bad_version.validate_structural().unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));
    }

    #[test]
    fn rejects_raw_args_ipset_and_protected_domains() {
        let mut raw = profile("pack-raw");
        raw.raw_args = Some(json!(["--wf-tcp-out=443"]));
        let raw_pack = pack("raw", "1.0.0", vec![raw]);
        assert!(matches!(
            raw_pack.validate_structural().unwrap_err(),
            ProfilePackError::InvalidProfile(_)
        ));

        let mut ipset_profile = profile("pack-ipset");
        ipset_profile.filters[0].ipset = Some(json!("lists/ipset-all.txt"));
        let ipset_pack = pack("ipset", "1.0.0", vec![ipset_profile]);
        assert!(matches!(
            ipset_pack.validate_structural().unwrap_err(),
            ProfilePackError::InvalidProfile(_)
        ));

        let mut protected_profile = profile("pack-protected");
        protected_profile.filters[0].hostlist = None;
        protected_profile.filters[0].hostlist_exclude = None;
        protected_profile.filters[0].hostlist_domains = Some(vec!["github.com".to_owned()]);
        let protected_pack = pack("protected", "1.0.0", vec![protected_profile]);
        assert!(matches!(
            protected_pack.validate_structural().unwrap_err(),
            ProfilePackError::InvalidProfile(_)
        ));
    }

    #[test]
    fn profile_pack_ref_validation() {
        let valid = ProfilePackRef {
            id: "flowseal-new".to_owned(),
            version: "1.0.0".to_owned(),
            url: "https://example.invalid/pack.json".to_owned(),
            size: 100,
            sha256: "a".repeat(64),
            min_app_version: Some("0.3.0".to_owned()),
            notes: Some("ok".to_owned()),
        };
        valid.validate().unwrap();

        let mut bad = valid.clone();
        bad.url = "http://example.invalid/pack.json".to_owned();
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.url = "https://user:pass@example.invalid/pack.json".to_owned();
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.url = "https://example.invalid/pack with space.json".to_owned();
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.id = String::new();
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.version = String::new();
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.size = 0;
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.size = PROFILE_PACK_MAX_BYTES + 1;
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.sha256 = "A".repeat(64);
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.sha256 = "a".repeat(63);
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.min_app_version = Some("bad version".to_owned());
        assert!(bad.validate().is_err());
        bad = valid.clone();
        bad.notes = Some("x".repeat(PROFILE_PACK_NOTES_MAX_LEN + 1));
        assert!(bad.validate().is_err());
    }

    #[test]
    fn store_apply_rollback_and_invalid_pack_keeps_active() {
        let dir = TempDir::new("store");
        let store = ProfilePackStore::new(dir.path.join("profile-packs"));
        assert_eq!(store.active_slot().unwrap(), None);
        assert!(store.read_active().unwrap().is_none());
        assert_eq!(
            store.rollback().unwrap_err(),
            ProfilePackError::NoActivePack
        );

        let p1 = pack("pack-one", "1.0.0", vec![profile("pack-a")]);
        let p1_text = pack_json(&p1);
        let activated = store.stage_and_activate(&p1_text).unwrap();
        assert_eq!(activated.id, "pack-one");
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::A));
        assert_eq!(store.previous_slot().unwrap(), None);
        assert_eq!(store.read_active().unwrap().unwrap().id, "pack-one");
        assert_eq!(
            store.rollback().unwrap_err(),
            ProfilePackError::NothingToRollback
        );

        // Невалидный пак не меняет активный слот.
        let mut bad = pack("pack-bad", "1.0.0", vec![profile("pack-b")]);
        bad.profiles[0].raw_args = Some(json!("--x"));
        assert!(store.stage_and_activate(&pack_json(&bad)).is_err());
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::A));
        assert_eq!(store.read_active().unwrap().unwrap().id, "pack-one");

        let p2 = pack(
            "pack-two",
            "1.0.1",
            vec![profile("pack-b"), profile("pack-c")],
        );
        store.stage_and_activate(&pack_json(&p2)).unwrap();
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::B));
        assert_eq!(store.previous_slot().unwrap(), Some(PackSlot::A));
        assert_eq!(store.read_active().unwrap().unwrap().id, "pack-two");

        let rolled = store.rollback().unwrap();
        assert_eq!(rolled.id, "pack-one");
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::A));
        assert_eq!(store.previous_slot().unwrap(), Some(PackSlot::B));
        assert_eq!(store.rollback().unwrap().id, "pack-two");
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::B));
    }

    #[test]
    fn store_detects_corruption_and_rejects_rollback_to_broken_slot() {
        let dir = TempDir::new("corrupt");
        let store = ProfilePackStore::new(dir.path.join("profile-packs"));
        let p1 = pack("pack-one", "1.0.0", vec![profile("pack-a")]);
        let p2 = pack("pack-two", "1.0.1", vec![profile("pack-b")]);
        store.stage_and_activate(&pack_json(&p1)).unwrap();
        store.stage_and_activate(&pack_json(&p2)).unwrap();
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::B));

        // Портим предыдущий слот A: откат не должен менять указатель.
        fs::write(store.slot_path(PackSlot::A), b"corrupted").unwrap();
        assert!(matches!(
            store.rollback().unwrap_err(),
            ProfilePackError::RollbackInvalid(_)
        ));
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::B));

        // Портим метаданные активного слота B: чтение обязано заметить.
        fs::write(
            store.slot_meta_path(PackSlot::B),
            br#"{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":1}"#,
        )
        .unwrap();
        assert!(matches!(
            store.read_active().unwrap_err(),
            ProfilePackError::IntegrityMismatch(_)
        ));

        // Валидный JSON, но невалидный профиль в активном слоте тоже отклоняется
        // (при совпадающих метаданных).
        let mut bad = pack("pack-bad", "1.0.1", vec![profile("pack-x")]);
        bad.profiles[0].raw_args = Some(json!("--x"));
        let bad_bytes = serde_json::to_vec(&bad).unwrap();
        fs::write(store.slot_path(PackSlot::B), &bad_bytes).unwrap();
        fs::write(
            store.slot_meta_path(PackSlot::B),
            serde_json::to_vec(&PackSlotMeta {
                sha256: sha256_hex(&bad_bytes),
                size: bad_bytes.len() as u64,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(store.read_active().is_err());
    }

    #[test]
    fn verified_bytes_checks_size_sha256_and_identity() {
        let dir = TempDir::new("verified");
        let store = ProfilePackStore::new(dir.path.join("profile-packs"));
        let p = pack("pack-verified", "1.0.0", vec![profile("pack-a")]);
        let bytes = serde_json::to_vec(&p).unwrap();
        let reference = reference_for(&p, &bytes);
        verify_profile_pack_bytes(&bytes, &reference).unwrap();

        let mut wrong_size = reference.clone();
        wrong_size.size += 1;
        assert!(matches!(
            verify_profile_pack_bytes(&bytes, &wrong_size).unwrap_err(),
            ProfilePackError::IntegrityMismatch(_)
        ));

        let mut wrong_hash = reference.clone();
        wrong_hash.sha256 = "0".repeat(64);
        assert!(matches!(
            verify_profile_pack_bytes(&bytes, &wrong_hash).unwrap_err(),
            ProfilePackError::IntegrityMismatch(_)
        ));

        let mut wrong_identity = reference.clone();
        wrong_identity.version = "9.9.9".to_owned();
        assert!(matches!(
            verify_profile_pack_bytes(&bytes, &wrong_identity).unwrap_err(),
            ProfilePackError::InvalidPack(_)
        ));

        let mut bad_ref = reference.clone();
        bad_ref.url = "http://example.invalid/pack.json".to_owned();
        assert!(matches!(
            verify_profile_pack_bytes(&bytes, &bad_ref).unwrap_err(),
            ProfilePackError::InvalidReference(_)
        ));

        let activated = store
            .stage_and_activate_verified(&bytes, &reference)
            .unwrap();
        assert_eq!(activated.id, "pack-verified");
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::A));

        // Подмена файла пака после активации ловится проверкой meta.
        let mut tampered = bytes.clone();
        tampered.push(b'\n');
        fs::write(store.slot_path(PackSlot::A), tampered).unwrap();
        assert!(matches!(
            store.read_active().unwrap_err(),
            ProfilePackError::IntegrityMismatch(_)
        ));
    }

    #[test]
    fn oversized_pack_is_rejected() {
        let dir = TempDir::new("large");
        let store = ProfilePackStore::new(dir.path.join("profile-packs"));
        let huge = " ".repeat(PROFILE_PACK_MAX_BYTES as usize + 1);
        assert!(matches!(
            store.stage_and_activate(&huge).unwrap_err(),
            ProfilePackError::TooLarge { .. }
        ));
        assert!(store.read_active().unwrap().is_none());
    }
}
