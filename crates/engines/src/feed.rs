//! Feed/updater M3: подписанный Ed25519 манифест (движки/отзывы), проверка
//! подписи и A/B-слоты с откатом.
//!
//! Формат конверта `feed.json`:
//! ```json
//! {"schema_version": 1, "payload": "<JSON-строка полезной нагрузки>", "signature": "<hex Ed25519 по UTF-8 байтам payload>"}
//! ```
//! Подпись считается по точным байтам строки `payload` (без канонизации JSON),
//! поэтому подписывающая сторона подписывает ровно ту строку, которую кладёт в
//! конверт. `payload` — JSON `FeedPayload` (`feed_version: 1|2`, `engines[]`,
//! `revoked_engines[]`, с v2 — `profile_packs[]`, см.
//! [`crate::profile_pack`]).
//!
//! A/B-слоты: `<root>/slots/a/feed.json`, `<root>/slots/b/feed.json`,
//! указатель `<root>/active.json` (`{"active":"a","previous":"b"}`). Новая
//! версия всегда пишется в неактивный слот и активируется атомарной заменой
//! указателя; при плохом обновлении `rollback` возвращает предыдущий слот.
//! Версии движков лежат в разных каталогах `engines/<id>/<version>`, поэтому
//! откат указателя возвращает и предыдущие движки без переустановки.
//!
//! Приватный ключ feed — Ed25519 seed (32 байта) в hex-файле вне репозитория
//! (`%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed`); в коде/тестах хранится
//! только публичный ключ и отдельный фикстурный ключ тестов.

use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use perehod_common::{EngineManifest, InstallLayout};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::install::{Fetcher, InstallOutcome};
use crate::profile_pack::{ProfilePackRef, FEED_MAX_PROFILE_PACKS};

/// Версия схемы конверта.
pub const FEED_ENVELOPE_SCHEMA_VERSION: u32 = 1;
/// Актуальная версия схемы полезной нагрузки (v2: `profile_packs[]`).
pub const FEED_PAYLOAD_VERSION: u32 = 2;
/// Минимальная поддерживаемая версия полезной нагрузки (v1 без паков).
pub const FEED_PAYLOAD_VERSION_MIN: u32 = 1;
/// Максимальная поддерживаемая версия полезной нагрузки.
pub const FEED_PAYLOAD_VERSION_MAX: u32 = FEED_PAYLOAD_VERSION;
/// Длина Ed25519 seed (приватного ключа) в байтах.
pub const PRIVATE_SEED_BYTES: usize = 32;
/// Публичный ключ Ed25519 владельца для проверки feed (hex, 32 байта).
///
/// Реальный ключ владельца (M6.0, T6.0.8); соответствующий приватный seed
/// хранится только у владельца вне репозитория в
/// `%LOCALAPPDATA%\Perehod\keys\feed-ed25519.seed` (hex, 64 символа) и никогда
/// не коммитится. Тесты используют отдельный фикстурный ключ.
pub const FEED_PUBLIC_KEY_HEX: &str =
    "1d36ed594454439055ec3849c749278a9c1c6ee13667989e3d03a92abaa0a995";

/// Публичный ключ feed по умолчанию (из [`FEED_PUBLIC_KEY_HEX`]).
pub fn default_feed_public_key() -> Result<[u8; 32], FeedError> {
    parse_public_key(FEED_PUBLIC_KEY_HEX)
}

/// Ошибка feed/updater (`Display` без секретов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    /// Ошибка чтения/записи файлов слотов.
    Io(String),
    /// Некорректный JSON конверта/полезной нагрузки.
    InvalidJson(String),
    /// Неподдерживаемая версия схемы.
    UnsupportedVersion(String),
    /// Отсутствует/некорректна подпись.
    MissingSignature,
    /// Подпись не прошла проверку Ed25519.
    BadSignature,
    /// Публичный ключ некорректен.
    InvalidPublicKey,
    /// Приватный ключ (seed) некорректен.
    InvalidPrivateKey,
    /// Ошибка системного генератора случайных чисел.
    Rng(String),
    /// Неверная полезная нагрузка (feed_version и т.п.).
    InvalidPayload(String),
    /// Нет активного слота.
    NoActiveFeed,
    /// Нет предыдущего слота для отката.
    NothingToRollback,
    /// Предыдущий слот повреждён/не прошёл проверку подписи.
    RollbackInvalid(String),
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(reason) => write!(f, "ошибка файловой системы: {reason}"),
            Self::InvalidJson(reason) => write!(f, "некорректный JSON feed: {reason}"),
            Self::UnsupportedVersion(reason) => write!(f, "неподдерживаемая версия feed: {reason}"),
            Self::MissingSignature => f.write_str("в feed отсутствует подпись"),
            Self::BadSignature => f.write_str("подпись feed не прошла проверку"),
            Self::InvalidPublicKey => f.write_str("некорректный публичный ключ feed"),
            Self::InvalidPrivateKey => f.write_str("некорректный приватный ключ feed"),
            Self::Rng(reason) => write!(f, "ошибка генератора случайных чисел: {reason}"),
            Self::InvalidPayload(reason) => {
                write!(f, "некорректная полезная нагрузка feed: {reason}")
            }
            Self::NoActiveFeed => f.write_str("активный feed не установлен"),
            Self::NothingToRollback => f.write_str("нет предыдущего feed для отката"),
            Self::RollbackInvalid(reason) => write!(f, "откат невозможен: {reason}"),
        }
    }
}

impl std::error::Error for FeedError {}

/// Отозванная версия движка.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedEngine {
    /// Идентификатор движка.
    pub id: String,
    /// Отозванная версия.
    pub version: String,
    /// Причина отзыва (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Полезная нагрузка подписанного feed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedPayload {
    /// Версия схемы полезной нагрузки (1 или 2; по умолчанию при отсутствии поля — 2).
    #[serde(default = "default_payload_version")]
    pub feed_version: u32,
    /// Дата формирования (RFC3339/ISO, необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    /// Минимальная версия приложения (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_app_version: Option<String>,
    /// Записи движков (тот же формат, что `engines.json`).
    #[serde(default)]
    pub engines: Vec<perehod_common::EngineEntry>,
    /// Отозванные версии движков.
    #[serde(default)]
    pub revoked_engines: Vec<RevokedEngine>,
    /// Ссылки на профильные паки (feed v2; для v1 поле должно быть пустым).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_packs: Vec<ProfilePackRef>,
}

fn default_payload_version() -> u32 {
    FEED_PAYLOAD_VERSION
}

/// Конверт `feed.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FeedEnvelope {
    #[serde(default)]
    schema_version: u32,
    payload: String,
    #[serde(default)]
    signature: String,
}

/// Проверенный feed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedFeed {
    /// Проверенная полезная нагрузка.
    pub payload: FeedPayload,
    /// SHA-256 (hex) канонической строки payload — для логов/отчётов.
    pub payload_sha256: String,
}

/// Разбирает публичный ключ из hex (32 байта).
pub fn parse_public_key(hex_str: &str) -> Result<[u8; 32], FeedError> {
    let bytes = hex::decode(hex_str.trim()).map_err(|_| FeedError::InvalidPublicKey)?;
    if bytes.len() != 32 {
        return Err(FeedError::InvalidPublicKey);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Разбирает приватный ключ feed из hex (Ed25519 seed, 32 байта = 64 hex-символа).
///
/// Ошибки не содержат значения ключа.
pub fn parse_private_seed_hex(text: &str) -> Result<[u8; 32], FeedError> {
    let trimmed = text.trim().trim_start_matches('\u{feff}').trim();
    let bytes = hex::decode(trimmed).map_err(|_| FeedError::InvalidPrivateKey)?;
    if bytes.len() != PRIVATE_SEED_BYTES {
        return Err(FeedError::InvalidPrivateKey);
    }
    let mut seed = [0u8; PRIVATE_SEED_BYTES];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// Кодирует приватный seed в hex (64 символа нижнего регистра, без перевода строки).
pub fn encode_private_seed_hex(seed: &[u8; PRIVATE_SEED_BYTES]) -> String {
    hex::encode(seed)
}

/// Генерирует новый случайный Ed25519 seed (32 байта) системным RNG (`ring`).
pub fn generate_private_seed() -> Result<[u8; PRIVATE_SEED_BYTES], FeedError> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; PRIVATE_SEED_BYTES];
    rng.fill(&mut seed)
        .map_err(|error| FeedError::Rng(format!("{error:?}")))?;
    Ok(seed)
}

/// Проверяет полезную нагрузку feed (v1/v2) и ссылки на профильные паки.
pub fn validate_feed_payload(payload: &FeedPayload) -> Result<(), FeedError> {
    if !(FEED_PAYLOAD_VERSION_MIN..=FEED_PAYLOAD_VERSION_MAX).contains(&payload.feed_version) {
        return Err(FeedError::InvalidPayload(format!(
            "feed_version={}",
            payload.feed_version
        )));
    }
    if payload.feed_version == 1 && !payload.profile_packs.is_empty() {
        return Err(FeedError::InvalidPayload(
            "profile_packs требуют feed_version 2".to_owned(),
        ));
    }
    for entry in &payload.engines {
        if !entry.has_valid_sha256() {
            return Err(FeedError::InvalidPayload(format!(
                "sha256 движка {}",
                entry.id
            )));
        }
    }
    if payload.profile_packs.len() > FEED_MAX_PROFILE_PACKS {
        return Err(FeedError::InvalidPayload(format!(
            "profile_packs: {} > лимита {FEED_MAX_PROFILE_PACKS}",
            payload.profile_packs.len()
        )));
    }
    let mut seen_ids: HashSet<&str> = HashSet::new();
    for (index, pack) in payload.profile_packs.iter().enumerate() {
        pack.validate().map_err(|reason| {
            FeedError::InvalidPayload(format!("profile_packs[{index}]: {reason}"))
        })?;
        if !seen_ids.insert(pack.id.as_str()) {
            return Err(FeedError::InvalidPayload(format!(
                "profile_packs[{index}]: дубликат id «{}»",
                pack.id
            )));
        }
    }
    Ok(())
}

/// Канонизирует JSON payload для подписи: разбирает [`FeedPayload`], проверяет
/// его и сериализует компактно в фиксированном порядке полей структуры.
///
/// Отсутствующее поле `feed_version` трактуется как текущая версия (2);
/// явно указанная `1` сохраняется (обратная совместимость v1).
pub fn canonicalize_payload(payload_json: &str) -> Result<String, FeedError> {
    let payload_text = payload_json
        .strip_prefix('\u{feff}')
        .unwrap_or(payload_json);
    let payload: FeedPayload = serde_json::from_str(payload_text)
        .map_err(|error| FeedError::InvalidJson(format!("payload: {error}")))?;
    validate_feed_payload(&payload)?;
    serde_json::to_string(&payload).map_err(|error| FeedError::InvalidJson(error.to_string()))
}

/// Проверяет подпись конверта и разбирает payload.
pub fn verify_envelope(envelope_text: &str, public_key: &[u8]) -> Result<VerifiedFeed, FeedError> {
    let envelope: FeedEnvelope = serde_json::from_str(envelope_text)
        .map_err(|error| FeedError::InvalidJson(error.to_string()))?;
    if envelope.schema_version != FEED_ENVELOPE_SCHEMA_VERSION {
        return Err(FeedError::UnsupportedVersion(format!(
            "envelope schema_version={}",
            envelope.schema_version
        )));
    }
    if envelope.signature.trim().is_empty() {
        return Err(FeedError::MissingSignature);
    }
    let signature = hex::decode(envelope.signature.trim()).map_err(|_| FeedError::BadSignature)?;
    if signature.len() != 64 {
        return Err(FeedError::BadSignature);
    }
    let verifier = UnparsedPublicKey::new(&ED25519, public_key);
    verifier
        .verify(envelope.payload.as_bytes(), &signature)
        .map_err(|_| FeedError::BadSignature)?;
    let payload: FeedPayload = serde_json::from_str(&envelope.payload)
        .map_err(|error| FeedError::InvalidJson(format!("payload: {error}")))?;
    validate_feed_payload(&payload)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, envelope.payload.as_bytes());
    Ok(VerifiedFeed {
        payload,
        payload_sha256: hex::encode(digest.as_ref()),
    })
}

/// Подписывает payload и собирает конверт `feed.json` (используется владельцем
/// при выпуске feed и в тестах; приватный ключ передаётся вызывающим).
pub fn sign_envelope(payload_json: &str, private_key_seed: &[u8; 32]) -> Result<String, FeedError> {
    let keypair = ring::signature::Ed25519KeyPair::from_seed_unchecked(private_key_seed)
        .map_err(|_| FeedError::InvalidPublicKey)?;
    let signature = keypair.sign(payload_json.as_bytes());
    let envelope = FeedEnvelope {
        schema_version: FEED_ENVELOPE_SCHEMA_VERSION,
        payload: payload_json.to_owned(),
        signature: hex::encode(signature.as_ref()),
    };
    serde_json::to_string_pretty(&envelope)
        .map_err(|error| FeedError::InvalidJson(error.to_string()))
}

/// Публичный ключ (hex) для seed Ed25519 (детерминированно; для тестов/выпуска).
pub fn public_key_hex_from_seed(seed: &[u8; 32]) -> Result<String, FeedError> {
    use ring::signature::KeyPair;
    let keypair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| FeedError::InvalidPublicKey)?;
    Ok(hex::encode(keypair.public_key().as_ref()))
}

/// Слот A/B.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedSlot {
    /// Слот `a`.
    A,
    /// Слот `b`.
    B,
}

impl FeedSlot {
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
struct ActivePointer {
    active: FeedSlot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<FeedSlot>,
}

/// Хранилище feed с A/B-слотами (`<root>/slots/{a,b}/feed.json`, `<root>/active.json`).
#[derive(Debug, Clone)]
pub struct FeedStore {
    root: PathBuf,
}

impl FeedStore {
    /// Создаёт хранилище в `root` (каталоги создаются при записи).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Корень хранилища.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Путь к файлу слота.
    pub fn slot_path(&self, slot: FeedSlot) -> PathBuf {
        self.root
            .join("slots")
            .join(slot.as_str())
            .join("feed.json")
    }

    fn pointer_path(&self) -> PathBuf {
        self.root.join("active.json")
    }

    fn read_pointer(&self) -> Result<Option<ActivePointer>, FeedError> {
        let path = self.pointer_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let pointer: ActivePointer = serde_json::from_str(&text)
                    .map_err(|error| FeedError::InvalidJson(format!("active.json: {error}")))?;
                Ok(Some(pointer))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(FeedError::Io(error.to_string())),
        }
    }

    fn write_pointer(&self, pointer: &ActivePointer) -> Result<(), FeedError> {
        std::fs::create_dir_all(&self.root).map_err(|error| FeedError::Io(error.to_string()))?;
        let path = self.pointer_path();
        let temp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(pointer)
            .map_err(|error| FeedError::InvalidJson(error.to_string()))?;
        std::fs::write(&temp, text).map_err(|error| FeedError::Io(error.to_string()))?;
        std::fs::rename(&temp, &path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            FeedError::Io(error.to_string())
        })
    }

    fn write_slot(&self, slot: FeedSlot, envelope_text: &str) -> Result<(), FeedError> {
        let path = self.slot_path(slot);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| FeedError::Io(error.to_string()))?;
        }
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, envelope_text).map_err(|error| FeedError::Io(error.to_string()))?;
        std::fs::rename(&temp, &path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            FeedError::Io(error.to_string())
        })
    }

    /// Активный слот (по указателю `active.json`).
    pub fn active_slot(&self) -> Result<Option<FeedSlot>, FeedError> {
        Ok(self.read_pointer()?.map(|pointer| pointer.active))
    }

    /// Предыдущий слот (для отката).
    pub fn previous_slot(&self) -> Result<Option<FeedSlot>, FeedError> {
        Ok(self.read_pointer()?.and_then(|pointer| pointer.previous))
    }

    /// Читает и проверяет активный feed (`None`, если feed ещё не установлен).
    pub fn read_active(&self, public_key: &[u8]) -> Result<Option<VerifiedFeed>, FeedError> {
        let Some(pointer) = self.read_pointer()? else {
            return Ok(None);
        };
        let path = self.slot_path(pointer.active);
        let text = std::fs::read_to_string(&path).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => FeedError::NoActiveFeed,
            _ => FeedError::Io(error.to_string()),
        })?;
        verify_envelope(&text, public_key).map(Some)
    }

    /// Проверяет новый feed и активирует его в неактивном слоте (A/B). При
    /// ошибке проверки указатель и активный слот не меняются.
    pub fn stage_and_activate(
        &self,
        envelope_text: &str,
        public_key: &[u8],
    ) -> Result<VerifiedFeed, FeedError> {
        let verified = verify_envelope(envelope_text, public_key)?;
        let pointer = self.read_pointer()?;
        let target = match &pointer {
            Some(pointer) => pointer.active.other(),
            None => FeedSlot::A,
        };
        self.write_slot(target, envelope_text)?;
        let new_pointer = ActivePointer {
            active: target,
            previous: pointer.map(|pointer| pointer.active),
        };
        self.write_pointer(&new_pointer)?;
        Ok(verified)
    }

    /// Откатывает активный feed на предыдущий слот. Предыдущий слот обязан
    /// проходить проверку подписи; иначе указатель не меняется.
    pub fn rollback(&self, public_key: &[u8]) -> Result<VerifiedFeed, FeedError> {
        let Some(pointer) = self.read_pointer()? else {
            return Err(FeedError::NoActiveFeed);
        };
        let Some(previous) = pointer.previous else {
            return Err(FeedError::NothingToRollback);
        };
        let path = self.slot_path(previous);
        let text = std::fs::read_to_string(&path).map_err(|error| {
            FeedError::RollbackInvalid(format!("нет файла предыдущего слота: {error}"))
        })?;
        let verified = verify_envelope(&text, public_key)
            .map_err(|error| FeedError::RollbackInvalid(error.to_string()))?;
        self.write_pointer(&ActivePointer {
            active: previous,
            previous: Some(pointer.active),
        })?;
        Ok(verified)
    }

    /// Устанавливает движки из проверенного feed (последовательно, с проверкой
    /// SHA-256) через переданный загрузчик.
    pub fn install_payload_engines(
        payload: &FeedPayload,
        layout: &InstallLayout,
        fetcher: &mut dyn Fetcher,
        out: &mut dyn Write,
    ) -> Result<Vec<InstallOutcome>, FeedError> {
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: payload
                .generated_at
                .clone()
                .unwrap_or_else(|| "1970-01-01".to_owned()),
            engines: payload
                .engines
                .iter()
                .filter(|entry| {
                    !payload
                        .revoked_engines
                        .iter()
                        .any(|revoked| revoked.id == entry.id && revoked.version == entry.version)
                })
                .cloned()
                .collect(),
        };
        let mut outcomes = Vec::new();
        for entry in &manifest.engines {
            let _ = writeln!(
                out,
                "Установка {} {} (feed, sha256 {})…",
                entry.id, entry.version, entry.sha256
            );
            let outcome = crate::install::install_entry(entry, fetcher, layout)
                .map_err(|error| FeedError::Io(format!("движок {}: {error}", entry.id)))?;
            outcomes.push(outcome);
        }
        crate::install::install_wintun_for_singbox(&manifest, layout)
            .map_err(|error| FeedError::Io(format!("wintun для sing-box: {error}")))?;
        Ok(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_pack::ProfilePackRef;
    use perehod_common::{ArchiveKind, EngineEntry};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Фикстурный seed только для тестов (не приватный ключ владельца и не
    /// старый демо-seed `[7u8; 32]`).
    const TEST_SEED: [u8; 32] = [0x5au8; 32];
    /// Старый демо-публичный ключ (соответствовал seed `[7u8; 32]`) — его не
    /// должно быть в релизной константе.
    const OLD_DEMO_PUBLIC_KEY_HEX: &str =
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

    #[test]
    fn default_public_key_is_real_and_not_demo_key() {
        assert_ne!(FEED_PUBLIC_KEY_HEX, OLD_DEMO_PUBLIC_KEY_HEX);
        let demo_key = parse_public_key(&public_key_hex_from_seed(&[7u8; 32]).unwrap()).unwrap();
        let default_key = default_feed_public_key().unwrap();
        assert_ne!(default_key, demo_key);
        assert_ne!(default_key, test_key());
        assert_eq!(FEED_PUBLIC_KEY_HEX.len(), 64);
        assert!(FEED_PUBLIC_KEY_HEX
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    fn test_key() -> [u8; 32] {
        parse_public_key(&public_key_hex_from_seed(&TEST_SEED).unwrap()).unwrap()
    }

    fn sample_payload(version: &str) -> FeedPayload {
        FeedPayload {
            feed_version: 1,
            generated_at: Some("2026-12-28T00:00:00Z".to_owned()),
            min_app_version: None,
            engines: vec![EngineEntry {
                id: "zapret".to_owned(),
                version: version.to_owned(),
                url: format!("https://example.invalid/zapret-{version}.zip"),
                size: 10,
                sha256: "a".repeat(64),
                license: "MIT".to_owned(),
                archive: ArchiveKind::Zip,
                archive_root: Some(format!("zapret-{version}")),
                install_dir: format!("engines/zapret/{version}"),
                entry: "bin/winws2.exe".to_owned(),
                source: "https://example.invalid".to_owned(),
                commit: None,
                notes: None,
                winws2_override: None,
            }],
            revoked_engines: vec![RevokedEngine {
                id: "zapret".to_owned(),
                version: "1.9.0".to_owned(),
                reason: Some("тест".to_owned()),
            }],
            profile_packs: Vec::new(),
        }
    }

    fn sample_pack_ref(id: &str) -> ProfilePackRef {
        ProfilePackRef {
            id: id.to_owned(),
            version: "1.0.0".to_owned(),
            url: format!("https://example.invalid/packs/{id}.json"),
            size: 512,
            sha256: "b".repeat(64),
            min_app_version: Some("0.3.0".to_owned()),
            notes: Some("тестовый пак".to_owned()),
        }
    }

    fn sample_payload_v2(version: &str) -> FeedPayload {
        let mut payload = sample_payload(version);
        payload.feed_version = 2;
        payload.profile_packs = vec![sample_pack_ref("flowseal-new")];
        payload
    }

    fn signed(version: &str) -> String {
        let payload = serde_json::to_string(&sample_payload(version)).unwrap();
        sign_envelope(&payload, &TEST_SEED).unwrap()
    }

    fn signed_v2(version: &str) -> String {
        let payload = serde_json::to_string(&sample_payload_v2(version)).unwrap();
        sign_envelope(&payload, &TEST_SEED).unwrap()
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("perehod-feed-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn verifies_signed_envelope_and_rejects_tampering() {
        let key = test_key();
        let envelope = signed("2.0.0");
        let verified = verify_envelope(&envelope, &key).unwrap();
        assert_eq!(verified.payload.feed_version, 1);
        assert_eq!(verified.payload.engines[0].version, "2.0.0");
        assert_eq!(verified.payload.revoked_engines.len(), 1);
        assert_eq!(verified.payload_sha256.len(), 64);

        // Подмена payload без переподписи.
        let parsed: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let tampered = serde_json::json!({
            "schema_version": 1,
            "payload": parsed["payload"].as_str().unwrap().replace("2.0.0", "2.0.1"),
            "signature": parsed["signature"],
        });
        assert_eq!(
            verify_envelope(&tampered.to_string(), &key).unwrap_err(),
            FeedError::BadSignature
        );
        // Подмена подписи.
        let mut bad_sig = parsed.clone();
        bad_sig["signature"] = serde_json::json!("00".repeat(64));
        assert_eq!(
            verify_envelope(&bad_sig.to_string(), &key).unwrap_err(),
            FeedError::BadSignature
        );
        // Другой ключ.
        let other = parse_public_key(&public_key_hex_from_seed(&[9u8; 32]).unwrap()).unwrap();
        assert_eq!(
            verify_envelope(&envelope, &other).unwrap_err(),
            FeedError::BadSignature
        );
        // Нет подписи / неверная версия / битый JSON.
        let missing =
            serde_json::json!({"schema_version": 1, "payload": parsed["payload"], "signature": ""});
        assert_eq!(
            verify_envelope(&missing.to_string(), &key).unwrap_err(),
            FeedError::MissingSignature
        );
        let version = serde_json::json!({"schema_version": 2, "payload": parsed["payload"], "signature": parsed["signature"]});
        assert!(matches!(
            verify_envelope(&version.to_string(), &key).unwrap_err(),
            FeedError::UnsupportedVersion(_)
        ));
        assert!(matches!(
            verify_envelope("not json", &key).unwrap_err(),
            FeedError::InvalidJson(_)
        ));
        // Плохая полезная нагрузка (feed_version=3), но подпись валидна.
        let mut payload_value = sample_payload("2.0.0");
        payload_value.feed_version = 3;
        let bad_payload = serde_json::to_string(&payload_value).unwrap();
        let bad_envelope = sign_envelope(&bad_payload, &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&bad_envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));
    }

    #[test]
    fn accepts_v1_and_v2_payloads_and_validates_profile_packs() {
        let key = test_key();
        // v1 без поля profile_packs (старый формат) валиден.
        let v1_json = serde_json::to_string(&sample_payload("2.0.0")).unwrap();
        assert!(!v1_json.contains("profile_packs"));
        let v1_envelope = sign_envelope(&v1_json, &TEST_SEED).unwrap();
        let verified = verify_envelope(&v1_envelope, &key).unwrap();
        assert_eq!(verified.payload.feed_version, 1);
        assert!(verified.payload.profile_packs.is_empty());

        // v2 с profile_packs валиден.
        let v2_envelope = signed_v2("2.0.0");
        let verified = verify_envelope(&v2_envelope, &key).unwrap();
        assert_eq!(verified.payload.feed_version, 2);
        assert_eq!(verified.payload.profile_packs.len(), 1);
        assert_eq!(verified.payload.profile_packs[0].id, "flowseal-new");

        // v1 с непустым profile_packs отклоняется.
        let mut v1_with_packs = sample_payload("2.0.0");
        v1_with_packs.profile_packs = vec![sample_pack_ref("flowseal-new")];
        let envelope =
            sign_envelope(&serde_json::to_string(&v1_with_packs).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        // Невалидные ссылки: http, size=0, плохой sha256, пустой id/version.
        let mut bad_url = sample_payload_v2("2.0.0");
        bad_url.profile_packs[0].url = "http://example.invalid/pack.json".to_owned();
        let envelope =
            sign_envelope(&serde_json::to_string(&bad_url).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        let mut bad_size = sample_payload_v2("2.0.0");
        bad_size.profile_packs[0].size = 0;
        let envelope =
            sign_envelope(&serde_json::to_string(&bad_size).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        let mut bad_sha = sample_payload_v2("2.0.0");
        bad_sha.profile_packs[0].sha256 = "z".repeat(64);
        let envelope =
            sign_envelope(&serde_json::to_string(&bad_sha).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        let mut empty_id = sample_payload_v2("2.0.0");
        empty_id.profile_packs[0].id.clear();
        let envelope =
            sign_envelope(&serde_json::to_string(&empty_id).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        // Дубликат id пака и превышение лимита количества.
        let mut duplicate = sample_payload_v2("2.0.0");
        duplicate
            .profile_packs
            .push(sample_pack_ref("flowseal-new"));
        let envelope =
            sign_envelope(&serde_json::to_string(&duplicate).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));

        let mut too_many = sample_payload_v2("2.0.0");
        too_many.profile_packs.clear();
        for index in 0..=FEED_MAX_PROFILE_PACKS {
            too_many
                .profile_packs
                .push(sample_pack_ref(&format!("pack-{index}")));
        }
        let envelope =
            sign_envelope(&serde_json::to_string(&too_many).unwrap(), &TEST_SEED).unwrap();
        assert!(matches!(
            verify_envelope(&envelope, &key).unwrap_err(),
            FeedError::InvalidPayload(_)
        ));
    }

    #[test]
    fn canonicalize_payload_normalizes_and_validates() {
        let raw = r#"{
            "generated_at": "2026-12-31T00:00:00Z",
            "engines": [],
            "profile_packs": [{
                "id": "flowseal-new",
                "version": "1.0.0",
                "url": "https://example.invalid/packs/flowseal-new.json",
                "size": 512,
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        }"#;
        let canonical = canonicalize_payload(raw).unwrap();
        let parsed: FeedPayload = serde_json::from_str(&canonical).unwrap();
        assert_eq!(parsed.feed_version, 2);
        assert_eq!(parsed.profile_packs.len(), 1);
        let envelope = sign_envelope(&canonical, &TEST_SEED).unwrap();
        let verified = verify_envelope(&envelope, &test_key()).unwrap();
        assert_eq!(
            verified.payload.generated_at.as_deref(),
            Some("2026-12-31T00:00:00Z")
        );
        // UTF-8 BOM (например, файл сохранён PowerShell/Блокнотом) не мешает.
        let with_bom = format!("\u{feff}{raw}");
        assert_eq!(canonicalize_payload(&with_bom).unwrap(), canonical);
        assert!(matches!(
            canonicalize_payload("{bad json").unwrap_err(),
            FeedError::InvalidJson(_)
        ));
    }

    #[test]
    fn private_seed_helpers_roundtrip_and_validate() {
        let seed = generate_private_seed().unwrap();
        assert_eq!(seed.len(), PRIVATE_SEED_BYTES);
        let hex_text = encode_private_seed_hex(&seed);
        assert_eq!(hex_text.len(), 64);
        assert_eq!(parse_private_seed_hex(&hex_text).unwrap(), seed);
        assert_eq!(
            parse_private_seed_hex(&format!("  {hex_text}\n")).unwrap(),
            seed
        );
        assert_eq!(
            parse_private_seed_hex(&format!("\u{feff}{hex_text}\n")).unwrap(),
            seed
        );
        let public_hex = public_key_hex_from_seed(&seed).unwrap();
        assert_eq!(public_hex.len(), 64);
        assert!(parse_public_key(&public_hex).is_ok());
        // Два вызова RNG не обязаны различаться детерминированно, но seed валиден.
        let another = generate_private_seed().unwrap();
        assert_eq!(another.len(), PRIVATE_SEED_BYTES);

        assert_eq!(
            parse_private_seed_hex("not-hex").unwrap_err(),
            FeedError::InvalidPrivateKey
        );
        assert_eq!(
            parse_private_seed_hex(&"00".repeat(31)).unwrap_err(),
            FeedError::InvalidPrivateKey
        );
        assert_eq!(
            parse_private_seed_hex(&"00".repeat(33)).unwrap_err(),
            FeedError::InvalidPrivateKey
        );
    }

    #[test]
    fn ab_slots_activate_and_rollback() {
        let dir = TempDir::new("slots");
        let key = test_key();
        let store = FeedStore::new(dir.path.join("feed"));
        assert_eq!(store.active_slot().unwrap(), None);
        assert!(store.read_active(&key).unwrap().is_none());

        let v1 = signed("2.0.0");
        let verified = store.stage_and_activate(&v1, &key).unwrap();
        assert_eq!(verified.payload.engines[0].version, "2.0.0");
        assert_eq!(store.active_slot().unwrap(), Some(FeedSlot::A));
        assert_eq!(store.previous_slot().unwrap(), None);
        assert_eq!(
            store.read_active(&key).unwrap().unwrap().payload.engines[0].version,
            "2.0.0"
        );
        assert_eq!(
            store.rollback(&key).unwrap_err(),
            FeedError::NothingToRollback
        );

        // Плохой feed не меняет указатель.
        let bad = signed("2.0.1").replace("2.0.1", "2.0.2");
        assert_eq!(
            store.stage_and_activate(&bad, &key).unwrap_err(),
            FeedError::BadSignature
        );
        assert_eq!(store.active_slot().unwrap(), Some(FeedSlot::A));

        // Вторая версия → слот B, previous = A.
        let v2 = signed("2.0.1");
        store.stage_and_activate(&v2, &key).unwrap();
        assert_eq!(store.active_slot().unwrap(), Some(FeedSlot::B));
        assert_eq!(store.previous_slot().unwrap(), Some(FeedSlot::A));
        assert_eq!(
            store.read_active(&key).unwrap().unwrap().payload.engines[0].version,
            "2.0.1"
        );
        // Откат → снова A (2.0.0), previous = B.
        let rolled = store.rollback(&key).unwrap();
        assert_eq!(rolled.payload.engines[0].version, "2.0.0");
        assert_eq!(store.active_slot().unwrap(), Some(FeedSlot::A));
        assert_eq!(store.previous_slot().unwrap(), Some(FeedSlot::B));
        // Повторный откат возвращает B.
        assert_eq!(
            store.rollback(&key).unwrap().payload.engines[0].version,
            "2.0.1"
        );
    }

    #[test]
    fn rollback_rejects_corrupted_previous_slot() {
        let dir = TempDir::new("corrupt");
        let key = test_key();
        let store = FeedStore::new(dir.path.join("feed"));
        store.stage_and_activate(&signed("2.0.0"), &key).unwrap();
        store.stage_and_activate(&signed("2.0.1"), &key).unwrap();
        // Портим слот A (предыдущий).
        std::fs::write(store.slot_path(FeedSlot::A), "corrupted").unwrap();
        let error = store.rollback(&key).unwrap_err();
        assert!(matches!(error, FeedError::RollbackInvalid(_)));
        // Активный слот не изменился.
        assert_eq!(store.active_slot().unwrap(), Some(FeedSlot::B));
    }

    #[test]
    fn public_key_from_seed_is_stable_and_32_bytes() {
        let hex_key = public_key_hex_from_seed(&TEST_SEED).unwrap();
        assert_eq!(hex_key.len(), 64);
        assert!(parse_public_key(&hex_key).is_ok());
        assert_eq!(
            parse_public_key("zz").unwrap_err(),
            FeedError::InvalidPublicKey
        );
        assert_eq!(
            parse_public_key(&"00".repeat(31)).unwrap_err(),
            FeedError::InvalidPublicKey
        );
        // Примеры для документации/владельца не секретны (только публичный ключ).
        let _ = public_key_hex_from_seed(&[1u8; 32]).unwrap();
    }
}
