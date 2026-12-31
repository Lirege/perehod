//! Пользовательские сайты и приложения: хранение, валидация доменов и синхронизация
//! с `engines\zapret\<ver>\lists\list-general-user.txt` (DPI-обход по SNI).
//!
//! Записи хранятся в `%ProgramData%\Perehod\custom-sites.json`
//! (`{"schema_version":1,"sites":[...]}`) и пишутся атомарно (временный файл в том
//! же каталоге + `sync_all` + `rename`). При отсутствии или повреждении файла
//! используется пустой список с предупреждением в лог — демон не падает.
//!
//! Домены нормализуются (нижний регистр, без схемы/пути/порта, без `www.` и `*.`,
//! без завершающей точки), проверяются на корректность меток/TLD, запрет IP-адресов,
//! не-ASCII и protected-домены (`perehod_core::dpi::PROTECTED_DOMAINS`).
//!
//! В `list-general-user.txt` сохраняются ручные строки пользователя вне
//! управляемого блока; гарантируется базовая строка `co.uk`; управляемый блок
//! `# >>> Perehod custom domains ... # <<< Perehod custom domains` содержит домены
//! всех включённых записей в порядке записей и идемпотентно заменяется/удаляется.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use perehod_common::{
    CustomSiteExportResult, CustomSiteImportResult, CustomSiteImportSkip, CustomSiteKind,
    CustomSitePreset, CustomSitePresetsResult, CustomSiteResult, CustomSiteView,
    CustomSitesListResult, DaemonPaths, EngineManifest, ErrorBody, ErrorCode,
};
use perehod_core::dpi::PROTECTED_DOMAINS;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::runtime::{DEFAULT_ZAPRET_VERSION, ZAPRET_ENGINE_ID};

/// Имя файла хранилища записей в `%ProgramData%\Perehod\`.
pub const CUSTOM_SITES_FILE_NAME: &str = "custom-sites.json";
/// Версия схемы `custom-sites.json`.
pub const CUSTOM_SITES_SCHEMA_VERSION: u32 = 1;
/// Имя файла пользовательского hostlist в каталоге `lists` движка zapret.
pub const USER_LIST_FILE_NAME: &str = "list-general-user.txt";
/// Обязательная базовая строка пользовательского hostlist (`co.uk` для CF-прокси).
pub const BASE_USER_DOMAIN: &str = "co.uk";
/// Начало управляемого блока пользовательских доменов.
pub const MANAGED_BLOCK_START: &str = "# >>> Perehod custom domains";
/// Конец управляемого блока пользовательских доменов.
pub const MANAGED_BLOCK_END: &str = "# <<< Perehod custom domains";
/// Максимальная длина названия записи (символов).
pub const MAX_NAME_CHARS: usize = 80;
/// Максимальное число доменов в одной записи.
pub const MAX_DOMAINS_PER_SITE: usize = 50;
/// Максимальное число записей.
pub const MAX_SITES: usize = 100;
/// Максимальное суммарное число доменов во всех записях.
pub const MAX_TOTAL_DOMAINS: usize = 2000;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка операций с пользовательскими сайтами/приложениями.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CustomSitesError {
    /// Пустое или слишком длинное название записи.
    #[error("Название должно содержать от 1 до {max} символов")]
    InvalidName {
        /// Максимальная длина названия.
        max: usize,
    },
    /// Не передан ни один домен.
    #[error("Укажите хотя бы один домен")]
    EmptyDomains,
    /// Превышен лимит доменов в одной записи.
    #[error("Слишком много доменов в одной записи (максимум {max})")]
    TooManyDomains {
        /// Максимальное число доменов.
        max: usize,
    },
    /// Превышен лимит записей.
    #[error("Достигнут лимит записей (максимум {max})")]
    TooManySites {
        /// Максимальное число записей.
        max: usize,
    },
    /// Превышен суммарный лимит доменов во всех записях.
    #[error("Превышен суммарный лимит доменов (максимум {max})")]
    TooManyTotalDomains {
        /// Максимальное суммарное число доменов.
        max: usize,
    },
    /// Домен уже используется в другой записи (включая выключенные).
    #[error("Домен «{domain}» уже используется в записи «{site_name}»")]
    DuplicateDomain {
        /// Дублирующийся домен.
        domain: String,
        /// Название записи, где домен уже используется.
        site_name: String,
    },
    /// Некорректные данные импорта (битый JSON, чужая версия схемы, не объект).
    #[error("{0}")]
    InvalidImport(String),
    /// Вместо домена указан IP-адрес.
    #[error("Домен «{input}»: указывайте домены, а не IP-адреса")]
    IpAddress {
        /// Исходный ввод пользователя.
        input: String,
    },
    /// В домене есть не-ASCII символы.
    #[error("Домен «{input}»: используйте латиницу (ASCII) или punycode (xn--...)")]
    NonAscii {
        /// Исходный ввод пользователя.
        input: String,
    },
    /// Некорректный домен (пустые метки, длина, символы, TLD и т.п.).
    #[error("Некорректный домен «{input}»: {reason}")]
    InvalidDomain {
        /// Исходный ввод пользователя.
        input: String,
        /// Причина отклонения.
        reason: String,
    },
    /// Домен относится к контрольным (protected) сервисам.
    #[error("Домен «{domain}» относится к контрольным сервисам и всегда идёт напрямую")]
    ProtectedDomain {
        /// Нормализованный домен.
        domain: String,
    },
    /// Запись с указанным id не найдена.
    #[error("Запись «{id}» не найдена")]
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

impl CustomSitesError {
    /// Код ошибки IPC: `bad_request` для валидации/некорректного импорта,
    /// `not_found` для неизвестного id, `internal` для файловых/JSON-ошибок.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::NotFound { .. } => ErrorCode::NotFound,
            Self::Io { .. } | Self::Json(_) => ErrorCode::Internal,
            _ => ErrorCode::BadRequest,
        }
    }

    /// Преобразует ошибку в безопасное тело ошибки IPC (русское сообщение).
    pub fn to_error_body(&self) -> ErrorBody {
        ErrorBody::new(self.error_code(), self.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCustomSites {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    sites: Vec<CustomSiteView>,
}

fn default_schema_version() -> u32 {
    CUSTOM_SITES_SCHEMA_VERSION
}

/// Результат синхронизации `list-general-user.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserListSyncOutcome {
    /// Файл создан или обновлён.
    Synced {
        /// Путь к файлу hostlist.
        path: PathBuf,
    },
    /// Каталог `lists` отсутствует — синхронизация пропущена (записи сохранены в JSON).
    SkippedMissingDir {
        /// Ожидаемый каталог `lists`.
        dir: PathBuf,
    },
}

/// Вычисляет каталог `lists` движка zapret по манифесту движков (или по пути
/// по умолчанию `engines\zapret\<версия>\lists`).
pub fn resolve_lists_dir(paths: &DaemonPaths, manifest: Option<&EngineManifest>) -> PathBuf {
    if let Some(entry) = manifest.and_then(|manifest| manifest.find(ZAPRET_ENGINE_ID)) {
        let install_dir = entry.install_dir.trim();
        if !install_dir.is_empty() {
            return paths.program_data().join(install_dir).join("lists");
        }
    }
    paths
        .engine_dir(ZAPRET_ENGINE_ID, DEFAULT_ZAPRET_VERSION)
        .join("lists")
}

/// Проверяет, относится ли домен к protected-сервисам (точное или суффиксное
/// совпадение: `github.com` и `api.github.com`/`sub.github.com` запрещены).
pub fn is_protected_domain(domain: &str) -> bool {
    let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    PROTECTED_DOMAINS.iter().any(|protected| {
        lower == *protected
            || lower
                .strip_suffix(protected)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Разбирает свободный текст с доменами/URL (разделители: запятая, `;`, пробелы,
/// переносы строк), нормализует их, убирает дубли и проверяет ограничения.
pub fn parse_domains(input: &str) -> Result<Vec<String>, CustomSitesError> {
    let mut domains: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for token in input.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let domain = normalize_domain(token)?;
        if is_protected_domain(&domain) {
            return Err(CustomSitesError::ProtectedDomain { domain });
        }
        if seen.insert(domain.clone()) {
            domains.push(domain);
            if domains.len() > MAX_DOMAINS_PER_SITE {
                return Err(CustomSitesError::TooManyDomains {
                    max: MAX_DOMAINS_PER_SITE,
                });
            }
        }
    }
    if domains.is_empty() {
        return Err(CustomSitesError::EmptyDomains);
    }
    Ok(domains)
}

fn invalid_domain(input: &str, reason: &str) -> CustomSitesError {
    CustomSitesError::InvalidDomain {
        input: input.to_owned(),
        reason: reason.to_owned(),
    }
}

fn normalize_domain(raw: &str) -> Result<String, CustomSitesError> {
    if !raw.is_ascii() {
        return Err(CustomSitesError::NonAscii {
            input: raw.to_owned(),
        });
    }
    let mut host = raw.to_ascii_lowercase();
    if let Some((_scheme, rest)) = host.split_once("://") {
        host = rest.to_owned();
    }
    if let Some(index) = host.find(['/', '?', '#']) {
        host.truncate(index);
    }
    if let Some(index) = host.rfind('@') {
        host = host[index + 1..].to_owned();
    }
    if host.is_empty() {
        return Err(invalid_domain(raw, "пустой домен"));
    }
    if host.starts_with('[') || host.ends_with(']') || host.matches(':').count() > 1 {
        return Err(CustomSitesError::IpAddress {
            input: raw.to_owned(),
        });
    }
    if let Some((name, port)) = host.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            host = name.to_owned();
        } else {
            return Err(invalid_domain(raw, "некорректный порт"));
        }
    }
    while host.ends_with('.') {
        host.pop();
    }
    while let Some(rest) = host.strip_prefix("*.") {
        host = rest.to_owned();
    }
    while let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_owned();
    }
    if host.is_empty() {
        return Err(invalid_domain(raw, "пустой домен"));
    }
    if host == "localhost" {
        return Err(invalid_domain(
            raw,
            "служебное имя localhost не поддерживается",
        ));
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') && host.contains('.') {
        return Err(CustomSitesError::IpAddress {
            input: raw.to_owned(),
        });
    }
    if host.len() > 253 {
        return Err(invalid_domain(
            raw,
            "длина домена не может превышать 253 символа",
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(invalid_domain(
            raw,
            "домен должен состоять минимум из двух меток",
        ));
    }
    for label in &labels {
        if label.is_empty() {
            return Err(invalid_domain(raw, "пустая метка домена"));
        }
        if label.len() > 63 {
            return Err(invalid_domain(raw, "метка длиннее 63 символов"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid_domain(
                raw,
                "метка не может начинаться или заканчиваться дефисом",
            ));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(invalid_domain(
                raw,
                "недопустимые символы (разрешены a-z, 0-9 и дефис)",
            ));
        }
    }
    let Some(tld) = labels.last().copied() else {
        return Err(invalid_domain(raw, "пустой домен"));
    };
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(invalid_domain(
            raw,
            "домен верхнего уровня должен содержать минимум 2 буквы",
        ));
    }
    Ok(host)
}

fn next_site_id(sites: &[CustomSiteView]) -> String {
    let mut next = 1u64;
    for site in sites {
        if let Some(number) = site
            .id
            .strip_prefix("custom-")
            .and_then(|rest| rest.parse::<u64>().ok())
        {
            next = next.max(number.saturating_add(1));
        }
    }
    loop {
        let candidate = format!("custom-{next}");
        if !sites.iter().any(|site| site.id == candidate) {
            return candidate;
        }
        next = next.saturating_add(1);
    }
}

/// Строит итоговое содержимое `list-general-user.txt`: ручные строки пользователя
/// вне управляемого блока сохраняются, гарантируется `co.uk`, управляемый блок
/// заменяется на актуальные домены (или удаляется, если доменов нет).
pub fn build_user_list_content(existing: Option<&[u8]>, domains: &[String]) -> String {
    let existing_owned = existing.map(String::from_utf8_lossy);
    let existing_text = existing_owned.as_deref().unwrap_or("");
    let existing_text = existing_text
        .strip_prefix('\u{feff}')
        .unwrap_or(existing_text);
    let mut manual: Vec<String> = Vec::new();
    let mut in_block = false;
    for line in existing_text.lines() {
        let trimmed = line.trim();
        if !in_block && trimmed == MANAGED_BLOCK_START {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == MANAGED_BLOCK_END {
                in_block = false;
            }
            continue;
        }
        manual.push(line.to_owned());
    }
    while manual.last().is_some_and(|line| line.trim().is_empty()) {
        manual.pop();
    }
    if !manual.iter().any(|line| line.trim() == BASE_USER_DOMAIN) {
        manual.insert(0, BASE_USER_DOMAIN.to_owned());
    }
    let mut lines = manual;
    if !domains.is_empty() {
        lines.push(MANAGED_BLOCK_START.to_owned());
        lines.extend(domains.iter().cloned());
        lines.push(MANAGED_BLOCK_END.to_owned());
    }
    let mut content = lines.join("\n");
    content.push('\n');
    content
}

/// Результат `custom_sites.update`: обновлённая запись/список и признак изменения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomSiteUpdateOutcome {
    /// Результат для IPC (`site` и полный `sites`).
    pub result: CustomSiteResult,
    /// `true`, если запись реально изменилась (persist + sync + reapply);
    /// `false` — значения совпали, файлы не переписывались.
    pub changed: bool,
}

/// Максимальная длина краткого описания записи в отчёте импорта (символов).
const IMPORT_ENTRY_MAX_CHARS: usize = 120;

fn short_entry(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= IMPORT_ENTRY_MAX_CHARS {
        return trimmed.to_owned();
    }
    let mut result: String = trimmed.chars().take(IMPORT_ENTRY_MAX_CHARS - 1).collect();
    result.push('…');
    result
}

/// Сырая запись импорта до валидации правилами `add`.
#[derive(Debug, Clone)]
enum RawImportEntry {
    Entry {
        /// `None` — текстовый список доменов без названия (имя выводится из первого домена).
        name: Option<String>,
        kind: CustomSiteKind,
        domains_input: String,
        enabled: bool,
        /// Краткая метка для отчёта о пропусках.
        label: String,
    },
    Invalid {
        entry: String,
        reason: String,
    },
}

/// Разбирает строку простого текстового импорта:
/// - `Название: domain1, domain2` (двоеточие с пробелом; имя может содержать `:`);
/// - `Название:domain` (двоеточие без `://` и не перед цифрой порта);
/// - иначе — список доменов без имени.
fn split_text_entry(line: &str) -> (Option<String>, String) {
    if let Some(index) = line.rfind(": ") {
        let name = line[..index].trim();
        let domains = line[index + 2..].trim();
        if !name.is_empty() && !domains.is_empty() {
            return (Some(name.to_owned()), domains.to_owned());
        }
    }
    for (index, ch) in line.char_indices() {
        if ch != ':' {
            continue;
        }
        let after = &line[index + 1..];
        if after.starts_with("//") {
            continue;
        }
        if after.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let name = line[..index].trim();
        if !name.is_empty() {
            return (Some(name.to_owned()), after.trim().to_owned());
        }
    }
    (None, line.trim().to_owned())
}

fn parse_import_entries(data: &str) -> Result<Vec<RawImportEntry>, CustomSitesError> {
    let trimmed = data.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_import_json(trimmed);
    }
    let mut entries = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, domains_input) = split_text_entry(line);
        let label = name.clone().unwrap_or_else(|| line.to_owned());
        entries.push(RawImportEntry::Entry {
            name,
            kind: CustomSiteKind::Site,
            domains_input,
            enabled: true,
            label: short_entry(&label),
        });
    }
    Ok(entries)
}

fn parse_import_json(text: &str) -> Result<Vec<RawImportEntry>, CustomSitesError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| CustomSitesError::InvalidImport(format!("некорректный JSON: {error}")))?;
    let Some(object) = value.as_object() else {
        return Err(CustomSitesError::InvalidImport(
            "ожидается JSON-объект {\"schema_version\":1,\"sites\":[...]}".to_owned(),
        ));
    };
    if let Some(version) = object.get("schema_version") {
        let Some(version) = version.as_u64() else {
            return Err(CustomSitesError::InvalidImport(
                "поле schema_version должно быть числом".to_owned(),
            ));
        };
        if version != u64::from(CUSTOM_SITES_SCHEMA_VERSION) {
            return Err(CustomSitesError::InvalidImport(format!(
                "неподдерживаемая версия schema_version={version} (ожидается {CUSTOM_SITES_SCHEMA_VERSION})"
            )));
        }
    }
    let Some(sites) = object.get("sites").and_then(serde_json::Value::as_array) else {
        return Err(CustomSitesError::InvalidImport(
            "в JSON нет массива sites".to_owned(),
        ));
    };
    let mut entries = Vec::with_capacity(sites.len());
    for item in sites {
        match parse_import_json_entry(item) {
            Ok(entry) => entries.push(entry),
            Err((entry, reason)) => entries.push(RawImportEntry::Invalid { entry, reason }),
        }
    }
    Ok(entries)
}

fn parse_import_json_entry(value: &serde_json::Value) -> Result<RawImportEntry, (String, String)> {
    let Some(object) = value.as_object() else {
        return Err((
            short_entry(&value.to_string()),
            "запись должна быть JSON-объектом".to_owned(),
        ));
    };
    let raw_name = match object.get("name") {
        Some(serde_json::Value::String(name)) => name.clone(),
        Some(_) => {
            return Err((
                short_entry(&value.to_string()),
                "поле name должно быть строкой".to_owned(),
            ));
        }
        None => {
            return Err((
                short_entry(&value.to_string()),
                "не указано название записи (name)".to_owned(),
            ));
        }
    };
    let label = if raw_name.trim().is_empty() {
        short_entry(&value.to_string())
    } else {
        short_entry(&raw_name)
    };
    let kind = match object.get("kind") {
        None | Some(serde_json::Value::Null) => CustomSiteKind::Site,
        Some(serde_json::Value::String(kind)) => match kind.as_str() {
            "site" => CustomSiteKind::Site,
            "app" => CustomSiteKind::App,
            other => {
                return Err((
                    label,
                    format!(
                        "неизвестный тип записи «{}» (ожидается site или app)",
                        short_entry(other)
                    ),
                ));
            }
        },
        Some(_) => {
            return Err((
                label,
                "поле kind должно быть строкой site или app".to_owned(),
            ));
        }
    };
    let enabled = match object.get("enabled") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(_) => {
            return Err((label, "поле enabled должно быть true или false".to_owned()));
        }
    };
    let domains_input = match object.get("domains") {
        Some(serde_json::Value::Array(items)) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let Some(domain) = item.as_str() else {
                    return Err((label, "поле domains должно быть массивом строк".to_owned()));
                };
                parts.push(domain.to_owned());
            }
            parts.join("\n")
        }
        Some(serde_json::Value::String(domains)) => domains.clone(),
        Some(_) => {
            return Err((
                label,
                "поле domains должно быть массивом строк или строкой".to_owned(),
            ));
        }
        None => {
            return Err((label, "не указаны домены (domains)".to_owned()));
        }
    };
    Ok(RawImportEntry::Entry {
        name: Some(raw_name),
        kind,
        domains_input,
        enabled,
        label,
    })
}

/// Статические пресеты «Мои сайты и приложения».
///
/// Только домены (без обещания обхода IP-блоков); домены проходят [`parse_domains`]
/// и не являются protected. Для Instagram/Facebook добавлено предупреждение о
/// возможном IP-блоке.
pub fn custom_site_presets() -> Vec<CustomSitePreset> {
    vec![
        CustomSitePreset {
            id: "rutracker".to_owned(),
            name: "RuTracker".to_owned(),
            description: "Торрент-трекер и зеркала".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec![
                "rutracker.org".to_owned(),
                "rutracker.net".to_owned(),
                "rutracker.ru".to_owned(),
                "rutracker.cc".to_owned(),
            ],
            warning: None,
        },
        CustomSitePreset {
            id: "instagram-facebook".to_owned(),
            name: "Instagram / Facebook".to_owned(),
            description: "Instagram, Facebook, Messenger и WhatsApp".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec![
                "instagram.com".to_owned(),
                "cdninstagram.com".to_owned(),
                "facebook.com".to_owned(),
                "fbcdn.net".to_owned(),
                "messenger.com".to_owned(),
                "whatsapp.com".to_owned(),
                "whatsapp.net".to_owned(),
            ],
            warning: Some(
                "Серверы могут быть заблокированы по IP — DPI по имени не поможет, нужен резервный туннель (WARP/VPN)"
                    .to_owned(),
            ),
        },
        CustomSitePreset {
            id: "spotify".to_owned(),
            name: "Spotify".to_owned(),
            description: "Музыкальный сервис Spotify".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec![
                "spotify.com".to_owned(),
                "scdn.co".to_owned(),
                "spotifycdn.com".to_owned(),
            ],
            warning: None,
        },
        CustomSitePreset {
            id: "patreon".to_owned(),
            name: "Patreon".to_owned(),
            description: "Платформа Patreon".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec![
                "patreon.com".to_owned(),
                "patreonusercontent.com".to_owned(),
            ],
            warning: None,
        },
    ]
}

/// Результат `custom_sites.presets`.
pub fn custom_site_presets_result() -> CustomSitePresetsResult {
    CustomSitePresetsResult {
        presets: custom_site_presets(),
    }
}

/// Хранилище записей «Мои сайты и приложения» и синхронизация hostlist.
#[derive(Debug, Clone)]
pub struct CustomSitesStore {
    store_path: PathBuf,
    user_list_path: PathBuf,
    sites: Vec<CustomSiteView>,
    notices: Vec<String>,
}

impl CustomSitesStore {
    /// Открывает хранилище в `%ProgramData%\Perehod\custom-sites.json` и вычисляет
    /// путь `list-general-user.txt` по манифесту движков (или пути по умолчанию).
    pub fn open(paths: &DaemonPaths, manifest: Option<&EngineManifest>) -> Self {
        let store_path = paths.program_data().join(CUSTOM_SITES_FILE_NAME);
        let user_list_path = resolve_lists_dir(paths, manifest).join(USER_LIST_FILE_NAME);
        Self::open_at(store_path, user_list_path)
    }

    /// Открывает хранилище по явным путям (используется в тестах).
    pub fn open_at(store_path: impl Into<PathBuf>, user_list_path: impl Into<PathBuf>) -> Self {
        let mut store = Self {
            store_path: store_path.into(),
            user_list_path: user_list_path.into(),
            sites: Vec::new(),
            notices: Vec::new(),
        };
        store.load();
        store
    }

    fn load(&mut self) {
        let path = &self.store_path;
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                let notice = format!(
                    "не удалось прочитать custom-sites.json ({}): {error} — используется пустой список",
                    path.display()
                );
                tracing::warn!("{notice}");
                self.notices.push(notice);
                return;
            }
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let stored: StoredCustomSites = match serde_json::from_str(text) {
            Ok(stored) => stored,
            Err(error) => {
                let notice =
                    format!("custom-sites.json повреждён ({error}) — используется пустой список");
                tracing::warn!("{notice}");
                self.notices.push(notice);
                return;
            }
        };
        if stored.schema_version != CUSTOM_SITES_SCHEMA_VERSION {
            let notice = format!(
                "custom-sites.json: неподдерживаемая версия schema_version={} (ожидается {CUSTOM_SITES_SCHEMA_VERSION}) — используется пустой список",
                stored.schema_version
            );
            tracing::warn!("{notice}");
            self.notices.push(notice);
            return;
        }
        self.sites = stored.sites;
    }

    /// Загруженные записи в порядке хранения.
    pub fn sites(&self) -> &[CustomSiteView] {
        &self.sites
    }

    /// Результат для IPC `custom_sites.list`.
    pub fn list(&self) -> CustomSitesListResult {
        CustomSitesListResult {
            sites: self.sites.clone(),
        }
    }

    /// Предупреждения, возникшие при загрузке хранилища (для лога).
    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    /// Путь к файлу `custom-sites.json`.
    pub fn store_path(&self) -> &Path {
        &self.store_path
    }

    /// Путь к `list-general-user.txt`.
    pub fn user_list_path(&self) -> &Path {
        &self.user_list_path
    }

    /// Находит запись по идентификатору.
    pub fn get(&self, id: &str) -> Option<&CustomSiteView> {
        self.sites.iter().find(|site| site.id == id)
    }

    /// Суммарное число доменов во всех записях (включая выключенные).
    pub fn total_domains(&self) -> usize {
        self.sites.iter().map(|site| site.domains.len()).sum()
    }

    /// Ищет домен из `domains`, уже занятый другой записью (включая выключенные).
    fn find_duplicate_domain(
        &self,
        domains: &[String],
        exclude_id: Option<&str>,
    ) -> Option<(String, String)> {
        for domain in domains {
            for site in &self.sites {
                if Some(site.id.as_str()) == exclude_id {
                    continue;
                }
                if site.domains.iter().any(|existing| existing == domain) {
                    return Some((domain.clone(), site.name.clone()));
                }
            }
        }
        None
    }

    /// Проверяет имя записи по общим правилам (trim, 1..=80 символов).
    fn validate_name(name: &str) -> Result<String, CustomSitesError> {
        let trimmed = name.trim();
        let len = trimmed.chars().count();
        if len == 0 || len > MAX_NAME_CHARS {
            return Err(CustomSitesError::InvalidName {
                max: MAX_NAME_CHARS,
            });
        }
        Ok(trimmed.to_owned())
    }

    /// Добавляет запись, сохраняет JSON и синхронизирует hostlist.
    pub fn add(
        &mut self,
        name: &str,
        kind: CustomSiteKind,
        domains_input: &str,
        enabled: Option<bool>,
    ) -> Result<CustomSiteResult, CustomSitesError> {
        let name = Self::validate_name(name)?;
        let domains = parse_domains(domains_input)?;
        if self.sites.len() >= MAX_SITES {
            return Err(CustomSitesError::TooManySites { max: MAX_SITES });
        }
        if let Some((domain, site_name)) = self.find_duplicate_domain(&domains, None) {
            return Err(CustomSitesError::DuplicateDomain { domain, site_name });
        }
        if self.total_domains() + domains.len() > MAX_TOTAL_DOMAINS {
            return Err(CustomSitesError::TooManyTotalDomains {
                max: MAX_TOTAL_DOMAINS,
            });
        }
        let site = CustomSiteView {
            id: next_site_id(&self.sites),
            name,
            kind,
            domains,
            enabled: enabled.unwrap_or(true),
        };
        self.sites.push(site.clone());
        if let Err(error) = self.persist() {
            self.sites.pop();
            return Err(error);
        }
        self.sync_user_list_logged("add");
        Ok(CustomSiteResult {
            site,
            sites: self.sites.clone(),
        })
    }

    /// Частично обновляет запись: переданные поля валидируются и заменяются,
    /// отсутствующие остаются. Если значения не изменились — файл/hostlist не
    /// переписываются (`changed = false`).
    pub fn update(
        &mut self,
        id: &str,
        name: Option<&str>,
        kind: Option<CustomSiteKind>,
        domains_input: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<CustomSiteUpdateOutcome, CustomSitesError> {
        let Some(index) = self.sites.iter().position(|site| site.id == id) else {
            return Err(CustomSitesError::NotFound { id: id.to_owned() });
        };
        let current = self.sites[index].clone();
        let mut desired = current.clone();
        if let Some(name) = name {
            desired.name = Self::validate_name(name)?;
        }
        if let Some(kind) = kind {
            desired.kind = kind;
        }
        if let Some(domains_input) = domains_input {
            let domains = parse_domains(domains_input)?;
            if let Some((domain, site_name)) = self.find_duplicate_domain(&domains, Some(id)) {
                return Err(CustomSitesError::DuplicateDomain { domain, site_name });
            }
            let other_total = self.total_domains().saturating_sub(current.domains.len());
            if other_total + domains.len() > MAX_TOTAL_DOMAINS {
                return Err(CustomSitesError::TooManyTotalDomains {
                    max: MAX_TOTAL_DOMAINS,
                });
            }
            desired.domains = domains;
        }
        if let Some(enabled) = enabled {
            desired.enabled = enabled;
        }
        if desired == current {
            return Ok(CustomSiteUpdateOutcome {
                result: CustomSiteResult {
                    site: current,
                    sites: self.sites.clone(),
                },
                changed: false,
            });
        }
        self.sites[index] = desired.clone();
        if let Err(error) = self.persist() {
            self.sites[index] = current;
            return Err(error);
        }
        self.sync_user_list_logged("update");
        Ok(CustomSiteUpdateOutcome {
            result: CustomSiteResult {
                site: desired,
                sites: self.sites.clone(),
            },
            changed: true,
        })
    }

    /// Экспортирует все записи: pretty JSON (`{"schema_version":1,"sites":[...]}`)
    /// и человекочитаемый текст `Название: domain1, domain2` (по строке на запись).
    pub fn export(&self) -> CustomSiteExportResult {
        let stored = StoredCustomSites {
            schema_version: CUSTOM_SITES_SCHEMA_VERSION,
            sites: self.sites.clone(),
        };
        let json = serde_json::to_string_pretty(&stored).unwrap_or_else(|_| {
            format!("{{\"schema_version\":{CUSTOM_SITES_SCHEMA_VERSION},\"sites\":[]}}")
        });
        let mut text = String::new();
        for site in &self.sites {
            // Переводы строк в названии заменяем пробелом, чтобы формат «по строке
            // на запись» оставался импортируемым (JSON хранит исходное имя точно).
            let name = site.name.replace(['\r', '\n'], " ");
            text.push_str(&format!("{}: {}\n", name, site.domains.join(", ")));
        }
        CustomSiteExportResult {
            json,
            text,
            count: self.sites.len() as u32,
        }
    }

    /// Импортирует записи из JSON (`{"schema_version":1,"sites":[...]}` или
    /// `{"sites":[...]}`) либо из текста: по строке на запись
    /// `Название: domain1, domain2`, либо просто список доменов.
    ///
    /// Невалидные/дублирующиеся/превышающие лимиты записи пропускаются с
    /// причиной (не роняя весь импорт). Валидные новые записи добавляются одной
    /// мутацией (persist + sync hostlist один раз); если ничего не добавлено,
    /// файлы не переписываются.
    pub fn import(&mut self, data: &str) -> Result<CustomSiteImportResult, CustomSitesError> {
        let entries = parse_import_entries(data)?;
        let mut added = 0u32;
        let mut reasons: Vec<CustomSiteImportSkip> = Vec::new();
        let mut new_sites: Vec<CustomSiteView> = Vec::new();
        let mut used: HashMap<String, String> = HashMap::new();
        for site in &self.sites {
            for domain in &site.domains {
                used.entry(domain.clone())
                    .or_insert_with(|| site.name.clone());
            }
        }
        let mut total_domains = self.total_domains();
        for raw in entries {
            let (label, name, kind, domains_input, enabled) = match raw {
                RawImportEntry::Invalid { entry, reason } => {
                    reasons.push(CustomSiteImportSkip { entry, reason });
                    continue;
                }
                RawImportEntry::Entry {
                    name,
                    kind,
                    domains_input,
                    enabled,
                    label,
                } => (label, name, kind, domains_input, enabled),
            };
            let (name, domains) = match name.as_deref() {
                Some(raw_name) => {
                    let name = match Self::validate_name(raw_name) {
                        Ok(name) => name,
                        Err(error) => {
                            reasons.push(CustomSiteImportSkip {
                                entry: short_entry(&label),
                                reason: error.to_string(),
                            });
                            continue;
                        }
                    };
                    let domains = match parse_domains(&domains_input) {
                        Ok(domains) => domains,
                        Err(error) => {
                            reasons.push(CustomSiteImportSkip {
                                entry: short_entry(&label),
                                reason: error.to_string(),
                            });
                            continue;
                        }
                    };
                    (name, domains)
                }
                None => {
                    let domains = match parse_domains(&domains_input) {
                        Ok(domains) => domains,
                        Err(error) => {
                            reasons.push(CustomSiteImportSkip {
                                entry: short_entry(&label),
                                reason: error.to_string(),
                            });
                            continue;
                        }
                    };
                    let first = domains.first().cloned().unwrap_or_default();
                    let name = if !first.is_empty() && first.chars().count() <= MAX_NAME_CHARS {
                        first
                    } else {
                        "Импорт".to_owned()
                    };
                    (name, domains)
                }
            };
            if self.sites.len() + new_sites.len() >= MAX_SITES {
                reasons.push(CustomSiteImportSkip {
                    entry: short_entry(&label),
                    reason: CustomSitesError::TooManySites { max: MAX_SITES }.to_string(),
                });
                continue;
            }
            if total_domains + domains.len() > MAX_TOTAL_DOMAINS {
                reasons.push(CustomSiteImportSkip {
                    entry: short_entry(&label),
                    reason: CustomSitesError::TooManyTotalDomains {
                        max: MAX_TOTAL_DOMAINS,
                    }
                    .to_string(),
                });
                continue;
            }
            let duplicate = domains.iter().find_map(|domain| {
                used.get(domain)
                    .map(|site_name| (domain.clone(), site_name.clone()))
            });
            if let Some((domain, site_name)) = duplicate {
                reasons.push(CustomSiteImportSkip {
                    entry: short_entry(&label),
                    reason: CustomSitesError::DuplicateDomain { domain, site_name }.to_string(),
                });
                continue;
            }
            let mut all = self.sites.clone();
            all.extend(new_sites.iter().cloned());
            let site = CustomSiteView {
                id: next_site_id(&all),
                name: name.clone(),
                kind,
                domains: domains.clone(),
                enabled,
            };
            for domain in &domains {
                used.insert(domain.clone(), name.clone());
            }
            total_domains += domains.len();
            new_sites.push(site);
            added += 1;
        }
        let skipped = reasons.len() as u32;
        if !new_sites.is_empty() {
            let original_len = self.sites.len();
            self.sites.extend(new_sites);
            if let Err(error) = self.persist() {
                self.sites.truncate(original_len);
                return Err(error);
            }
            self.sync_user_list_logged("import");
        }
        tracing::info!("custom_sites: импорт завершён: добавлено {added}, пропущено {skipped}");
        Ok(CustomSiteImportResult {
            added,
            skipped,
            reasons,
            sites: self.sites.clone(),
        })
    }

    /// Удаляет запись по id, сохраняет JSON и синхронизирует hostlist.
    pub fn remove(&mut self, id: &str) -> Result<CustomSitesListResult, CustomSitesError> {
        let Some(index) = self.sites.iter().position(|site| site.id == id) else {
            return Err(CustomSitesError::NotFound { id: id.to_owned() });
        };
        let removed = self.sites.remove(index);
        if let Err(error) = self.persist() {
            self.sites.insert(index, removed);
            return Err(error);
        }
        self.sync_user_list_logged("remove");
        Ok(self.list())
    }

    /// Меняет включённость записи, сохраняет JSON и синхронизирует hostlist.
    pub fn set_enabled(
        &mut self,
        id: &str,
        enabled: bool,
    ) -> Result<CustomSiteResult, CustomSitesError> {
        let Some(site) = self.sites.iter_mut().find(|site| site.id == id) else {
            return Err(CustomSitesError::NotFound { id: id.to_owned() });
        };
        let previous = site.enabled;
        site.enabled = enabled;
        let site_view = site.clone();
        if let Err(error) = self.persist() {
            if let Some(site) = self.sites.iter_mut().find(|site| site.id == id) {
                site.enabled = previous;
            }
            return Err(error);
        }
        self.sync_user_list_logged("set_enabled");
        Ok(CustomSiteResult {
            site: site_view,
            sites: self.sites.clone(),
        })
    }

    /// Домены включённых записей в порядке записей (дубли между записями убираются).
    pub fn enabled_domains(&self) -> Vec<String> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut result = Vec::new();
        for site in self.sites.iter().filter(|site| site.enabled) {
            for domain in &site.domains {
                if seen.insert(domain.as_str()) {
                    result.push(domain.clone());
                }
            }
        }
        result
    }

    /// Синхронизирует `list-general-user.txt` с текущим списком записей.
    ///
    /// Если каталога `lists` нет — возвращает [`UserListSyncOutcome::SkippedMissingDir`]
    /// (не ошибка). Файл пишется атомарно в UTF-8 без BOM.
    pub fn sync_user_list(&self) -> Result<UserListSyncOutcome, CustomSitesError> {
        let Some(dir) = self.user_list_path.parent() else {
            return Ok(UserListSyncOutcome::SkippedMissingDir {
                dir: self.user_list_path.clone(),
            });
        };
        if !dir.is_dir() {
            return Ok(UserListSyncOutcome::SkippedMissingDir {
                dir: dir.to_path_buf(),
            });
        }
        let existing = match fs::read(&self.user_list_path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(CustomSitesError::Io {
                    path: self.user_list_path.display().to_string(),
                    reason: error.to_string(),
                });
            }
        };
        let domains = self.enabled_domains();
        let desired = build_user_list_content(existing.as_deref(), &domains);
        let path = self.user_list_path.clone();
        if existing.as_deref() != Some(desired.as_bytes()) {
            write_atomic(&path, desired.as_bytes())?;
        }
        Ok(UserListSyncOutcome::Synced { path })
    }

    fn sync_user_list_logged(&self, action: &str) {
        match self.sync_user_list() {
            Ok(UserListSyncOutcome::Synced { .. }) => {
                tracing::debug!("custom_sites: hostlist синхронизирован после {action}");
            }
            Ok(UserListSyncOutcome::SkippedMissingDir { dir }) => {
                tracing::debug!(
                    "custom_sites: каталог списков не найден ({}), hostlist не обновлён",
                    dir.display()
                );
            }
            Err(error) => {
                tracing::warn!(
                    "custom_sites: не удалось обновить list-general-user.txt после {action}: {error}"
                );
            }
        }
    }

    fn persist(&self) -> Result<(), CustomSitesError> {
        let stored = StoredCustomSites {
            schema_version: CUSTOM_SITES_SCHEMA_VERSION,
            sites: self.sites.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|error| CustomSitesError::Json(error.to_string()))?;
        bytes.push(b'\n');
        write_atomic(&self.store_path, &bytes)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CustomSitesError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| CustomSitesError::Io {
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
    let result = (|| -> Result<(), CustomSitesError> {
        let mut file = File::create(&temp_path).map_err(|error| CustomSitesError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        file.write_all(bytes)
            .map_err(|error| CustomSitesError::Io {
                path: temp_path.display().to_string(),
                reason: error.to_string(),
            })?;
        file.sync_all().map_err(|error| CustomSitesError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        drop(file);
        // На Windows `std::fs::rename` заменяет существующий файл (MoveFileExW).
        fs::rename(&temp_path, path).map_err(|error| CustomSitesError::Io {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct TempDir {
        root: PathBuf,
        lists: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "perehod-daemon-custom-sites-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let lists = root
                .join("Perehod")
                .join("engines")
                .join("zapret")
                .join("2.0.0")
                .join("lists");
            fs::create_dir_all(root.join("Perehod")).expect("temp root");
            Self { root, lists }
        }

        fn with_lists_dir(tag: &str) -> Self {
            let dir = Self::new(tag);
            fs::create_dir_all(&dir.lists).expect("lists dir");
            dir
        }

        fn store(&self) -> CustomSitesStore {
            self.store_with_lists(Some(&self.lists))
        }

        fn store_with_lists(&self, lists: Option<&Path>) -> CustomSitesStore {
            let store_path = self.root.join("Perehod").join(CUSTOM_SITES_FILE_NAME);
            let user_list = lists
                .map(|dir| dir.join(USER_LIST_FILE_NAME))
                .unwrap_or_else(|| self.lists.join(USER_LIST_FILE_NAME));
            CustomSitesStore::open_at(store_path, user_list)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn parse_domains_normalizes_urls_wildcards_www_and_dedupes() {
        assert_eq!(
            parse_domains("https://www.Example.com/path?x=1").unwrap(),
            vec!["example.com".to_owned()]
        );
        assert_eq!(
            parse_domains("http://sub.example.com:8080/").unwrap(),
            vec!["sub.example.com".to_owned()]
        );
        assert_eq!(
            parse_domains("*.example.org").unwrap(),
            vec!["example.org".to_owned()]
        );
        assert_eq!(
            parse_domains("*.sub.example.org").unwrap(),
            vec!["sub.example.org".to_owned()]
        );
        assert_eq!(
            parse_domains("Example.COM., https://example.com/x; other.io\nfoo.bar\tbaz.qux")
                .unwrap(),
            vec![
                "example.com".to_owned(),
                "other.io".to_owned(),
                "foo.bar".to_owned(),
                "baz.qux".to_owned()
            ]
        );
        // Дубли внутри записи убираются с сохранением порядка.
        assert_eq!(
            parse_domains("a.example.com, https://www.a.example.com/").unwrap(),
            vec!["a.example.com".to_owned()]
        );
        assert_eq!(
            parse_domains("https://www.example.com").unwrap(),
            vec!["example.com".to_owned()]
        );
    }

    #[test]
    fn parse_domains_rejects_bad_inputs() {
        for ip in ["1.2.3.4", "http://1.2.3.4/x", "2001:db8::1", "[::1]"] {
            let error = parse_domains(ip).unwrap_err();
            assert!(
                matches!(error, CustomSitesError::IpAddress { .. }),
                "{ip}: {error:?}"
            );
            assert!(error.to_string().contains("IP-адреса"), "{error}");
        }

        let error = parse_domains("пример.рф").unwrap_err();
        assert!(matches!(error, CustomSitesError::NonAscii { .. }));
        assert!(error.to_string().contains("punycode"));
        assert!(error.to_string().contains("латиницу"));

        for bad in [
            "-bad.com",
            "bad-.com",
            "a..com",
            "bad_host.com",
            "example",
            "example.c",
            "example.123",
            "example.c0m",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.com", vec!["a".repeat(60); 5].join(".")),
            "localhost",
        ] {
            let error = parse_domains(bad).unwrap_err();
            assert!(
                matches!(error, CustomSitesError::InvalidDomain { .. }),
                "{bad}: {error:?}"
            );
        }

        for empty in ["", "   ", " , ; \n\t"] {
            assert!(matches!(
                parse_domains(empty).unwrap_err(),
                CustomSitesError::EmptyDomains
            ));
        }
    }

    #[test]
    fn parse_domains_rejects_protected_domains_by_exact_and_suffix_match() {
        for protected in [
            "github.com",
            "api.github.com",
            "https://api.github.com/repos",
            "sub.github.com",
            "opencode.ai",
            "www.yandex.ru",
            "raw.githubusercontent.com",
        ] {
            let error = parse_domains(protected).unwrap_err();
            assert!(
                matches!(error, CustomSitesError::ProtectedDomain { .. }),
                "{protected}: {error:?}"
            );
            assert!(error
                .to_string()
                .contains("относится к контрольным сервисам и всегда идёт напрямую"));
        }
        // Похожие, но не protected домены разрешены.
        assert_eq!(
            parse_domains("notgithub.com").unwrap(),
            vec!["notgithub.com".to_owned()]
        );
        assert_eq!(
            parse_domains("github.com.example.org").unwrap(),
            vec!["github.com.example.org".to_owned()]
        );
    }

    #[test]
    fn parse_domains_enforces_per_record_limit() {
        let domains: Vec<String> = (0..=MAX_DOMAINS_PER_SITE)
            .map(|index| format!("d{index}.example.com"))
            .collect();
        let input = domains.join("\n");
        let error = parse_domains(&input).unwrap_err();
        assert!(matches!(
            error,
            CustomSitesError::TooManyDomains {
                max: MAX_DOMAINS_PER_SITE
            }
        ));
        let exact: Vec<String> = domains[..MAX_DOMAINS_PER_SITE].to_vec();
        assert_eq!(
            parse_domains(&exact.join(",")).unwrap().len(),
            MAX_DOMAINS_PER_SITE
        );
    }

    #[test]
    fn add_validates_name_and_generates_unique_ids() {
        let dir = TempDir::new("ids");
        let mut store = dir.store();
        let empty = store
            .add("   ", CustomSiteKind::Site, "example.com", None)
            .unwrap_err();
        assert!(matches!(empty, CustomSitesError::InvalidName { .. }));
        let too_long = store
            .add(
                &"x".repeat(MAX_NAME_CHARS + 1),
                CustomSiteKind::Site,
                "example.com",
                None,
            )
            .unwrap_err();
        assert!(matches!(too_long, CustomSitesError::InvalidName { .. }));

        let first = store
            .add("  Example  ", CustomSiteKind::Site, "example.com", None)
            .unwrap();
        assert_eq!(first.site.id, "custom-1");
        assert_eq!(first.site.name, "Example");
        assert_eq!(first.site.kind, CustomSiteKind::Site);
        assert!(first.site.enabled);
        let second = store
            .add("App", CustomSiteKind::App, "app.example.org", Some(false))
            .unwrap();
        assert_eq!(second.site.id, "custom-2");
        assert!(!second.site.enabled);
        assert_eq!(second.sites.len(), 2);

        let removed = store.remove("custom-1").unwrap();
        assert_eq!(removed.sites.len(), 1);
        let third = store
            .add("Third", CustomSiteKind::Site, "third.example.net", None)
            .unwrap();
        assert_eq!(third.site.id, "custom-3");
        assert!(matches!(
            store.remove("custom-1").unwrap_err(),
            CustomSitesError::NotFound { .. }
        ));
    }

    #[test]
    fn add_enforces_max_sites_limit() {
        let dir = TempDir::new("limit-sites");
        let mut store = dir.store();
        for index in 0..MAX_SITES {
            store
                .add(
                    &format!("Site {index}"),
                    CustomSiteKind::Site,
                    &format!("s{index}.example.com"),
                    None,
                )
                .unwrap();
        }
        let error = store
            .add("One more", CustomSiteKind::Site, "more.example.com", None)
            .unwrap_err();
        assert!(matches!(
            error,
            CustomSitesError::TooManySites { max: MAX_SITES }
        ));
    }

    #[test]
    fn store_persists_json_and_survives_restart() {
        let dir = TempDir::new("persist");
        let mut store = dir.store();
        let added = store
            .add(
                "YouTube",
                CustomSiteKind::App,
                "https://www.youtube.com/, googlevideo.com",
                None,
            )
            .unwrap();
        assert_eq!(added.site.id, "custom-1");
        let raw = fs::read_to_string(store.store_path()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["sites"][0]["id"], "custom-1");
        assert_eq!(value["sites"][0]["name"], "YouTube");
        assert_eq!(value["sites"][0]["kind"], "app");
        assert_eq!(
            value["sites"][0]["domains"],
            serde_json::json!(["youtube.com", "googlevideo.com"])
        );
        assert_eq!(value["sites"][0]["enabled"], true);
        // Временных файлов не осталось.
        let names: Vec<String> = fs::read_dir(dir.root.join("Perehod"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![CUSTOM_SITES_FILE_NAME.to_owned()]);

        let reopened = dir.store();
        assert_eq!(reopened.sites().len(), 1);
        assert_eq!(reopened.sites()[0], added.site);
        assert!(reopened.notices().is_empty());
    }

    #[test]
    fn corrupt_or_unsupported_store_falls_back_to_empty_with_notice() {
        let dir = TempDir::new("corrupt");
        let store_path = dir.root.join("Perehod").join(CUSTOM_SITES_FILE_NAME);
        fs::write(&store_path, b"{not json").unwrap();
        let store = dir.store();
        assert!(store.sites().is_empty());
        assert_eq!(store.notices().len(), 1);

        fs::write(&store_path, br#"{"schema_version":2,"sites":[]}"#).unwrap();
        let store = dir.store();
        assert!(store.sites().is_empty());
        assert!(store.notices()[0].contains("schema_version=2"));
    }

    #[test]
    fn sync_skips_without_lists_dir_but_add_succeeds() {
        let dir = TempDir::new("no-lists");
        let mut store = dir.store();
        let added = store
            .add("Example", CustomSiteKind::Site, "example.com", None)
            .unwrap();
        assert_eq!(added.site.id, "custom-1");
        assert!(store.store_path().is_file());
        assert!(!dir.lists.exists());
        let outcome = store.sync_user_list().unwrap();
        assert_eq!(
            outcome,
            UserListSyncOutcome::SkippedMissingDir {
                dir: dir.lists.clone()
            }
        );
        assert!(!dir.lists.exists());
    }

    #[test]
    fn sync_creates_file_with_base_co_uk_and_no_bom() {
        let dir = TempDir::with_lists_dir("create");
        let store = dir.store();
        assert_eq!(
            store.sync_user_list().unwrap(),
            UserListSyncOutcome::Synced {
                path: dir.lists.join(USER_LIST_FILE_NAME)
            }
        );
        let bytes = fs::read(dir.lists.join(USER_LIST_FILE_NAME)).unwrap();
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert_eq!(String::from_utf8(bytes).unwrap(), "co.uk\n");
    }

    #[test]
    fn sync_preserves_manual_lines_and_managed_block_lifecycle() {
        let dir = TempDir::with_lists_dir("lifecycle");
        let list_path = dir.lists.join(USER_LIST_FILE_NAME);
        fs::write(&list_path, b"# my manual list\nmanual.example.com\n").unwrap();
        let mut store = dir.store();

        let added = store
            .add(
                "Example",
                CustomSiteKind::Site,
                "one.example.com, two.example.com",
                None,
            )
            .unwrap();
        let id = added.site.id.clone();
        let content = fs::read_to_string(&list_path).unwrap();
        assert_eq!(
            content,
            "co.uk\n# my manual list\nmanual.example.com\n# >>> Perehod custom domains\none.example.com\ntwo.example.com\n# <<< Perehod custom domains\n"
        );

        // Повторная синхронизация идемпотентна (блок не дублируется).
        store.sync_user_list().unwrap();
        assert_eq!(fs::read_to_string(&list_path).unwrap(), content);
        store.sync_user_list().unwrap();
        assert_eq!(fs::read_to_string(&list_path).unwrap(), content);

        // Выключение убирает домены записи из блока, ручные строки остаются.
        store.set_enabled(&id, false).unwrap();
        let disabled = fs::read_to_string(&list_path).unwrap();
        assert!(!disabled.contains("one.example.com"));
        assert!(!disabled.contains(MANAGED_BLOCK_START));
        assert!(disabled.contains("# my manual list"));
        assert!(disabled.contains("manual.example.com"));
        assert!(disabled.contains("co.uk"));

        // Включение возвращает блок.
        store.set_enabled(&id, true).unwrap();
        let enabled = fs::read_to_string(&list_path).unwrap();
        assert!(enabled.contains(MANAGED_BLOCK_START));
        assert!(enabled.contains("one.example.com\ntwo.example.com"));
        assert!(enabled.ends_with("# <<< Perehod custom domains\n"));

        // Удаление записи убирает блок.
        store.remove(&id).unwrap();
        let removed = fs::read_to_string(&list_path).unwrap();
        assert!(!removed.contains(MANAGED_BLOCK_START));
        assert!(!removed.contains("one.example.com"));
        assert_eq!(removed, "co.uk\n# my manual list\nmanual.example.com\n");
    }

    #[test]
    fn sync_replaces_stale_block_and_keeps_existing_co_uk() {
        let dir = TempDir::with_lists_dir("replace");
        let list_path = dir.lists.join(USER_LIST_FILE_NAME);
        fs::write(
            &list_path,
            b"co.uk\nmanual.example.com\n# >>> Perehod custom domains\nstale.example.com\n# <<< Perehod custom domains\ntail.example.com\n",
        )
        .unwrap();
        let mut store = dir.store();
        store
            .add("Fresh", CustomSiteKind::Site, "fresh.example.com", None)
            .unwrap();
        let content = fs::read_to_string(&list_path).unwrap();
        assert_eq!(
            content,
            "co.uk\nmanual.example.com\ntail.example.com\n# >>> Perehod custom domains\nfresh.example.com\n# <<< Perehod custom domains\n"
        );
        // Нет дубля co.uk.
        assert_eq!(content.matches("co.uk").count(), 1);
    }

    #[test]
    fn sync_dedupes_domains_across_enabled_sites_in_order() {
        let dir = TempDir::with_lists_dir("order");
        let list_path = dir.lists.join(USER_LIST_FILE_NAME);
        // Дубликаты между записями больше нельзя создать через add/update, но
        // загруженный старый/ручной файл может их содержать — синхронизация
        // обязана схлопнуть домены в порядке записей.
        let store_path = dir.root.join("Perehod").join(CUSTOM_SITES_FILE_NAME);
        fs::write(
            &store_path,
            r#"{"schema_version":1,"sites":[
                {"id":"custom-1","name":"A","kind":"site","domains":["a.com","shared.com"],"enabled":true},
                {"id":"custom-2","name":"B","kind":"site","domains":["b.com","shared.com"],"enabled":true},
                {"id":"custom-3","name":"C","kind":"site","domains":["c.com"],"enabled":false}
            ]}"#,
        )
        .unwrap();
        let store = dir.store();
        store.sync_user_list().unwrap();
        let content = fs::read_to_string(&list_path).unwrap();
        assert!(content.contains(
            "# >>> Perehod custom domains\na.com\nshared.com\nb.com\n# <<< Perehod custom domains\n"
        ));
        assert!(!content.contains("c.com"));
    }

    #[test]
    fn add_and_update_reject_duplicate_and_total_limit() {
        let dir = TempDir::new("limits");
        let mut store = dir.store();
        store.add("A", CustomSiteKind::Site, "a.com", None).unwrap();
        let duplicate = store
            .add("B", CustomSiteKind::Site, "a.com", None)
            .unwrap_err();
        assert!(
            matches!(&duplicate, CustomSitesError::DuplicateDomain { domain, site_name }
                if domain == "a.com" && site_name == "A"),
            "{duplicate:?}"
        );
        assert!(duplicate
            .to_string()
            .contains("уже используется в записи «A»"));
        // Выключенная запись тоже занимает домен.
        store.set_enabled("custom-1", false).unwrap();
        assert!(matches!(
            store.add("B", CustomSiteKind::Site, "a.com", None),
            Err(CustomSitesError::DuplicateDomain { .. })
        ));

        // Суммарный лимит 2000 доменов: 40 записей по 50 = 2000.
        let mut big = TempDir::new("total-limit").store();
        for index in 0..40 {
            let domains: Vec<String> = (0..MAX_DOMAINS_PER_SITE)
                .map(|offset| format!("d{index}-{offset}.example.com"))
                .collect();
            big.add(
                &format!("Big {index}"),
                CustomSiteKind::Site,
                &domains.join(","),
                None,
            )
            .unwrap();
        }
        assert_eq!(big.total_domains(), MAX_TOTAL_DOMAINS);
        let error = big
            .add("Over", CustomSiteKind::Site, "over.example.com", None)
            .unwrap_err();
        assert!(matches!(
            error,
            CustomSitesError::TooManyTotalDomains {
                max: MAX_TOTAL_DOMAINS
            }
        ));
        assert!(error.to_string().contains("суммарный лимит доменов"));
    }

    #[test]
    fn update_is_partial_validates_and_reports_idempotence() {
        let dir = TempDir::with_lists_dir("update");
        let mut store = dir.store();
        let added = store
            .add("First", CustomSiteKind::Site, "first.example.com", None)
            .unwrap();
        store
            .add(
                "Second",
                CustomSiteKind::Site,
                "second.example.com",
                Some(false),
            )
            .unwrap();
        let id = added.site.id;

        // Частичное обновление: меняется только имя, остальное остаётся.
        let outcome = store
            .update(&id, Some("  Renamed  "), None, None, None)
            .unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.result.site.name, "Renamed");
        assert_eq!(outcome.result.site.domains, vec!["first.example.com"]);
        assert_eq!(outcome.result.site.kind, CustomSiteKind::Site);
        assert!(outcome.result.site.enabled);
        assert_eq!(outcome.result.sites.len(), 2);

        // Идемпотентность: те же значения → changed=false, без перезаписи.
        let noop = store
            .update(&id, Some("Renamed"), None, None, None)
            .unwrap();
        assert!(!noop.changed);
        assert_eq!(noop.result.site.name, "Renamed");

        // Домены: нормализация и проверка дубликатов с другими записями.
        let changed = store
            .update(
                &id,
                None,
                Some(CustomSiteKind::App),
                Some("https://www.Third.example.org/x, third.example.org"),
                Some(false),
            )
            .unwrap();
        assert!(changed.changed);
        assert_eq!(changed.result.site.kind, CustomSiteKind::App);
        assert_eq!(changed.result.site.domains, vec!["third.example.org"]);
        assert!(!changed.result.site.enabled);

        let duplicate = store
            .update(&id, None, None, Some("second.example.com"), None)
            .unwrap_err();
        assert!(
            matches!(&duplicate, CustomSitesError::DuplicateDomain { domain, site_name }
                if domain == "second.example.com" && site_name == "Second"),
            "{duplicate:?}"
        );
        // Тот же домен в той же записи — не дубликат с другой записью.
        assert!(store
            .update(&id, None, None, Some("third.example.org"), None)
            .is_ok());

        // Валидация имени/доменов и NotFound.
        assert!(matches!(
            store
                .update(&id, Some("   "), None, None, None)
                .unwrap_err(),
            CustomSitesError::InvalidName { .. }
        ));
        assert!(matches!(
            store
                .update(&id, None, None, Some("api.github.com"), None)
                .unwrap_err(),
            CustomSitesError::ProtectedDomain { .. }
        ));
        assert!(matches!(
            store
                .update("custom-999", None, None, None, None)
                .unwrap_err(),
            CustomSitesError::NotFound { .. }
        ));

        // Файл и hostlist отражают последнее состояние (выключенная запись не в hostlist).
        let reopened = dir.store();
        assert_eq!(reopened.sites()[0].name, "Renamed");
        assert_eq!(reopened.sites()[0].domains, vec!["third.example.org"]);
        assert!(!reopened.sites()[0].enabled);
        let content = fs::read_to_string(dir.lists.join(USER_LIST_FILE_NAME)).unwrap();
        assert!(!content.contains("third.example.org"));
        assert!(!content.contains("first.example.com"));
        assert!(!content.contains("second.example.com"));
        // Включение через update возвращает домены в hostlist.
        let enabled = store.update(&id, None, None, None, Some(true)).unwrap();
        assert!(enabled.changed);
        assert!(enabled.result.site.enabled);
        let content = fs::read_to_string(dir.lists.join(USER_LIST_FILE_NAME)).unwrap();
        assert!(content.contains("third.example.org"));
    }

    #[test]
    fn export_and_import_json_and_text_roundtrip() {
        let dir = TempDir::with_lists_dir("export-import");
        let mut store = dir.store();
        store
            .add(
                "Сайт: с двоеточием",
                CustomSiteKind::App,
                "one.example.com, two.example.com",
                None,
            )
            .unwrap();
        store
            .add("Off", CustomSiteKind::Site, "off.example.com", Some(false))
            .unwrap();
        let exported = store.export();
        assert_eq!(exported.count, 2);
        let json: serde_json::Value = serde_json::from_str(&exported.json).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["sites"].as_array().unwrap().len(), 2);
        assert_eq!(json["sites"][0]["name"], "Сайт: с двоеточием");
        assert_eq!(json["sites"][0]["kind"], "app");
        assert_eq!(
            exported.text,
            "Сайт: с двоеточием: one.example.com, two.example.com\nOff: off.example.com\n"
        );

        // JSON-раундтрип в пустое хранилище.
        let dir2 = TempDir::with_lists_dir("export-import-2");
        let mut target = dir2.store();
        let imported = target.import(&exported.json).unwrap();
        assert_eq!(imported.added, 2);
        assert_eq!(imported.skipped, 0);
        assert!(imported.reasons.is_empty());
        assert_eq!(imported.sites.len(), 2);
        assert_eq!(imported.sites[0].name, "Сайт: с двоеточием");
        assert_eq!(imported.sites[0].kind, CustomSiteKind::App);
        assert_eq!(
            imported.sites[0].domains,
            vec!["one.example.com", "two.example.com"]
        );
        assert!(!imported.sites[1].enabled);
        assert_eq!(imported.sites[0].id, "custom-1");
        assert_eq!(imported.sites[1].id, "custom-2");
        let content = fs::read_to_string(dir2.lists.join(USER_LIST_FILE_NAME)).unwrap();
        assert!(content.contains("one.example.com"));
        assert!(!content.contains("off.example.com"));

        // Текстовый раундтрип (имя с двоеточием разбирается по последнему «: »).
        let dir3 = TempDir::with_lists_dir("export-import-3");
        let mut target_text = dir3.store();
        let imported_text = target_text.import(&exported.text).unwrap();
        assert_eq!(imported_text.added, 2);
        assert_eq!(imported_text.skipped, 0);
        assert_eq!(imported_text.sites[0].name, "Сайт: с двоеточием");
        assert_eq!(
            imported_text.sites[0].domains,
            vec!["one.example.com", "two.example.com"]
        );
        assert_eq!(imported_text.sites[1].name, "Off");

        // Простой текст: комментарии/пустые строки, голые домены, разделители.
        let dir4 = TempDir::with_lists_dir("plain-text");
        let mut plain = dir4.store();
        let result = plain
            .import("# comment\n\nexample.com\nexample.org, example.net\nhttps://site.example/path\nName: a.example.com; b.example.com\n")
            .unwrap();
        assert_eq!(result.added, 4);
        assert_eq!(result.skipped, 0);
        assert_eq!(result.sites[0].name, "example.com");
        assert_eq!(result.sites[1].name, "example.org");
        assert_eq!(result.sites[1].domains, vec!["example.org", "example.net"]);
        assert_eq!(result.sites[2].name, "site.example");
        assert_eq!(result.sites[3].name, "Name");
        assert_eq!(
            result.sites[3].domains,
            vec!["a.example.com", "b.example.com"]
        );
    }

    #[test]
    fn import_reports_skips_duplicates_limits_and_bad_json_without_mutation() {
        let dir = TempDir::with_lists_dir("import-skips");
        let mut store = dir.store();
        store
            .add(
                "Existing",
                CustomSiteKind::Site,
                "existing.example.com",
                None,
            )
            .unwrap();
        let before = fs::read_to_string(store.store_path()).unwrap();
        let result = store
            .import(
                r#"{"schema_version":1,"sites":[
                    {"name":"Good","kind":"site","domains":["good.example.com"],"enabled":true},
                    {"name":"Dup existing","kind":"site","domains":["existing.example.com"]},
                    {"name":"Dup in import","kind":"site","domains":["http://some.example.com/x","https://www.some.example.com/"]},
                    {"name":"Dup in import 2","kind":"site","domains":["some.example.com"]},
                    {"name":"Bad protected","kind":"site","domains":["api.github.com"]},
                    {"name":"Bad ip","kind":"site","domains":["1.2.3.4"]},
                    {"name":"","kind":"site","domains":["empty-name.example.com"]},
                    {"name":"Wrong kind","kind":"vpn","domains":["x.example.com"]},
                    "not-an-object"
                ]}"#,
            )
            .unwrap();
        assert_eq!(result.added, 2, "Good + первый some.example.com");
        assert_eq!(result.skipped, 7);
        assert_eq!(result.reasons.len(), 7);
        assert_eq!(result.sites.len(), 3);
        assert_eq!(result.sites[1].name, "Good");
        assert_eq!(result.sites[2].name, "Dup in import");
        let reasons: Vec<&str> = result.reasons.iter().map(|r| r.reason.as_str()).collect();
        assert!(
            reasons[0].contains("уже используется в записи «Existing»"),
            "{reasons:?}"
        );
        assert!(
            reasons[1].contains("уже используется в записи «Dup in import»"),
            "{reasons:?}"
        );
        assert!(reasons[2].contains("контрольным сервисам"), "{reasons:?}");
        assert!(reasons[3].contains("IP-адреса"), "{reasons:?}");
        assert!(reasons[4].contains("от 1 до 80"), "{reasons:?}");
        assert!(reasons[5].contains("неизвестный тип записи"), "{reasons:?}");
        assert!(reasons[6].contains("JSON-объектом"), "{reasons:?}");
        for skip in &result.reasons {
            assert!(
                skip.entry.chars().count() <= 120,
                "entry too long: {}",
                skip.entry
            );
        }

        // Ничего не добавлено → файлы не переписаны (та же строка/содержимое).
        let after = fs::read_to_string(store.store_path()).unwrap();
        assert_ne!(before, after, "первый импорт добавил Good");
        let snapshot = after;
        let none = store.import("existing.example.com\n1.2.3.4\n").unwrap();
        assert_eq!(none.added, 0);
        assert_eq!(none.skipped, 2);
        assert_eq!(fs::read_to_string(store.store_path()).unwrap(), snapshot);

        // Битый JSON / чужая версия / не объект → BadRequest-класс, ничего не меняется.
        for bad in [
            "{broken",
            "[]",
            r#"{"schema_version":2,"sites":[]}"#,
            r#"{"sites":"no"}"#,
            r#"{"schema_version":1}"#,
        ] {
            let error = store.import(bad).unwrap_err();
            assert_eq!(error.error_code(), ErrorCode::BadRequest, "{bad}");
            assert!(
                error.to_string().contains("JSON")
                    || error.to_string().contains("schema_version")
                    || error.to_string().contains("sites")
                    || error.to_string().contains("объект"),
                "{bad}: {error}"
            );
        }
        assert_eq!(fs::read_to_string(store.store_path()).unwrap(), snapshot);

        // Пустой текст — Ok(added=0) без изменений.
        let empty = store.import(" \n# only comment\n").unwrap();
        assert_eq!(empty.added, 0);
        assert_eq!(empty.skipped, 0);
        assert_eq!(fs::read_to_string(store.store_path()).unwrap(), snapshot);
    }

    #[test]
    fn import_respects_max_sites_and_total_domains_limits() {
        // Лимит записей: 100 существующих + импорт новой → пропуск с причиной.
        let dir = TempDir::new("import-site-limit");
        let mut store = dir.store();
        for index in 0..MAX_SITES {
            store
                .add(
                    &format!("S{index}"),
                    CustomSiteKind::Site,
                    &format!("s{index}.example.com"),
                    None,
                )
                .unwrap();
        }
        let result = store
            .import("More: more.example.com\nexample.org\n")
            .unwrap();
        assert_eq!(result.added, 0);
        assert_eq!(result.skipped, 2);
        assert!(result
            .reasons
            .iter()
            .all(|skip| skip.reason.contains("лимит записей")));

        // Суммарный лимит доменов: 40×50 = 2000 уже занято.
        let dir2 = TempDir::new("import-total-limit");
        let mut big = dir2.store();
        for index in 0..40 {
            let domains: Vec<String> = (0..MAX_DOMAINS_PER_SITE)
                .map(|offset| format!("t{index}-{offset}.example.com"))
                .collect();
            big.add(
                &format!("Big {index}"),
                CustomSiteKind::Site,
                &domains.join(","),
                None,
            )
            .unwrap();
        }
        let result = big.import("Over: over.example.com\n").unwrap();
        assert_eq!(result.added, 0);
        assert_eq!(result.skipped, 1);
        assert!(result.reasons[0].reason.contains("суммарный лимит доменов"));
    }

    #[test]
    fn presets_domains_are_valid_unique_and_not_protected() {
        let presets = custom_site_presets();
        let ids: HashSet<&str> = presets.iter().map(|preset| preset.id.as_str()).collect();
        assert_eq!(ids.len(), presets.len(), "id пресетов уникальны");
        for required in ["rutracker", "instagram-facebook", "spotify", "patreon"] {
            assert!(ids.contains(required), "нет пресета {required}");
        }
        let mut all_domains = HashSet::new();
        for preset in &presets {
            assert!(!preset.name.trim().is_empty());
            assert!(!preset.description.trim().is_empty());
            assert!(!preset.domains.is_empty());
            for domain in &preset.domains {
                let parsed = parse_domains(domain).unwrap_or_else(|error| {
                    panic!("домен пресета {} ({domain}) невалиден: {error}", preset.id)
                });
                assert_eq!(&parsed[0], domain, "домены пресетов уже нормализованы");
                assert!(all_domains.insert(domain.clone()), "дубль домена {domain}");
            }
            let parsed_all = parse_domains(&preset.domains.join(",")).unwrap();
            assert_eq!(parsed_all, preset.domains);
        }
        let instagram = presets
            .iter()
            .find(|preset| preset.id == "instagram-facebook")
            .unwrap();
        assert!(instagram
            .warning
            .as_deref()
            .unwrap_or_default()
            .contains("резервный туннель"));
        for domain in [
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "messenger.com",
            "whatsapp.com",
            "whatsapp.net",
        ] {
            assert!(
                instagram.domains.iter().any(|item| item == domain),
                "{domain}"
            );
        }
        assert_eq!(custom_site_presets_result().presets.len(), presets.len());
    }

    #[test]
    fn open_uses_manifest_install_dir_or_default() {
        let dir = TempDir::new("manifest");
        let paths = DaemonPaths::from_bases(&dir.root.join("pd"), &dir.root.join("lad"));
        assert_eq!(
            resolve_lists_dir(&paths, None),
            paths
                .program_data()
                .join("engines")
                .join("zapret")
                .join("2.0.0")
                .join("lists")
        );
        let manifest: EngineManifest = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "updated_at": "2026-12-28",
            "engines": [{
                "id": "zapret",
                "version": "2.0.0",
                "url": "https://example.com/zapret.zip",
                "size": 1,
                "sha256": "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70",
                "license": "MIT",
                "archive": "zip",
                "archive_root": "zapret",
                "install_dir": "engines/zapret/2.0.0",
                "entry": "bin/winws2.exe",
                "source": "https://example.com/repo"
            }]
        }))
        .unwrap();
        assert_eq!(
            resolve_lists_dir(&paths, Some(&manifest)),
            paths.program_data().join("engines/zapret/2.0.0/lists")
        );
        let store = CustomSitesStore::open(&paths, Some(&manifest));
        assert_eq!(
            store.store_path(),
            paths.program_data().join(CUSTOM_SITES_FILE_NAME)
        );
        assert_eq!(
            store.user_list_path(),
            paths
                .program_data()
                .join("engines/zapret/2.0.0/lists")
                .join(USER_LIST_FILE_NAME)
        );
    }
}
