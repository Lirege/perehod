//! Скорость и bufferbloat M6.1 (T6.1.3): модели seed-эндпоинтов
//! (`speedtest-endpoints.json`), исходы замеров и контракт бэкенда
//! [`SpeedtestBackend`].
//!
//! Модуль чистый: без I/O, сети и WinAPI. Алгоритм замера (idle/loaded RTT,
//! выбор основного/резервного эндпоинта, учёт 429/`Retry-After`, формулы
//! Мбит/с и bufferbloat) живёт в `perehod_core::speed`; системная реализация
//! [`SpeedtestBackend`] — в `perehod_win::speedtest::SystemSpeedtestBackend`.
//!
//! # Seed эндпоинтов
//!
//! `assets/seed/speedtest-endpoints.json` (`schema_version: 1`, встроен через
//! [`seed_speedtest_endpoints`]):
//! - `cloudflare-download` — `https://speed.cloudflare.com/__down?bytes=10000000`
//!   (10 000 000 байт, `fallback_url` — Cachefly 10 МБ), приоритет 1;
//! - `cachefly-download` — `https://cachefly.cachefly.net/10mb.test`
//!   (10 485 760 байт), приоритет 2 (резерв; S5: стабильный полный файл);
//! - `cloudflare-upload` — `https://speed.cloudflare.com/__up` (2 500 000 байт);
//! - `cloudflare-latency` — `1.1.1.1` (ICMP, fallback TCP 443).
//!
//! Секреты и URL с учётными данными запрещены; неизвестные поля JSON
//! игнорируются (аддитивность).
//!
//! [`SpeedResult`]: perehod_common::metrics::SpeedResult

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Версия схемы `speedtest-endpoints.json`.
pub const SPEEDTEST_ENDPOINTS_SCHEMA_VERSION: u32 = 1;
/// Имя файла seed-эндпоинтов скорости в каталоге `seed`.
pub const SPEEDTEST_ENDPOINTS_FILE_NAME: &str = "speedtest-endpoints.json";
/// Максимальное число эндпоинтов в файле.
pub const MAX_SPEEDTEST_ENDPOINTS: usize = 8;
/// Максимальная длина идентификатора эндпоинта, символов.
pub const MAX_SPEED_ENDPOINT_ID_CHARS: usize = 32;
/// Максимальная длина имени эндпоинта, символов.
pub const MAX_SPEED_ENDPOINT_NAME_CHARS: usize = 64;
/// Максимальная длина идентификатора провайдера, символов.
pub const MAX_SPEED_PROVIDER_CHARS: usize = 32;
/// Максимальная длина URL эндпоинта, символов.
pub const MAX_SPEED_URL_CHARS: usize = 512;
/// Максимальный размер передачи (скачивание/отдача), байт (20 МБ — верхняя
/// проверенная ступень Cloudflare по S4).
pub const MAX_SPEED_BYTES: u64 = 20_000_000;
/// Минимальный размер передачи (скачивание/отдача), байт.
pub const MIN_SPEED_BYTES: u64 = 100_000;
/// Минимальный таймаут эндпоинта скачивания/отдачи, мс.
pub const MIN_SPEED_ENDPOINT_TIMEOUT_MS: u32 = 1000;
/// Максимальный таймаут эндпоинта, мс.
pub const MAX_SPEED_ENDPOINT_TIMEOUT_MS: u32 = 60_000;
/// Минимальный таймаут эндпоинта задержки, мс.
pub const MIN_LATENCY_ENDPOINT_TIMEOUT_MS: u32 = 200;
/// Максимальный таймаут эндпоинта задержки, мс.
pub const MAX_LATENCY_ENDPOINT_TIMEOUT_MS: u32 = 10_000;
/// Минимальный приоритет эндпоинта (меньше — раньше).
pub const MIN_SPEED_PRIORITY: u32 = 1;
/// Максимальный приоритет эндпоинта.
pub const MAX_SPEED_PRIORITY: u32 = 100;

/// Размер скачивания по умолчанию, байт (10 000 000 — проверено S4).
pub const DEFAULT_SPEED_DOWN_BYTES: u64 = 10_000_000;
/// Размер отдачи по умолчанию, байт (2 500 000 — проверено S4/S5).
pub const DEFAULT_SPEED_UP_BYTES: u64 = 2_500_000;
/// Таймаут одного замера скорости по умолчанию, мс.
pub const DEFAULT_SPEED_TIMEOUT_MS: u32 = 15_000;
/// Интервал замеров задержки под нагрузкой по умолчанию, мс.
pub const DEFAULT_LATENCY_INTERVAL_MS: u32 = 200;
/// Максимум замеров задержки под нагрузкой по умолчанию.
pub const DEFAULT_MAX_LATENCY_SAMPLES: u32 = 20;
/// Число idle-замеров задержки до нагрузки по умолчанию.
pub const DEFAULT_IDLE_SAMPLES: u32 = 3;

/// Вид эндпоинта скорости.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedEndpointKind {
    /// Скачивание (GET в NUL).
    #[default]
    Download,
    /// Отдача (POST `--data-binary`).
    Upload,
    /// Цель замера задержки (ICMP/TCP).
    Latency,
}

impl SpeedEndpointKind {
    /// Строковое имя вида (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Upload => "upload",
            Self::Latency => "latency",
        }
    }
}

impl fmt::Display for SpeedEndpointKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Эндпоинт замера скорости (элемент `speedtest-endpoints.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedEndpoint {
    /// Идентификатор `[a-z0-9][a-z0-9_-]{0,31}`, уникален в списке.
    #[serde(default)]
    pub id: String,
    /// Отображаемое имя (≤ 64 символов).
    #[serde(default)]
    pub name: String,
    /// Вид эндпоинта.
    #[serde(default)]
    pub kind: SpeedEndpointKind,
    /// Идентификатор провайдера (`cloudflare`, `cachefly`, …) — ключ cooldown.
    #[serde(default)]
    pub provider: String,
    /// URL (`https://…` с допустимым query без секретов) для download/upload;
    /// для latency — хост или IP-литерал цели (например `1.1.1.1`).
    #[serde(default)]
    pub url: String,
    /// Резервный URL (только download/upload; у download — fallback Cachefly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_url: Option<String>,
    /// Ожидаемый размер передачи, байт (для latency — 0).
    #[serde(default)]
    pub size_bytes: u64,
    /// Таймаут эндпоинта, мс.
    #[serde(default)]
    pub timeout_ms: u32,
    /// Использовать Range-запрос (ограничение 5 МБ) для download/upload.
    #[serde(default)]
    pub range: bool,
    /// Приоритет (1 — основной, больше — резерв).
    #[serde(default)]
    pub priority: u32,
}

/// Загрузчик/валидатор `speedtest-endpoints.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedtestEndpointsFile {
    /// Версия схемы (должна быть [`SPEEDTEST_ENDPOINTS_SCHEMA_VERSION`]).
    #[serde(default)]
    pub schema_version: u32,
    /// Список эндпоинтов (≤ [`MAX_SPEEDTEST_ENDPOINTS`]).
    #[serde(default)]
    pub endpoints: Vec<SpeedEndpoint>,
}

impl Default for SpeedtestEndpointsFile {
    fn default() -> Self {
        Self {
            schema_version: SPEEDTEST_ENDPOINTS_SCHEMA_VERSION,
            endpoints: Vec::new(),
        }
    }
}

/// Ошибка разбора/валидации эндпоинтов скорости (без секретов и сырых URL).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpeedEndpointError {
    /// Некорректный JSON.
    #[error("некорректный JSON эндпоинтов скорости: {0}")]
    Json(String),
    /// Неподдерживаемая версия схемы.
    #[error("неподдерживаемая версия схемы эндпоинтов скорости: {0}")]
    UnsupportedSchema(u32),
    /// Слишком много эндпоинтов.
    #[error("слишком много эндпоинтов скорости: {0} (максимум {MAX_SPEEDTEST_ENDPOINTS})")]
    TooManyEndpoints(usize),
    /// Некорректный эндпоинт по индексу.
    #[error("некорректный эндпоинт скорости №{index}: {reason}")]
    InvalidEndpoint {
        /// Индекс эндпоинта (с нуля).
        index: usize,
        /// Безопасная причина на русском.
        reason: String,
    },
    /// Повторяющийся идентификатор эндпоинта.
    #[error("повторяющийся идентификатор эндпоинта скорости «{0}»")]
    DuplicateId(String),
}

impl SpeedtestEndpointsFile {
    /// Создаёт файл актуальной схемы с указанными эндпоинтами (без валидации).
    pub fn new(endpoints: Vec<SpeedEndpoint>) -> Self {
        Self {
            schema_version: SPEEDTEST_ENDPOINTS_SCHEMA_VERSION,
            endpoints,
        }
    }

    /// Разбирает JSON и валидирует файл.
    pub fn from_json_str(text: &str) -> Result<Self, SpeedEndpointError> {
        let file: Self =
            serde_json::from_str(text).map_err(|err| SpeedEndpointError::Json(err.to_string()))?;
        file.validate()?;
        Ok(file)
    }

    /// Валидирует схему, лимиты, уникальность id и правила эндпоинтов.
    pub fn validate(&self) -> Result<(), SpeedEndpointError> {
        if self.schema_version != SPEEDTEST_ENDPOINTS_SCHEMA_VERSION {
            return Err(SpeedEndpointError::UnsupportedSchema(self.schema_version));
        }
        if self.endpoints.len() > MAX_SPEEDTEST_ENDPOINTS {
            return Err(SpeedEndpointError::TooManyEndpoints(self.endpoints.len()));
        }
        let mut ids: HashSet<&str> = HashSet::new();
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            validate_endpoint(endpoint, index)?;
            if !ids.insert(endpoint.id.as_str()) {
                return Err(SpeedEndpointError::DuplicateId(endpoint.id.clone()));
            }
        }
        Ok(())
    }

    /// Эндпоинты заданного вида, отсортированные по `priority` (стабильно).
    pub fn endpoints_of_kind(&self, kind: SpeedEndpointKind) -> Vec<&SpeedEndpoint> {
        let mut items: Vec<&SpeedEndpoint> =
            self.endpoints.iter().filter(|ep| ep.kind == kind).collect();
        items.sort_by_key(|ep| ep.priority);
        items
    }
}

/// Встроенный JSON seed-эндпоинтов (`assets/seed/speedtest-endpoints.json`).
pub const SEED_SPEEDTEST_ENDPOINTS_JSON: &str =
    include_str!("../../../assets/seed/speedtest-endpoints.json");

/// Разбирает и валидирует встроенный seed эндпоинтов скорости.
pub fn seed_speedtest_endpoints() -> Result<SpeedtestEndpointsFile, SpeedEndpointError> {
    SpeedtestEndpointsFile::from_json_str(SEED_SPEEDTEST_ENDPOINTS_JSON)
}

/// Разбирает и валидирует JSON эндпоинтов скорости.
pub fn load_speedtest_endpoints(text: &str) -> Result<SpeedtestEndpointsFile, SpeedEndpointError> {
    SpeedtestEndpointsFile::from_json_str(text)
}

fn is_valid_speed_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_SPEED_ENDPOINT_ID_CHARS {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_')
}

fn validate_endpoint(endpoint: &SpeedEndpoint, index: usize) -> Result<(), SpeedEndpointError> {
    let invalid = |reason: &str| SpeedEndpointError::InvalidEndpoint {
        index,
        reason: reason.to_owned(),
    };
    if !is_valid_speed_id(&endpoint.id) {
        return Err(invalid(
            "id должен быть [a-z0-9][a-z0-9_-]*, 1..=32 символов",
        ));
    }
    let name = endpoint.name.trim();
    if name.is_empty() || endpoint.name.chars().count() > MAX_SPEED_ENDPOINT_NAME_CHARS {
        return Err(invalid("имя эндпоинта пустое или длиннее 64 символов"));
    }
    if endpoint.name.chars().any(char::is_control) {
        return Err(invalid("имя эндпоинта содержит управляющие символы"));
    }
    if !is_valid_speed_id(&endpoint.provider) || endpoint.provider.len() > MAX_SPEED_PROVIDER_CHARS
    {
        return Err(invalid(
            "provider должен быть [a-z0-9][a-z0-9_-]*, 1..=32 символов",
        ));
    }
    if !(MIN_SPEED_PRIORITY..=MAX_SPEED_PRIORITY).contains(&endpoint.priority) {
        return Err(invalid("priority должен быть в диапазоне 1..=100"));
    }
    match endpoint.kind {
        SpeedEndpointKind::Download => {
            validate_https_url(&endpoint.url).map_err(invalid)?;
            if let Some(fallback) = &endpoint.fallback_url {
                validate_https_url(fallback).map_err(|_| invalid("некорректный fallback_url"))?;
            }
            if !(MIN_SPEED_BYTES..=MAX_SPEED_BYTES).contains(&endpoint.size_bytes) {
                return Err(invalid("size_bytes вне допустимого диапазона"));
            }
            if !(MIN_SPEED_ENDPOINT_TIMEOUT_MS..=MAX_SPEED_ENDPOINT_TIMEOUT_MS)
                .contains(&endpoint.timeout_ms)
            {
                return Err(invalid("timeout_ms вне допустимого диапазона"));
            }
        }
        SpeedEndpointKind::Upload => {
            validate_https_url(&endpoint.url).map_err(invalid)?;
            if let Some(fallback) = &endpoint.fallback_url {
                validate_https_url(fallback).map_err(|_| invalid("некорректный fallback_url"))?;
            }
            if !(MIN_SPEED_BYTES..=MAX_SPEED_BYTES).contains(&endpoint.size_bytes) {
                return Err(invalid("size_bytes вне допустимого диапазона"));
            }
            if !(MIN_SPEED_ENDPOINT_TIMEOUT_MS..=MAX_SPEED_ENDPOINT_TIMEOUT_MS)
                .contains(&endpoint.timeout_ms)
            {
                return Err(invalid("timeout_ms вне допустимого диапазона"));
            }
        }
        SpeedEndpointKind::Latency => {
            if !(MIN_LATENCY_ENDPOINT_TIMEOUT_MS..=MAX_LATENCY_ENDPOINT_TIMEOUT_MS)
                .contains(&endpoint.timeout_ms)
            {
                return Err(invalid("timeout_ms вне допустимого диапазона"));
            }
            if endpoint.size_bytes != 0 {
                return Err(invalid("для latency size_bytes должен быть 0"));
            }
            if endpoint.range {
                return Err(invalid("для latency range должен быть false"));
            }
            if endpoint.fallback_url.is_some() {
                return Err(invalid("для latency fallback_url недопустим"));
            }
            validate_latency_target(&endpoint.url).map_err(invalid)?;
        }
    }
    Ok(())
}

fn validate_latency_target(target: &str) -> Result<(), &'static str> {
    if target.is_empty() || target != target.trim() {
        return Err("цель задержки пустая или с пробелами по краям");
    }
    if target.chars().count() > 255 {
        return Err("цель задержки длиннее 255 символов");
    }
    if target
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("цель задержки содержит пробелы или управляющие символы");
    }
    if target.contains("://")
        || target.contains('/')
        || target.contains('?')
        || target.contains('#')
    {
        return Err("цель задержки должна быть хостом или IP без схемы/пути");
    }
    validate_host_or_ip(target)
}

fn validate_https_url(url: &str) -> Result<(), &'static str> {
    if url.is_empty() || url.len() > MAX_SPEED_URL_CHARS {
        return Err("URL пустой или длиннее 512 символов");
    }
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("URL содержит пробелы или управляющие символы");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("URL должен начинаться с https://");
    };
    if rest.is_empty() {
        return Err("URL без хоста");
    }
    if rest.contains('#') {
        return Err("URL с fragment запрещён");
    }
    let (authority, after_authority) = match rest.find(['/', '?']) {
        Some(position) => (&rest[..position], &rest[position..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("URL без хоста");
    }
    if authority.contains('@') {
        return Err("URL с учётными данными запрещён");
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or("некорректный IPv6-адрес в URL")?;
        stripped[..end]
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес в URL")?;
        let after = &stripped[end + 1..];
        if !after.is_empty() {
            let port_text = after.strip_prefix(':').ok_or("некорректный порт в URL")?;
            validate_port_text(port_text)?;
        }
    } else {
        let host_part = match authority.rsplit_once(':') {
            Some((host, port_text)) if !host.contains(':') => {
                validate_port_text(port_text)?;
                host
            }
            Some(_) => return Err("некорректный адрес в URL"),
            None => authority,
        };
        validate_host_or_ip(host_part)?;
    }
    if let Some(query_start) = after_authority.find('?') {
        let query = &after_authority[query_start + 1..];
        validate_url_query(query)?;
    }
    Ok(())
}

fn validate_url_query(query: &str) -> Result<(), &'static str> {
    if query.is_empty() {
        return Ok(());
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key_lower = key.to_ascii_lowercase();
        if [
            "token",
            "secret",
            "passw",
            "auth",
            "key",
            "sig",
            "signature",
        ]
        .iter()
        .any(|needle| key_lower.contains(needle))
        {
            return Err("URL содержит query-параметр, похожий на секрет");
        }
        if value.len() > 128 {
            return Err("URL содержит слишком длинное значение query");
        }
    }
    Ok(())
}

fn validate_port_text(text: &str) -> Result<(), &'static str> {
    if text.is_empty() || !text.chars().all(|ch| ch.is_ascii_digit()) {
        return Err("некорректный порт в URL");
    }
    let port: u16 = text.parse().map_err(|_| "некорректный порт в URL")?;
    if port == 0 {
        return Err("порт 0 недопустим");
    }
    Ok(())
}

fn validate_host_or_ip(host: &str) -> Result<(), &'static str> {
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or("некорректный IPv6-адрес")?;
        inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес")?;
        return Ok(());
    }
    if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес")?;
        return Ok(());
    }
    if host.is_empty() {
        return Err("пустой хост");
    }
    if host.len() > 253 {
        return Err("хост длиннее 253 символов");
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    let looks_ipv4 = host.contains('.') && host.chars().all(|ch| ch.is_ascii_digit() || ch == '.');
    if looks_ipv4 {
        return Err("некорректный IPv4-адрес");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("некорректная метка домена");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("метка домена не может начинаться или заканчиваться дефисом");
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return Err("некорректный символ в домене");
        }
    }
    Ok(())
}

/// Исход скачивания (сырые данные бэкенда; в summary не хранится).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DownloadOutcome {
    /// Фактически скачано байт (`size_download`).
    pub bytes: u64,
    /// Длительность скачивания, мс (`time_total`).
    pub duration_ms: u64,
    /// HTTP-код ответа (`0`, если ответа не было).
    pub http_code: u16,
    /// `Retry-After` из заголовков (секунды) при 429/503.
    pub retry_after_secs: Option<u64>,
    /// Скорость, Мбит/с (информативно; ядро пересчитывает по `bytes`/`duration_ms`).
    pub speed_mbps: f64,
}

/// Исход отдачи (сырые данные бэкенда).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UploadOutcome {
    /// Фактически отправлено байт (`size_upload`).
    pub bytes: u64,
    /// Длительность отдачи, мс (`time_total`).
    pub duration_ms: u64,
    /// HTTP-код ответа.
    pub http_code: u16,
    /// Скорость, Мбит/с (информативно; ядро пересчитывает).
    pub speed_mbps: f64,
}

/// Исход скачивания с параллельными замерами задержки (bufferbloat).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LoadOutcome {
    /// Исход самого скачивания.
    pub download: DownloadOutcome,
    /// RTT (мс), собранные во время скачивания; пусто, если пинг не удался.
    pub loaded_rtts: Vec<f64>,
}

/// Контракт бэкенда замера скорости (реализация —
/// `perehod_win::speedtest::SystemSpeedtestBackend`, в тестах — mock без сети).
pub trait SpeedtestBackend {
    /// Скачивает `url` без сохранения тела (в NUL); `range = true` — Range-запрос
    /// (до 5 МБ, только для поддерживающих серверов).
    ///
    /// `Ok(DownloadOutcome)` возвращается и для HTTP 429/5xx (с `retry_after_secs`),
    /// чтобы ядро учло cooldown и перешло на резерв; `Err` — транспортная ошибка.
    fn download(
        &mut self,
        url: &str,
        timeout_ms: u32,
        range: bool,
    ) -> Result<DownloadOutcome, String>;

    /// Отправляет `bytes` байт на `url` (POST); тело ответа не сохраняется.
    fn upload(&mut self, url: &str, bytes: u64, timeout_ms: u32) -> Result<UploadOutcome, String>;

    /// Один замер задержки до `target` (ICMP, при недоступности — TCP 443), мс.
    fn latency_sample(&mut self, target: &str, timeout_ms: u32) -> Result<f64, String>;

    /// Запускает скачивание и параллельно пингует `latency_target` каждые
    /// `interval_ms` (не более `max_samples`); не блокирует дольше `timeout_ms`
    /// плюс запас на завершение процесса/чтение.
    #[allow(clippy::too_many_arguments)]
    fn latency_during_download(
        &mut self,
        url: &str,
        timeout_ms: u32,
        range: bool,
        latency_target: &str,
        interval_ms: u32,
        max_samples: u32,
    ) -> Result<LoadOutcome, String>;

    /// Пауза между замерами; в тестах переопределяется fake-clock без сна.
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kind_serde_names() {
        for (kind, name) in [
            (SpeedEndpointKind::Download, "download"),
            (SpeedEndpointKind::Upload, "upload"),
            (SpeedEndpointKind::Latency, "latency"),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<SpeedEndpointKind>(json!(name)).unwrap(),
                kind
            );
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
        }
        assert_eq!(SpeedEndpointKind::default(), SpeedEndpointKind::Download);
        assert!(serde_json::from_value::<SpeedEndpointKind>(json!("ping")).is_err());
    }

    #[test]
    fn seed_is_valid_and_has_required_endpoints() {
        let seed = seed_speedtest_endpoints().expect("встроенный seed валиден");
        assert_eq!(seed.schema_version, SPEEDTEST_ENDPOINTS_SCHEMA_VERSION);
        let download = seed.endpoints_of_kind(SpeedEndpointKind::Download);
        assert_eq!(download.len(), 2);
        assert_eq!(download[0].provider, "cloudflare");
        assert_eq!(
            download[0].url,
            "https://speed.cloudflare.com/__down?bytes=10000000"
        );
        assert_eq!(download[0].size_bytes, 10_000_000);
        assert_eq!(download[0].priority, 1);
        assert!(!download[0].range);
        assert_eq!(
            download[0].fallback_url.as_deref(),
            Some("https://cachefly.cachefly.net/10mb.test")
        );
        assert_eq!(download[1].provider, "cachefly");
        assert_eq!(download[1].url, "https://cachefly.cachefly.net/10mb.test");
        assert_eq!(download[1].size_bytes, 10_485_760);
        assert_eq!(download[1].priority, 2);

        let upload = seed.endpoints_of_kind(SpeedEndpointKind::Upload);
        assert_eq!(upload.len(), 1);
        assert_eq!(upload[0].url, "https://speed.cloudflare.com/__up");
        assert_eq!(upload[0].size_bytes, 2_500_000);

        let latency = seed.endpoints_of_kind(SpeedEndpointKind::Latency);
        assert_eq!(latency.len(), 1);
        assert_eq!(latency[0].url, "1.1.1.1");
        assert_eq!(latency[0].size_bytes, 0);

        for ep in &seed.endpoints {
            assert!(!ep.url.contains('@'));
            assert!(!ep.url.to_ascii_lowercase().contains("token="));
            assert!(!ep.url.to_ascii_lowercase().contains("password"));
        }
        assert_eq!(
            load_speedtest_endpoints(SEED_SPEEDTEST_ENDPOINTS_JSON).unwrap(),
            seed
        );
    }

    #[test]
    fn json_ignores_unknown_fields_and_defaults() {
        let text = r#"{
            "schema_version": 1,
            "future": {"x": 1},
            "endpoints": [
                {"id": "my-down", "name": "Мой", "kind": "download", "provider": "lab",
                 "url": "https://example.com/file", "size_bytes": 1000000, "timeout_ms": 5000,
                 "priority": 1, "extra": true},
                {"id": "my-lat", "name": "Цель", "kind": "latency", "provider": "lab",
                 "url": "1.1.1.1", "timeout_ms": 500, "priority": 2, "range": false}
            ]
        }"#;
        let file = load_speedtest_endpoints(text).unwrap();
        assert_eq!(file.endpoints.len(), 2);
        assert!(file.endpoints[0].fallback_url.is_none());
        assert!(!file.endpoints[0].range);
        let value = serde_json::to_value(&file).unwrap();
        assert!(value["endpoints"][0].get("fallback_url").is_none());
        assert_eq!(
            serde_json::from_value::<SpeedtestEndpointsFile>(value).unwrap(),
            file
        );
        let partial: SpeedEndpoint = serde_json::from_str(
            r#"{"id":"x","name":"X","provider":"p","url":"https://e.com/a","priority":1}"#,
        )
        .unwrap();
        assert_eq!(partial.kind, SpeedEndpointKind::Download);
        assert_eq!(partial.size_bytes, 0);
    }

    #[test]
    fn schema_limits_and_duplicates() {
        assert!(matches!(
            load_speedtest_endpoints("{bad"),
            Err(SpeedEndpointError::Json(_))
        ));
        let no_version: SpeedtestEndpointsFile =
            serde_json::from_str(r#"{"endpoints":[]}"#).unwrap();
        assert_eq!(
            no_version.validate().unwrap_err(),
            SpeedEndpointError::UnsupportedSchema(0)
        );
        let wrong = SpeedtestEndpointsFile {
            schema_version: 2,
            ..SpeedtestEndpointsFile::default()
        };
        assert_eq!(
            wrong.validate().unwrap_err(),
            SpeedEndpointError::UnsupportedSchema(2)
        );

        let mut ep = seed_speedtest_endpoints().unwrap().endpoints[0].clone();
        ep.id = "dup".into();
        let too_many: Vec<SpeedEndpoint> = (0..=MAX_SPEEDTEST_ENDPOINTS)
            .map(|i| SpeedEndpoint {
                id: format!("ep-{i}"),
                ..ep.clone()
            })
            .collect();
        assert_eq!(
            SpeedtestEndpointsFile::new(too_many)
                .validate()
                .unwrap_err(),
            SpeedEndpointError::TooManyEndpoints(MAX_SPEEDTEST_ENDPOINTS + 1)
        );

        let dup = SpeedtestEndpointsFile::new(vec![ep.clone(), ep]);
        assert_eq!(
            dup.validate().unwrap_err(),
            SpeedEndpointError::DuplicateId("dup".into())
        );
    }

    #[test]
    fn endpoint_validation_rules() {
        let base = seed_speedtest_endpoints().unwrap().endpoints[0].clone();
        let check = |ep: SpeedEndpoint, ok: bool, label: &str| {
            let res = SpeedtestEndpointsFile::new(vec![ep]).validate();
            assert_eq!(res.is_ok(), ok, "{label}: {res:?}");
        };

        check(base.clone(), true, "базовый");
        let mut bad_id = base.clone();
        bad_id.id = "Bad Id".into();
        check(bad_id, false, "id");
        let mut bad_provider = base.clone();
        bad_provider.provider = "Cloud Flare".into();
        check(bad_provider, false, "provider");
        let mut bad_priority = base.clone();
        bad_priority.priority = 0;
        check(bad_priority, false, "priority 0");
        let mut bad_priority2 = base.clone();
        bad_priority2.priority = 101;
        check(bad_priority2, false, "priority 101");
        let mut http = base.clone();
        http.url = "http://speed.cloudflare.com/__down".into();
        check(http, false, "http");
        let mut creds = base.clone();
        creds.url = "https://user:pass@example.com/file".into();
        check(creds, false, "credentials");
        let mut token = base.clone();
        token.url = "https://example.com/file?token=secret".into();
        check(token, false, "token query");
        let mut frag = base.clone();
        frag.url = "https://example.com/file#frag".into();
        check(frag, false, "fragment");
        let mut small = base.clone();
        small.size_bytes = 10;
        check(small, false, "size too small");
        let mut big = base.clone();
        big.size_bytes = MAX_SPEED_BYTES + 1;
        check(big, false, "size too big");
        let mut timeout = base.clone();
        timeout.timeout_ms = 100;
        check(timeout, false, "timeout too small");
        let mut bad_fb = base.clone();
        bad_fb.fallback_url = Some("https://user@example.com/x".into());
        check(bad_fb, false, "fallback credentials");
        let mut ok_fb = base.clone();
        ok_fb.fallback_url = Some("https://cdn.example.com/10mb.bin".into());
        check(ok_fb, true, "fallback ok");

        let mut latency = seed_speedtest_endpoints()
            .unwrap()
            .endpoints
            .iter()
            .find(|e| e.kind == SpeedEndpointKind::Latency)
            .unwrap()
            .clone();
        check(latency.clone(), true, "latency base");
        latency.size_bytes = 1;
        check(latency.clone(), false, "latency size");
        latency.size_bytes = 0;
        latency.range = true;
        check(latency.clone(), false, "latency range");
        latency.range = false;
        latency.fallback_url = Some("https://example.com/".into());
        check(latency.clone(), false, "latency fallback");
        latency.fallback_url = None;
        latency.url = "https://speed.cloudflare.com/__down".into();
        check(latency.clone(), false, "latency url");
        latency.url = "1.1.1.1".into();
        latency.timeout_ms = 50;
        check(latency, false, "latency timeout");
    }

    #[test]
    fn endpoints_of_kind_sorted_by_priority_stably() {
        let mut a = seed_speedtest_endpoints().unwrap().endpoints[0].clone();
        a.id = "a".into();
        a.priority = 5;
        let mut b = a.clone();
        b.id = "b".into();
        b.priority = 2;
        let mut c = a.clone();
        c.id = "c".into();
        c.priority = 2;
        let file = SpeedtestEndpointsFile::new(vec![a, b, c]);
        let ids: Vec<&str> = file
            .endpoints_of_kind(SpeedEndpointKind::Download)
            .iter()
            .map(|ep| ep.id.as_str())
            .collect();
        assert_eq!(ids, vec!["b", "c", "a"]);
    }
}
