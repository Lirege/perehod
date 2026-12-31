//! Пинг-набор M6.1 (T6.1.2): модели целей задержки (`latency-targets.json`),
//! опции и контракт транспорта [`PingBackend`].
//!
//! Модуль чистый: без I/O, сети и WinAPI. Алгоритм замера (выбор транспорта,
//! fallback ICMP→TCP, учёт бюджета времени и сборка [`PingSeries`]) живёт в
//! `perehod_core::ping`; системная реализация [`PingBackend`] — в
//! `perehod_win::netdiag::SystemPingBackend`.
//!
//! # Seed целей
//!
//! `assets/seed/latency-targets.json` (`schema_version: 1`, встроен в бинарь
//! через [`seed_latency_targets`]) содержит цели: `gateway` (шлюз по умолчанию
//! определяется автоматически, ICMP), `dns` (1.1.1.1, ICMP с fallback TCP 443),
//! сервисы `youtube`, `discord`, `twitch`, `steam` (TCP 443) и отключённые по
//! умолчанию `google`, `cloudflare`. Свои цели пользователя — категория
//! `custom`, не более [`MAX_CUSTOM_LATENCY_TARGETS`] = 10; всего целей не более
//! [`MAX_LATENCY_TARGETS`] = 32. Секреты и URL с учётными данными запрещены;
//! неизвестные поля JSON игнорируются (аддитивность).
//!
//! [`PingSeries`]: perehod_common::metrics::PingSeries

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::service::ProbeFamily;

/// Версия схемы `latency-targets.json`.
pub const LATENCY_TARGETS_SCHEMA_VERSION: u32 = 1;
/// Имя файла seed-целей задержки в каталоге `seed`.
pub const LATENCY_TARGETS_FILE_NAME: &str = "latency-targets.json";
/// Максимальное общее число целей в файле.
pub const MAX_LATENCY_TARGETS: usize = 32;
/// Максимальное число своих целей пользователя (категория `custom`).
pub const MAX_CUSTOM_LATENCY_TARGETS: usize = 10;
/// Максимальная длина идентификатора цели, символов.
pub const MAX_TARGET_ID_CHARS: usize = 32;
/// Максимальная длина отображаемого имени цели, символов.
pub const MAX_TARGET_NAME_CHARS: usize = 64;
/// Максимальная длина хоста/URL цели, символов.
pub const MAX_TARGET_HOST_CHARS: usize = 255;
/// Максимальная длина описания цели, символов.
pub const MAX_TARGET_DESCRIPTION_CHARS: usize = 200;
/// Особый хост цели-шлюза (шлюз по умолчанию резолвит бэкенд).
pub const GATEWAY_HOST: &str = "gateway";
/// Порт TCP по умолчанию для целей/fallback ICMP→TCP.
pub const DEFAULT_TCP_PORT: u16 = 443;

/// Число замеров пинга по умолчанию (8–12 по §5.2/§5.3).
pub const DEFAULT_PING_SAMPLES: u32 = 10;
/// Число замеров быстрой проверки.
pub const QUICK_PING_SAMPLES: u32 = 6;
/// Минимальное число замеров пинга.
pub const MIN_PING_SAMPLES: u32 = 1;
/// Максимальное число замеров пинга.
pub const MAX_PING_SAMPLES: u32 = 20;
/// Интервал между замерами по умолчанию, мс (150–250 по §5.2).
pub const DEFAULT_PING_INTERVAL_MS: u32 = 150;
/// Интервал между замерами в быстрой проверке, мс.
pub const QUICK_PING_INTERVAL_MS: u32 = 100;
/// Минимальный интервал между замерами, мс.
pub const MIN_PING_INTERVAL_MS: u32 = 50;
/// Максимальный интервал между замерами, мс.
pub const MAX_PING_INTERVAL_MS: u32 = 1000;
/// Таймаут одного замера по умолчанию, мс.
pub const DEFAULT_PING_TIMEOUT_MS: u32 = 1200;
/// Таймаут одного замера в быстрой проверке, мс.
pub const QUICK_PING_TIMEOUT_MS: u32 = 1000;
/// Минимальный таймаут одного замера, мс.
pub const MIN_PING_TIMEOUT_MS: u32 = 100;
/// Максимальный таймаут одного замера, мс.
pub const MAX_PING_TIMEOUT_MS: u32 = 5000;
/// Общий бюджет быстрой проверки пинга, мс (quick-пинг ≤ 10 с).
pub const QUICK_PING_BUDGET_MS: u32 = 9000;
/// Минимальный общий бюджет прогона, мс.
pub const MIN_PING_BUDGET_MS: u32 = 500;
/// Максимальный общий бюджет прогона, мс.
pub const MAX_PING_BUDGET_MS: u32 = 120_000;

/// Метод измерения задержки цели.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingMethod {
    /// ICMP echo (`IcmpSendEcho2`/`Icmp6SendEcho2`); для не-шлюза при
    /// недоступности ICMP возможен fallback на TCP.
    #[default]
    Icmp,
    /// TCP connect (время установления соединения).
    Tcp,
    /// HTTP(S) GET до первого байта ответа (TTFB).
    Http,
}

impl PingMethod {
    /// Строковое имя метода (совпадает с JSON и `PingSeries.kind`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Tcp => "tcp",
            Self::Http => "http",
        }
    }
}

impl fmt::Display for PingMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Категория цели задержки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingCategory {
    /// Шлюз по умолчанию (автоматически, только ICMP).
    Gateway,
    /// DNS-резолвер (например, 1.1.1.1).
    Dns,
    /// Сервис из каталога (YouTube, Discord, Twitch, Steam, …).
    Service,
    /// Своя цель пользователя (не более 10).
    #[default]
    Custom,
}

impl PingCategory {
    /// Строковое имя категории (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Dns => "dns",
            Self::Service => "service",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for PingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_true() -> bool {
    true
}

/// Цель пинг-набора (элемент `latency-targets.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingTarget {
    /// Идентификатор `[a-z0-9][a-z0-9_-]{0,31}`, уникален в списке; он же
    /// записывается в `PingSeries.target`.
    #[serde(default)]
    pub id: String,
    /// Отображаемое имя (русское, ≤ 64 символов).
    #[serde(default)]
    pub name: String,
    /// Хост/IP/URL (для `http` допускается `http(s)://…` без учётных данных и
    /// query; для категории `gateway` — строка `"gateway"`).
    #[serde(default)]
    pub host: String,
    /// Порт (для TCP/HTTP и fallback ICMP→TCP; `None` → [`DEFAULT_TCP_PORT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Метод измерения задержки.
    #[serde(default)]
    pub method: PingMethod,
    /// Семейство IP (`any` по умолчанию).
    #[serde(default, skip_serializing_if = "ProbeFamily::is_any")]
    pub family: ProbeFamily,
    /// Категория цели.
    #[serde(default)]
    pub category: PingCategory,
    /// Включена ли цель по умолчанию.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Необязательное описание (≤ 200 символов, без секретов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl PingTarget {
    /// Цель является особым шлюзом по умолчанию.
    pub fn is_gateway(&self) -> bool {
        self.category == PingCategory::Gateway
    }

    /// Порт TCP: явный `port` или [`DEFAULT_TCP_PORT`] (443).
    pub fn tcp_port(&self) -> u16 {
        self.port.unwrap_or(DEFAULT_TCP_PORT)
    }

    /// URL для HTTP-замера: явный `http(s)://…` из `host` или собранный из
    /// хоста/порта (`https://host/`, для порта 80 — `http://host/`).
    pub fn http_url(&self) -> String {
        if self.host.starts_with("http://") || self.host.starts_with("https://") {
            return self.host.clone();
        }
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let (scheme, default_port) = if self.port == Some(80) {
            ("http", 80u16)
        } else {
            ("https", 443u16)
        };
        match self.port {
            Some(port) if port != default_port => format!("{scheme}://{host}:{port}/"),
            _ => format!("{scheme}://{host}/"),
        }
    }
}

/// Опции пинг-прогона.
///
/// Значения нормализуются [`PingOptions::normalized`]: `samples` 1..=20,
/// `interval_ms` 50..=1000, `timeout_ms` 100..=5000, `budget_ms` 500..=120000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingOptions {
    /// Число замеров на цель.
    pub samples: u32,
    /// Пауза между замерами, мс.
    pub interval_ms: u32,
    /// Таймаут одного замера, мс.
    pub timeout_ms: u32,
    /// Переопределение семейства для всех целей (`None` — семейство цели).
    pub family: Option<ProbeFamily>,
    /// Общий бюджет прогона, мс (`None` — без ограничения).
    pub budget_ms: Option<u32>,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            samples: DEFAULT_PING_SAMPLES,
            interval_ms: DEFAULT_PING_INTERVAL_MS,
            timeout_ms: DEFAULT_PING_TIMEOUT_MS,
            family: None,
            budget_ms: None,
        }
    }
}

impl PingOptions {
    /// Опции быстрой проверки: 6 замеров, интервал 100 мс, таймаут 1000 мс,
    /// общий бюджет 9000 мс (гарантирует quick-пинг ≤ 10 с).
    pub fn quick() -> Self {
        Self {
            samples: QUICK_PING_SAMPLES,
            interval_ms: QUICK_PING_INTERVAL_MS,
            timeout_ms: QUICK_PING_TIMEOUT_MS,
            family: None,
            budget_ms: Some(QUICK_PING_BUDGET_MS),
        }
    }

    /// Приводит значения к допустимым лимитам.
    pub fn normalized(mut self) -> Self {
        self.samples = self.samples.clamp(MIN_PING_SAMPLES, MAX_PING_SAMPLES);
        self.interval_ms = self
            .interval_ms
            .clamp(MIN_PING_INTERVAL_MS, MAX_PING_INTERVAL_MS);
        self.timeout_ms = self
            .timeout_ms
            .clamp(MIN_PING_TIMEOUT_MS, MAX_PING_TIMEOUT_MS);
        self.budget_ms = self
            .budget_ms
            .map(|budget| budget.clamp(MIN_PING_BUDGET_MS, MAX_PING_BUDGET_MS));
        self
    }
}

/// Один замер цели (сырой результат транспорта, в summary не хранится).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingSample {
    /// RTT/время ответа, мс; `None` — потеря/таймаут/ошибка.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Фактически использованный транспорт замера.
    pub method_used: PingMethod,
    /// Безопасный текст ошибки (без секретов), если замер не удался.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Контракт транспорта пинга (реализация — `win::netdiag::SystemPingBackend`,
/// в тестах — mock без сети).
///
/// Семантика результатов:
/// - [`PingBackend::icmp`]: `Ok(Some(rtt))` — ответ; `Ok(None)` — ICMP
///   недоступен/не ответил (повод для fallback на TCP у не-шлюза); `Err` —
///   ошибка (резолв/внутренняя), засчитывается как потеря;
/// - [`PingBackend::tcp`] / [`PingBackend::http`]: `Ok(rtt)` — успех,
///   `Err` — потеря (таймаут/отказ).
pub trait PingBackend {
    /// ICMP echo до `host` (или IP шлюза) с учётом семейства и таймаута, мс.
    fn icmp(
        &mut self,
        host: &str,
        family: ProbeFamily,
        timeout_ms: u32,
    ) -> Result<Option<f64>, String>;

    /// TCP connect до `host:port`; возвращает время установления соединения, мс.
    fn tcp(
        &mut self,
        host: &str,
        port: u16,
        family: ProbeFamily,
        timeout_ms: u32,
    ) -> Result<f64, String>;

    /// HTTP(S) GET до `url` (TTFB); возвращает время до первого байта, мс.
    fn http(&mut self, url: &str, family: ProbeFamily, timeout_ms: u32) -> Result<f64, String>;

    /// Шлюз по умолчанию для семейства (`Any` — предпочтительно IPv4);
    /// `None`, если шлюза нет (серия цели-шлюза будет пустой).
    fn resolve_gateway(&mut self, family: ProbeFamily) -> Option<String> {
        let _ = family;
        None
    }

    /// Резолв хоста в IP нужного семейства (используется для проверки
    /// доступности IPv6 перед серией `family = v6`).
    fn resolve_host(&mut self, host: &str, family: ProbeFamily) -> Option<IpAddr> {
        let _ = (host, family);
        None
    }

    /// Пауза между замерами; в тестах переопределяется fake-clock'ом без
    /// реального сна.
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Загрузчик/валидатор `latency-targets.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyTargetsFile {
    /// Версия схемы (должна быть [`LATENCY_TARGETS_SCHEMA_VERSION`]).
    #[serde(default)]
    pub schema_version: u32,
    /// Список целей (≤ [`MAX_LATENCY_TARGETS`], свои — ≤ 10).
    #[serde(default)]
    pub targets: Vec<PingTarget>,
}

impl Default for LatencyTargetsFile {
    fn default() -> Self {
        Self {
            schema_version: LATENCY_TARGETS_SCHEMA_VERSION,
            targets: Vec::new(),
        }
    }
}

/// Ошибка разбора/валидации целей задержки (без секретов и сырых URL).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LatencyTargetError {
    /// Некорректный JSON.
    #[error("некорректный JSON целей задержки: {0}")]
    Json(String),
    /// Неподдерживаемая версия схемы.
    #[error("неподдерживаемая версия схемы целей задержки: {0}")]
    UnsupportedSchema(u32),
    /// Слишком много целей всего.
    #[error("слишком много целей задержки: {0} (максимум {MAX_LATENCY_TARGETS})")]
    TooManyTargets(usize),
    /// Слишком много своих целей.
    #[error("слишком много своих целей: {0} (максимум {MAX_CUSTOM_LATENCY_TARGETS})")]
    TooManyCustomTargets(usize),
    /// Некорректная цель по индексу (текст причины не содержит сырых данных).
    #[error("некорректная цель №{index}: {reason}")]
    InvalidTarget {
        /// Индекс цели в списке (с нуля).
        index: usize,
        /// Безопасная причина на русском.
        reason: String,
    },
    /// Повторяющийся идентификатор цели (id уже проверен на формат).
    #[error("повторяющийся идентификатор цели «{0}»")]
    DuplicateId(String),
    /// В файле больше одной цели-шлюза.
    #[error("допустима только одна цель-шлюз")]
    DuplicateGateway,
}

impl LatencyTargetsFile {
    /// Создаёт файл актуальной схемы с указанными целями (без валидации).
    pub fn new(targets: Vec<PingTarget>) -> Self {
        Self {
            schema_version: LATENCY_TARGETS_SCHEMA_VERSION,
            targets,
        }
    }

    /// Разбирает JSON и валидирует файл.
    pub fn from_json_str(text: &str) -> Result<Self, LatencyTargetError> {
        let file: Self =
            serde_json::from_str(text).map_err(|err| LatencyTargetError::Json(err.to_string()))?;
        file.validate()?;
        Ok(file)
    }

    /// Валидирует версию схемы, лимиты, уникальность id, хосты/порты/методы,
    /// запрет секретов/URL с учётными данными и лимит своих целей.
    pub fn validate(&self) -> Result<(), LatencyTargetError> {
        if self.schema_version != LATENCY_TARGETS_SCHEMA_VERSION {
            return Err(LatencyTargetError::UnsupportedSchema(self.schema_version));
        }
        if self.targets.len() > MAX_LATENCY_TARGETS {
            return Err(LatencyTargetError::TooManyTargets(self.targets.len()));
        }
        let mut ids: HashSet<&str> = HashSet::new();
        let mut custom = 0usize;
        let mut gateways = 0usize;
        for (index, target) in self.targets.iter().enumerate() {
            validate_target(target, index)?;
            if !ids.insert(target.id.as_str()) {
                return Err(LatencyTargetError::DuplicateId(target.id.clone()));
            }
            if target.category == PingCategory::Custom {
                custom += 1;
                if custom > MAX_CUSTOM_LATENCY_TARGETS {
                    return Err(LatencyTargetError::TooManyCustomTargets(custom));
                }
            }
            if target.category == PingCategory::Gateway {
                gateways += 1;
                if gateways > 1 {
                    return Err(LatencyTargetError::DuplicateGateway);
                }
            }
        }
        Ok(())
    }

    /// Включённые цели в исходном порядке.
    pub fn enabled_targets(&self) -> Vec<PingTarget> {
        self.targets
            .iter()
            .filter(|target| target.enabled)
            .cloned()
            .collect()
    }
}

/// Встроенный JSON seed-целей (`assets/seed/latency-targets.json`).
pub const SEED_LATENCY_TARGETS_JSON: &str =
    include_str!("../../../assets/seed/latency-targets.json");

/// Разбирает и валидирует встроенный seed целей задержки.
pub fn seed_latency_targets() -> Result<LatencyTargetsFile, LatencyTargetError> {
    LatencyTargetsFile::from_json_str(SEED_LATENCY_TARGETS_JSON)
}

/// Разбирает и валидирует JSON целей задержки (алиас [`LatencyTargetsFile::from_json_str`]).
pub fn load_latency_targets(text: &str) -> Result<LatencyTargetsFile, LatencyTargetError> {
    LatencyTargetsFile::from_json_str(text)
}

/// Создаёт и валидирует свою цель пользователя (категория `custom`,
/// `enabled = true`). Лимит числа своих целей проверяется на уровне файла
/// ([`LatencyTargetsFile::validate`]).
pub fn parse_custom_target(
    id: &str,
    name: &str,
    host: &str,
    port: Option<u16>,
    method: PingMethod,
    family: ProbeFamily,
) -> Result<PingTarget, LatencyTargetError> {
    let target = PingTarget {
        id: id.to_owned(),
        name: name.to_owned(),
        host: host.to_owned(),
        port,
        method,
        family,
        category: PingCategory::Custom,
        enabled: true,
        description: None,
    };
    validate_target(&target, 0)?;
    Ok(target)
}

/// Валидирует одну цель (без проверки уникальности id и лимита категорий).
pub fn validate_target(target: &PingTarget, index: usize) -> Result<(), LatencyTargetError> {
    let invalid = |reason: &str| LatencyTargetError::InvalidTarget {
        index,
        reason: reason.to_owned(),
    };
    if !is_valid_target_id(&target.id) {
        return Err(invalid(
            "id должен быть [a-z0-9][a-z0-9_-]*, 1..=32 символов",
        ));
    }
    let name = target.name.trim();
    if name.is_empty() {
        return Err(invalid("имя цели пустое"));
    }
    if target.name.chars().count() > MAX_TARGET_NAME_CHARS {
        return Err(invalid("имя цели длиннее 64 символов"));
    }
    if target.name.chars().any(char::is_control) {
        return Err(invalid("имя цели содержит управляющие символы"));
    }
    if let Some(description) = &target.description {
        if description.chars().count() > MAX_TARGET_DESCRIPTION_CHARS {
            return Err(invalid("описание цели длиннее 200 символов"));
        }
        if description.chars().any(char::is_control) {
            return Err(invalid("описание цели содержит управляющие символы"));
        }
    }
    validate_host(target).map_err(invalid)?;
    Ok(())
}

fn is_valid_target_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_TARGET_ID_CHARS {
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

fn validate_host(target: &PingTarget) -> Result<(), &'static str> {
    let host = target.host.as_str();
    if host.is_empty() {
        return Err("хост пуст");
    }
    if host != host.trim() {
        return Err("хост содержит пробелы по краям");
    }
    if host.chars().count() > MAX_TARGET_HOST_CHARS {
        return Err("хост длиннее 255 символов");
    }
    if host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("хост содержит пробелы или управляющие символы");
    }
    if target.category == PingCategory::Gateway {
        if host != GATEWAY_HOST {
            return Err("у цели-шлюза host должен быть \"gateway\"");
        }
        if target.method != PingMethod::Icmp {
            return Err("у цели-шлюза метод должен быть icmp");
        }
        if target.port.is_some() {
            return Err("у цели-шлюза не должно быть порта");
        }
        return Ok(());
    }
    if host.eq_ignore_ascii_case(GATEWAY_HOST) {
        return Err("host \"gateway\" допустим только для категории gateway");
    }
    if target.port == Some(0) {
        return Err("порт 0 недопустим");
    }
    let looks_url = host.starts_with("http://") || host.starts_with("https://");
    if looks_url {
        if target.method != PingMethod::Http {
            return Err("URL в host допустим только для метода http");
        }
        return validate_http_url(host);
    }
    if host.contains("://") {
        return Err("поддерживаются только схемы http:// и https://");
    }
    validate_host_or_ip(host)
}

fn validate_http_url(url: &str) -> Result<(), &'static str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("URL должен начинаться с http:// или https://")?;
    if rest.is_empty() {
        return Err("URL без хоста");
    }
    if rest.contains('?') || rest.contains('#') {
        return Err("URL с query/fragment запрещён (секреты не храним)");
    }
    let (authority, _path) = match rest.find('/') {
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
            .parse::<Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес в URL")?;
        let after = &stripped[end + 1..];
        if !after.is_empty() {
            let port_text = after.strip_prefix(':').ok_or("некорректный порт в URL")?;
            validate_port_text(port_text)?;
        }
        return Ok(());
    }
    let host_part = match authority.rsplit_once(':') {
        Some((host, port_text)) if !host.contains(':') => {
            validate_port_text(port_text)?;
            host
        }
        Some(_) => return Err("некорректный адрес в URL"),
        None => authority,
    };
    validate_hostname_or_ipv4(host_part)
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
            .parse::<Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес")?;
        return Ok(());
    }
    if host.contains(':') {
        host.parse::<Ipv6Addr>()
            .map_err(|_| "некорректный IPv6-адрес")?;
        return Ok(());
    }
    validate_hostname_or_ipv4(host)
}

fn validate_hostname_or_ipv4(host: &str) -> Result<(), &'static str> {
    if host.is_empty() {
        return Err("пустой хост");
    }
    if host.len() > 253 {
        return Err("хост длиннее 253 символов");
    }
    if host.parse::<Ipv4Addr>().is_ok() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target(id: &str, host: &str, method: PingMethod, category: PingCategory) -> PingTarget {
        PingTarget {
            id: id.to_owned(),
            name: format!("Цель {id}"),
            host: host.to_owned(),
            port: Some(443),
            method,
            family: ProbeFamily::Any,
            category,
            enabled: true,
            description: None,
        }
    }

    #[test]
    fn method_and_category_serde_names() {
        for (method, name) in [
            (PingMethod::Icmp, "icmp"),
            (PingMethod::Tcp, "tcp"),
            (PingMethod::Http, "http"),
        ] {
            assert_eq!(serde_json::to_value(method).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<PingMethod>(json!(name)).unwrap(),
                method
            );
            assert_eq!(method.as_str(), name);
            assert_eq!(method.to_string(), name);
        }
        assert_eq!(PingMethod::default(), PingMethod::Icmp);
        assert!(serde_json::from_value::<PingMethod>(json!("udp")).is_err());
        for (category, name) in [
            (PingCategory::Gateway, "gateway"),
            (PingCategory::Dns, "dns"),
            (PingCategory::Service, "service"),
            (PingCategory::Custom, "custom"),
        ] {
            assert_eq!(serde_json::to_value(category).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<PingCategory>(json!(name)).unwrap(),
                category
            );
            assert_eq!(category.as_str(), name);
            assert_eq!(category.to_string(), name);
        }
        assert_eq!(PingCategory::default(), PingCategory::Custom);
    }

    #[test]
    fn seed_file_is_valid_and_contains_required_targets() {
        let seed = seed_latency_targets().expect("встроенный seed валиден");
        assert_eq!(seed.schema_version, LATENCY_TARGETS_SCHEMA_VERSION);
        let ids: Vec<&str> = seed.targets.iter().map(|t| t.id.as_str()).collect();
        for required in ["gateway", "dns", "youtube", "discord", "twitch", "steam"] {
            assert!(ids.contains(&required), "нет цели {required}: {ids:?}");
        }
        assert!(ids.contains(&"google"));
        assert!(ids.contains(&"cloudflare"));
        let gateway = seed.targets.iter().find(|t| t.id == "gateway").unwrap();
        assert!(gateway.is_gateway());
        assert_eq!(gateway.host, "gateway");
        assert_eq!(gateway.method, PingMethod::Icmp);
        assert!(gateway.enabled);
        let dns = seed.targets.iter().find(|t| t.id == "dns").unwrap();
        assert_eq!(dns.category, PingCategory::Dns);
        assert_eq!(dns.host, "1.1.1.1");
        assert_eq!(dns.method, PingMethod::Icmp);
        assert_eq!(dns.port, Some(443));
        for service in ["youtube", "discord", "twitch", "steam"] {
            let entry = seed.targets.iter().find(|t| t.id == service).unwrap();
            assert_eq!(entry.category, PingCategory::Service);
            assert_eq!(entry.method, PingMethod::Tcp);
            assert_eq!(entry.port, Some(443));
            assert!(entry.enabled);
            assert!(entry.host.contains('.') || entry.host.parse::<Ipv4Addr>().is_ok());
        }
        let enabled = seed.enabled_targets();
        assert_eq!(enabled.len(), 6);
        assert!(!enabled.iter().any(|t| t.id == "google"));
        // Секретов и учётных данных в seed нет.
        for entry in &seed.targets {
            assert!(!entry.host.contains('@'));
            assert!(!entry.host.contains('?'));
            assert!(!entry.host.contains("token"));
            assert!(!entry.host.contains("password"));
        }
        assert_eq!(
            LatencyTargetsFile::from_json_str(SEED_LATENCY_TARGETS_JSON).unwrap(),
            seed
        );
    }

    #[test]
    fn json_ignores_unknown_fields_and_defaults() {
        let text = r#"{
            "schema_version": 1,
            "future_field": {"x": 1},
            "targets": [
                {"id": "youtube", "name": "YouTube", "host": "www.youtube.com", "port": 443,
                 "method": "tcp", "category": "service", "enabled": true, "extra": 42},
                {"id": "custom-1", "name": "Роутер", "host": "192.168.0.1", "port": 80}
            ]
        }"#;
        let file = load_latency_targets(text).unwrap();
        assert_eq!(file.targets.len(), 2);
        assert_eq!(file.targets[0].family, ProbeFamily::Any);
        assert!(file.targets[0].description.is_none());
        let custom = &file.targets[1];
        assert_eq!(custom.category, PingCategory::Custom);
        assert_eq!(custom.method, PingMethod::Icmp);
        assert_eq!(custom.family, ProbeFamily::Any);
        assert!(custom.enabled);
        assert_eq!(custom.port, Some(80));
        // Round-trip опускает None/any/дефолтные поля, но читается обратно.
        let value = serde_json::to_value(&file).unwrap();
        assert!(value["targets"][0].get("description").is_none());
        assert_eq!(value["targets"][1]["category"], "custom");
        assert_eq!(
            serde_json::from_value::<LatencyTargetsFile>(value).unwrap(),
            file
        );

        // Неизвестные поля в PingTarget игнорируются, частичный JSON читается.
        let partial: PingTarget =
            serde_json::from_str(r#"{"id":"x","name":"X","host":"example.com","unknown":true}"#)
                .unwrap();
        assert!(partial.enabled);
        assert_eq!(partial.method, PingMethod::Icmp);
        assert_eq!(partial.family, ProbeFamily::Any);
    }

    #[test]
    fn schema_and_limits_are_enforced() {
        let bad_json = load_latency_targets("{not json").unwrap_err();
        assert!(matches!(bad_json, LatencyTargetError::Json(_)));

        let no_version: LatencyTargetsFile = serde_json::from_str(r#"{"targets":[]}"#).unwrap();
        assert_eq!(
            no_version.validate().unwrap_err(),
            LatencyTargetError::UnsupportedSchema(0)
        );
        let wrong = LatencyTargetsFile {
            schema_version: 2,
            ..LatencyTargetsFile::default()
        };
        assert_eq!(
            wrong.validate().unwrap_err(),
            LatencyTargetError::UnsupportedSchema(2)
        );

        let too_many: Vec<PingTarget> = (0..=MAX_LATENCY_TARGETS)
            .map(|i| {
                target(
                    &format!("svc-{i}"),
                    "example.com",
                    PingMethod::Tcp,
                    PingCategory::Service,
                )
            })
            .collect();
        assert_eq!(
            LatencyTargetsFile::new(too_many).validate().unwrap_err(),
            LatencyTargetError::TooManyTargets(MAX_LATENCY_TARGETS + 1)
        );

        let mut customs: Vec<PingTarget> = (0..=MAX_CUSTOM_LATENCY_TARGETS)
            .map(|i| {
                target(
                    &format!("custom-{i}"),
                    "192.168.0.10",
                    PingMethod::Tcp,
                    PingCategory::Custom,
                )
            })
            .collect();
        assert_eq!(
            LatencyTargetsFile::new(customs.clone())
                .validate()
                .unwrap_err(),
            LatencyTargetError::TooManyCustomTargets(MAX_CUSTOM_LATENCY_TARGETS + 1)
        );
        customs.pop();
        assert!(LatencyTargetsFile::new(customs).validate().is_ok());
    }

    #[test]
    fn unique_ids_and_single_gateway() {
        let a = target(
            "youtube",
            "www.youtube.com",
            PingMethod::Tcp,
            PingCategory::Service,
        );
        let dup = LatencyTargetsFile::new(vec![a.clone(), a]);
        assert_eq!(
            dup.validate().unwrap_err(),
            LatencyTargetError::DuplicateId("youtube".to_owned())
        );

        let gateway = PingTarget {
            id: "gateway".into(),
            name: "Шлюз".into(),
            host: "gateway".into(),
            port: None,
            method: PingMethod::Icmp,
            family: ProbeFamily::Any,
            category: PingCategory::Gateway,
            enabled: true,
            description: None,
        };
        assert!(LatencyTargetsFile::new(vec![gateway.clone()])
            .validate()
            .is_ok());
        let second = PingTarget {
            id: "gateway2".into(),
            ..gateway.clone()
        };
        assert_eq!(
            LatencyTargetsFile::new(vec![gateway, second])
                .validate()
                .unwrap_err(),
            LatencyTargetError::DuplicateGateway
        );
    }

    #[test]
    fn id_and_name_validation() {
        for bad_id in [
            "",
            "Youtube",
            "-bad",
            "_bad",
            "a b",
            "a.b",
            "a/b",
            &"a".repeat(33),
        ] {
            let mut t = target("ok", "example.com", PingMethod::Tcp, PingCategory::Service);
            t.id = bad_id.to_owned();
            assert!(
                matches!(
                    validate_target(&t, 0),
                    Err(LatencyTargetError::InvalidTarget { index: 0, .. })
                ),
                "id={bad_id:?}"
            );
        }
        for good_id in ["a", "gateway", "custom-1", "my_target", &"a".repeat(32)] {
            let mut t = target("ok", "example.com", PingMethod::Tcp, PingCategory::Service);
            t.id = good_id.to_owned();
            assert!(validate_target(&t, 0).is_ok(), "id={good_id:?}");
        }
        for bad_name in ["", "   ", "a\nb", &"я".repeat(65)] {
            let mut t = target("ok", "example.com", PingMethod::Tcp, PingCategory::Service);
            t.name = bad_name.to_owned();
            assert!(validate_target(&t, 0).is_err(), "name={bad_name:?}");
        }
        let mut long_desc = target("ok", "example.com", PingMethod::Tcp, PingCategory::Service);
        long_desc.description = Some("x".repeat(201));
        assert!(validate_target(&long_desc, 0).is_err());
    }

    #[test]
    fn host_port_and_gateway_rules() {
        let cases: [(&str, PingMethod, Option<u16>, bool); 10] = [
            ("192.168.0.1", PingMethod::Icmp, None, true),
            ("1.1.1.1", PingMethod::Tcp, Some(443), true),
            ("2606:4700:4700::1111", PingMethod::Tcp, Some(443), true),
            ("[2606:4700:4700::1111]", PingMethod::Tcp, Some(443), true),
            ("www.youtube.com", PingMethod::Tcp, Some(443), true),
            ("localhost", PingMethod::Tcp, Some(443), true),
            ("999.1.1.1", PingMethod::Tcp, Some(443), false),
            ("2001:db8::zz", PingMethod::Tcp, Some(443), false),
            ("-bad.example.com", PingMethod::Tcp, Some(443), false),
            ("host name", PingMethod::Tcp, Some(443), false),
        ];
        for (host, method, port, expected_ok) in cases {
            let mut t = target("svc", host, method, PingCategory::Service);
            t.port = port;
            assert_eq!(validate_target(&t, 0).is_ok(), expected_ok, "host={host}");
        }
        let mut zero_port = target("svc", "example.com", PingMethod::Tcp, PingCategory::Service);
        zero_port.port = Some(0);
        assert!(validate_target(&zero_port, 0).is_err());

        let mut too_long = target("svc", "example.com", PingMethod::Tcp, PingCategory::Service);
        too_long.host = format!("{}.com", "a".repeat(252));
        assert!(validate_target(&too_long, 0).is_err());

        let mut long_label = target("svc", "example.com", PingMethod::Tcp, PingCategory::Service);
        long_label.host = format!("{}.com", "a".repeat(64));
        assert!(validate_target(&long_label, 0).is_err());

        // Шлюз: только host=gateway, метод icmp, без порта; иначе host=gateway запрещён.
        let mut gateway = target(
            "gateway",
            "gateway",
            PingMethod::Icmp,
            PingCategory::Gateway,
        );
        gateway.port = None;
        assert!(validate_target(&gateway, 0).is_ok());
        gateway.port = Some(443);
        assert!(validate_target(&gateway, 0).is_err());
        gateway.port = None;
        gateway.method = PingMethod::Tcp;
        assert!(validate_target(&gateway, 0).is_err());
        gateway.method = PingMethod::Icmp;
        gateway.host = "192.168.0.1".into();
        assert!(validate_target(&gateway, 0).is_err());

        let mut fake_gateway = target("svc", "gateway", PingMethod::Icmp, PingCategory::Service);
        fake_gateway.port = None;
        assert!(validate_target(&fake_gateway, 0).is_err());
    }

    #[test]
    fn http_url_validation_rejects_credentials_and_queries() {
        let cases: [(&str, PingMethod, bool); 12] = [
            (
                "https://www.google.com/generate_204",
                PingMethod::Http,
                true,
            ),
            ("http://example.com/", PingMethod::Http, true),
            ("https://[2606:4700:4700::1111]/", PingMethod::Http, true),
            ("https://example.com:8443/path", PingMethod::Http, true),
            ("https://user:pass@example.com/", PingMethod::Http, false),
            ("https://example.com/?token=abc", PingMethod::Http, false),
            ("https://example.com/#frag", PingMethod::Http, false),
            ("https://example.com:0/", PingMethod::Http, false),
            ("https://exa mple.com/", PingMethod::Http, false),
            ("ftp://example.com/", PingMethod::Http, false),
            ("https://www.google.com/", PingMethod::Tcp, false),
            ("http://", PingMethod::Http, false),
        ];
        for (host, method, expected_ok) in cases {
            let mut t = target("web", host, method, PingCategory::Custom);
            t.port = None;
            assert_eq!(validate_target(&t, 0).is_ok(), expected_ok, "host={host}");
        }
    }

    #[test]
    fn parse_custom_target_builds_validated_custom_target() {
        let custom = parse_custom_target(
            "custom-1",
            "Мой сервер",
            "203.0.113.10",
            Some(8443),
            PingMethod::Tcp,
            ProbeFamily::V4,
        )
        .unwrap();
        assert_eq!(custom.category, PingCategory::Custom);
        assert!(custom.enabled);
        assert_eq!(custom.port, Some(8443));
        assert_eq!(custom.family, ProbeFamily::V4);
        assert_eq!(custom.tcp_port(), 8443);

        let http = parse_custom_target(
            "custom-2",
            "Веб",
            "https://example.com/generate_204",
            None,
            PingMethod::Http,
            ProbeFamily::Any,
        )
        .unwrap();
        assert_eq!(http.http_url(), "https://example.com/generate_204");

        assert!(parse_custom_target(
            "custom-3",
            "Секрет",
            "https://user:pass@example.com/",
            None,
            PingMethod::Http,
            ProbeFamily::Any,
        )
        .is_err());
        assert!(parse_custom_target(
            "custom-4",
            "Ноль",
            "example.com",
            Some(0),
            PingMethod::Tcp,
            ProbeFamily::Any,
        )
        .is_err());
    }

    #[test]
    fn url_and_port_helpers() {
        let mut t = target(
            "yt",
            "www.youtube.com",
            PingMethod::Tcp,
            PingCategory::Service,
        );
        assert_eq!(t.tcp_port(), 443);
        assert_eq!(t.http_url(), "https://www.youtube.com/");
        t.port = Some(80);
        assert_eq!(t.http_url(), "http://www.youtube.com/");
        t.port = Some(8443);
        assert_eq!(t.http_url(), "https://www.youtube.com:8443/");
        t.host = "2606:4700:4700::1111".into();
        t.port = Some(443);
        assert_eq!(t.http_url(), "https://[2606:4700:4700::1111]/");
        t.host = "https://example.com/generate_204".into();
        assert_eq!(t.http_url(), "https://example.com/generate_204");
        t.port = None;
        assert_eq!(t.tcp_port(), DEFAULT_TCP_PORT);
    }

    #[test]
    fn ping_options_defaults_quick_and_clamps() {
        let default = PingOptions::default();
        assert_eq!(default.samples, 10);
        assert_eq!(default.interval_ms, 150);
        assert_eq!(default.timeout_ms, 1200);
        assert_eq!(default.family, None);
        assert_eq!(default.budget_ms, None);

        let quick = PingOptions::quick();
        assert_eq!(quick.samples, 6);
        assert!(quick.samples >= 6 && quick.samples <= 8);
        assert_eq!(quick.interval_ms, 100);
        assert_eq!(quick.timeout_ms, 1000);
        assert_eq!(quick.budget_ms, Some(QUICK_PING_BUDGET_MS));
        assert!(quick.budget_ms.unwrap_or(u32::MAX) <= 10_000);

        let clamped = PingOptions {
            samples: 99,
            interval_ms: 0,
            timeout_ms: 999_999,
            family: Some(ProbeFamily::V6),
            budget_ms: Some(1),
        }
        .normalized();
        assert_eq!(clamped.samples, MAX_PING_SAMPLES);
        assert_eq!(clamped.interval_ms, MIN_PING_INTERVAL_MS);
        assert_eq!(clamped.timeout_ms, MAX_PING_TIMEOUT_MS);
        assert_eq!(clamped.family, Some(ProbeFamily::V6));
        assert_eq!(clamped.budget_ms, Some(MIN_PING_BUDGET_MS));

        let lower = PingOptions {
            samples: 0,
            interval_ms: 999_999,
            timeout_ms: 0,
            family: None,
            budget_ms: Some(999_999),
        }
        .normalized();
        assert_eq!(lower.samples, 1);
        assert_eq!(lower.interval_ms, MAX_PING_INTERVAL_MS);
        assert_eq!(lower.timeout_ms, MIN_PING_TIMEOUT_MS);
        assert_eq!(lower.budget_ms, Some(MAX_PING_BUDGET_MS));
    }

    #[test]
    fn ping_sample_serde_roundtrip() {
        let sample = PingSample {
            rtt_ms: Some(12.5),
            method_used: PingMethod::Tcp,
            error: None,
        };
        let value = serde_json::to_value(&sample).unwrap();
        assert_eq!(value["rtt_ms"], 12.5);
        assert_eq!(value["method_used"], "tcp");
        assert!(value.get("error").is_none());
        assert_eq!(serde_json::from_value::<PingSample>(value).unwrap(), sample);
    }
}
