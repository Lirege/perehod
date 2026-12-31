//! Параметры мобильного профиля sing-box и нормализация доменов/CIDR.
//!
//! Нормализация доменов: trim, нижний регистр, снятие схемы `http(s)://`,
//! пути/query/fragment, порта, учётных данных (входы с `@` и не-HTTP схемами
//! отбрасываются как потенциально содержащие секреты), ведущих `*.`/`www.` и
//! завершающих точек; ASCII-метки 1..=63, домен ≤ 253 символов, минимум 2 метки,
//! TLD — минимум 2 буквы. Невалидные элементы **отбрасываются** (fail-open:
//! один плохой домен не ломает экспорт), дубликаты удаляются с сохранением
//! порядка, в каждом списке не больше [`MAX_DOMAINS_PER_LIST`] доменов.
//!
//! Значения по умолчанию: `direct_domains`/`proxy_domains` — списки из
//! мобильного шаблона (spike S9 §3.3), `telegram_cidrs` — [`TELEGRAM_CIDRS`].
//! Если поле передано явно (даже пустым массивом) — используется переданное
//! значение (пустой список отключает соответствующее правило); `custom_proxy_domains`
//! всегда добавляется к `proxy_domains`.

use std::collections::HashSet;
use std::net::IpAddr;

use perehod_core::subscription::TELEGRAM_CIDRS;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::MobileError;

/// Максимум доменов в одном списке (`direct_domains`/`proxy_domains`/`custom_proxy_domains`
/// после объединения и дедупликации).
pub const MAX_DOMAINS_PER_LIST: usize = 200;
/// Максимальная длина домена (байт, ASCII).
pub const MAX_DOMAIN_CHARS: usize = 253;
/// Максимум CIDR Telegram после нормализации.
pub const MAX_TELEGRAM_CIDRS: usize = 200;
/// DoH-сервер по умолчанию.
pub const DEFAULT_DOH_SERVER: &str = "dns.google";
/// MTU TUN по умолчанию.
pub const DEFAULT_MTU: u16 = 1500;
/// Минимальный допустимый MTU TUN.
pub const MIN_MTU: u16 = 576;
/// Максимальный допустимый MTU TUN.
pub const MAX_MTU: u16 = 9000;

/// Домены, которые по умолчанию идут напрямую (protected/RU, как в шаблоне).
pub const DEFAULT_DIRECT_DOMAINS: &[&str] = &[
    "gosuslugi.ru",
    "github.com",
    "opencode.ai",
    "yandex.ru",
    "yandex.net",
    "steamcommunity.com",
];

/// Домены, которые по умолчанию идут через `proxy` (как в шаблоне).
pub const DEFAULT_PROXY_DOMAINS: &[&str] = &[
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "twitch.tv",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "telegram.org",
    "t.me",
];

/// Параметры мобильного профиля (JSON DTO для FFI и IPC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MobileOptions {
    /// Домены, которые всегда идут напрямую (protected/RU).
    pub direct_domains: Vec<String>,
    /// Домены proxy-сервисов (идут через VPN-фолбэк).
    pub proxy_domains: Vec<String>,
    /// CIDR Telegram для маршрута через proxy.
    pub telegram_cidrs: Vec<String>,
    /// Дополнительные proxy-домены (аддитивно к `proxy_domains`).
    pub custom_proxy_domains: Vec<String>,
    /// DoH-сервер (по умолчанию `dns.google`).
    pub doh_server: String,
    /// MTU TUN (по умолчанию 1500).
    pub mtu: u16,
}

impl Default for MobileOptions {
    fn default() -> Self {
        Self {
            direct_domains: DEFAULT_DIRECT_DOMAINS
                .iter()
                .map(|domain| (*domain).to_owned())
                .collect(),
            proxy_domains: DEFAULT_PROXY_DOMAINS
                .iter()
                .map(|domain| (*domain).to_owned())
                .collect(),
            telegram_cidrs: TELEGRAM_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            custom_proxy_domains: Vec::new(),
            doh_server: DEFAULT_DOH_SERVER.to_owned(),
            mtu: DEFAULT_MTU,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RawMobileOptions {
    direct_domains: Option<Vec<String>>,
    proxy_domains: Option<Vec<String>>,
    telegram_cidrs: Option<Vec<String>>,
    custom_proxy_domains: Option<Vec<String>>,
    doh_server: Option<String>,
    mtu: Option<u16>,
}

impl<'de> Deserialize<'de> for MobileOptions {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawMobileOptions::deserialize(deserializer)?;
        let defaults = MobileOptions::default();
        Ok(Self {
            direct_domains: raw.direct_domains.unwrap_or(defaults.direct_domains),
            proxy_domains: raw.proxy_domains.unwrap_or(defaults.proxy_domains),
            telegram_cidrs: raw.telegram_cidrs.unwrap_or(defaults.telegram_cidrs),
            custom_proxy_domains: raw.custom_proxy_domains.unwrap_or_default(),
            doh_server: raw.doh_server.unwrap_or(defaults.doh_server),
            mtu: raw.mtu.unwrap_or(defaults.mtu),
        })
    }
}

/// Нормализованные и проверенные параметры (готовые к сборке конфига).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedMobileOptions {
    /// Уникальные валидные direct-домены (≤ [`MAX_DOMAINS_PER_LIST`]).
    pub direct_domains: Vec<String>,
    /// Объединённые `proxy_domains + custom_proxy_domains` (≤ [`MAX_DOMAINS_PER_LIST`]).
    pub proxy_domains: Vec<String>,
    /// Валидные CIDR Telegram (≤ [`MAX_TELEGRAM_CIDRS`]).
    pub telegram_cidrs: Vec<String>,
    /// Нормализованный DoH-сервер.
    pub doh_server: String,
    /// Проверенный MTU.
    pub mtu: u16,
}

/// Нормализует один домен по правилам модуля; `None` — невалидный/подозрительный вход.
pub fn normalize_domain(raw: &str) -> Option<String> {
    normalize_host(raw, true)
}

/// Нормализует хост (домен/DoH-сервер); `strip_www` — снимать ли ведущий `www.`.
fn normalize_host(raw: &str, strip_www: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || !trimmed.is_ascii() {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let mut lower = trimmed.to_ascii_lowercase();
    if let Some(index) = lower.find("://") {
        let scheme = &lower[..index];
        if scheme != "http" && scheme != "https" {
            // Share-ссылки (vless://uuid@… и т.п.) могут содержать секреты — отбрасываем.
            return None;
        }
        lower = lower[index + 3..].to_owned();
    }
    if lower.contains('@') {
        // Учётные данные в URL (user:pass@host) — потенциальный секрет.
        return None;
    }
    let end = lower.find(['/', '?', '#']).unwrap_or(lower.len());
    let mut host = lower[..end].to_owned();
    if let Some((name, port)) = host.rsplit_once(':') {
        if name.is_empty()
            || name.contains(':')
            || port.is_empty()
            || !port.chars().all(|ch| ch.is_ascii_digit())
        {
            return None;
        }
        host = name.to_owned();
    }
    while let Some(rest) = host.strip_prefix("*.") {
        host = rest.to_owned();
    }
    if strip_www {
        if let Some(rest) = host.strip_prefix("www.") {
            if rest.contains('.') {
                host = rest.to_owned();
            }
        }
    }
    while host.ends_with('.') {
        host.pop();
    }
    if host.is_empty() || host.len() > MAX_DOMAIN_CHARS {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let tld = *labels.last()?;
    if tld.len() < 2 || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        {
            return None;
        }
    }
    Some(host)
}

/// Нормализует и дедуплицирует список доменов (невалидные отбрасываются, лимит —
/// [`MAX_DOMAINS_PER_LIST`]).
pub fn normalize_domains<'a, I>(raw: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashSet<String> = HashSet::new();
    let mut result: Vec<String> = Vec::new();
    for item in raw {
        if result.len() >= MAX_DOMAINS_PER_LIST {
            break;
        }
        let Some(domain) = normalize_domain(item) else {
            continue;
        };
        if seen.insert(domain.clone()) {
            result.push(domain);
        }
    }
    result
}

/// Нормализует CIDR (`ip/prefix`); невалидное → `None`.
pub fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || !trimmed.is_ascii() {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let (addr_text, prefix_text) = trimmed.split_once('/')?;
    if prefix_text.contains('/') {
        return None;
    }
    let addr: IpAddr = addr_text.parse().ok()?;
    let prefix: u8 = prefix_text.parse().ok()?;
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return None;
    }
    Some(format!("{addr}/{prefix}"))
}

fn normalize_cidrs(cidrs: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut result: Vec<String> = Vec::new();
    for item in cidrs {
        if result.len() >= MAX_TELEGRAM_CIDRS {
            break;
        }
        let Some(cidr) = normalize_cidr(item) else {
            continue;
        };
        if seen.insert(cidr.clone()) {
            result.push(cidr);
        }
    }
    result
}

/// Приводит опции к безопасному нормализованному виду (см. правила модуля).
///
/// Ошибки: некорректный `doh_server` или `mtu` вне [`MIN_MTU`]..=[`MAX_MTU`].
/// Домены и CIDR нормализуются с отбрасыванием невалидных элементов; не более
/// [`MAX_DOMAINS_PER_LIST`] доменов в каждом списке и [`MAX_TELEGRAM_CIDRS`] CIDR.
pub fn normalized_options(options: &MobileOptions) -> Result<NormalizedMobileOptions, MobileError> {
    let direct_domains = normalize_domains(options.direct_domains.iter().map(String::as_str));
    let proxy_domains = normalize_domains(
        options
            .proxy_domains
            .iter()
            .chain(options.custom_proxy_domains.iter())
            .map(String::as_str),
    );
    let telegram_cidrs = normalize_cidrs(&options.telegram_cidrs);
    let doh_server =
        normalize_host(&options.doh_server, false).ok_or(MobileError::InvalidDohServer)?;
    if !(MIN_MTU..=MAX_MTU).contains(&options.mtu) {
        return Err(MobileError::InvalidMtu {
            min: MIN_MTU,
            max: MAX_MTU,
        });
    }
    Ok(NormalizedMobileOptions {
        direct_domains,
        proxy_domains,
        telegram_cidrs,
        doh_server,
        mtu: options.mtu,
    })
}
