//! DNS-бенчмарк M6.1 (T6.1.5): модели seed DoH-провайдеров
//! (`dns-providers.json`), тип DNS-запроса и контракт системного резолвера
//! [`SystemResolver`].
//!
//! Модуль чистый: без I/O, сети и WinAPI. DNS wire-кодек (encode/parse) и
//! DoH-клиент на `rustls` живут в `perehod_core::{dns_wire, doh}`, алгоритм
//! бенчмарка и сравнение ответов (mismatch/spoof) — в
//! `perehod_core::dns_bench`; системный резолвер — в
//! `perehod_win::dnsbench::SystemDnsBackend`.
//!
//! # Seed провайдеров
//!
//! `assets/seed/dns-providers.json` (`schema_version: 1`, встроен через
//! [`seed_dns_providers`]):
//! - `google` — `https://dns.google/dns-query`, host `dns.google`,
//!   bootstrap `8.8.8.8`/`8.8.4.4` (основной по S3);
//! - `cloudflare` — `https://cloudflare-dns.com/dns-query`, bootstrap
//!   `1.1.1.1`/`1.0.0.1`;
//! - `quad9` — `https://dns.quad9.net/dns-query`, bootstrap `9.9.9.9`/
//!   `149.112.112.112` (по S3 отвечает только по HTTP/2; с HTTP/1.1 клиентом
//!   ожидается ошибка HTTP 505 — честно попадёт в `error`).
//!
//! Тестовые домены по умолчанию: `youtube.com`, `discord.com`, `google.com`,
//! `cloudflare.com`, `ya.ru`. Секреты и URL с query/fragment запрещены.
//!
//! [`DnsBenchEntry`]: perehod_common::metrics::DnsBenchEntry

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Версия схемы `dns-providers.json`.
pub const DNS_PROVIDERS_SCHEMA_VERSION: u32 = 1;
/// Имя файла seed DoH-провайдеров в каталоге `seed`.
pub const DNS_PROVIDERS_FILE_NAME: &str = "dns-providers.json";
/// Максимальное число DoH-провайдеров в файле.
pub const MAX_DNS_PROVIDERS: usize = 8;
/// Максимальное число bootstrap-IP на провайдера.
pub const MAX_BOOTSTRAP_IPS: usize = 4;
/// Максимальное число тестовых доменов.
pub const MAX_TEST_DOMAINS: usize = 16;
/// Максимальная длина id провайдера, символов.
pub const MAX_DNS_PROVIDER_ID_CHARS: usize = 32;
/// Максимальная длина имени провайдера, символов.
pub const MAX_DNS_PROVIDER_NAME_CHARS: usize = 64;
/// Максимальная длина хоста/домена, символов.
pub const MAX_DNS_HOST_CHARS: usize = 253;
/// Максимальная длина DoH URL, символов.
pub const MAX_DNS_URL_CHARS: usize = 256;

/// Тип DNS-записи для бенчмарка (A/AAAA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DnsQueryType {
    /// IPv4-адрес (тип 1).
    A,
    /// IPv6-адрес (тип 28).
    Aaaa,
}

impl DnsQueryType {
    /// Числовой QTYPE в DNS wire-формате.
    pub fn qtype(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }

    /// Строковое имя типа (`A`/`AAAA`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }
}

impl fmt::Display for DnsQueryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Вид DNS-провайдера (`dns-providers.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    /// DNS-over-HTTPS (RFC 8484, POST `application/dns-message`).
    #[default]
    Doh,
}

impl DnsProviderKind {
    /// Строковое имя вида (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Doh => "doh",
        }
    }
}

impl fmt::Display for DnsProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// DoH-провайдер (элемент `dns-providers.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProvider {
    /// Идентификатор `[a-z0-9][a-z0-9_-]{0,31}`, уникален в списке.
    #[serde(default)]
    pub id: String,
    /// Отображаемое имя (≤ 64 символов).
    #[serde(default)]
    pub name: String,
    /// Вид провайдера (`doh`).
    #[serde(default)]
    pub kind: DnsProviderKind,
    /// URL DoH-эндпоинта (`https://host[:port]/path`, без query/fragment).
    #[serde(default)]
    pub url: String,
    /// Хост для SNI/сертификата и заголовка `Host` (совпадает с хостом URL).
    #[serde(default)]
    pub host: String,
    /// Bootstrap IP-адреса (IP-литералы, без системного DNS).
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
}

/// Загрузчик/валидатор `dns-providers.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProvidersFile {
    /// Версия схемы (должна быть [`DNS_PROVIDERS_SCHEMA_VERSION`]).
    #[serde(default)]
    pub schema_version: u32,
    /// DoH-провайдеры (≤ [`MAX_DNS_PROVIDERS`]).
    #[serde(default)]
    pub providers: Vec<DnsProvider>,
    /// Тестовые домены бенчмарка (1..=[`MAX_TEST_DOMAINS`]).
    #[serde(default)]
    pub test_domains: Vec<String>,
}

impl Default for DnsProvidersFile {
    fn default() -> Self {
        Self {
            schema_version: DNS_PROVIDERS_SCHEMA_VERSION,
            providers: Vec::new(),
            test_domains: Vec::new(),
        }
    }
}

/// Ошибка разбора/валидации `dns-providers.json` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsProvidersError {
    /// Некорректный JSON.
    #[error("некорректный JSON DNS-провайдеров: {0}")]
    Json(String),
    /// Неподдерживаемая версия схемы.
    #[error("неподдерживаемая версия схемы DNS-провайдеров: {0}")]
    UnsupportedSchema(u32),
    /// Слишком много провайдеров.
    #[error("слишком много DNS-провайдеров: {0} (максимум {MAX_DNS_PROVIDERS})")]
    TooManyProviders(usize),
    /// Некорректный провайдер по индексу.
    #[error("некорректный DNS-провайдер №{index}: {reason}")]
    InvalidProvider {
        /// Индекс провайдера (с нуля).
        index: usize,
        /// Безопасная причина на русском.
        reason: String,
    },
    /// Повторяющийся идентификатор провайдера.
    #[error("повторяющийся идентификатор DNS-провайдера «{0}»")]
    DuplicateProviderId(String),
    /// Нет тестовых доменов.
    #[error("список тестовых доменов пуст")]
    NoTestDomains,
    /// Слишком много тестовых доменов.
    #[error("слишком много тестовых доменов: {0} (максимум {MAX_TEST_DOMAINS})")]
    TooManyTestDomains(usize),
    /// Некорректный тестовый домен.
    #[error("некорректный тестовый домен №{index}: {reason}")]
    InvalidTestDomain {
        /// Индекс домена (с нуля).
        index: usize,
        /// Безопасная причина на русском.
        reason: String,
    },
}

impl DnsProvidersFile {
    /// Создаёт файл актуальной схемы (без валидации).
    pub fn new(providers: Vec<DnsProvider>, test_domains: Vec<String>) -> Self {
        Self {
            schema_version: DNS_PROVIDERS_SCHEMA_VERSION,
            providers,
            test_domains,
        }
    }

    /// Разбирает JSON и валидирует файл.
    pub fn from_json_str(text: &str) -> Result<Self, DnsProvidersError> {
        let file: Self =
            serde_json::from_str(text).map_err(|err| DnsProvidersError::Json(err.to_string()))?;
        file.validate()?;
        Ok(file)
    }

    /// Валидирует схему, лимиты, уникальность id, URL/хосты/bootstrap и
    /// тестовые домены.
    pub fn validate(&self) -> Result<(), DnsProvidersError> {
        if self.schema_version != DNS_PROVIDERS_SCHEMA_VERSION {
            return Err(DnsProvidersError::UnsupportedSchema(self.schema_version));
        }
        if self.providers.len() > MAX_DNS_PROVIDERS {
            return Err(DnsProvidersError::TooManyProviders(self.providers.len()));
        }
        let mut ids: HashSet<&str> = HashSet::new();
        for (index, provider) in self.providers.iter().enumerate() {
            validate_provider(provider, index)?;
            if !ids.insert(provider.id.as_str()) {
                return Err(DnsProvidersError::DuplicateProviderId(provider.id.clone()));
            }
        }
        if self.test_domains.is_empty() {
            return Err(DnsProvidersError::NoTestDomains);
        }
        if self.test_domains.len() > MAX_TEST_DOMAINS {
            return Err(DnsProvidersError::TooManyTestDomains(
                self.test_domains.len(),
            ));
        }
        let mut seen_domains: HashSet<&str> = HashSet::new();
        for (index, domain) in self.test_domains.iter().enumerate() {
            validate_domain(domain).map_err(|reason| DnsProvidersError::InvalidTestDomain {
                index,
                reason: reason.to_owned(),
            })?;
            if !seen_domains.insert(domain.as_str()) {
                return Err(DnsProvidersError::InvalidTestDomain {
                    index,
                    reason: "повторяющийся тестовый домен".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Провайдер по идентификатору.
    pub fn provider(&self, id: &str) -> Option<&DnsProvider> {
        self.providers.iter().find(|provider| provider.id == id)
    }
}

/// Встроенный JSON seed DoH-провайдеров (`assets/seed/dns-providers.json`).
pub const SEED_DNS_PROVIDERS_JSON: &str = include_str!("../../../assets/seed/dns-providers.json");

/// Разбирает и валидирует встроенный seed DoH-провайдеров.
pub fn seed_dns_providers() -> Result<DnsProvidersFile, DnsProvidersError> {
    DnsProvidersFile::from_json_str(SEED_DNS_PROVIDERS_JSON)
}

/// Разбирает и валидирует JSON DoH-провайдеров.
pub fn load_dns_providers(text: &str) -> Result<DnsProvidersFile, DnsProvidersError> {
    DnsProvidersFile::from_json_str(text)
}

/// Порт локального DNS-щита по умолчанию (`127.0.0.1:53`).
pub const DNS_SHIELD_DEFAULT_PORT: u16 = 53;
/// Апстримы DNS-щита по умолчанию (id из seed; Quad9 не используется — HTTP 505).
pub const DNS_SHIELD_DEFAULT_UPSTREAMS: [&str; 2] = ["google", "cloudflare"];

/// Результат проверки подмены DNS (сравнение системного резолвера и DoH).
///
/// Без секретов: только время проверки, вердикт, число расхождений и
/// безопасные детали. `spoofed = true` означает, что системный DNS вернул
/// заведомо подменные адреса (`0.0.0.0/private/loopback/link-local/...`) при
/// публичном ответе DoH; обычное расхождение (CDN/ECS) — только `mismatches`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PoisonCheckResult {
    /// Время проверки (RFC3339 UTC).
    pub checked_at: String,
    /// Обнаружена ли подмена системного DNS.
    pub spoofed: bool,
    /// Число контрольных доменов с расхождением ответа системного DNS и DoH.
    pub mismatches: u32,
    /// Безопасные детали по доменам (без имён запросов пользователя).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// Безопасное описание ошибки проверки (если ответы получить не удалось).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Контракт системного резолвера для DNS-бенчмарка (реализация —
/// `perehod_win::dnsbench::SystemDnsBackend`, в тестах — mock).
pub trait SystemResolver {
    /// Резолвит `host` через системный DNS с таймаутом `timeout_ms` и
    /// возвращает адреса семейства, соответствующего `qtype` (`A` → IPv4,
    /// `AAAA` → IPv6). Успешный ответ без адресов нужного семейства — `Ok(vec![])`
    /// (NODATA); таймаут/ошибка резолва — `Err` с безопасным текстом.
    fn resolve(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String>;
}

fn is_valid_dns_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_DNS_PROVIDER_ID_CHARS {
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

fn validate_provider(provider: &DnsProvider, index: usize) -> Result<(), DnsProvidersError> {
    let invalid = |reason: &str| DnsProvidersError::InvalidProvider {
        index,
        reason: reason.to_owned(),
    };
    if !is_valid_dns_id(&provider.id) {
        return Err(invalid(
            "id должен быть [a-z0-9][a-z0-9_-]*, 1..=32 символов",
        ));
    }
    let name = provider.name.trim();
    if name.is_empty() || provider.name.chars().count() > MAX_DNS_PROVIDER_NAME_CHARS {
        return Err(invalid("имя провайдера пустое или длиннее 64 символов"));
    }
    if provider.name.chars().any(char::is_control) {
        return Err(invalid("имя провайдера содержит управляющие символы"));
    }
    validate_hostname(&provider.host).map_err(invalid)?;
    validate_doh_url(&provider.url, &provider.host).map_err(invalid)?;
    if provider.bootstrap_ips.is_empty() || provider.bootstrap_ips.len() > MAX_BOOTSTRAP_IPS {
        return Err(invalid("bootstrap_ips: нужно от 1 до 4 IP-адресов"));
    }
    for ip_text in &provider.bootstrap_ips {
        if ip_text.parse::<IpAddr>().is_err() {
            return Err(invalid("bootstrap_ips должен содержать только IP-литералы"));
        }
    }
    Ok(())
}

fn validate_doh_url(url: &str, expected_host: &str) -> Result<(), &'static str> {
    if url.is_empty() || url.len() > MAX_DNS_URL_CHARS {
        return Err("URL пустой или длиннее 256 символов");
    }
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("URL содержит пробелы или управляющие символы");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("DoH URL должен начинаться с https://");
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("DoH URL с query/fragment запрещён");
    }
    let (authority, path) = match rest.find('/') {
        Some(position) => (&rest[..position], &rest[position..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("URL без хоста");
    }
    if authority.contains('@') {
        return Err("URL с учётными данными запрещён");
    }
    let host_part = match authority.rsplit_once(':') {
        Some((host, port_text)) if !host.contains(':') => {
            if port_text.is_empty() || !port_text.chars().all(|ch| ch.is_ascii_digit()) {
                return Err("некорректный порт в URL");
            }
            let port: u16 = port_text.parse().map_err(|_| "некорректный порт в URL")?;
            if port == 0 {
                return Err("порт 0 недопустим");
            }
            host
        }
        Some(_) => return Err("некорректный адрес в URL"),
        None => authority,
    };
    if !host_part.eq_ignore_ascii_case(expected_host) {
        return Err("хост URL не совпадает с host провайдера");
    }
    if path.len() > 128 {
        return Err("слишком длинный путь DoH URL");
    }
    if !path.is_empty() && !path.starts_with('/') {
        return Err("некорректный путь DoH URL");
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), &'static str> {
    if domain.is_empty() || domain.chars().count() > MAX_DNS_HOST_CHARS {
        return Err("домен пустой или длиннее 253 символов");
    }
    if domain != domain.trim() {
        return Err("домен содержит пробелы по краям");
    }
    if domain != domain.to_ascii_lowercase() {
        return Err("домен должен быть в нижнем регистре");
    }
    validate_hostname(domain)
}

fn validate_hostname(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > MAX_DNS_HOST_CHARS {
        return Err("хост пустой или длиннее 253 символов");
    }
    if host.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("хост содержит пробелы или управляющие символы");
    }
    if host.contains("://") || host.contains('/') || host.contains('?') || host.contains('#') {
        return Err("хост должен быть именем без схемы/пути");
    }
    if host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
        return Err("ожидается доменное имя, а не IP-литерал");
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

    #[test]
    fn kind_and_query_type_names() {
        assert_eq!(DnsProviderKind::default(), DnsProviderKind::Doh);
        assert_eq!(
            serde_json::to_value(DnsProviderKind::Doh).unwrap(),
            json!("doh")
        );
        assert_eq!(DnsProviderKind::Doh.as_str(), "doh");
        assert_eq!(DnsProviderKind::Doh.to_string(), "doh");
        assert!(serde_json::from_value::<DnsProviderKind>(json!("dot")).is_err());

        assert_eq!(DnsQueryType::A.qtype(), 1);
        assert_eq!(DnsQueryType::Aaaa.qtype(), 28);
        assert_eq!(DnsQueryType::A.as_str(), "A");
        assert_eq!(DnsQueryType::Aaaa.as_str(), "AAAA");
        assert_eq!(DnsQueryType::Aaaa.to_string(), "AAAA");
    }

    #[test]
    fn seed_is_valid_and_has_required_providers_and_domains() {
        let seed = seed_dns_providers().expect("встроенный seed валиден");
        assert_eq!(seed.schema_version, DNS_PROVIDERS_SCHEMA_VERSION);
        let ids: Vec<&str> = seed.providers.iter().map(|p| p.id.as_str()).collect();
        for required in ["google", "cloudflare", "quad9"] {
            assert!(
                ids.contains(&required),
                "нет провайдера {required}: {ids:?}"
            );
        }
        let google = seed.provider("google").unwrap();
        assert_eq!(google.kind, DnsProviderKind::Doh);
        assert_eq!(google.url, "https://dns.google/dns-query");
        assert_eq!(google.host, "dns.google");
        assert!(google.bootstrap_ips.contains(&"8.8.8.8".to_owned()));
        let cloudflare = seed.provider("cloudflare").unwrap();
        assert_eq!(cloudflare.url, "https://cloudflare-dns.com/dns-query");
        assert_eq!(cloudflare.host, "cloudflare-dns.com");
        assert!(cloudflare.bootstrap_ips.contains(&"1.1.1.1".to_owned()));
        let quad9 = seed.provider("quad9").unwrap();
        assert_eq!(quad9.url, "https://dns.quad9.net/dns-query");
        assert!(quad9.bootstrap_ips.contains(&"9.9.9.9".to_owned()));

        let domains: Vec<&str> = seed.test_domains.iter().map(String::as_str).collect();
        for required in [
            "youtube.com",
            "discord.com",
            "google.com",
            "cloudflare.com",
            "ya.ru",
        ] {
            assert!(domains.contains(&required), "нет домена {required}");
        }
        assert_eq!(domains.len(), 5);
        assert_eq!(load_dns_providers(SEED_DNS_PROVIDERS_JSON).unwrap(), seed);
    }

    #[test]
    fn json_ignores_unknown_fields_and_partial() {
        let text = r#"{
            "schema_version": 1,
            "future": 42,
            "providers": [
                {"id": "cf", "name": "CF", "kind": "doh", "url": "https://dns.example/dns-query",
                 "host": "dns.example", "bootstrap_ips": ["192.0.2.1"], "extra": {"a": 1}}
            ],
            "test_domains": ["example.com"]
        }"#;
        let file = load_dns_providers(text).unwrap();
        assert_eq!(file.providers.len(), 1);
        assert_eq!(file.providers[0].kind, DnsProviderKind::Doh);
        let value = serde_json::to_value(&file).unwrap();
        assert_eq!(value["providers"][0]["kind"], "doh");
        assert_eq!(
            serde_json::from_value::<DnsProvidersFile>(value).unwrap(),
            file
        );

        let partial: DnsProvider = serde_json::from_str(
            r#"{"id":"p","name":"P","url":"https://dns.example/dns-query","host":"dns.example","bootstrap_ips":["192.0.2.1"]}"#,
        )
        .unwrap();
        assert_eq!(partial.kind, DnsProviderKind::Doh);
    }

    #[test]
    fn schema_and_limits_are_enforced() {
        assert!(matches!(
            load_dns_providers("{oops"),
            Err(DnsProvidersError::Json(_))
        ));
        let no_version: DnsProvidersFile =
            serde_json::from_str(r#"{"providers":[],"test_domains":["example.com"]}"#).unwrap();
        assert_eq!(
            no_version.validate().unwrap_err(),
            DnsProvidersError::UnsupportedSchema(0)
        );
        let wrong = DnsProvidersFile {
            schema_version: 2,
            providers: Vec::new(),
            test_domains: vec!["example.com".into()],
        };
        assert_eq!(
            wrong.validate().unwrap_err(),
            DnsProvidersError::UnsupportedSchema(2)
        );

        let provider = seed_dns_providers().unwrap().providers[0].clone();
        let many: Vec<DnsProvider> = (0..=MAX_DNS_PROVIDERS)
            .map(|i| DnsProvider {
                id: format!("p-{i}"),
                ..provider.clone()
            })
            .collect();
        assert_eq!(
            DnsProvidersFile::new(many, vec!["example.com".into()])
                .validate()
                .unwrap_err(),
            DnsProvidersError::TooManyProviders(MAX_DNS_PROVIDERS + 1)
        );

        let no_domains = DnsProvidersFile::new(vec![provider.clone()], Vec::new());
        assert_eq!(
            no_domains.validate().unwrap_err(),
            DnsProvidersError::NoTestDomains
        );
        let too_many_domains: Vec<String> = (0..=MAX_TEST_DOMAINS)
            .map(|i| format!("d{i}.example.com"))
            .collect();
        assert_eq!(
            DnsProvidersFile::new(vec![provider.clone()], too_many_domains)
                .validate()
                .unwrap_err(),
            DnsProvidersError::TooManyTestDomains(MAX_TEST_DOMAINS + 1)
        );
        let dup = DnsProvidersFile::new(
            vec![provider.clone(), provider.clone()],
            vec!["example.com".into()],
        );
        assert_eq!(
            dup.validate().unwrap_err(),
            DnsProvidersError::DuplicateProviderId(provider.id.clone())
        );
    }

    #[test]
    fn provider_validation_rules() {
        let base = seed_dns_providers().unwrap().providers[0].clone();
        let check = |p: DnsProvider, domains: Vec<String>, ok: bool, label: &str| {
            let res = DnsProvidersFile::new(vec![p], domains).validate();
            assert_eq!(res.is_ok(), ok, "{label}: {res:?}");
        };
        let domains = || vec!["example.com".to_owned()];
        check(base.clone(), domains(), true, "базовый");

        let mut bad = base.clone();
        bad.id = "Bad".into();
        check(bad, domains(), false, "id");
        let mut bad = base.clone();
        bad.name = " ".into();
        check(bad, domains(), false, "name");
        let mut bad = base.clone();
        bad.kind = DnsProviderKind::Doh;
        bad.url = "http://dns.google/dns-query".into();
        check(bad, domains(), false, "http");
        let mut bad = base.clone();
        bad.url = "https://dns.google/dns-query?token=1".into();
        check(bad, domains(), false, "query");
        let mut bad = base.clone();
        bad.url = "https://dns.google/dns-query#x".into();
        check(bad, domains(), false, "fragment");
        let mut bad = base.clone();
        bad.url = "https://user@dns.google/dns-query".into();
        check(bad, domains(), false, "userinfo");
        let mut bad = base.clone();
        bad.url = "https://other.example/dns-query".into();
        check(bad, domains(), false, "host mismatch");
        let mut bad = base.clone();
        bad.host = "8.8.8.8".into();
        bad.url = "https://8.8.8.8/dns-query".into();
        check(bad, domains(), false, "ip host");
        let mut bad = base.clone();
        bad.bootstrap_ips = Vec::new();
        check(bad, domains(), false, "empty bootstrap");
        let mut bad = base.clone();
        bad.bootstrap_ips = vec!["dns.google".into()];
        check(bad, domains(), false, "hostname bootstrap");
        let mut bad = base.clone();
        bad.bootstrap_ips = vec!["8.8.8.8".into(); MAX_BOOTSTRAP_IPS + 1];
        check(bad, domains(), false, "too many bootstrap");
        let mut bad = base.clone();
        bad.url = "https://dns.google:0/dns-query".into();
        check(bad, domains(), false, "port zero");
        let mut with_port = base.clone();
        with_port.url = "https://dns.google:8443/dns-query".into();
        check(with_port, domains(), true, "port ok");
    }

    #[test]
    fn test_domain_validation() {
        let provider = seed_dns_providers().unwrap().providers[0].clone();
        let check = |domains: Vec<String>, ok: bool, label: &str| {
            let res = DnsProvidersFile::new(vec![provider.clone()], domains).validate();
            assert_eq!(res.is_ok(), ok, "{label}: {res:?}");
        };
        check(vec!["example.com".into()], true, "ok");
        check(vec!["Example.com".into()], false, "uppercase");
        check(vec!["bad domain.com".into()], false, "space");
        check(vec!["-bad.example.com".into()], false, "leading hyphen");
        check(vec!["a..example.com".into()], false, "empty label");
        check(vec!["1.1.1.1".into()], false, "ip literal");
        check(vec!["https://example.com".into()], false, "url");
        check(
            vec!["example.com".into(), "example.com".into()],
            false,
            "duplicate",
        );
        check(vec![format!("{}.com", "a".repeat(64))], false, "long label");
    }
}
