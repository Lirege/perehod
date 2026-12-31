//! Модель сервиса (`ServiceDef`, seed `services.json`), политика маршрутизации
//! и валидация seed-описаний.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ServiceValidationError;
use crate::paths::SCHEMA_VERSION;
use crate::probe::ProbeKind;

/// Предпочтительный маршрут сервиса.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePrefer {
    /// Сначала обход DPI (winws2), затем (если разрешено) VPN-фолбэк.
    #[default]
    Dpi,
    /// Предпочтительно VPN-туннель (подписка).
    Proxy,
}

impl ServicePrefer {
    /// Строковое имя значения (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dpi => "dpi",
            Self::Proxy => "proxy",
        }
    }
}

impl fmt::Display for ServicePrefer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Политика сервиса: предпочтение, VPN-фолбэк и признак контрольного сервиса.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServicePolicy {
    /// Предпочтительный маршрут (`dpi` по умолчанию).
    pub prefer: ServicePrefer,
    /// Можно ли уводить сервис в VPN при неудаче DPI.
    pub proxy_fallback: bool,
    /// Контрольный сервис: никогда не попадает под desync, его пробы обязательны.
    pub protected: bool,
}

impl Default for ServicePolicy {
    fn default() -> Self {
        Self {
            prefer: ServicePrefer::Dpi,
            proxy_fallback: false,
            protected: false,
        }
    }
}

/// Семейство IP-адресов для пробы.
///
/// JSON: `any` (по умолчанию, поле можно не указывать), `v4`, `v6`.
/// Старые seed `services.json` без поля `family` читаются как [`ProbeFamily::Any`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFamily {
    /// Любое семейство (выбор ОС/транспорта).
    #[default]
    Any,
    /// Только IPv4 (`curl -4`).
    V4,
    /// Только IPv6 (`curl -6`).
    V6,
}

impl ProbeFamily {
    /// Строковое имя значения (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }

    /// Явно ли семейство не задано (`Any` опускается при сериализации).
    pub fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }
}

impl fmt::Display for ProbeFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Описание одной пробы сервиса (поля зависят от `kind`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeDef {
    /// Вид пробы.
    pub kind: ProbeKind,
    /// Уникальное имя пробы внутри сервиса.
    pub name: String,
    /// URL для `http`/`discord_gateway` (и опционально иных HTTP-проб).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Таймаут пробы в миллисекундах.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    /// Минимальная скорость для `youtube_video`, Мбит/с.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_mbps: Option<f32>,
    /// Хост для `udp_stun`/`tcp_connect`/`dns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Порт для `udp_stun`/`tcp_connect`/`dns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Семейство IP-адресов пробы (`any` по умолчанию; аддитивное поле).
    #[serde(default, skip_serializing_if = "ProbeFamily::is_any")]
    pub family: ProbeFamily,
}

/// Описание сервиса из seed `services.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceDef {
    /// Идентификатор `[a-z0-9-]+`, уникален в списке.
    pub id: String,
    /// Человекочитаемое название (русское/латиница).
    pub title: String,
    /// Включён ли сервис по умолчанию.
    #[serde(default)]
    pub enabled_default: bool,
    /// Домены-суффиксы без схемы и пути.
    #[serde(default)]
    pub domains: Vec<String>,
    /// IP/CIDR (для M2/M3).
    #[serde(default)]
    pub ips: Vec<String>,
    /// TCP/UDP-порты сервиса.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Пробы сервиса.
    #[serde(default)]
    pub probes: Vec<ProbeDef>,
    /// Политика маршрутизации.
    #[serde(default)]
    pub policy: ServicePolicy,
}

/// Контейнер seed-файла `services.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServicesManifest {
    /// Версия схемы (1).
    #[serde(default = "default_service_schema_version")]
    pub schema_version: u32,
    /// Список сервисов.
    #[serde(default)]
    pub services: Vec<ServiceDef>,
}

fn default_service_schema_version() -> u32 {
    SCHEMA_VERSION
}

impl Default for ServicesManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            services: Vec::new(),
        }
    }
}

/// Проверяет, что `id` соответствует `[a-z0-9-]+`.
pub fn is_valid_service_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn validate_optional_url(
    service: &str,
    probe: &str,
    url: &str,
) -> Result<(), ServiceValidationError> {
    let valid = (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if valid {
        Ok(())
    } else {
        Err(ServiceValidationError::InvalidProbe {
            service: service.to_owned(),
            probe: probe.to_owned(),
            reason: "url должен быть абсолютным http(s)-адресом без пробелов".to_owned(),
        })
    }
}

fn validate_probe(service: &str, probe: &ProbeDef) -> Result<(), ServiceValidationError> {
    let invalid = |reason: &str| ServiceValidationError::InvalidProbe {
        service: service.to_owned(),
        probe: probe.name.clone(),
        reason: reason.to_owned(),
    };

    if probe.name.trim().is_empty() {
        return Err(ServiceValidationError::InvalidProbeName {
            service: service.to_owned(),
            probe: probe.name.clone(),
        });
    }

    if let Some(url) = &probe.url {
        validate_optional_url(service, &probe.name, url)?;
    }
    if let Some(timeout_ms) = probe.timeout_ms {
        if timeout_ms == 0 {
            return Err(invalid("timeout_ms должен быть больше 0"));
        }
    }
    if let Some(min_mbps) = probe.min_mbps {
        if !min_mbps.is_finite() || min_mbps <= 0.0 {
            return Err(invalid(
                "min_mbps должен быть положительным конечным числом",
            ));
        }
    }
    if let Some(host) = &probe.host {
        if host.trim().is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid("host не должен быть пустым или содержать пробелы"));
        }
    }
    if probe.port == Some(0) {
        return Err(invalid("port должен быть в диапазоне 1..=65535"));
    }

    match probe.kind {
        ProbeKind::Http => {
            if probe.url.is_none() {
                return Err(invalid("для http-пробы обязателен url"));
            }
        }
        ProbeKind::YoutubeVideo => {}
        ProbeKind::DiscordGateway => {}
        ProbeKind::UdpStun => {
            if probe.host.is_none() {
                return Err(invalid("для udp_stun-пробы обязателен host"));
            }
        }
        ProbeKind::TcpConnect => {
            if probe.host.is_none() {
                return Err(invalid("для tcp_connect-пробы обязателен host"));
            }
            if probe.port.is_none() {
                return Err(invalid("для tcp_connect-пробы обязателен port"));
            }
        }
        ProbeKind::Dns => {
            if probe.host.is_none() {
                return Err(invalid("для dns-пробы обязателен host"));
            }
        }
    }

    Ok(())
}

impl ServiceDef {
    /// Валидирует одно описание сервиса.
    ///
    /// Проверяет `id`, `title`, домены/IP/порты, уникальность имён проб,
    /// заполнение проб по виду, а также политику `protected`.
    pub fn validate(&self) -> Result<(), ServiceValidationError> {
        if !is_valid_service_id(&self.id) {
            return Err(ServiceValidationError::InvalidId(self.id.clone()));
        }
        if self.title.trim().is_empty() {
            return Err(ServiceValidationError::EmptyTitle(self.id.clone()));
        }
        if self.policy.protected {
            if self.policy.prefer == ServicePrefer::Proxy || self.policy.proxy_fallback {
                return Err(ServiceValidationError::ProtectedPolicyConflict(
                    self.id.clone(),
                ));
            }
            if self.probes.is_empty() {
                return Err(ServiceValidationError::ProtectedWithoutProbes(
                    self.id.clone(),
                ));
            }
        }
        if self.domains.iter().any(|domain| {
            domain.is_empty()
                || domain.contains('/')
                || domain.contains(':')
                || domain.contains('?')
                || domain.contains('#')
                || domain.chars().any(|c| c.is_whitespace() || c.is_control())
        }) {
            let domain = self
                .domains
                .iter()
                .find(|domain| {
                    domain.is_empty()
                        || domain.contains('/')
                        || domain.contains(':')
                        || domain.contains('?')
                        || domain.contains('#')
                        || domain.chars().any(|c| c.is_whitespace() || c.is_control())
                })
                .cloned()
                .unwrap_or_default();
            return Err(ServiceValidationError::InvalidDomain {
                service: self.id.clone(),
                domain,
            });
        }
        if self.ips.iter().any(|ip| {
            ip.trim().is_empty() || ip.chars().any(|c| c.is_whitespace() || c.is_control())
        }) {
            let value = self
                .ips
                .iter()
                .find(|ip| {
                    ip.trim().is_empty() || ip.chars().any(|c| c.is_whitespace() || c.is_control())
                })
                .cloned()
                .unwrap_or_default();
            return Err(ServiceValidationError::InvalidIp {
                service: self.id.clone(),
                value,
            });
        }
        if self.ports.contains(&0) {
            return Err(ServiceValidationError::InvalidPort {
                service: self.id.clone(),
                port: 0,
            });
        }

        let mut names = HashSet::new();
        for probe in &self.probes {
            validate_probe(&self.id, probe)?;
            if !names.insert(probe.name.clone()) {
                return Err(ServiceValidationError::DuplicateProbeName {
                    service: self.id.clone(),
                    probe: probe.name.clone(),
                });
            }
        }
        Ok(())
    }

    /// Проверяет список сервисов как единое целое.
    pub fn validate_all(services: &[ServiceDef]) -> Result<(), ServiceValidationError> {
        validate_services(services)
    }
}

/// Валидирует список сервисов: уникальность `id`, правила каждого сервиса и наличие
/// хотя бы одного protected-сервиса с пробами.
pub fn validate_services(services: &[ServiceDef]) -> Result<(), ServiceValidationError> {
    let mut ids = HashSet::new();
    let mut has_protected_with_probes = false;
    for service in services {
        if !ids.insert(service.id.as_str()) {
            return Err(ServiceValidationError::DuplicateId(service.id.clone()));
        }
        service.validate()?;
        if service.policy.protected && !service.probes.is_empty() {
            has_protected_with_probes = true;
        }
    }
    if !has_protected_with_probes {
        return Err(ServiceValidationError::NoProtectedService);
    }
    Ok(())
}

impl ServicesManifest {
    /// Валидирует версию схемы и список сервисов.
    pub fn validate(&self) -> Result<(), ServiceValidationError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ServiceValidationError::UnsupportedSchemaVersion {
                version: self.schema_version,
            });
        }
        validate_services(&self.services)
    }
}

fn http_probe(name: &str, url: &str, timeout_ms: u32) -> ProbeDef {
    ProbeDef {
        kind: ProbeKind::Http,
        name: name.to_owned(),
        url: Some(url.to_owned()),
        timeout_ms: Some(timeout_ms),
        min_mbps: None,
        host: None,
        port: None,
        family: ProbeFamily::Any,
    }
}

fn service(
    id: &str,
    title: &str,
    domains: &[&str],
    probes: Vec<ProbeDef>,
    protected: bool,
) -> ServiceDef {
    ServiceDef {
        id: id.to_owned(),
        title: title.to_owned(),
        enabled_default: true,
        domains: domains.iter().map(|d| (*d).to_owned()).collect(),
        ips: Vec::new(),
        ports: vec![443, 80],
        probes,
        policy: ServicePolicy {
            prefer: ServicePrefer::Dpi,
            proxy_fallback: !protected,
            protected,
        },
    }
}

fn catalog_service(id: &str, title: &str, domains: &[&str], url: &str) -> ServiceDef {
    let mut service = service(
        id,
        title,
        domains,
        vec![http_probe("web", url, 5000)],
        false,
    );
    service.enabled_default = false;
    service
}

/// Возвращает seed-сервисы (M1: 7 базовых + M3: 12 сервисов каталога).
///
/// Первые 7 (`youtube`, `discord` и 5 protected: `opencode`, `github`, `yandex`,
/// `gosuslugi`, `steam`) включены по умолчанию (`docs/formats.md` §2).
/// Остальные (`instagram`, `facebook`, `whatsapp`, `telegram`, `x`, `spotify`,
/// `twitch`, `openai`, `anthropic`, `linkedin`, `reddit`, `proton`) — каталог M3:
/// `enabled_default=false`, пользователь включает нужные во вкладке «Сервисы».
pub fn seed_services() -> Vec<ServiceDef> {
    vec![
        service(
            "youtube",
            "YouTube",
            &[
                "youtube.com",
                "youtu.be",
                "googlevideo.com",
                "ytimg.com",
                "ggpht.com",
            ],
            vec![
                http_probe("web", "https://www.youtube.com/", 4000),
                ProbeDef {
                    kind: ProbeKind::YoutubeVideo,
                    name: "video".to_owned(),
                    url: None,
                    timeout_ms: Some(15_000),
                    min_mbps: Some(2.0),
                    host: None,
                    port: None,
                    family: ProbeFamily::Any,
                },
            ],
            false,
        ),
        service(
            "discord",
            "Discord",
            &[
                "discord.com",
                "discord.gg",
                "discord.media",
                "discordapp.net",
            ],
            vec![
                ProbeDef {
                    kind: ProbeKind::DiscordGateway,
                    name: "gateway".to_owned(),
                    url: Some("https://discord.com/api/v9/gateway".to_owned()),
                    timeout_ms: Some(4000),
                    min_mbps: None,
                    host: None,
                    port: None,
                    family: ProbeFamily::Any,
                },
                http_probe("cdn", "https://cdn.discordapp.com/", 4000),
                ProbeDef {
                    kind: ProbeKind::UdpStun,
                    name: "voice".to_owned(),
                    url: None,
                    timeout_ms: Some(3000),
                    min_mbps: None,
                    host: Some("stun.l.google.com".to_owned()),
                    port: Some(19302),
                    family: ProbeFamily::Any,
                },
            ],
            false,
        ),
        service(
            "opencode",
            "OpenCode",
            &["opencode.ai"],
            vec![http_probe("web", "https://opencode.ai/", 5000)],
            true,
        ),
        service(
            "github",
            "GitHub",
            &["github.com", "api.github.com", "raw.githubusercontent.com"],
            vec![http_probe("web", "https://github.com/", 5000)],
            true,
        ),
        service(
            "yandex",
            "Яндекс",
            &["yandex.ru", "ya.ru"],
            vec![http_probe("web", "https://ya.ru/", 5000)],
            true,
        ),
        service(
            "gosuslugi",
            "Госуслуги",
            &["gosuslugi.ru"],
            vec![http_probe("web", "https://www.gosuslugi.ru/", 5000)],
            true,
        ),
        service(
            "steam",
            "Steam",
            &["steampowered.com", "steamcommunity.com"],
            vec![http_probe("web", "https://store.steampowered.com/", 5000)],
            true,
        ),
        // --- Каталог M3 (по умолчанию выключен) ---
        catalog_service(
            "instagram",
            "Instagram",
            &["instagram.com", "cdninstagram.com", "fbcdn.net"],
            "https://www.instagram.com/",
        ),
        catalog_service(
            "facebook",
            "Facebook",
            &["facebook.com", "fb.com", "fbcdn.net", "fbsbx.com"],
            "https://www.facebook.com/",
        ),
        catalog_service(
            "whatsapp",
            "WhatsApp",
            &["whatsapp.com", "whatsapp.net", "wa.me"],
            "https://web.whatsapp.com/",
        ),
        catalog_service(
            "telegram",
            "Telegram",
            &[
                "telegram.org",
                "telegram.me",
                "t.me",
                "telegram-cdn.org",
                "tdesktop.com",
            ],
            "https://telegram.org/",
        ),
        catalog_service(
            "x",
            "X (Twitter)",
            &["x.com", "twitter.com", "twimg.com", "t.co"],
            "https://x.com/",
        ),
        catalog_service(
            "spotify",
            "Spotify",
            &["spotify.com", "scdn.co", "spotifycdn.com"],
            "https://open.spotify.com/",
        ),
        catalog_service(
            "twitch",
            "Twitch",
            &["twitch.tv", "ttvnw.net", "jtvnw.net"],
            "https://www.twitch.tv/",
        ),
        catalog_service(
            "openai",
            "ChatGPT / OpenAI",
            &[
                "chatgpt.com",
                "openai.com",
                "oaistatic.com",
                "oaiusercontent.com",
            ],
            "https://chatgpt.com/",
        ),
        catalog_service(
            "anthropic",
            "Claude / Anthropic",
            &["claude.ai", "anthropic.com"],
            "https://claude.ai/",
        ),
        catalog_service(
            "linkedin",
            "LinkedIn",
            &["linkedin.com", "licdn.com"],
            "https://www.linkedin.com/",
        ),
        catalog_service(
            "reddit",
            "Reddit",
            &[
                "reddit.com",
                "redd.it",
                "redditmedia.com",
                "redditstatic.com",
            ],
            "https://www.reddit.com/",
        ),
        catalog_service(
            "proton",
            "Proton",
            &["proton.me", "protonmail.com", "protonvpn.com"],
            "https://proton.me/",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_service(id: &str) -> ServiceDef {
        ServiceDef {
            id: id.to_owned(),
            title: "Test".to_owned(),
            enabled_default: true,
            domains: vec!["example.com".to_owned()],
            ips: vec![],
            ports: vec![443],
            probes: vec![http_probe("web", "https://example.com/", 4000)],
            policy: ServicePolicy::default(),
        }
    }

    #[test]
    fn seed_services_shape() {
        let services = seed_services();
        assert_eq!(services.len(), 19);
        let ids: Vec<&str> = services.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "youtube",
                "discord",
                "opencode",
                "github",
                "yandex",
                "gosuslugi",
                "steam",
                "instagram",
                "facebook",
                "whatsapp",
                "telegram",
                "x",
                "spotify",
                "twitch",
                "openai",
                "anthropic",
                "linkedin",
                "reddit",
                "proton"
            ]
        );
        let protected: Vec<&str> = services
            .iter()
            .filter(|s| s.policy.protected)
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(
            protected,
            ["opencode", "github", "yandex", "gosuslugi", "steam"]
        );
        assert_eq!(protected.len(), 5);
        let base_enabled = [
            "youtube",
            "discord",
            "opencode",
            "github",
            "yandex",
            "gosuslugi",
            "steam",
        ];
        for service in &services {
            assert_eq!(service.policy.prefer, ServicePrefer::Dpi);
            let is_base = base_enabled.contains(&service.id.as_str());
            assert_eq!(
                service.enabled_default, is_base,
                "enabled_default для {}",
                service.id
            );
            if service.policy.protected {
                assert!(!service.policy.proxy_fallback);
            } else {
                assert!(service.policy.proxy_fallback);
            }
        }
        // Каталог M3: у каждого сервиса каталога есть проба http и хотя бы один домен.
        for service in &services[7..] {
            assert!(!service.domains.is_empty());
            assert!(service
                .probes
                .iter()
                .any(|probe| probe.kind == ProbeKind::Http));
        }
        assert!(validate_services(&services).is_ok());

        let manifest = ServicesManifest {
            schema_version: 1,
            services,
        };
        assert!(manifest.validate().is_ok());
        let manifest: ServicesManifest =
            serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap();
        assert_eq!(manifest.services.len(), 19);
    }

    #[test]
    fn seed_youtube_and_discord_probes() {
        let services = seed_services();
        let youtube = services.iter().find(|s| s.id == "youtube").unwrap();
        assert_eq!(youtube.probes.len(), 2);
        assert_eq!(youtube.probes[0].kind, ProbeKind::Http);
        assert_eq!(
            youtube.probes[0].url.as_deref(),
            Some("https://www.youtube.com/")
        );
        assert_eq!(youtube.probes[0].timeout_ms, Some(4000));
        assert_eq!(youtube.probes[1].kind, ProbeKind::YoutubeVideo);
        assert_eq!(youtube.probes[1].min_mbps, Some(2.0));
        assert_eq!(youtube.probes[1].timeout_ms, Some(15_000));

        let discord = services.iter().find(|s| s.id == "discord").unwrap();
        assert_eq!(discord.probes.len(), 3);
        assert_eq!(discord.probes[0].kind, ProbeKind::DiscordGateway);
        assert_eq!(
            discord.probes[0].url.as_deref(),
            Some("https://discord.com/api/v9/gateway")
        );
        assert_eq!(discord.probes[1].kind, ProbeKind::Http);
        assert_eq!(discord.probes[1].name, "cdn");
        assert_eq!(
            discord.probes[1].url.as_deref(),
            Some("https://cdn.discordapp.com/")
        );
        assert_eq!(discord.probes[1].timeout_ms, Some(4000));
        assert_eq!(discord.probes[2].kind, ProbeKind::UdpStun);
        assert_eq!(discord.probes[2].host.as_deref(), Some("stun.l.google.com"));
        assert_eq!(discord.probes[2].port, Some(19302));
        assert_eq!(discord.probes[2].timeout_ms, Some(3000));
    }

    #[test]
    fn a_service_def_deserializes_from_formats_example() {
        let json = r#"{
            "id": "youtube",
            "title": "YouTube",
            "enabled_default": true,
            "domains": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com"],
            "ips": [],
            "ports": [443, 80],
            "probes": [
                {"kind": "http", "name": "web", "url": "https://www.youtube.com/", "timeout_ms": 4000},
                {"kind": "youtube_video", "name": "video", "timeout_ms": 10000, "min_mbps": 2.0}
            ],
            "policy": {"prefer": "dpi", "proxy_fallback": true, "protected": false}
        }"#;
        let service: ServiceDef = serde_json::from_str(json).unwrap();
        assert_eq!(service.id, "youtube");
        assert!(service.validate().is_ok());
        let roundtrip: ServiceDef =
            serde_json::from_str(&serde_json::to_string(&service).unwrap()).unwrap();
        assert_eq!(roundtrip, service);
        // Старый JSON без family читается как Any.
        assert!(service
            .probes
            .iter()
            .all(|probe| probe.family == ProbeFamily::Any));
    }

    #[test]
    fn probe_family_serde_and_validation() {
        for (family, name) in [
            (ProbeFamily::Any, "any"),
            (ProbeFamily::V4, "v4"),
            (ProbeFamily::V6, "v6"),
        ] {
            assert_eq!(
                serde_json::to_value(family).unwrap(),
                serde_json::json!(name)
            );
            assert_eq!(
                serde_json::from_value::<ProbeFamily>(serde_json::json!(name)).unwrap(),
                family
            );
            assert_eq!(family.as_str(), name);
        }
        assert!(ProbeFamily::default().is_any());
        assert!(!ProbeFamily::V4.is_any());

        let mut service = minimal_service("family");
        service.probes[0].family = ProbeFamily::V6;
        assert!(service.validate().is_ok());
        let value = serde_json::to_value(&service).unwrap();
        assert_eq!(value["probes"][0]["family"], "v6");
        let back: ServiceDef = serde_json::from_value(value).unwrap();
        assert_eq!(back, service);

        // Any опускается при сериализации (обратная совместимость формы).
        let value = serde_json::to_value(minimal_service("any")).unwrap();
        assert!(value["probes"][0].get("family").is_none());

        // Неизвестное семейство отклоняется.
        assert!(serde_json::from_value::<ProbeFamily>(serde_json::json!("v5")).is_err());
    }

    #[test]
    fn invalid_ids_are_rejected() {
        for bad in ["", "YouTube", "you_tube", "you tube", "youtube!", "ютуб"] {
            let service = minimal_service(bad);
            assert!(
                matches!(
                    service.validate(),
                    Err(ServiceValidationError::InvalidId(_))
                ),
                "id {bad:?} должен быть отклонён"
            );
        }
        for good in ["youtube", "a", "a-b-1", "123"] {
            assert!(is_valid_service_id(good));
        }
    }

    #[test]
    fn protected_policy_rules() {
        let mut service = minimal_service("ok");
        service.policy.protected = true;
        assert!(service.validate().is_ok());

        let mut service = minimal_service("bad-prefer");
        service.policy.protected = true;
        service.policy.prefer = ServicePrefer::Proxy;
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::ProtectedPolicyConflict(_))
        ));

        let mut service = minimal_service("bad-fallback");
        service.policy.protected = true;
        service.policy.proxy_fallback = true;
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::ProtectedPolicyConflict(_))
        ));

        let mut service = minimal_service("no-probes");
        service.policy.protected = true;
        service.probes.clear();
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::ProtectedWithoutProbes(_))
        ));
    }

    #[test]
    fn duplicate_probe_name_and_bad_probe_fields() {
        let mut service = minimal_service("dup");
        service
            .probes
            .push(http_probe("web", "https://example.org/", 1000));
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::DuplicateProbeName { .. })
        ));

        let mut service = minimal_service("empty-probe-name");
        service.probes[0].name = "  ".to_owned();
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbeName { .. })
        ));

        let mut service = minimal_service("no-url");
        service.probes[0].url = None;
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbe { .. })
        ));

        let mut service = minimal_service("bad-url");
        service.probes[0].url = Some("ftp://example.com/".to_owned());
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbe { .. })
        ));

        let mut service = minimal_service("zero-timeout");
        service.probes[0].timeout_ms = Some(0);
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbe { .. })
        ));

        let mut service = minimal_service("bad-domain");
        service.domains = vec!["https://example.com/path".to_owned()];
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidDomain { .. })
        ));

        let mut service = minimal_service("zero-port");
        service.ports = vec![0];
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidPort { .. })
        ));

        let mut service = minimal_service("stun-no-host");
        service.probes = vec![ProbeDef {
            kind: ProbeKind::UdpStun,
            name: "voice".to_owned(),
            url: None,
            timeout_ms: Some(3000),
            min_mbps: None,
            host: None,
            port: Some(19302),
            family: ProbeFamily::Any,
        }];
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbe { .. })
        ));

        let mut service = minimal_service("tcp-no-port");
        service.probes = vec![ProbeDef {
            kind: ProbeKind::TcpConnect,
            name: "tcp".to_owned(),
            url: None,
            timeout_ms: Some(3000),
            min_mbps: None,
            host: Some("example.com".to_owned()),
            port: None,
            family: ProbeFamily::Any,
        }];
        assert!(matches!(
            service.validate(),
            Err(ServiceValidationError::InvalidProbe { .. })
        ));
    }

    #[test]
    fn list_rules_duplicate_id_and_required_protected() {
        let a = minimal_service("same");
        let b = minimal_service("same");
        assert!(matches!(
            validate_services(&[a, b]),
            Err(ServiceValidationError::DuplicateId(_))
        ));

        let unprotected = minimal_service("plain");
        assert!(matches!(
            validate_services(&[unprotected]),
            Err(ServiceValidationError::NoProtectedService)
        ));

        let mut protected = minimal_service("protected");
        protected.policy.protected = true;
        assert!(validate_services(&[protected]).is_ok());

        let mut manifest = ServicesManifest {
            schema_version: 2,
            services: seed_services(),
        };
        assert!(matches!(
            manifest.validate(),
            Err(ServiceValidationError::UnsupportedSchemaVersion { version: 2 })
        ));
        manifest.schema_version = 1;
        assert!(manifest.validate().is_ok());
    }
}
