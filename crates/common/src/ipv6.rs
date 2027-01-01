//! IPv6-политика (M6.2, T6.2.4): режим `auto`/`system`/`prefer_ipv4`,
//! целевые домены (proxy/custom + `domains`) и чистый расчёт эффективной
//! AAAA-политики для DNS-щита.
//!
//! Модуль чистый: без I/O и WinAPI. `auto` включает `prefer_ipv4` только
//! когда IPv6 в сети доказанно сломан (`ipv6_working == Some(false)` и
//! `auto_on_broken`), иначе действует системный IPv6. Глобальный IPv6 на
//! адаптере не отключается: `prefer_ipv4` — только AAAA-ответы DNS-щита для
//! выбранных доменов, A-записи и остальные домены не меняются.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::service::{ServiceDef, ServicePrefer};
use crate::state::{Config, ServiceRoute};

/// Максимум доменов в `ipv6_policy.domains`.
pub const MAX_IPV6_POLICY_DOMAINS: usize = 200;
/// Подсказка, когда AAAA-политика активна, а DNS-щит выключен.
pub const IPV6_DNS_SHIELD_HINT: &str = "включите DNS-щит для AAAA-политики";

/// Режим IPv6-политики (`config.ipv6_policy.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    /// Авто: `prefer_ipv4` только если IPv6 в сети доказанно сломан.
    #[default]
    Auto,
    /// Системный IPv6 без AAAA-политики.
    System,
    /// Принудительно `prefer_ipv4` для целевых доменов.
    PreferIpv4,
}

impl Ipv6Mode {
    /// Строковое имя режима (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::System => "system",
            Self::PreferIpv4 => "prefer_ipv4",
        }
    }
}

/// Эффективный режим IPv6 после оценки сети (`ipv6.status.effective_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6EffectiveMode {
    /// Системный IPv6 (AAAA не режутся политикой).
    #[default]
    System,
    /// AAAA-политика prefer_ipv4 для выбранных доменов (через DNS-щит).
    PreferIpv4,
}

impl Ipv6EffectiveMode {
    /// Строковое имя режима (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::PreferIpv4 => "prefer_ipv4",
        }
    }
}

/// Настройки IPv6-политики в `config.json` (M6.2, аддитивно).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6PolicyConfig {
    /// Режим политики (`auto`/`system`/`prefer_ipv4`).
    pub mode: Ipv6Mode,
    /// Дополнительные домены для `prefer_ipv4` (кроме proxy/custom).
    pub domains: Vec<String>,
    /// В режиме `auto` применять `prefer_ipv4` при сломанном IPv6.
    pub auto_on_broken: bool,
}

impl Default for Ipv6PolicyConfig {
    fn default() -> Self {
        Self {
            mode: Ipv6Mode::Auto,
            domains: Vec::new(),
            auto_on_broken: true,
        }
    }
}

/// Проверяет и нормализует домены `ipv6_policy.domains` (нижний регистр, без
/// точки в конце, дедупликация, без IP-литералов и схем).
pub fn validate_ipv6_policy_domains(domains: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Err("домены IPv6-политики: пустой домен".to_owned());
        }
        if domain.len() > crate::dns::MAX_DNS_HOST_CHARS {
            return Err(format!(
                "домен IPv6-политики «{domain}» длиннее 253 символов"
            ));
        }
        if domain.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "домены IPv6-политики: IP-адрес «{domain}» недопустим (нужно доменное имя)"
            ));
        }
        if !is_valid_domain_name(&domain) {
            return Err(format!(
                "домены IPv6-политики: некорректный домен «{domain}»"
            ));
        }
        if !out.contains(&domain) {
            out.push(domain);
        }
        if out.len() > MAX_IPV6_POLICY_DOMAINS {
            return Err(format!(
                "слишком много доменов IPv6-политики (максимум {MAX_IPV6_POLICY_DOMAINS})"
            ));
        }
    }
    Ok(out)
}

/// Эффективный режим политики с учётом статуса IPv6 в сети.
///
/// `auto` → `prefer_ipv4` только при `working == Some(false)` и
/// `auto_on_broken = true`; `system` всегда системный; `prefer_ipv4` всегда
/// `prefer_ipv4` (ручной выбор).
pub fn effective_ipv6_mode(policy: &Ipv6PolicyConfig, working: Option<bool>) -> Ipv6EffectiveMode {
    match policy.mode {
        Ipv6Mode::System => Ipv6EffectiveMode::System,
        Ipv6Mode::PreferIpv4 => Ipv6EffectiveMode::PreferIpv4,
        Ipv6Mode::Auto => {
            if policy.auto_on_broken && working == Some(false) {
                Ipv6EffectiveMode::PreferIpv4
            } else {
                Ipv6EffectiveMode::System
            }
        }
    }
}

/// Эффективный список доменов AAAA-политики DNS-щита:
/// - ручные `dns_guard.prefer_ipv4_domains` учитываются всегда;
/// - при эффективном `prefer_ipv4` добавляются `policy.domains` и целевые
///   домены (proxy-сервисы + свои сайты).
///
/// Дубликаты/некорректные значения молча отбрасываются (как в DNS-щите).
pub fn effective_prefer_ipv4_domains(
    manual_dns_domains: &[String],
    policy: &Ipv6PolicyConfig,
    working: Option<bool>,
    target_domains: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in manual_dns_domains {
        push_normalized_domain(&mut out, raw);
    }
    if effective_ipv6_mode(policy, working) == Ipv6EffectiveMode::PreferIpv4 {
        for raw in &policy.domains {
            push_normalized_domain(&mut out, raw);
        }
        for raw in target_domains {
            push_normalized_domain(&mut out, raw);
        }
    }
    out
}

/// Целевые домены IPv6-политики: домены включённых сервисов с proxy-маршрутом
/// (`vpn`/`telegram`/`prefer = proxy`), не-protected, плюс домены включённых
/// своих сайтов/приложений (`custom_domains`).
pub fn ipv6_target_domains(
    config: &Config,
    services: &[ServiceDef],
    custom_domains: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for service in services {
        if service.policy.protected {
            continue;
        }
        let service_config = config.services.get(&service.id);
        let enabled = service_config
            .map(|item| item.enabled)
            .unwrap_or(service.enabled_default);
        if !enabled {
            continue;
        }
        let route = service_config
            .map(|item| item.route)
            .unwrap_or(ServiceRoute::Auto);
        let proxy_service = match route {
            ServiceRoute::Vpn | ServiceRoute::Telegram => true,
            ServiceRoute::Direct | ServiceRoute::Dpi => false,
            ServiceRoute::Auto => service.policy.prefer == ServicePrefer::Proxy,
        };
        if proxy_service {
            for domain in &service.domains {
                push_normalized_domain(&mut out, domain);
            }
        }
    }
    for domain in custom_domains {
        push_normalized_domain(&mut out, domain);
    }
    out
}

/// Подсказка для UI/статуса: AAAA-политика не пуста, а DNS-щит выключен.
pub fn ipv6_status_hint(effective_domains: &[String], dns_shield_enabled: bool) -> Option<String> {
    if !dns_shield_enabled && !effective_domains.is_empty() {
        Some(IPV6_DNS_SHIELD_HINT.to_owned())
    } else {
        None
    }
}

fn is_valid_domain_name(domain: &str) -> bool {
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

fn push_normalized_domain(out: &mut Vec<String>, raw: &str) {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return;
    }
    if !is_valid_domain_name(&domain) {
        return;
    }
    if !out.iter().any(|existing| existing == &domain) && out.len() < 512 {
        out.push(domain);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{ProbeDef, ProbeFamily, ServicePolicy};
    use crate::state::ServiceConfig;
    use serde_json::json;

    fn service(id: &str, enabled_default: bool, prefer: ServicePrefer, proxy: bool) -> ServiceDef {
        ServiceDef {
            id: id.to_owned(),
            title: id.to_owned(),
            enabled_default,
            domains: vec![format!("{id}.example")],
            ips: Vec::new(),
            ports: vec![443],
            probes: vec![ProbeDef {
                kind: crate::probe::ProbeKind::Http,
                name: "web".to_owned(),
                url: Some(format!("https://{id}.example/")),
                timeout_ms: None,
                min_mbps: None,
                host: None,
                port: None,
                family: ProbeFamily::Any,
            }],
            policy: ServicePolicy {
                prefer,
                proxy_fallback: proxy,
                protected: id == "protected",
            },
        }
    }

    #[test]
    fn policy_config_defaults_and_serde() {
        let config = Ipv6PolicyConfig::default();
        assert_eq!(config.mode, Ipv6Mode::Auto);
        assert!(config.domains.is_empty());
        assert!(config.auto_on_broken);
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            json!({"mode": "auto", "domains": [], "auto_on_broken": true})
        );
        let parsed: Ipv6PolicyConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, config);
        let custom: Ipv6PolicyConfig = serde_json::from_str(
            r#"{"mode":"prefer_ipv4","domains":["YouTube.com"],"auto_on_broken":false}"#,
        )
        .unwrap();
        assert_eq!(custom.mode, Ipv6Mode::PreferIpv4);
        assert_eq!(custom.domains, vec!["YouTube.com".to_owned()]);
        assert!(!custom.auto_on_broken);
        assert_eq!(
            serde_json::to_value(Ipv6EffectiveMode::PreferIpv4).unwrap(),
            json!("prefer_ipv4")
        );
        assert_eq!(Ipv6Mode::System.as_str(), "system");
        assert_eq!(Ipv6EffectiveMode::System.as_str(), "system");
    }

    #[test]
    fn effective_mode_matrix() {
        let mut policy = Ipv6PolicyConfig::default();
        // auto: prefer_ipv4 только при доказанно сломанном IPv6.
        assert_eq!(
            effective_ipv6_mode(&policy, Some(true)),
            Ipv6EffectiveMode::System
        );
        assert_eq!(
            effective_ipv6_mode(&policy, None),
            Ipv6EffectiveMode::System
        );
        assert_eq!(
            effective_ipv6_mode(&policy, Some(false)),
            Ipv6EffectiveMode::PreferIpv4
        );
        // auto_on_broken=false отключает авто-переключение.
        policy.auto_on_broken = false;
        assert_eq!(
            effective_ipv6_mode(&policy, Some(false)),
            Ipv6EffectiveMode::System
        );
        // system всегда системный.
        policy.mode = Ipv6Mode::System;
        policy.auto_on_broken = true;
        assert_eq!(
            effective_ipv6_mode(&policy, Some(false)),
            Ipv6EffectiveMode::System
        );
        // prefer_ipv4 вручную — даже при рабочем/неизвестном IPv6.
        policy.mode = Ipv6Mode::PreferIpv4;
        assert_eq!(
            effective_ipv6_mode(&policy, Some(true)),
            Ipv6EffectiveMode::PreferIpv4
        );
        assert_eq!(
            effective_ipv6_mode(&policy, None),
            Ipv6EffectiveMode::PreferIpv4
        );
    }

    #[test]
    fn effective_domains_merge_manual_policy_and_targets() {
        let mut policy = Ipv6PolicyConfig {
            mode: Ipv6Mode::Auto,
            domains: vec!["Extra.Example.".to_owned(), "youtube.com".to_owned()],
            auto_on_broken: true,
        };
        let manual = vec!["Manual.Example".to_owned()];
        let targets = vec!["discord.media".to_owned(), "discord.media".to_owned()];
        // Рабочий IPv6: системный режим — только ручные домены DNS-щита.
        assert_eq!(
            effective_prefer_ipv4_domains(&manual, &policy, Some(true), &targets),
            vec!["manual.example".to_owned()]
        );
        // Сломанный IPv6: policy.domains + target-домены добавляются.
        assert_eq!(
            effective_prefer_ipv4_domains(&manual, &policy, Some(false), &targets),
            vec![
                "manual.example".to_owned(),
                "extra.example".to_owned(),
                "youtube.com".to_owned(),
                "discord.media".to_owned(),
            ]
        );
        // system — всегда только ручные.
        policy.mode = Ipv6Mode::System;
        assert_eq!(
            effective_prefer_ipv4_domains(&manual, &policy, Some(false), &targets),
            vec!["manual.example".to_owned()]
        );
        // prefer_ipv4 вручную — применяется без probe/working.
        policy.mode = Ipv6Mode::PreferIpv4;
        assert_eq!(
            effective_prefer_ipv4_domains(&manual, &policy, None, &targets),
            vec![
                "manual.example".to_owned(),
                "extra.example".to_owned(),
                "youtube.com".to_owned(),
                "discord.media".to_owned(),
            ]
        );
        // Чужие домены не попадают в политику.
        let domains = effective_prefer_ipv4_domains(&manual, &policy, Some(false), &targets);
        assert!(!domains.iter().any(|domain| domain == "example.com"));
    }

    #[test]
    fn target_domains_include_proxy_services_custom_and_skip_others() {
        let mut config = Config::default();
        let services = vec![
            service("youtube", true, ServicePrefer::Dpi, true),
            service("telegram", true, ServicePrefer::Dpi, true),
            service("vpn", false, ServicePrefer::Dpi, true),
            service("direct", true, ServicePrefer::Dpi, true),
            service("protected", true, ServicePrefer::Proxy, true),
        ];
        config.services.insert(
            "youtube".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Vpn,
            },
        );
        config.services.insert(
            "telegram".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Telegram,
            },
        );
        config.services.insert(
            "direct".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Direct,
            },
        );
        let targets = ipv6_target_domains(&config, &services, &["Custom.Example".to_owned()]);
        assert_eq!(
            targets,
            vec![
                "youtube.example".to_owned(),
                "telegram.example".to_owned(),
                "custom.example".to_owned()
            ]
        );
        // Выключенный VPN-сервис не попадает, даже если его route=vpn.
        let mut config_vpn = config.clone();
        config_vpn.services.insert(
            "vpn".to_owned(),
            ServiceConfig {
                enabled: false,
                route: ServiceRoute::Vpn,
            },
        );
        let targets = ipv6_target_domains(&config_vpn, &services, &[]);
        assert!(!targets.iter().any(|domain| domain == "vpn.example"));
        assert!(!targets.iter().any(|domain| domain == "protected.example"));
    }

    #[test]
    fn policy_domains_validation() {
        assert_eq!(
            validate_ipv6_policy_domains(&[
                " YouTube.com. ".to_owned(),
                "youtube.com".to_owned(),
                "Discord.com".to_owned()
            ])
            .unwrap(),
            vec!["youtube.com".to_owned(), "discord.com".to_owned()]
        );
        assert!(validate_ipv6_policy_domains(&[]).unwrap().is_empty());
        for bad in [
            vec!["1.1.1.1".to_owned()],
            vec!["https://example.com".to_owned()],
            vec!["bad domain".to_owned()],
            vec![String::new()],
            vec!["-bad.example".to_owned()],
            vec![format!("{}.example", "a".repeat(64))],
        ] {
            assert!(
                validate_ipv6_policy_domains(&bad).is_err(),
                "ожидалась ошибка для {bad:?}"
            );
        }
    }

    #[test]
    fn hint_only_when_policy_active_and_shield_off() {
        let domains = vec!["youtube.com".to_owned()];
        assert_eq!(
            ipv6_status_hint(&domains, false).as_deref(),
            Some(IPV6_DNS_SHIELD_HINT)
        );
        assert_eq!(ipv6_status_hint(&domains, true), None);
        assert_eq!(ipv6_status_hint(&[], false), None);
    }
}
