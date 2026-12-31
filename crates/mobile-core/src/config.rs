//! Сборка мобильного JSON-конфига sing-box 1.14.11.
//!
//! Шаблон проверен `sing-box 1.14.11 check` (spike S9, `docs/research/mobile-spike.md`
//! §3.3): `tun` без `interface_name`/`strict_route`/`stack`/`mixed`-inbound,
//! DoH `detour:"proxy"` + `local`, `dns.final:"local"`, `reverse_mapping:true`,
//! `route.final:"direct"` без `auto_detect_interface`, правила в порядке
//! `sniff` → `hijack-dns` → `ip_is_private` → direct-домены → proxy-домены →
//! CIDR Telegram. Outbound-ы и WireGuard-endpoints строятся существующими
//! функциями `perehod_core::subscription::singbox` (без дублирования).

use perehod_common::ProxyServer;
use perehod_core::subscription::singbox::{endpoint_to_json, outbound_to_json, server_tag};
use perehod_core::subscription::{DIRECT_TAG, PROXY_SELECTOR_TAG};
use serde_json::{json, Map, Value};

use crate::error::MobileError;
use crate::options::{normalized_options, MobileOptions};

/// Собирает мобильный конфиг sing-box из серверов и опций.
///
/// Возвращает `Err(MobileError::NoServers)` при пустом списке серверов и
/// `Err` при некорректных `doh_server`/`mtu`. Домены/CIDR нормализуются
/// (невалидные отбрасываются — см. [`crate::options`]).
pub fn build_mobile_config(
    servers: &[ProxyServer],
    options: &MobileOptions,
) -> Result<Value, MobileError> {
    if servers.is_empty() {
        return Err(MobileError::NoServers);
    }
    let normalized = normalized_options(options)?;

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut server_tags: Vec<String> = Vec::new();
    for (index, server) in servers.iter().enumerate() {
        let tag = server_tag(index);
        server_tags.push(tag.clone());
        match server {
            ProxyServer::Wireguard(wg) => endpoints.push(endpoint_to_json(wg, &tag)),
            other => {
                if let Some(outbound) = outbound_to_json(other, &tag) {
                    outbounds.push(outbound);
                }
            }
        }
    }
    let Some(first_tag) = server_tags.first().cloned() else {
        return Err(MobileError::NoServers);
    };
    outbounds.push(json!({
        "type": "selector",
        "tag": PROXY_SELECTOR_TAG,
        "outbounds": server_tags,
        "default": first_tag,
    }));
    outbounds.push(json!({"type": "direct", "tag": DIRECT_TAG}));

    let mut dns_rules: Vec<Value> = Vec::new();
    if !normalized.proxy_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": normalized.proxy_domains,
            "action": "route",
            "server": "doh-proxy",
        }));
    }

    let mut rules: Vec<Value> = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
        json!({"ip_is_private": true, "action": "route", "outbound": DIRECT_TAG}),
    ];
    if !normalized.direct_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": normalized.direct_domains,
            "action": "route",
            "outbound": DIRECT_TAG,
        }));
    }
    if !normalized.proxy_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": normalized.proxy_domains,
            "action": "route",
            "outbound": PROXY_SELECTOR_TAG,
        }));
    }
    if !normalized.telegram_cidrs.is_empty() {
        rules.push(json!({
            "ip_cidr": normalized.telegram_cidrs,
            "action": "route",
            "outbound": PROXY_SELECTOR_TAG,
        }));
    }

    let mut config = Map::new();
    config.insert("log".to_owned(), json!({"level": "warn"}));
    config.insert(
        "dns".to_owned(),
        json!({
            "servers": [
                {"type": "local", "tag": "local"},
                {
                    "type": "https",
                    "tag": "doh-proxy",
                    "server": normalized.doh_server,
                    "server_port": 443,
                    "path": "/dns-query",
                    "detour": PROXY_SELECTOR_TAG,
                },
            ],
            "rules": dns_rules,
            "final": "local",
            "reverse_mapping": true,
        }),
    );
    config.insert(
        "inbounds".to_owned(),
        json!([{
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30"],
            "mtu": normalized.mtu,
            "auto_route": true,
            "dns_mode": "hijack",
        }]),
    );
    config.insert("outbounds".to_owned(), Value::Array(outbounds));
    if !endpoints.is_empty() {
        config.insert("endpoints".to_owned(), Value::Array(endpoints));
    }
    config.insert(
        "route".to_owned(),
        json!({
            "default_domain_resolver": "local",
            "rules": rules,
            "final": DIRECT_TAG,
        }),
    );
    Ok(Value::Object(config))
}

/// Разбирает JSON-запрос `{"servers":[…ProxyServer…],"options":{…MobileOptions…}}`
/// и собирает мобильный конфиг.
///
/// Ошибки разбора не содержат пользовательских данных/секретов.
pub fn build_config_from_json(input: &str) -> Result<Value, MobileError> {
    let root: Value = serde_json::from_str(input).map_err(|_| MobileError::InvalidRequest)?;
    let Some(object) = root.as_object() else {
        return Err(MobileError::InvalidRequest);
    };
    let Some(servers_value) = object.get("servers") else {
        return Err(MobileError::MissingField { field: "servers" });
    };
    let servers: Vec<ProxyServer> =
        serde_json::from_value(servers_value.clone()).map_err(|_| MobileError::InvalidServers)?;
    let options = match object.get("options") {
        None | Some(Value::Null) => MobileOptions::default(),
        Some(value) => serde_json::from_value::<MobileOptions>(value.clone()).map_err(|_| {
            MobileError::InvalidOptions {
                reason: "некорректный формат options",
            }
        })?,
    };
    build_mobile_config(&servers, &options)
}
