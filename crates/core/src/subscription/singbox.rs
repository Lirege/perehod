//! Генерация конфигурации sing-box (v1.14.x) из модели [`ProxyServer`] и
//! обратный разбор `SubscriptionInput::SingBoxJson` (см. `docs/formats.md` §7.5).
//!
//! Конфиг проверен по структуре `sing-box check` (см. `docs/research/incy.md`
//! §3.4): `tun` + `mixed` inbound, DoH + local DNS, `outbounds` (серверы,
//! `selector` proxy, `direct`), `endpoints` для WireGuard, `route.rules`:
//! direct-домены (protected + DPI-цели) → `direct`, proxy-домены → `proxy`,
//! CIDR Telegram → `proxy`, `final: "direct"`.

use perehod_common::{
    HttpProxyServer, Hysteria2Obfs, Hysteria2Options, Hysteria2Server, ProxyServer, SecretString,
    ShadowsocksPlugin, ShadowsocksServer, SkippedReason, SocksServer, TlsConfig, Transport,
    TrojanServer, Utls, VlessServer, VmessServer, WireGuardEndpoint,
};
use serde_json::{json, Map, Value};

/// Тег outbound-селектора всех серверов подписки.
pub const PROXY_SELECTOR_TAG: &str = "proxy";
/// Тег direct-outbound.
pub const DIRECT_TAG: &str = "direct";
/// Тег block-outbound.
pub const BLOCK_TAG: &str = "block";

/// Статические CIDR Telegram для фолбэка маршрута (M2, при включённом мосте).
pub const TELEGRAM_CIDRS: &[&str] = &[
    "91.105.192.0/23",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "149.154.160.0/20",
    "185.76.151.0/24",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2a0a:f280::/32",
];

/// Ошибка генерации конфига sing-box.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SingboxError {
    /// Нет ни одного поддерживаемого сервера.
    #[error("нет серверов для конфигурации sing-box")]
    NoServers,
}

/// Параметры генерации конфигурации sing-box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingboxOptions {
    /// Домены, которые всегда идут напрямую (protected + DPI-цели + RU).
    pub direct_domains: Vec<String>,
    /// Домены proxy-сервисов (идут через VPN-фолбэк).
    pub proxy_domains: Vec<String>,
    /// CIDR Telegram для фолбэка моста (пусто — выключено).
    pub telegram_cidrs: Vec<String>,
    /// Имя TUN-интерфейса.
    pub tun_interface: String,
    /// Адрес TUN-интерфейса (CIDR).
    pub tun_address: String,
    /// MTU TUN.
    pub tun_mtu: u16,
    /// Порт локального mixed-прокси (диагностика).
    pub mixed_port: u16,
    /// Включать TUN inbound (иначе только mixed + outbounds).
    pub enable_tun: bool,
    /// DoH-сервер для DNS (`dns.google`).
    pub doh_server: String,
    /// Уровень лога sing-box.
    pub log_level: String,
}

impl Default for SingboxOptions {
    fn default() -> Self {
        Self {
            direct_domains: Vec::new(),
            proxy_domains: Vec::new(),
            telegram_cidrs: Vec::new(),
            tun_interface: "perehod-tun".to_owned(),
            tun_address: "172.19.0.1/30".to_owned(),
            tun_mtu: 1500,
            mixed_port: 2080,
            enable_tun: true,
            doh_server: "dns.google".to_owned(),
            log_level: "warn".to_owned(),
        }
    }
}

/// Тег сервера по индексу: `srv-001`, `srv-002`, …
pub fn server_tag(index: usize) -> String {
    format!("srv-{:03}", index + 1)
}

fn tls_to_json(tls: &TlsConfig) -> Value {
    let mut object = Map::new();
    object.insert("enabled".to_owned(), json!(true));
    if let Some(server_name) = &tls.server_name {
        object.insert("server_name".to_owned(), json!(server_name));
    }
    if !tls.alpn.is_empty() {
        object.insert("alpn".to_owned(), json!(tls.alpn));
    }
    if let Some(utls) = &tls.utls {
        if utls.enabled {
            let fingerprint = if utls.fingerprint.trim().is_empty() {
                "chrome"
            } else {
                utls.fingerprint.trim()
            };
            object.insert(
                "utls".to_owned(),
                json!({"enabled": true, "fingerprint": fingerprint}),
            );
        }
    }
    if let Some(reality) = &tls.reality {
        object.insert(
            "reality".to_owned(),
            json!({
                "enabled": true,
                "public_key": reality.public_key.expose(),
                "short_id": reality.short_id,
            }),
        );
    }
    if tls.insecure {
        object.insert("insecure".to_owned(), json!(true));
    }
    if !tls.certificate_public_key_sha256.is_empty() {
        object.insert(
            "certificate_public_key_sha256".to_owned(),
            json!(tls.certificate_public_key_sha256),
        );
    }
    Value::Object(object)
}

fn transport_to_json(transport: &Transport) -> Option<Value> {
    match transport {
        Transport::Tcp => None,
        Transport::Ws { path, host } => {
            let mut object = Map::new();
            object.insert("type".to_owned(), json!("ws"));
            if let Some(path) = path {
                object.insert("path".to_owned(), json!(path));
            }
            if let Some(host) = host {
                object.insert("headers".to_owned(), json!({"Host": host}));
            }
            Some(Value::Object(object))
        }
        Transport::Http { host, path } => {
            let mut object = Map::new();
            object.insert("type".to_owned(), json!("http"));
            if !host.is_empty() {
                object.insert("host".to_owned(), json!(host));
            }
            if let Some(path) = path {
                object.insert("path".to_owned(), json!(path));
            }
            Some(Value::Object(object))
        }
        Transport::Quic => Some(json!({"type": "quic"})),
        Transport::Grpc { service_name } => {
            let mut object = Map::new();
            object.insert("type".to_owned(), json!("grpc"));
            if let Some(service_name) = service_name {
                object.insert("service_name".to_owned(), json!(service_name));
            }
            Some(Value::Object(object))
        }
        Transport::HttpUpgrade { host, path } => {
            let mut object = Map::new();
            object.insert("type".to_owned(), json!("httpupgrade"));
            if let Some(host) = host {
                object.insert("host".to_owned(), json!(host));
            }
            if let Some(path) = path {
                object.insert("path".to_owned(), json!(path));
            }
            Some(Value::Object(object))
        }
    }
}

fn insert_common(object: &mut Map<String, Value>, kind: &str, tag: &str, server: &str, port: u16) {
    object.insert("type".to_owned(), json!(kind));
    object.insert("tag".to_owned(), json!(tag));
    object.insert("server".to_owned(), json!(server));
    object.insert("server_port".to_owned(), json!(port));
}

/// Преобразует сервер подписки в outbound sing-box (кроме WireGuard — см.
/// [`endpoint_to_json`]).
pub fn outbound_to_json(server: &ProxyServer, tag: &str) -> Option<Value> {
    match server {
        ProxyServer::Vless(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "vless", tag, &s.server, s.port);
            object.insert("uuid".to_owned(), json!(s.uuid.expose()));
            if let Some(flow) = &s.flow {
                object.insert("flow".to_owned(), json!(flow));
            }
            if let Some(tls) = &s.tls {
                object.insert("tls".to_owned(), tls_to_json(tls));
            }
            if let Some(transport) = transport_to_json(&s.transport) {
                object.insert("transport".to_owned(), transport);
            }
            Some(Value::Object(object))
        }
        ProxyServer::Vmess(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "vmess", tag, &s.server, s.port);
            object.insert("uuid".to_owned(), json!(s.uuid.expose()));
            object.insert("security".to_owned(), json!(s.security));
            object.insert("alter_id".to_owned(), json!(s.alter_id));
            if let Some(tls) = &s.tls {
                object.insert("tls".to_owned(), tls_to_json(tls));
            }
            if let Some(transport) = transport_to_json(&s.transport) {
                object.insert("transport".to_owned(), transport);
            }
            Some(Value::Object(object))
        }
        ProxyServer::Trojan(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "trojan", tag, &s.server, s.port);
            object.insert("password".to_owned(), json!(s.password.expose()));
            if let Some(tls) = &s.tls {
                object.insert("tls".to_owned(), tls_to_json(tls));
            }
            if let Some(transport) = transport_to_json(&s.transport) {
                object.insert("transport".to_owned(), transport);
            }
            Some(Value::Object(object))
        }
        ProxyServer::Shadowsocks(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "shadowsocks", tag, &s.server, s.port);
            object.insert("method".to_owned(), json!(s.method));
            object.insert("password".to_owned(), json!(s.password.expose()));
            if let Some(plugin) = &s.plugin {
                object.insert("plugin".to_owned(), json!(plugin.name));
                if let Some(opts) = &plugin.opts {
                    object.insert("plugin_opts".to_owned(), json!(opts));
                }
            }
            Some(Value::Object(object))
        }
        ProxyServer::Hysteria2(s) => {
            let mut object = Map::new();
            object.insert("type".to_owned(), json!("hysteria2"));
            object.insert("tag".to_owned(), json!(tag));
            object.insert("server".to_owned(), json!(s.server));
            if let Some(ports) = &s.options.server_ports {
                if !ports.is_empty() {
                    object.insert("server_ports".to_owned(), json!(ports));
                } else if let Some(port) = s.port {
                    object.insert("server_port".to_owned(), json!(port));
                }
            } else if let Some(port) = s.port {
                object.insert("server_port".to_owned(), json!(port));
            }
            object.insert("password".to_owned(), json!(s.password.expose()));
            object.insert("tls".to_owned(), tls_to_json(&s.tls));
            if let Some(obfs) = &s.options.obfs {
                object.insert(
                    "obfs".to_owned(),
                    json!({"type": obfs.kind, "password": obfs.password.expose()}),
                );
            }
            if let Some(up) = s.options.up_mbps {
                object.insert("up_mbps".to_owned(), json!(up));
            }
            if let Some(down) = s.options.down_mbps {
                object.insert("down_mbps".to_owned(), json!(down));
            }
            if let Some(hop) = s.options.hop_interval_secs {
                object.insert("hop_interval".to_owned(), json!(format!("{hop}s")));
            }
            Some(Value::Object(object))
        }
        ProxyServer::Socks(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "socks", tag, &s.server, s.port);
            object.insert("version".to_owned(), json!("5"));
            if let Some(username) = &s.username {
                object.insert("username".to_owned(), json!(username));
            }
            if let Some(password) = &s.password {
                object.insert("password".to_owned(), json!(password.expose()));
            }
            Some(Value::Object(object))
        }
        ProxyServer::Http(s) => {
            let mut object = Map::new();
            insert_common(&mut object, "http", tag, &s.server, s.port);
            if let Some(username) = &s.username {
                object.insert("username".to_owned(), json!(username));
            }
            if let Some(password) = &s.password {
                object.insert("password".to_owned(), json!(password.expose()));
            }
            if let Some(tls) = &s.tls {
                object.insert("tls".to_owned(), tls_to_json(tls));
            }
            Some(Value::Object(object))
        }
        ProxyServer::Wireguard(_) => None,
    }
}

/// Преобразует WireGuard-сервер в endpoint sing-box (`endpoints[]`).
pub fn endpoint_to_json(server: &WireGuardEndpoint, tag: &str) -> Value {
    let peers: Vec<Value> = server
        .peers
        .iter()
        .map(|peer| {
            let mut object = Map::new();
            object.insert("address".to_owned(), json!(peer.address));
            object.insert("port".to_owned(), json!(peer.port));
            object.insert("public_key".to_owned(), json!(peer.public_key.expose()));
            if let Some(psk) = &peer.pre_shared_key {
                object.insert("pre_shared_key".to_owned(), json!(psk.expose()));
            }
            object.insert("allowed_ips".to_owned(), json!(peer.allowed_ips));
            if let Some(reserved) = &peer.reserved {
                object.insert("reserved".to_owned(), json!(reserved));
            }
            if let Some(keepalive) = peer.persistent_keepalive_interval {
                object.insert("persistent_keepalive_interval".to_owned(), json!(keepalive));
            }
            Value::Object(object)
        })
        .collect();
    json!({
        "type": "wireguard",
        "tag": tag,
        "address": server.address,
        "private_key": server.private_key.expose(),
        "mtu": server.mtu.unwrap_or(1408),
        "peers": peers,
    })
}

fn dedup_domains(domains: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for domain in domains {
        let normalized = domain.trim().trim_start_matches('^').to_ascii_lowercase();
        if normalized.is_empty() || normalized.contains('/') || normalized.contains(' ') {
            continue;
        }
        if seen.insert(normalized.clone()) {
            result.push(normalized);
        }
    }
    result
}

/// Собирает полный JSON-конфиг sing-box.
pub fn build_config(
    servers: &[ProxyServer],
    options: &SingboxOptions,
) -> Result<Value, SingboxError> {
    if servers.is_empty() {
        return Err(SingboxError::NoServers);
    }
    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let mut server_tags: Vec<String> = Vec::new();
    for (index, server) in servers.iter().enumerate() {
        let tag = server_tag(index);
        server_tags.push(tag.clone());
        match server {
            ProxyServer::Wireguard(wg) => endpoints.push(endpoint_to_json(wg, &tag)),
            other => {
                if let Some(json) = outbound_to_json(other, &tag) {
                    outbounds.push(json);
                }
            }
        }
    }
    if server_tags.is_empty() {
        return Err(SingboxError::NoServers);
    }
    outbounds.push(json!({
        "type": "selector",
        "tag": PROXY_SELECTOR_TAG,
        "outbounds": server_tags,
        "default": server_tags[0],
    }));
    outbounds.push(json!({"type": "direct", "tag": DIRECT_TAG}));
    outbounds.push(json!({"type": "block", "tag": BLOCK_TAG}));

    let mut rules: Vec<Value> = Vec::new();
    let direct_domains = dedup_domains(&options.direct_domains);
    if !direct_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": direct_domains,
            "action": "route",
            "outbound": DIRECT_TAG,
        }));
    }
    let proxy_domains = dedup_domains(&options.proxy_domains);
    if !proxy_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": proxy_domains,
            "action": "route",
            "outbound": PROXY_SELECTOR_TAG,
        }));
    }
    if !options.telegram_cidrs.is_empty() {
        rules.push(json!({
            "ip_cidr": options.telegram_cidrs,
            "action": "route",
            "outbound": PROXY_SELECTOR_TAG,
        }));
    }

    let mut inbounds: Vec<Value> = Vec::new();
    if options.enable_tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": options.tun_interface,
            "address": [options.tun_address],
            "mtu": options.tun_mtu,
            "auto_route": true,
            "strict_route": true,
            "stack": "system",
            "dns_mode": "hijack",
        }));
    }
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": options.mixed_port,
    }));

    let mut config = Map::new();
    config.insert("log".to_owned(), json!({"level": options.log_level}));
    config.insert(
        "dns".to_owned(),
        json!({
            "servers": [
                {
                    "type": "https",
                    "tag": "doh",
                    "server": options.doh_server,
                    "server_port": 443,
                    "path": "/dns-query",
                    "domain_resolver": "local",
                },
                {"type": "local", "tag": "local"},
            ],
            "final": "doh",
        }),
    );
    config.insert("inbounds".to_owned(), Value::Array(inbounds));
    config.insert("outbounds".to_owned(), Value::Array(outbounds));
    if !endpoints.is_empty() {
        config.insert("endpoints".to_owned(), Value::Array(endpoints));
    }
    config.insert(
        "route".to_owned(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
            "rules": rules,
            "final": DIRECT_TAG,
        }),
    );
    Ok(Value::Object(config))
}

// ---------------------------------------------------------------------------
// Обратный разбор `SubscriptionInput::SingBoxJson`.
// ---------------------------------------------------------------------------

fn parse_transport_json(value: Option<&Value>) -> Result<Transport, SkippedReason> {
    let Some(value) = value else {
        return Ok(Transport::Tcp);
    };
    let object = value.as_object().ok_or(SkippedReason::MalformedLink)?;
    let kind = object.get("type").and_then(Value::as_str).unwrap_or("tcp");
    match kind {
        "ws" => Ok(Transport::Ws {
            path: object
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_owned),
            host: object
                .get("headers")
                .and_then(|h| h.get("Host"))
                .or_else(|| object.get("host"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        "http" => {
            let host = match object.get("host") {
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Some(Value::String(text)) => vec![text.clone()],
                _ => Vec::new(),
            };
            Ok(Transport::Http {
                host,
                path: object
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        }
        "quic" => Ok(Transport::Quic),
        "grpc" => Ok(Transport::Grpc {
            service_name: object
                .get("service_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        "httpupgrade" => Ok(Transport::HttpUpgrade {
            host: object
                .get("host")
                .and_then(Value::as_str)
                .map(str::to_owned),
            path: object
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        other => Err(SkippedReason::UnsupportedTransport {
            name: other.to_owned(),
        }),
    }
}

fn parse_tls_json(value: Option<&Value>) -> Option<Result<TlsConfig, SkippedReason>> {
    let value = value?;
    let object = value.as_object()?;
    let enabled = object
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !enabled {
        return None;
    }
    let mut tls = TlsConfig {
        server_name: object
            .get("server_name")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        alpn: object
            .get("alpn")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        utls: None,
        reality: None,
        insecure: object
            .get("insecure")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        certificate_public_key_sha256: object
            .get("certificate_public_key_sha256")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    };
    if let Some(utls) = object.get("utls").and_then(Value::as_object) {
        if utls.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
            let fingerprint = utls
                .get("fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("chrome");
            tls.utls = Some(Utls::new(fingerprint));
        }
    }
    if let Some(reality) = object.get("reality").and_then(Value::as_object) {
        if reality
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        {
            let Some(public_key) = reality.get("public_key").and_then(Value::as_str) else {
                return Some(Err(SkippedReason::MalformedLink));
            };
            tls.reality = Some(perehod_common::Reality {
                public_key: SecretString::new(public_key),
                short_id: reality
                    .get("short_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }
    Some(Ok(tls))
}

fn singbox_outbound_to_server(
    value: &Value,
    index: usize,
) -> Result<Option<ProxyServer>, SkippedReason> {
    let object = value.as_object().ok_or(SkippedReason::MalformedLink)?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return Ok(None);
    }
    let tag = object
        .get("tag")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("server-{}", index + 1));
    let server = object
        .get("server")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or(SkippedReason::MalformedLink)?
        .to_owned();
    let port = object
        .get("server_port")
        .and_then(|v| v.as_u64())
        .and_then(|v| u16::try_from(v).ok())
        .filter(|p| *p != 0);
    let tls = match parse_tls_json(object.get("tls")) {
        Some(Ok(tls)) => Some(tls),
        Some(Err(reason)) => return Err(reason),
        None => None,
    };
    let transport = parse_transport_json(object.get("transport"))?;
    match kind.as_str() {
        "vless" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            let uuid = object
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            Ok(Some(ProxyServer::Vless(VlessServer {
                name: tag,
                server,
                port,
                uuid: SecretString::new(uuid),
                flow: object
                    .get("flow")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned),
                tls,
                transport,
            })))
        }
        "vmess" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            let uuid = object
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            Ok(Some(ProxyServer::Vmess(VmessServer {
                name: tag,
                server,
                port,
                uuid: SecretString::new(uuid),
                security: object
                    .get("security")
                    .and_then(Value::as_str)
                    .unwrap_or("auto")
                    .to_owned(),
                alter_id: object
                    .get("alter_id")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
                tls,
                transport,
            })))
        }
        "trojan" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            let password = object
                .get("password")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            Ok(Some(ProxyServer::Trojan(TrojanServer {
                name: tag,
                server,
                port,
                password: SecretString::new(password),
                tls,
                transport,
            })))
        }
        "shadowsocks" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            let method = object
                .get("method")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let password = object
                .get("password")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let plugin = object
                .get("plugin")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(|name| ShadowsocksPlugin {
                    name: name.to_owned(),
                    opts: object
                        .get("plugin_opts")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            Ok(Some(ProxyServer::Shadowsocks(ShadowsocksServer {
                name: tag,
                server,
                port,
                method: method.to_owned(),
                password: SecretString::new(password),
                plugin,
            })))
        }
        "hysteria2" => {
            let password = object
                .get("password")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let mut options = Hysteria2Options::default();
            if let Some(items) = object.get("server_ports").and_then(Value::as_array) {
                let ports: Vec<String> = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if !ports.is_empty() {
                    options.server_ports = Some(ports);
                }
            }
            if let Some(obfs) = object.get("obfs").and_then(Value::as_object) {
                let kind = obfs
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let pass = obfs
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !kind.is_empty() && !pass.is_empty() {
                    options.obfs = Some(Hysteria2Obfs {
                        kind,
                        password: SecretString::new(pass),
                    });
                }
            }
            options.up_mbps = object
                .get("up_mbps")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            options.down_mbps = object
                .get("down_mbps")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            options.hop_interval_secs = object
                .get("hop_interval")
                .and_then(Value::as_str)
                .and_then(|s| s.trim_end_matches('s').parse::<u32>().ok());
            let tls = tls.unwrap_or(TlsConfig {
                server_name: Some(server.clone()),
                utls: Some(Utls::new("chrome")),
                ..TlsConfig::default()
            });
            Ok(Some(ProxyServer::Hysteria2(Hysteria2Server {
                name: tag,
                server,
                port,
                password: SecretString::new(password),
                tls,
                options,
            })))
        }
        "socks" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            Ok(Some(ProxyServer::Socks(SocksServer {
                name: tag,
                server,
                port,
                username: object
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                password: object
                    .get("password")
                    .and_then(Value::as_str)
                    .map(SecretString::new),
            })))
        }
        "http" => {
            let port = port.ok_or(SkippedReason::MalformedLink)?;
            Ok(Some(ProxyServer::Http(HttpProxyServer {
                name: tag,
                server,
                port,
                username: object
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                password: object
                    .get("password")
                    .and_then(Value::as_str)
                    .map(SecretString::new),
                tls,
            })))
        }
        "wireguard" => Err(SkippedReason::UnsupportedProtocol {
            name: "wireguard-outbound(use endpoint)".to_owned(),
        }),
        "" => Err(SkippedReason::MalformedLink),
        other => Err(SkippedReason::UnsupportedProtocol {
            name: other.to_owned(),
        }),
    }
}

/// Результат разбора `SingBoxJson`: серверы и пропущенные (индекс, причина).
pub type ParsedSingboxOutbounds = (Vec<ProxyServer>, Vec<(usize, SkippedReason)>);

/// Разбирает `SubscriptionInput::SingBoxJson`: массив outbound-ов, объект
/// `{"outbounds":[...]}` или одиночный outbound. `direct`/`block`/`selector`
/// пропускаются без ошибок.
pub fn parse_singbox_json(
    text: &str,
) -> Result<ParsedSingboxOutbounds, perehod_common::SubscriptionError> {
    use perehod_common::SubscriptionError;
    let value: Value =
        serde_json::from_str(text).map_err(|error| SubscriptionError::JsonInvalid {
            reason: error.to_string(),
        })?;
    let items: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(object) => {
            if let Some(outbounds) = object.get("outbounds").and_then(Value::as_array) {
                outbounds.iter().collect()
            } else if object.contains_key("type") {
                vec![&value]
            } else {
                return Err(SubscriptionError::JsonInvalid {
                    reason: "нет outbounds/type".to_owned(),
                });
            }
        }
        _ => {
            return Err(SubscriptionError::JsonInvalid {
                reason: "ожидался объект или массив".to_owned(),
            })
        }
    };
    let mut servers = Vec::new();
    let mut skipped = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match singbox_outbound_to_server(item, index) {
            Ok(Some(server)) => servers.push(server),
            Ok(None) => {}
            Err(reason) => skipped.push((index + 1, reason)),
        }
    }
    Ok((servers, skipped))
}
