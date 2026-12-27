//! Разбор share-ссылок и Xray-конфигов подписки в нормализованную модель
//! [`ProxyServer`] (см. `docs/formats.md` §7.5, `docs/research/incy.md` §3).
//!
//! Поддерживаются: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`
//! (`hy2://`), `socks://`/`socks5://`, `http://user:pass@host:port`,
//! `wireguard://`/`wg://`, сырой `.conf` WireGuard. Неподдерживаемые протоколы
//! и транспорты возвращают [`SkippedReason`] (частичный импорт).

use std::collections::BTreeMap;

use perehod_common::{
    HttpProxyServer, Hysteria2Obfs, Hysteria2Options, Hysteria2Server, ProxyServer, Reality,
    SecretString, ShadowsocksPlugin, ShadowsocksServer, SkippedReason, SocksServer, TlsConfig,
    Transport, TrojanServer, Utls, VlessServer, VmessServer, WireGuardEndpoint, WireGuardPeer,
};
use serde_json::Value;

/// Максимальная длина имени сервера (display-name) из ссылки.
pub const MAX_SERVER_NAME_CHARS: usize = 96;

/// Декодирует percent-последовательности (`%XX`); некорректные оставляет как есть.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hi = hex_digit(bytes[index + 1]);
            let lo = hex_digit(bytes[index + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn clean_name(raw: &str) -> String {
    let decoded = percent_decode(raw);
    let cleaned: String = decoded
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SERVER_NAME_CHARS)
        .collect();
    cleaned.trim().to_owned()
}

fn base64_decode_flexible(input: &str) -> Option<Vec<u8>> {
    const INVALID: i16 = -1;
    let bytes = input.trim().as_bytes();
    let mut values = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        let value: i16 = match byte {
            b'A'..=b'Z' => (byte - b'A') as i16,
            b'a'..=b'z' => (byte - b'a' + 26) as i16,
            b'0'..=b'9' => (byte - b'0' + 52) as i16,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => INVALID,
        };
        if value == INVALID {
            return None;
        }
        values.push(value as u8);
    }
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for value in values {
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn base64_standard_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Разбирает `scheme://...` на (без схемы, без `#fragment`), имя из фрагмента.
fn split_link(link: &str) -> Option<(&str, String)> {
    let (without_frag, fragment) = match link.split_once('#') {
        Some((left, right)) => (left, right),
        None => (link, ""),
    };
    let rest = without_frag.split_once("://")?.1;
    Some((rest, clean_name(fragment)))
}

/// Разделяет authority и query (`?`).
fn split_query(rest: &str) -> (&str, BTreeMap<String, String>) {
    let (authority, query) = match rest.split_once('?') {
        Some((left, right)) => (left, right),
        None => (rest, ""),
    };
    (authority, parse_query(query))
}

/// Парсит query-строку в map (последнее значение побеждает).
pub fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        map.insert(percent_decode(key), percent_decode(value));
    }
    map
}

/// Убирает квадратные скобки у IPv6-хоста.
fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Разбирает `host:port` (поддерживает `[IPv6]:port` и порт по умолчанию).
fn parse_host_port(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse::<u16>().ok()?,
            None => default_port?,
        };
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 {
                return None;
            }
            Some((host.to_owned(), port))
        }
        None => {
            let port = default_port?;
            if authority.is_empty() {
                return None;
            }
            Some((authority.to_owned(), port))
        }
    }
}

/// Разбирает authority с адресной частью-списком портов Hysteria2:
/// `host:port1,port2-port3` → (`host`, Some("port1,port2-port3")).
fn split_host_port_list(authority: &str) -> Option<(String, Option<String>, Option<u16>)> {
    let (host_part, port_part) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_part = after.strip_prefix(':').map(str::to_owned);
        (host.to_owned(), port_part)
    } else {
        match authority.rsplit_once(':') {
            Some((host, ports)) if !host.contains(':') => (host.to_owned(), Some(ports.to_owned())),
            Some(_) => return None,
            None => (authority.to_owned(), None),
        }
    };
    if host_part.is_empty() {
        return None;
    }
    let first_port = match &port_part {
        Some(ports) => {
            let first = ports.split(',').next().unwrap_or("");
            let first = first.split('-').next().unwrap_or("");
            Some(first.parse::<u16>().ok()?)
        }
        None => None,
    };
    if first_port == Some(0) {
        return None;
    }
    Some((host_part, port_part, first_port))
}

/// Маппинг Xray uTLS-отпечатка на набор sing-box (см. `docs/research/incy.md` §3.2).
/// `None` — uTLS отключён (значения `hellogolang`, `unsafe`).
pub fn map_utls_fingerprint(raw: &str) -> Option<Utls> {
    let value = raw.trim();
    if value.is_empty() {
        return Some(Utls::new("chrome"));
    }
    const EXACT: &[&str] = &[
        "chrome",
        "firefox",
        "edge",
        "safari",
        "360",
        "qq",
        "ios",
        "android",
        "random",
        "randomized",
    ];
    if EXACT.contains(&value) {
        return Some(Utls::new(value));
    }
    if value == "randomizednoalpn" {
        return Some(Utls::new("randomized"));
    }
    if value == "hellogolang" || value == "unsafe" {
        return None;
    }
    if value.starts_with("hellochrome") {
        return Some(Utls::new("chrome"));
    }
    if value.starts_with("hellofirefox") {
        return Some(Utls::new("firefox"));
    }
    if value.starts_with("helloios") {
        return Some(Utls::new("ios"));
    }
    if value.starts_with("helloedge") {
        return Some(Utls::new("edge"));
    }
    if value.starts_with("hellosafari") {
        return Some(Utls::new("safari"));
    }
    if value.starts_with("hello360") {
        return Some(Utls::new("360"));
    }
    if value.starts_with("helloqq") {
        return Some(Utls::new("qq"));
    }
    Some(Utls::new("chrome"))
}

fn parse_alpn(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Нормализует пин сертификата в standard base64 (32 байта); иное → `None`.
pub fn normalize_pin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = base64_decode_flexible(trimmed)?;
    if bytes.len() != 32 {
        return None;
    }
    Some(base64_standard_encode(&bytes))
}

fn parse_pins(params: &BTreeMap<String, String>) -> Vec<String> {
    let mut pins = Vec::new();
    for key in ["pcs", "pinSHA256", "pin_sha256"] {
        if let Some(value) = params.get(key) {
            for item in value.split(',') {
                if let Some(pin) = normalize_pin(item) {
                    if !pins.contains(&pin) {
                        pins.push(pin);
                    }
                }
            }
        }
    }
    pins
}

fn build_tls(
    security: Option<&str>,
    params: &BTreeMap<String, String>,
    default_tls: bool,
) -> Result<Option<TlsConfig>, SkippedReason> {
    let security = security.unwrap_or(if default_tls { "tls" } else { "none" });
    let enabled = match security {
        "none" | "" => false,
        "tls" | "reality" | "xtls" => true,
        _ => {
            return Err(SkippedReason::UnsupportedTlsOption {
                name: security.to_owned(),
            })
        }
    };
    if !enabled {
        return Ok(None);
    }
    let server_name = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let alpn = params
        .get("alpn")
        .map(|value| parse_alpn(value))
        .unwrap_or_default();
    let utls = params
        .get("fp")
        .map(|value| map_utls_fingerprint(value))
        .unwrap_or_else(|| Some(Utls::new("chrome")));
    let mut certificate_public_key_sha256 = parse_pins(params);
    // `insecure`/`allowInsecure` для TLS-протоколов не используем (см. research).
    let reality = if security == "reality" {
        let public_key = params
            .get("pbk")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or(SkippedReason::MalformedLink)?;
        let short_id = params.get("sid").cloned().unwrap_or_default();
        Some(Reality {
            public_key: SecretString::new(public_key),
            short_id,
        })
    } else {
        None
    };
    if !certificate_public_key_sha256.is_empty() {
        // оставляем только валидные пины; невалидные отбрасываем
        certificate_public_key_sha256.retain(|pin| base64_decode_flexible(pin).is_some());
    }
    Ok(Some(TlsConfig {
        server_name,
        alpn,
        utls,
        reality,
        insecure: false,
        certificate_public_key_sha256,
    }))
}

fn parse_transport(params: &BTreeMap<String, String>) -> Result<Transport, SkippedReason> {
    let network = params
        .get("type")
        .or_else(|| params.get("net"))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or("tcp");
    match network {
        "tcp" | "raw" => Ok(Transport::Tcp),
        "ws" | "websocket" => Ok(Transport::Ws {
            path: params.get("path").cloned().filter(|v| !v.is_empty()),
            host: params
                .get("host")
                .cloned()
                .filter(|v| !v.is_empty())
                .or_else(|| params.get("sni").cloned()),
        }),
        "grpc" | "gun" => {
            let service_name = params
                .get("serviceName")
                .or_else(|| params.get("path"))
                .cloned()
                .filter(|v| !v.is_empty());
            Ok(Transport::Grpc { service_name })
        }
        "http" | "h2" => {
            let host = params
                .get("host")
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|item| !item.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(Transport::Http {
                host,
                path: params.get("path").cloned().filter(|v| !v.is_empty()),
            })
        }
        "httpupgrade" => Ok(Transport::HttpUpgrade {
            host: params.get("host").cloned().filter(|v| !v.is_empty()),
            path: params.get("path").cloned().filter(|v| !v.is_empty()),
        }),
        "quic" => Ok(Transport::Quic),
        other => Err(SkippedReason::UnsupportedTransport {
            name: other.to_owned(),
        }),
    }
}

/// Разбирает одну share-ссылку в [`ProxyServer`] (`tag` назначается позже).
pub fn parse_share_link(link: &str) -> Result<ProxyServer, SkippedReason> {
    let trimmed = link.trim();
    if trimmed.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let scheme_end = trimmed.find("://").ok_or(SkippedReason::MalformedLink)?;
    let scheme = trimmed[..scheme_end].to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => parse_vless(trimmed),
        "vmess" => parse_vmess(trimmed),
        "trojan" => parse_trojan(trimmed),
        "ss" => parse_ss(trimmed),
        "hysteria2" | "hy2" => parse_hysteria2(trimmed),
        "socks" | "socks5" => parse_socks(trimmed),
        "http" | "https" => parse_http_proxy(trimmed),
        "wireguard" | "wg" => parse_wireguard_link(trimmed),
        "amneziawg" | "awg" => Err(SkippedReason::AmneziaWg),
        "ssr" | "tuic" | "hysteria" => Err(SkippedReason::UnsupportedProtocol { name: scheme }),
        _ => Err(SkippedReason::UnsupportedProtocol { name: scheme }),
    }
}

fn parse_vless(link: &str) -> Result<ProxyServer, SkippedReason> {
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, params) = split_query(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let uuid = percent_decode(userinfo);
    if uuid.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port) = parse_host_port(hostport, None).ok_or(SkippedReason::MalformedLink)?;
    let flow = params
        .get("flow")
        .cloned()
        .filter(|value| !value.is_empty());
    let tls = build_tls(params.get("security").map(String::as_str), &params, false)?;
    let transport = parse_transport(&params)?;
    let name = if fragment_name.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment_name
    };
    Ok(ProxyServer::Vless(VlessServer {
        name,
        server,
        port,
        uuid: SecretString::new(uuid),
        flow,
        tls,
        transport,
    }))
}

fn parse_trojan(link: &str) -> Result<ProxyServer, SkippedReason> {
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, params) = split_query(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port) = parse_host_port(hostport, None).ok_or(SkippedReason::MalformedLink)?;
    let tls = build_tls(params.get("security").map(String::as_str), &params, true)?;
    let transport = parse_transport(&params)?;
    let name = if fragment_name.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment_name
    };
    Ok(ProxyServer::Trojan(TrojanServer {
        name,
        server,
        port,
        password: SecretString::new(password),
        tls,
        transport,
    }))
}

fn parse_vmess(link: &str) -> Result<ProxyServer, SkippedReason> {
    let rest = link
        .strip_prefix("vmess://")
        .or_else(|| link.strip_prefix("VMESS://"))
        .ok_or(SkippedReason::MalformedLink)?;
    let (payload_part, _fragment) = match rest.split_once('#') {
        Some((left, right)) => (left, Some(right)),
        None => (rest, None),
    };
    let payload = payload_part
        .split('?')
        .next()
        .unwrap_or(payload_part)
        .trim();
    let decoded = base64_decode_flexible(payload).ok_or(SkippedReason::MalformedLink)?;
    let json: Value = serde_json::from_slice(&decoded).map_err(|_| SkippedReason::MalformedLink)?;
    let object = json.as_object().ok_or(SkippedReason::MalformedLink)?;
    let get_str = |key: &str| -> Option<String> {
        match object.get(key) {
            Some(Value::String(value)) => Some(value.clone()),
            Some(Value::Number(value)) => Some(value.to_string()),
            _ => None,
        }
    };
    let server = get_str("add")
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let server = normalize_host(&server);
    let port = get_str("port")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or(SkippedReason::MalformedLink)?;
    let uuid = get_str("id")
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let security = get_str("scy")
        .or_else(|| get_str("security"))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    let alter_id = get_str("aid")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    let mut params = BTreeMap::new();
    if let Some(net) = get_str("net") {
        params.insert("type".to_owned(), net);
    }
    if let Some(path) = get_str("path") {
        params.insert("path".to_owned(), path);
    }
    if let Some(host) = get_str("host") {
        params.insert("host".to_owned(), host);
    }
    if let Some(sni) = get_str("sni") {
        params.insert("sni".to_owned(), sni);
    }
    if let Some(alpn) = get_str("alpn") {
        params.insert("alpn".to_owned(), alpn);
    }
    if let Some(fp) = get_str("fp") {
        params.insert("fp".to_owned(), fp);
    }
    if let Some(service_name) = get_str("serviceName") {
        params.insert("serviceName".to_owned(), service_name);
    }
    // `type` внутри vmess-json — headerType (не транспорт); если net пуст — tcp.
    let transport = parse_transport(&params)?;
    let tls_enabled = get_str("tls").as_deref() == Some("tls");
    let tls = if tls_enabled {
        build_tls(Some("tls"), &params, true)?
    } else {
        None
    };
    let name = get_str("ps")
        .map(|value| clean_name(&value))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));
    Ok(ProxyServer::Vmess(VmessServer {
        name,
        server,
        port,
        uuid: SecretString::new(uuid),
        security,
        alter_id,
        tls,
        transport,
    }))
}

fn parse_ss(link: &str) -> Result<ProxyServer, SkippedReason> {
    let rest = link
        .strip_prefix("ss://")
        .or_else(|| link.strip_prefix("SS://"))
        .ok_or(SkippedReason::MalformedLink)?;
    let (without_frag, fragment) = match rest.split_once('#') {
        Some((left, right)) => (left, clean_name(right)),
        None => (rest, String::new()),
    };
    let (main, params) = split_query(without_frag);

    // Вариант A: SIP002/legacy — весь `base64(method:pass@host:port)` без `@`.
    if !main.contains('@') {
        let decoded = base64_decode_flexible(main).ok_or(SkippedReason::MalformedLink)?;
        let decoded = String::from_utf8(decoded).map_err(|_| SkippedReason::MalformedLink)?;
        return finish_ss(&decoded, &params, fragment).map(ProxyServer::Shadowsocks);
    }

    let (userinfo, hostport) = main.rsplit_once('@').ok_or(SkippedReason::MalformedLink)?;
    let decoded_userinfo = if userinfo.contains(':') {
        percent_decode(userinfo)
    } else {
        match base64_decode_flexible(userinfo) {
            Some(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| percent_decode(userinfo)),
            None => percent_decode(userinfo),
        }
    };
    let (method, password) = decoded_userinfo
        .split_once(':')
        .ok_or(SkippedReason::MalformedLink)?;
    if method.is_empty() || password.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let hostport = strip_ss_comment_host(hostport);
    let (server, port) = parse_host_port(&hostport, None).ok_or(SkippedReason::MalformedLink)?;
    let name = if fragment.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment
    };
    let plugin = parse_ss_plugin(&params)?;
    Ok(ProxyServer::Shadowsocks(ShadowsocksServer {
        name,
        server,
        port,
        method: method.to_owned(),
        password: SecretString::new(password.to_owned()),
        plugin,
    }))
}

fn strip_ss_comment_host(hostport: &str) -> String {
    hostport.trim().trim_end_matches('/').to_owned()
}

fn finish_ss(
    decoded: &str,
    params: &BTreeMap<String, String>,
    fragment: String,
) -> Result<ShadowsocksServer, SkippedReason> {
    let (userinfo, hostport) = decoded
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let (method, password) = userinfo
        .split_once(':')
        .ok_or(SkippedReason::MalformedLink)?;
    if method.is_empty() || password.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port) =
        parse_host_port(hostport.trim(), None).ok_or(SkippedReason::MalformedLink)?;
    let name = if fragment.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment
    };
    let plugin = parse_ss_plugin(params)?;
    Ok(ShadowsocksServer {
        name,
        server,
        port,
        method: method.to_owned(),
        password: SecretString::new(password.to_owned()),
        plugin,
    })
}

fn parse_ss_plugin(
    params: &BTreeMap<String, String>,
) -> Result<Option<ShadowsocksPlugin>, SkippedReason> {
    let Some(raw) = params.get("plugin").filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut parts = raw.split(';');
    let name = parts.next().unwrap_or("").trim().to_owned();
    if name != "obfs-local" && name != "v2ray-plugin" {
        return Err(SkippedReason::UnsupportedTransport {
            name: format!("ss-plugin:{name}"),
        });
    }
    let rest: Vec<&str> = parts.filter(|item| !item.is_empty()).collect();
    let opts = if rest.is_empty() {
        None
    } else {
        Some(rest.join(";"))
    };
    Ok(Some(ShadowsocksPlugin { name, opts }))
}

fn parse_hysteria2(link: &str) -> Result<ProxyServer, SkippedReason> {
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, params) = split_query(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port_part, first_port) =
        split_host_port_list(hostport).ok_or(SkippedReason::MalformedLink)?;
    if port_part.is_none() && params.get("mport").map(|v| v.is_empty()).unwrap_or(true) {
        return Err(SkippedReason::MalformedLink);
    }
    let mut options = Hysteria2Options::default();
    if let Some(mport) = params.get("mport").filter(|value| !value.is_empty()) {
        options.server_ports = Some(parse_server_ports(mport)?);
    } else if let Some(ports) = port_part.as_deref().filter(|value| value.contains(',')) {
        options.server_ports = Some(parse_server_ports(ports)?);
    }
    if let Some(hop) = params
        .get("mportHopInt")
        .and_then(|value| value.parse::<u32>().ok())
    {
        if hop > 0 {
            options.hop_interval_secs = Some(hop);
        }
    }
    if let Some(obfs_raw) = params.get("obfs").filter(|value| !value.is_empty()) {
        let kind = obfs_raw.to_ascii_lowercase();
        if kind != "salamander" && kind != "gecko" {
            return Err(SkippedReason::UnsupportedTransport {
                name: format!("obfs:{kind}"),
            });
        }
        let obfs_password = params
            .get("obfs-password")
            .cloned()
            .filter(|value| !value.is_empty())
            .ok_or(SkippedReason::MalformedLink)?;
        options.obfs = Some(Hysteria2Obfs {
            kind,
            password: SecretString::new(obfs_password),
        });
    }
    if let Some(up) = params.get("up").and_then(|value| value.parse::<u32>().ok()) {
        if up > 0 {
            options.up_mbps = Some(up);
        }
    }
    if let Some(down) = params
        .get("down")
        .and_then(|value| value.parse::<u32>().ok())
    {
        if down > 0 {
            options.down_mbps = Some(down);
        }
    }
    let insecure = matches!(
        params.get("insecure").map(String::as_str),
        Some("1") | Some("true") | Some("yes")
    );
    let mut tls = build_tls(Some("tls"), &params, true)?.ok_or(SkippedReason::MalformedLink)?;
    tls.insecure = insecure;
    if tls.server_name.is_none() {
        tls.server_name = Some(server.clone());
    }
    let name = if fragment_name.is_empty() {
        format!("{server}:{}", first_port.unwrap_or(443))
    } else {
        fragment_name
    };
    Ok(ProxyServer::Hysteria2(Hysteria2Server {
        name,
        server,
        port: first_port,
        password: SecretString::new(password),
        tls,
        options,
    }))
}

fn parse_server_ports(raw: &str) -> Result<Vec<String>, SkippedReason> {
    let mut result = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((lo, hi)) = token.split_once('-') {
            let lo = lo
                .trim()
                .parse::<u16>()
                .map_err(|_| SkippedReason::MalformedLink)?;
            let hi = hi
                .trim()
                .parse::<u16>()
                .map_err(|_| SkippedReason::MalformedLink)?;
            if lo == 0 || hi == 0 || lo > hi {
                return Err(SkippedReason::MalformedLink);
            }
            result.push(format!("{lo}:{hi}"));
        } else {
            let port = token
                .parse::<u16>()
                .map_err(|_| SkippedReason::MalformedLink)?;
            if port == 0 {
                return Err(SkippedReason::MalformedLink);
            }
            result.push(format!("{port}:{port}"));
        }
    }
    if result.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    Ok(result)
}

fn parse_socks(link: &str) -> Result<ProxyServer, SkippedReason> {
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, _params) = split_query(rest);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (server, port) =
        parse_host_port(hostport, Some(1080)).ok_or(SkippedReason::MalformedLink)?;
    let mut username = None;
    let mut password = None;
    if let Some(userinfo) = userinfo {
        let decoded = if userinfo.contains(':') {
            percent_decode(userinfo)
        } else {
            match base64_decode_flexible(userinfo) {
                Some(bytes) => match String::from_utf8(bytes) {
                    Ok(text) if text.contains(':') => text,
                    _ => percent_decode(userinfo),
                },
                None => percent_decode(userinfo),
            }
        };
        match decoded.split_once(':') {
            Some((user, pass)) => {
                if !user.is_empty() {
                    username = Some(user.to_owned());
                }
                password = Some(SecretString::new(pass.to_owned()));
            }
            None if !decoded.is_empty() => username = Some(decoded),
            None => {}
        }
    }
    let name = if fragment_name.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment_name
    };
    Ok(ProxyServer::Socks(SocksServer {
        name,
        server,
        port,
        username,
        password,
    }))
}

fn parse_http_proxy(link: &str) -> Result<ProxyServer, SkippedReason> {
    let scheme_https = link.to_ascii_lowercase().starts_with("https://");
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, _params) = split_query(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let decoded = percent_decode(userinfo);
    let (user, pass) = decoded
        .split_once(':')
        .ok_or(SkippedReason::MalformedLink)?;
    if user.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port) =
        parse_host_port(hostport, Some(8080)).ok_or(SkippedReason::MalformedLink)?;
    let name = if fragment_name.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment_name
    };
    let tls = if scheme_https {
        Some(TlsConfig {
            server_name: Some(server.clone()),
            utls: Some(Utls::new("chrome")),
            ..TlsConfig::default()
        })
    } else {
        None
    };
    Ok(ProxyServer::Http(HttpProxyServer {
        name,
        server,
        port,
        username: Some(user.to_owned()),
        password: Some(SecretString::new(pass.to_owned())),
        tls,
    }))
}

fn parse_wireguard_link(link: &str) -> Result<ProxyServer, SkippedReason> {
    let (rest, fragment_name) = split_link(link).ok_or(SkippedReason::MalformedLink)?;
    let (authority, params) = split_query(rest);
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or(SkippedReason::MalformedLink)?;
    let private_key = percent_decode(userinfo);
    if private_key.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let (server, port) =
        parse_host_port(hostport, Some(51820)).ok_or(SkippedReason::MalformedLink)?;
    let public_key = params
        .get("publickey")
        .or_else(|| params.get("public_key"))
        .or_else(|| params.get("peer_public_key"))
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let address_raw = params
        .get("address")
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let address: Vec<String> = address_raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    if address.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let mtu = params
        .get("mtu")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value >= 576);
    let reserved = params.get("reserved").and_then(|raw| {
        let values: Option<Vec<u8>> = raw
            .split(',')
            .map(|item| item.trim().parse::<u8>().ok())
            .collect();
        values.filter(|list| !list.is_empty())
    });
    let pre_shared_key = params
        .get("presharedkey")
        .or_else(|| params.get("pre_shared_key"))
        .cloned()
        .filter(|value| !value.is_empty())
        .map(SecretString::new);
    let keepalive = params
        .get("keepalive")
        .or_else(|| params.get("persistentkeepalive"))
        .and_then(|value| value.parse::<u16>().ok());
    let name = if fragment_name.is_empty() {
        format!("{server}:{port}")
    } else {
        fragment_name
    };
    Ok(ProxyServer::Wireguard(WireGuardEndpoint {
        name,
        address,
        private_key: SecretString::new(private_key),
        mtu,
        peers: vec![WireGuardPeer {
            address: server,
            port,
            public_key: SecretString::new(public_key),
            pre_shared_key,
            allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
            reserved,
            persistent_keepalive_interval: keepalive,
        }],
    }))
}

/// Разбирает сырой WireGuard/AmneziaWG `.conf` (INI).
pub fn parse_wireguard_conf(text: &str) -> Result<ProxyServer, SkippedReason> {
    const AWG_KEYS: &[&str] = &[
        "jc",
        "jmin",
        "jmax",
        "s1",
        "s2",
        "s3",
        "s4",
        "h1",
        "h2",
        "h3",
        "h4",
        "i1",
        "i2",
        "i3",
        "i4",
        "i5",
        "headerprotectionkey",
        "contentpaddingaddition",
        "randomtrailers",
        "disablecookies",
    ];
    let mut section = String::new();
    let mut interface: BTreeMap<String, String> = BTreeMap::new();
    let mut peer: BTreeMap<String, String> = BTreeMap::new();
    let mut has_interface = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if section == "interface" {
                has_interface = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        if AWG_KEYS.contains(&key.as_str()) {
            return Err(SkippedReason::AmneziaWg);
        }
        match section.as_str() {
            "interface" => {
                interface.insert(key, value);
            }
            "peer" => {
                peer.insert(key, value);
            }
            _ => {}
        }
    }
    if !has_interface {
        return Err(SkippedReason::MalformedLink);
    }
    let private_key = interface
        .get("privatekey")
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let address: Vec<String> = interface
        .get("address")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if address.is_empty() {
        return Err(SkippedReason::MalformedLink);
    }
    let mtu = interface
        .get("mtu")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value >= 576);
    let endpoint = peer
        .get("endpoint")
        .cloned()
        .ok_or(SkippedReason::MalformedLink)?;
    let (server, port) =
        parse_host_port(&endpoint, Some(51820)).ok_or(SkippedReason::MalformedLink)?;
    let public_key = peer
        .get("publickey")
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or(SkippedReason::MalformedLink)?;
    let allowed_ips: Vec<String> = peer
        .get("allowedips")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .filter(|list: &Vec<String>| !list.is_empty())
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]);
    let pre_shared_key = peer
        .get("presharedkey")
        .cloned()
        .filter(|value| !value.is_empty())
        .map(SecretString::new);
    let reserved = interface.get("reserved").and_then(|raw| {
        let values: Option<Vec<u8>> = raw
            .split(',')
            .map(|item| item.trim().parse::<u8>().ok())
            .collect();
        values.filter(|list| !list.is_empty())
    });
    let keepalive = peer
        .get("persistentkeepalive")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value > 0);
    Ok(ProxyServer::Wireguard(WireGuardEndpoint {
        name: "WireGuard".to_owned(),
        address,
        private_key: SecretString::new(private_key),
        mtu,
        peers: vec![WireGuardPeer {
            address: server,
            port,
            public_key: SecretString::new(public_key),
            pre_shared_key,
            allowed_ips,
            reserved,
            persistent_keepalive_interval: keepalive,
        }],
    }))
}

/// Разбирает Xray-outbound из объекта `{"outbounds":[...]}` подписки (best-effort).
/// Полные Xray-конфиги (`inbounds` + `outbounds`) не транслируются.
pub fn parse_xray_outbound(value: &Value) -> Result<ProxyServer, SkippedReason> {
    let object = value.as_object().ok_or(SkippedReason::MalformedLink)?;
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let tag = object
        .get("tag")
        .and_then(Value::as_str)
        .map(clean_name)
        .unwrap_or_default();
    let settings = object.get("settings").and_then(Value::as_object);
    let stream = object.get("streamSettings").and_then(Value::as_object);

    let stream_params = stream.map(xray_stream_to_params).unwrap_or_default();

    match protocol.as_str() {
        "vless" => {
            let vnext = settings
                .and_then(|s| s.get("vnext"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = vnext
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = vnext
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let user = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let uuid = user
                .get("id")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let flow = user
                .get("flow")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let tls = build_tls(
                stream_params.get("security").map(String::as_str),
                &stream_params,
                false,
            )?;
            let transport = parse_transport(&stream_params)?;
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Vless(VlessServer {
                name,
                server: address.to_owned(),
                port,
                uuid: SecretString::new(uuid),
                flow,
                tls,
                transport,
            }))
        }
        "vmess" => {
            let vnext = settings
                .and_then(|s| s.get("vnext"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = vnext
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = vnext
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let user = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let uuid = user
                .get("id")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let security = user
                .get("security")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .unwrap_or("auto")
                .to_owned();
            let alter_id = user.get("alterId").and_then(value_as_u32).unwrap_or(0);
            let tls = build_tls(
                stream_params.get("security").map(String::as_str),
                &stream_params,
                false,
            )?;
            let transport = parse_transport(&stream_params)?;
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Vmess(VmessServer {
                name,
                server: address.to_owned(),
                port,
                uuid: SecretString::new(uuid),
                security,
                alter_id,
                tls,
                transport,
            }))
        }
        "trojan" => {
            let servers = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = servers
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = servers
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let password = servers
                .get("password")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let tls = build_tls(
                stream_params.get("security").map(String::as_str),
                &stream_params,
                true,
            )?;
            let transport = parse_transport(&stream_params)?;
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Trojan(TrojanServer {
                name,
                server: address.to_owned(),
                port,
                password: SecretString::new(password),
                tls,
                transport,
            }))
        }
        "shadowsocks" => {
            let servers = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = servers
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = servers
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let method = servers
                .get("method")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let password = servers
                .get("password")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(SkippedReason::MalformedLink)?;
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Shadowsocks(ShadowsocksServer {
                name,
                server: address.to_owned(),
                port,
                method: method.to_owned(),
                password: SecretString::new(password),
                plugin: None,
            }))
        }
        "socks" => {
            let servers = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = servers
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = servers
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let username = servers
                .get("user")
                .or_else(|| servers.get("users"))
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let password = servers
                .get("pass")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(SecretString::new);
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Socks(SocksServer {
                name,
                server: address.to_owned(),
                port,
                username,
                password,
            }))
        }
        "http" => {
            let servers = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .ok_or(SkippedReason::MalformedLink)?;
            let address = servers
                .get("address")
                .and_then(Value::as_str)
                .ok_or(SkippedReason::MalformedLink)?;
            let port = servers
                .get("port")
                .and_then(value_as_u16)
                .ok_or(SkippedReason::MalformedLink)?;
            let tls = build_tls(
                stream_params.get("security").map(String::as_str),
                &stream_params,
                false,
            )?;
            let name = if tag.is_empty() {
                format!("{address}:{port}")
            } else {
                tag
            };
            Ok(ProxyServer::Http(HttpProxyServer {
                name,
                server: address.to_owned(),
                port,
                username: servers
                    .get("user")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                password: servers
                    .get("pass")
                    .and_then(Value::as_str)
                    .map(SecretString::new),
                tls,
            }))
        }
        "" => Err(SkippedReason::FullXrayConfigUnsupported),
        other => Err(SkippedReason::UnsupportedProtocol {
            name: other.to_owned(),
        }),
    }
}

fn value_as_u16(value: &Value) -> Option<u16> {
    match value {
        Value::Number(number) => number.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(text) => text.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn value_as_u32(value: &Value) -> Option<u32> {
    match value {
        Value::Number(number) => number.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(text) => text.trim().parse::<u32>().ok(),
        _ => None,
    }
}

/// Преобразует `streamSettings` Xray в набор query-параметров для общих парсеров.
fn xray_stream_to_params(stream: &serde_json::Map<String, Value>) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    let network = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    params.insert("type".to_owned(), network.to_owned());
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");
    params.insert("security".to_owned(), security.to_owned());

    let tls_block = match security {
        "reality" => stream.get("realitySettings").and_then(Value::as_object),
        "tls" | "xtls" => stream.get("tlsSettings").and_then(Value::as_object),
        _ => None,
    };
    if let Some(tls) = tls_block {
        if let Some(sni) = tls
            .get("serverName")
            .or_else(|| tls.get("peer"))
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            params.insert("sni".to_owned(), sni.to_owned());
        }
        if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
            let joined: Vec<&str> = alpn.iter().filter_map(Value::as_str).collect();
            if !joined.is_empty() {
                params.insert("alpn".to_owned(), joined.join(","));
            }
        }
        if let Some(fp) = tls.get("fingerprint").and_then(Value::as_str) {
            params.insert("fp".to_owned(), fp.to_owned());
        }
        if let Some(pbk) = tls.get("publicKey").and_then(Value::as_str) {
            params.insert("pbk".to_owned(), pbk.to_owned());
        }
        if let Some(sid) = tls.get("shortId").and_then(Value::as_str) {
            params.insert("sid".to_owned(), sid.to_owned());
        }
        if let Some(pins) = tls
            .get("pinnedPeerCertificateChainSha256")
            .and_then(Value::as_array)
        {
            let joined: Vec<&str> = pins.iter().filter_map(Value::as_str).collect();
            if !joined.is_empty() {
                params.insert("pinSHA256".to_owned(), joined.join(","));
            }
        }
    }
    match network {
        "ws" => {
            if let Some(ws) = stream.get("wsSettings").and_then(Value::as_object) {
                if let Some(path) = ws.get("path").and_then(Value::as_str) {
                    params.insert("path".to_owned(), path.to_owned());
                }
                if let Some(host) = ws
                    .get("host")
                    .or_else(|| ws.get("headers").and_then(|h| h.get("Host")))
                    .and_then(Value::as_str)
                {
                    params.insert("host".to_owned(), host.to_owned());
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = stream.get("grpcSettings").and_then(Value::as_object) {
                if let Some(service) = grpc.get("serviceName").and_then(Value::as_str) {
                    params.insert("serviceName".to_owned(), service.to_owned());
                }
            }
        }
        "http" | "h2" => {
            if let Some(http) = stream.get("httpSettings").and_then(Value::as_object) {
                if let Some(path) = http.get("path").and_then(Value::as_str) {
                    params.insert("path".to_owned(), path.to_owned());
                }
                if let Some(hosts) = http.get("host").and_then(Value::as_array) {
                    let joined: Vec<&str> = hosts.iter().filter_map(Value::as_str).collect();
                    if !joined.is_empty() {
                        params.insert("host".to_owned(), joined.join(","));
                    }
                }
            }
        }
        "httpupgrade" => {
            if let Some(up) = stream.get("httpupgradeSettings").and_then(Value::as_object) {
                if let Some(path) = up.get("path").and_then(Value::as_str) {
                    params.insert("path".to_owned(), path.to_owned());
                }
                if let Some(host) = up.get("host").and_then(Value::as_str) {
                    params.insert("host".to_owned(), host.to_owned());
                }
            }
        }
        _ => {}
    }
    params
}
