//! Разбор тела подписки (base64/plain ссылки, mixed со спецстроками,
//! JSON Xray/outbounds, сырой WireGuard `.conf`) и HTTP-заголовков.

use std::collections::BTreeMap;

use perehod_common::{
    ProxyServer, SkippedReason, SkippedServer, SubscriptionError, SubscriptionUserInfo,
};
use serde_json::Value;

use super::links::{parse_share_link, parse_wireguard_conf, parse_xray_outbound, percent_decode};

/// Максимальное число серверов в одной подписке (`docs/formats.md` §7.4).
pub const MAX_SERVERS: usize = 500;

/// Метаданные подписки (из HTTP-заголовков и/или `#`-строк тела).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionMetadata {
    /// Имя подписки (`profile-title`/`subscription-name`/`#profile-title:`).
    pub title: Option<String>,
    /// Описание (`profile-description`).
    pub description: Option<String>,
    /// Скрывать URL (`hide-url`).
    pub hide_url: bool,
    /// Интервал обновления, часы (`profile-update-interval`).
    pub update_interval_hours: Option<u32>,
    /// Трафик/срок (`subscription-userinfo`).
    pub userinfo: Option<SubscriptionUserInfo>,
    /// Интервал обновления геофайлов (не используется в M2, сохраняется).
    pub geo_update_interval_hours: Option<u32>,
}

/// Результат разбора тела подписки.
#[derive(Debug, Clone, Default)]
pub struct ParsedSubscription {
    /// Поддерживаемые серверы (в порядке следования).
    pub servers: Vec<ProxyServer>,
    /// Пропущенные серверы/строки с причинами.
    pub skipped: Vec<SkippedServer>,
    /// Метаданные из тела (`#`-строки).
    pub metadata: SubscriptionMetadata,
}

fn decode_base64_any(input: &str) -> Option<Vec<u8>> {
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
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => INVALID,
        };
        if value == INVALID {
            return None;
        }
        values.push(value as u8);
    }
    if values.is_empty() || values.len() % 4 == 1 {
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

fn decode_base64_text(input: &str) -> Option<String> {
    let bytes = decode_base64_any(input)?;
    String::from_utf8(bytes).ok()
}

/// Декодирует значение заголовка/строки с префиксом `base64:` (как в INCY).
fn decode_metadata_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("base64:") {
        if let Some(decoded) = decode_base64_text(rest) {
            let cleaned: String = decoded
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .collect();
            // Первая строка — значение/имя, остальные могут быть описанием.
            return cleaned.trim().to_owned();
        }
    }
    trimmed.to_owned()
}

fn parse_bool_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Разбирает `subscription-userinfo: upload=…; download=…; total=…; expire=…`.
pub fn parse_userinfo(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    let mut any = false;
    for part in raw.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        let Ok(number) = value.parse::<u64>() else {
            continue;
        };
        match key.as_str() {
            "upload" => {
                info.upload = number;
                any = true;
            }
            "download" => {
                info.download = number;
                any = true;
            }
            "total" => {
                info.total = number;
                any = true;
            }
            "expire" => {
                // > 32 000 000 000 трактуется как миллисекунды (INCY).
                let seconds = if number > 32_000_000_000 {
                    number / 1000
                } else {
                    number
                };
                if seconds > 0 {
                    info.expire = Some(seconds);
                    any = true;
                }
            }
            _ => {}
        }
    }
    any.then_some(info)
}

/// Извлекает метаданные из HTTP-заголовков ответа подписки (ключи в нижнем регистре).
pub fn metadata_from_headers(headers: &BTreeMap<String, String>) -> SubscriptionMetadata {
    let mut meta = SubscriptionMetadata::default();
    let get = |name: &str| {
        headers
            .get(name)
            .map(|value| value.trim())
            .filter(|v| !v.is_empty())
    };
    if let Some(title) = get("profile-title").or_else(|| get("subscription-name")) {
        let decoded = decode_metadata_value(title);
        let mut lines = decoded.lines();
        if let Some(first) = lines.next() {
            if !first.trim().is_empty() {
                meta.title = Some(first.trim().to_owned());
            }
        }
        let rest: Vec<&str> = lines.map(str::trim).filter(|l| !l.is_empty()).collect();
        if !rest.is_empty() {
            meta.description = Some(rest.join("\n"));
        }
    }
    if let Some(description) = get("profile-description") {
        meta.description = Some(decode_metadata_value(description));
    }
    if let Some(interval) = get("profile-update-interval") {
        if let Ok(hours) = interval.parse::<u32>() {
            if hours > 0 {
                meta.update_interval_hours = Some(hours);
            }
        }
    }
    if let Some(interval) = get("routing-geo-update-interval") {
        if let Ok(hours) = interval.parse::<u32>() {
            meta.geo_update_interval_hours = Some(hours);
        }
    }
    if let Some(hide) = get("hide-url") {
        meta.hide_url = parse_bool_flag(hide);
    }
    if let Some(userinfo) = get("subscription-userinfo") {
        meta.userinfo = parse_userinfo(userinfo);
    }
    meta
}

/// Дополняет метаданные значениями из `#`-строк тела (заголовки приоритетнее:
/// поля, уже заданные в `meta`, не перезаписываются).
fn merge_body_metadata(meta: &mut SubscriptionMetadata, line: &str) {
    let Some(rest) = line.strip_prefix('#') else {
        return;
    };
    let Some((key, value)) = rest.split_once(':') else {
        return;
    };
    let key = key.trim().to_ascii_lowercase();
    let value = decode_metadata_value(value);
    match key.as_str() {
        "profile-title" => {
            if meta.title.is_none() {
                let mut lines = value.lines();
                if let Some(first) = lines.next() {
                    if !first.trim().is_empty() {
                        meta.title = Some(first.trim().to_owned());
                    }
                }
                if meta.description.is_none() {
                    let desc: Vec<&str> = lines.map(str::trim).filter(|l| !l.is_empty()).collect();
                    if !desc.is_empty() {
                        meta.description = Some(desc.join("\n"));
                    }
                }
            }
        }
        "profile-description" => {
            if meta.description.is_none() {
                meta.description = Some(value);
            }
        }
        "profile-update-interval" => {
            if meta.update_interval_hours.is_none() {
                if let Ok(hours) = value.trim().parse::<u32>() {
                    if hours > 0 {
                        meta.update_interval_hours = Some(hours);
                    }
                }
            }
        }
        "hide-url" if !meta.hide_url => {
            meta.hide_url = parse_bool_flag(&value);
        }
        _ => {}
    }
}

fn looks_like_wireguard_conf(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.eq_ignore_ascii_case("[Interface]") || trimmed.eq_ignore_ascii_case("[interface]")
    })
}

fn is_special_line(line: &str) -> bool {
    line.starts_with("://")
}

fn push_skipped(parsed: &mut ParsedSubscription, index: usize, reason: SkippedReason) {
    parsed.skipped.push(SkippedServer {
        index,
        name: None,
        reason,
    });
}

/// Разбирает тело подписки (уже декодированный текст).
///
/// Определяет формат: JSON (Xray-массив/объект с `outbounds`), сырой
/// WireGuard/AmneziaWG `.conf`, base64 или plain-список ссылок (mixed).
pub fn parse_subscription_text(text: &str) -> Result<ParsedSubscription, SubscriptionError> {
    let cleaned = text.trim().trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Ok(ParsedSubscription::default());
    }

    // JSON: массив или объект.
    if cleaned.starts_with('[') || cleaned.starts_with('{') {
        return parse_json_subscription(cleaned);
    }

    // WireGuard .conf в открытом виде.
    if looks_like_wireguard_conf(cleaned) {
        return Ok(parse_conf_subscription(cleaned));
    }

    // Возможно base64 (без пробелов/переводов строк, либо только они).
    let compact: String = cleaned.chars().filter(|c| !c.is_whitespace()).collect();
    let looks_base64 = compact.len() >= 16
        && compact
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='));
    let mut body = cleaned.to_owned();
    if looks_base64 {
        if let Some(decoded) = decode_base64_text(&compact) {
            let decoded_trimmed = decoded.trim();
            if decoded_trimmed.contains("://")
                || looks_like_wireguard_conf(decoded_trimmed)
                || decoded_trimmed.starts_with('[')
                || decoded_trimmed.starts_with('{')
            {
                body = decoded_trimmed.to_owned();
            }
        }
    }
    if looks_like_wireguard_conf(&body) {
        return Ok(parse_conf_subscription(&body));
    }
    if body.trim_start().starts_with('[') || body.trim_start().starts_with('{') {
        return parse_json_subscription(body.trim());
    }

    let mut parsed = ParsedSubscription::default();
    for (line_index, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            merge_body_metadata(&mut parsed.metadata, line);
            continue;
        }
        if is_special_line(line) {
            // Спецстроки INCY (`://routing/onadd/...`, `://autorouting/...`) не серверы.
            continue;
        }
        if parsed.servers.len() >= MAX_SERVERS {
            break;
        }
        match parse_share_link(line) {
            Ok(server) => parsed.servers.push(server),
            Err(reason) => push_skipped(&mut parsed, line_index + 1, reason),
        }
    }
    Ok(parsed)
}

fn parse_conf_subscription(text: &str) -> ParsedSubscription {
    let mut parsed = ParsedSubscription::default();
    match parse_wireguard_conf(text) {
        Ok(server) => parsed.servers.push(server),
        Err(reason) => push_skipped(&mut parsed, 1, reason),
    }
    parsed
}

fn is_full_xray_config(value: &Value) -> bool {
    value
        .as_object()
        .map(|obj| obj.contains_key("inbounds") && obj.contains_key("outbounds"))
        .unwrap_or(false)
}

fn parse_json_subscription(text: &str) -> Result<ParsedSubscription, SubscriptionError> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| SubscriptionError::JsonInvalid {
            reason: error.to_string(),
        })?;
    let mut parsed = ParsedSubscription::default();
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                if parsed.servers.len() >= MAX_SERVERS {
                    break;
                }
                push_json_server(&mut parsed, index + 1, item);
            }
        }
        Value::Object(ref obj) => {
            if obj.contains_key("inbounds") && obj.contains_key("outbounds") {
                push_skipped(&mut parsed, 1, SkippedReason::FullXrayConfigUnsupported);
            } else if let Some(outbounds) = obj.get("outbounds").and_then(Value::as_array) {
                for (index, item) in outbounds.iter().enumerate() {
                    if parsed.servers.len() >= MAX_SERVERS {
                        break;
                    }
                    push_json_server(&mut parsed, index + 1, item);
                }
            } else if obj.contains_key("protocol") {
                push_json_server(&mut parsed, 1, &value);
            } else {
                return Err(SubscriptionError::JsonInvalid {
                    reason: "нет outbounds/протокола".to_owned(),
                });
            }
        }
        _ => {
            return Err(SubscriptionError::JsonInvalid {
                reason: "ожидался объект или массив".to_owned(),
            })
        }
    }
    Ok(parsed)
}

fn push_json_server(parsed: &mut ParsedSubscription, index: usize, item: &Value) {
    if is_full_xray_config(item) {
        push_skipped(parsed, index, SkippedReason::FullXrayConfigUnsupported);
        return;
    }
    match parse_xray_outbound(item) {
        Ok(server) => parsed.servers.push(server),
        Err(reason) => push_skipped(parsed, index, reason),
    }
}

/// Разбирает тело ответа подписки в байтах: декодирует UTF-8 (BOM снимается),
/// при необходимости — base64 → текст.
pub fn parse_subscription_body(body: &[u8]) -> Result<ParsedSubscription, SubscriptionError> {
    let text = std::str::from_utf8(body).map_err(|_| SubscriptionError::BodyDecode {
        reason: "не UTF-8".to_owned(),
    })?;
    parse_subscription_text(text)
}

/// Декодирует `profile-title`-подобное значение с `base64:`-префиксом (для тестов/UI).
pub fn decode_metadata_text(raw: &str) -> String {
    decode_metadata_value(raw)
}

/// Percent-декодирование (реэкспорт для парсинга ссылок в других модулях).
pub fn percent_decode_text(raw: &str) -> String {
    percent_decode(raw)
}
