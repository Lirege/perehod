//! Маскирование и редакция секретов без внешних зависимостей и без regex.
//!
//! Все функции возвращают безопасные строки: `mask_url` оставляет только схему и хост,
//! `mask_crypt1` — схему `incy://<scheme>`, `mask_link` — схему и адрес сервера без
//! учётных данных, `redact_text` вычищает ссылки, токены и поля с секретами из текста
//! логов/отчётов/событий.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Маркер скрытого значения.
pub const MASK: &str = "••••";

/// Строка с секретом (uuid, пароль, приватный ключ и т.п.).
///
/// Сериализуется прозрачно (это нужно только для DPAPI-хранилища), но `Debug` и `Display`
/// никогда не показывают значение. Для доступа к значению используйте [`SecretString::expose`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    /// Создаёт обёртку над секретной строкой.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Возвращает исходное значение (только для записи в защищённое хранилище/генерации конфига).
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Пустое ли значение.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(MASK)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(MASK)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Маскирует URL подписки до `scheme://host/••••` (userinfo, путь, query и fragment скрываются).
///
/// Для ссылок `incy://...` возвращает результат [`mask_crypt1`]; для нераспознанного входа — `••••`.
pub fn mask_url(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with("incy://") {
        return mask_crypt1(trimmed);
    }
    if trimmed.starts_with("tg://proxy") {
        return format!("tg://proxy?{MASK}");
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return MASK.to_owned();
    };
    if scheme.is_empty() || !is_scheme(scheme) {
        return MASK.to_owned();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty() {
        return format!("{scheme}://{MASK}");
    }
    format!("{scheme}://{host}/{MASK}")
}

/// Маскирует ссылку `incy://cryptN/...` до `incy://cryptN/••••` (payload никогда не раскрывается).
///
/// Для не-`incy://` входа возвращает `••••`.
pub fn mask_crypt1(input: &str) -> String {
    let trimmed = input.trim();
    let Some(rest) = trimmed.strip_prefix("incy://") else {
        return MASK.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let scheme_segment = &rest[..end];
    if scheme_segment.is_empty() {
        return format!("incy://{MASK}");
    }
    format!("incy://{scheme_segment}/{MASK}")
}

/// Маскирует share-ссылку до `scheme://••••@host:port` (учётные данные скрываются).
///
/// Если в ссылке нет `userinfo@host` (например, `vmess://<base64>`), возвращает `scheme://••••`.
pub fn mask_link(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.starts_with("incy://") {
        return mask_crypt1(trimmed);
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return MASK.to_owned();
    };
    if scheme.is_empty() || !is_scheme(scheme) {
        return MASK.to_owned();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    match authority.rsplit_once('@') {
        Some((_, host)) if !host.is_empty() => format!("{scheme}://{MASK}@{host}"),
        _ => format!("{scheme}://{MASK}"),
    }
}

/// Редактирует произвольный текст, удаляя секреты и токены.
///
/// Заменяются: `http(s)://`-ссылки (путь/query/userinfo), `tg://proxy?...`,
/// `incy://<scheme>/...`, share-ссылки (`vless://`, `vmess://`, `trojan://`, `ss://`,
/// `hysteria2://` и т.п.), токены `dd<hex>=32+`/`ee<hex>...`, а также значения полей
/// `secret`, `token`, `uuid`, `password`, `private_key`, `public_key`, `x-hwid`,
/// `Authorization`.
pub fn redact_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if let Some((consumed, replacement)) = try_redact_at(input, index) {
            out.push_str(&replacement);
            index += consumed;
        } else {
            let Some(ch) = input[index..].chars().next() else {
                break;
            };
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

fn is_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

const SHARE_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "ssr://",
    "ss://",
    "hysteria2://",
    "hysteria://",
    "hy2://",
    "tuic://",
    "socks5://",
    "socks://",
    "wireguard://",
    "wg://",
    "amneziawg://",
    "awg://",
];

const SENSITIVE_FIELDS: &[&str] = &[
    "secret",
    "token",
    "uuid",
    "password",
    "private_key",
    "public_key",
    "x-hwid",
    "authorization",
];

fn is_token_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || byte.is_ascii_control()
        || matches!(
            byte,
            b'"' | b'\'' | b'<' | b'>' | b'`' | b')' | b'}' | b',' | b';' | b'(' | b'{'
        )
}

fn token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && !is_token_delimiter(bytes[end]) {
        end += 1;
    }
    end
}

fn starts_with_ignore_case(haystack: &[u8], needle: &str) -> bool {
    haystack.len() >= needle.len()
        && haystack[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

fn is_sensitive_boundary_prev(bytes: &[u8], index: usize) -> bool {
    match index.checked_sub(1).and_then(|i| bytes.get(i)) {
        Some(prev) => !prev.is_ascii_alphanumeric(),
        None => true,
    }
}

fn try_redact_at(input: &str, index: usize) -> Option<(usize, String)> {
    let bytes = input.as_bytes();
    let slice = &bytes[index..];

    // http(s):// — маскируем до scheme://host/••••
    if starts_with_ignore_case(slice, "https://") || starts_with_ignore_case(slice, "http://") {
        let end = token_end(bytes, index);
        let token = input.get(index..end)?;
        return Some((end - index, mask_url(token)));
    }

    // tg://proxy?...
    if starts_with_ignore_case(slice, "tg://proxy") {
        let end = token_end(bytes, index);
        return Some((end - index, format!("tg://proxy?{MASK}")));
    }

    // incy://<scheme>/...
    if starts_with_ignore_case(slice, "incy://") {
        let end = token_end(bytes, index);
        let token = input.get(index..end)?;
        return Some((end - index, mask_crypt1(token)));
    }

    // Share-ссылки прокси-протоколов.
    for scheme in SHARE_SCHEMES {
        if starts_with_ignore_case(slice, scheme) {
            let end = token_end(bytes, index);
            let token = input.get(index..end)?;
            return Some((end - index, mask_link(token)));
        }
    }

    // dd<hex32+> / ee<hex32+> (MTProto secret / fake-TLS secret).
    if is_sensitive_boundary_prev(bytes, index)
        && matches!(slice, [b'd', b'd', ..] | [b'e', b'e', ..])
    {
        let prefix = &slice[..2];
        let mut end = index + 2;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        if end - (index + 2) >= 32 {
            let prefix_str = std::str::from_utf8(prefix).ok()?;
            return Some((end - index, format!("{prefix_str}{MASK}")));
        }
    }

    // Поля с секретами: key[:=]value.
    for field in SENSITIVE_FIELDS {
        if let Some((consumed, replacement)) = try_redact_field(input, index, field) {
            return Some((consumed, replacement));
        }
    }

    None
}

fn try_redact_field(input: &str, index: usize, field: &str) -> Option<(usize, String)> {
    let bytes = input.as_bytes();
    let field_bytes = field.as_bytes();
    if bytes.len() < index + field_bytes.len() {
        return None;
    }
    if !bytes[index..index + field_bytes.len()].eq_ignore_ascii_case(field_bytes) {
        return None;
    }
    if !is_sensitive_boundary_prev(bytes, index) {
        return None;
    }
    let after_keyword = index + field_bytes.len();
    let next = bytes.get(after_keyword)?;
    if next.is_ascii_alphanumeric() || *next == b'_' {
        return None;
    }

    let mut cursor = after_keyword;
    // Закрывающая кавычка ключа (JSON `"secret": ...` / `'secret': ...`).
    if matches!(bytes.get(cursor), Some(b'"') | Some(b'\'')) {
        cursor += 1;
    }
    // Пробелы до разделителя.
    while matches!(bytes.get(cursor), Some(b' ') | Some(b'\t')) {
        cursor += 1;
    }
    // Разделитель `:` или `=`.
    match bytes.get(cursor) {
        Some(b':') | Some(b'=') => cursor += 1,
        _ => return None,
    }
    // Пробелы после разделителя.
    while matches!(bytes.get(cursor), Some(b' ') | Some(b'\t')) {
        cursor += 1;
    }
    let value_start = cursor;
    let first = *bytes.get(value_start)?;
    if matches!(first, b'\r' | b'\n' | b',' | b'}' | b']' | b')') {
        return None;
    }

    let is_authorization = field == "authorization";
    if first == b'"' || first == b'\'' {
        let quote = first;
        let mut pos = value_start + 1;
        let content_start = pos;
        while pos < bytes.len() {
            if bytes[pos] == quote {
                break;
            }
            if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                pos += 2;
            } else {
                pos += 1;
            }
        }
        if pos >= bytes.len() || pos == content_start {
            return None;
        }
        let mut replacement = String::with_capacity(pos - index + MASK.len() + 2);
        replacement.push_str(input.get(index..=content_start - 1)?);
        replacement.push_str(MASK);
        replacement.push_str(input.get(pos..=pos)?);
        return Some((pos + 1 - index, replacement));
    }

    let mut end = value_start;
    if is_authorization {
        while end < bytes.len() && !matches!(bytes[end], b'\r' | b'\n') {
            end += 1;
        }
    } else {
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'')
        {
            end += 1;
        }
    }
    if end == value_start {
        return None;
    }
    let mut replacement = String::with_capacity(end - index + MASK.len());
    replacement.push_str(input.get(index..value_start)?);
    replacement.push_str(MASK);
    Some((end - index, replacement))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX32: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn mask_url_keeps_only_scheme_and_host() {
        assert_eq!(
            mask_url("https://sub.example.com/path?token=secret123"),
            "https://sub.example.com/••••"
        );
        assert_eq!(
            mask_url("https://user:pass@sub.example.com:8443/x"),
            "https://sub.example.com:8443/••••"
        );
        assert_eq!(mask_url("http://example.com/"), "http://example.com/••••");
        assert_eq!(mask_url("incy://crypt1/AbCdEf-_"), "incy://crypt1/••••");
        assert_eq!(mask_url("not a url"), "••••");
    }

    #[test]
    fn mask_crypt1_hides_payload() {
        assert_eq!(
            mask_crypt1("incy://crypt1/AAECAwQFBgcICQoL"),
            "incy://crypt1/••••"
        );
        assert_eq!(mask_crypt1("incy://crypt2/xyz///"), "incy://crypt2/••••");
        assert_eq!(mask_crypt1("https://example.com/x"), "••••");
    }

    #[test]
    fn mask_link_hides_credentials() {
        assert_eq!(
            mask_link(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#node"
            ),
            "vless://••••@example.com:443"
        );
        assert_eq!(
            mask_link("trojan://password@host.example:8443"),
            "trojan://••••@host.example:8443"
        );
        assert_eq!(mask_link("vmess://eyJ2IjoiMiJ9"), "vmess://••••");
        assert_eq!(
            mask_link("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388"),
            "ss://••••@1.2.3.4:8388"
        );
    }

    #[test]
    fn redact_text_hides_urls_and_crypt_links() {
        let text = "fetch https://sub.example.com/token?x=abcdef, crypt incy://crypt1/AAECAwQFBgcICQoL done";
        let redacted = redact_text(text);
        assert!(!redacted.contains("abcdef"));
        assert!(!redacted.contains("AAECAwQFBgcICQoL"));
        assert!(!redacted.contains("sub.example.com/token"));
        assert!(redacted.contains("https://sub.example.com/••••"));
        assert!(redacted.contains("incy://crypt1/••••"));
    }

    #[test]
    fn redact_text_hides_tg_link_and_secrets() {
        let text = "Connect: tg://proxy?server=127.0.0.1&port=1443&secret=dd0123456789abcdef0123456789abcdef";
        let redacted = redact_text(text);
        assert!(!redacted.contains(HEX32));
        assert!(redacted.contains("tg://proxy?••••"));

        let line = format!("bare dd{HEX32} and ee{HEX32}6578616d706c65");
        let redacted = redact_text(&line);
        assert!(!redacted.contains(HEX32));
        assert!(redacted.contains("dd••••"));
        assert!(redacted.contains("ee••••"));
    }

    #[test]
    fn redact_text_hides_sensitive_fields() {
        let fake_uuid = "11111111-2222-3333-4444-555555555555";
        let text = format!(
            r#"{{"secret": "{HEX32}", "uuid": "{fake_uuid}", "password": "hunter2", "private_key": "privkey", "public_key": "pubkey", "x-hwid": "hwid-value"}} next"#
        );
        let redacted = redact_text(&text);
        for secret in [
            HEX32,
            fake_uuid,
            "hunter2",
            "privkey",
            "pubkey",
            "hwid-value",
        ] {
            assert!(!redacted.contains(secret), "утекло {secret}: {redacted}");
        }
        assert!(redacted.contains(r#""secret": "••••""#));
        assert!(redacted.contains(r#""password": "••••""#));

        let plain =
            format!("secret={HEX32} password: hunter2 Authorization: Bearer topsecret-token\nnext");
        let redacted = redact_text(&plain);
        for secret in [HEX32, "hunter2", "topsecret-token"] {
            assert!(!redacted.contains(secret), "утекло {secret}: {redacted}");
        }
        assert!(redacted.contains("next"));
    }

    #[test]
    fn redact_text_hides_share_links() {
        let text = "node vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#n and done";
        let redacted = redact_text(text);
        assert!(!redacted.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!redacted.contains("security=tls"));
        assert!(redacted.contains("vless://••••@example.com:443"));
        assert!(redacted.contains("and done"));
    }

    #[test]
    fn redact_text_keeps_plain_text() {
        let text = "Обычный текст без секретов: youtube 123";
        assert_eq!(redact_text(text), text);
    }

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::new("super-secret-value");
        assert_eq!(format!("{secret:?}"), MASK);
        assert_eq!(format!("{secret}"), MASK);
        assert_eq!(secret.expose(), "super-secret-value");
    }
}
