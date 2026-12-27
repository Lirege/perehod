//! Декодер ссылок `incy://crypt1/...` (обфускация ссылки подписки INCY).
//!
//! Схема (см. `docs/research/incy.md` §2): `incy://crypt1/<base64url_nopad(iv(12) || ct || tag(16))>`,
//! AES-256-GCM, ключ `K1 = SHA-256("incy" + "deep" + "crypt1" + "v2026.06" + A[1024..1056] + B[2048..2080])`
//! из публичных ассетов `incy-link-encoder` v1.3.0 (MIT). Плейнтекст — UTF-8 JSON
//! `{"url":"https://...","v":1}` с опциональным `"n"` (имя провайдера).
//!
//! Ключ публичный: это обфускация, а не защита секрета. Реестр схем
//! ([`CRYPT_SCHEMES`]) позволяет добавить `crypt2` без переписывания парсера;
//! неизвестная схема → [`SubscriptionError::UnsupportedCryptScheme`].

use perehod_common::SubscriptionError;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::digest::{digest, SHA256};

/// Префикс ссылки `crypt1`.
pub const CRYPT1_PREFIX: &str = "incy://crypt1/";

/// Ожидаемый отпечаток ключа `SHA-256(K1)` (из `incy-link-encoder`, `src/keymat.ts`).
pub const CRYPT1_KEY_FINGERPRINT: &str =
    "b6bf708471cc90043232967660aade86a50b4e57929db2e53c5fa34db624c08c";

/// Соль KDF для `crypt1` (22 байта).
const CRYPT1_SALT: &[u8] = b"incydeepcrypt1v2026.06";
/// `assets/incy_assets_a.bin[1024..1056]` (incy-link-encoder v1.3.0, commit 455f00c).
const ASSET_A_SLICE: [u8; 32] = [
    0xee, 0x87, 0x6a, 0x06, 0x3a, 0xf7, 0x04, 0xd7, 0xb4, 0x09, 0xf1, 0x91, 0x0d, 0x97, 0x31, 0xcc,
    0x14, 0x19, 0x08, 0x1e, 0xc0, 0x89, 0x93, 0xa0, 0x12, 0x70, 0x55, 0x68, 0x73, 0xe1, 0xef, 0x2d,
];
/// `assets/incy_assets_b.bin[2048..2080]` (incy-link-encoder v1.3.0, commit 455f00c).
const ASSET_B_SLICE: [u8; 32] = [
    0xcf, 0x51, 0x0d, 0xf4, 0x3b, 0x2a, 0xb9, 0x7e, 0xa9, 0x84, 0x78, 0xee, 0xe5, 0xf1, 0xb1, 0xcf,
    0x80, 0xe3, 0xa4, 0x84, 0xfc, 0x93, 0x69, 0x31, 0x6c, 0xcd, 0x87, 0xe5, 0x4b, 0x79, 0x97, 0xb7,
];

/// Максимальная длина имени провайдера из `crypt1` (`n`).
pub const MAX_NAME_CHARS: usize = 128;

/// Результат расшифровки `incy://crypt1/...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCrypt1 {
    /// URL подписки (проверен: абсолютный `https://`, без `user:pass@`).
    pub url: String,
    /// Необязательное имя провайдера (санитизировано, ≤ 128 символов).
    pub name: Option<String>,
}

/// Результат разбора любой ссылки `incy://...`, пригодной для импорта подписки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncyLink {
    /// `incy://crypt1/...` — расшифрованный URL подписки (+ имя).
    Crypt1(DecodedCrypt1),
    /// `incy://add/<url>` или `incy://import/<url>` — прямой URL подписки.
    DirectUrl {
        /// URL подписки.
        url: String,
        /// Действие deep link (`add` или `import`).
        action: String,
    },
}

/// Возвращает ключ `K1` для `crypt1`.
pub(crate) fn crypt1_key() -> [u8; 32] {
    let mut seed = Vec::with_capacity(CRYPT1_SALT.len() + 64);
    seed.extend_from_slice(CRYPT1_SALT);
    seed.extend_from_slice(&ASSET_A_SLICE);
    seed.extend_from_slice(&ASSET_B_SLICE);
    let digest = digest(&SHA256, &seed);
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    key
}

/// Hex-отпечаток `SHA-256(K1)` (для диагностики/тестов).
pub fn crypt1_key_fingerprint_hex() -> String {
    let key = crypt1_key();
    let digest = digest(&SHA256, &key);
    hex::encode(digest.as_ref())
}

/// Декодирует base64url без паддинга (принимает и обычный base64, и `=`).
fn base64url_decode(input: &str) -> Result<Vec<u8>, SubscriptionError> {
    let trimmed = input.trim_end_matches('=');
    if trimmed.is_empty() {
        return Err(malformed("base64"));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(malformed("base64"));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(malformed("base64")),
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    // Остаточные ненулевые биты — некорректный base64.
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        return Err(malformed("base64"));
    }
    Ok(out)
}

#[cfg(test)]
fn base64url_encode_nopad(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn malformed(reason: &str) -> SubscriptionError {
    SubscriptionError::Crypt1Malformed {
        reason: reason.to_owned(),
    }
}

fn payload_invalid(reason: &str) -> SubscriptionError {
    SubscriptionError::Crypt1PayloadInvalid {
        reason: reason.to_owned(),
    }
}

/// Проверяет и нормализует URL подписки: только абсолютный `https://`, без
/// `user:pass@`, управляющих символов/пробелов, с непустым хостом.
pub fn validate_subscription_url(raw: &str) -> Result<String, SubscriptionError> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(payload_invalid("url"));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SubscriptionError::UrlInvalid);
    }
    if !url.starts_with("https://") {
        if url.starts_with("http://") {
            return Err(SubscriptionError::InsecureScheme);
        }
        return Err(SubscriptionError::UrlInvalid);
    }
    let rest = &url["https://".len()..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(SubscriptionError::UrlInvalid);
    }
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return Err(SubscriptionError::UrlInvalid);
    }
    Ok(url.to_owned())
}

/// Санитизирует имя провайдера из `n`: убирает управляющие символы, обрезает до
/// 128 символов; пустое имя превращается в `None`.
pub fn sanitize_provider_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Расшифровывает `incy://crypt1/...`.
pub fn decode_crypt1(link: &str) -> Result<DecodedCrypt1, SubscriptionError> {
    let input = link.trim();
    let Some(rest) = input.strip_prefix(CRYPT1_PREFIX) else {
        if let Some((scheme_host, _)) = parse_incy_host(input) {
            return Err(SubscriptionError::UnsupportedCryptScheme { host: scheme_host });
        }
        return Err(malformed("prefix"));
    };
    let payload = rest.trim_end_matches('/');
    if payload.is_empty() {
        return Err(malformed("empty_payload"));
    }
    let wire = base64url_decode(payload)?;
    if wire.len() < 12 + 16 + 1 {
        return Err(malformed("short"));
    }
    let (iv, ct_tag) = wire.split_at(12);
    let mut iv_array = [0u8; 12];
    iv_array.copy_from_slice(iv);
    let key_bytes = crypt1_key();
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| malformed("key"))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = ct_tag.to_vec();
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(iv_array),
            Aad::empty(),
            &mut in_out,
        )
        .map_err(|_| SubscriptionError::Crypt1AuthFailed)?;
    let json: serde_json::Value =
        serde_json::from_slice(plaintext).map_err(|_| payload_invalid("json"))?;
    let Some(object) = json.as_object() else {
        return Err(payload_invalid("json"));
    };
    if let Some(version) = object.get("v") {
        if version.as_u64() != Some(1) {
            return Err(payload_invalid("version"));
        }
    }
    let Some(url_value) = object.get("url").and_then(|value| value.as_str()) else {
        return Err(payload_invalid("missing_url"));
    };
    if url_value.is_empty() {
        return Err(payload_invalid("missing_url"));
    }
    let url = validate_subscription_url(url_value).map_err(|_| payload_invalid("url"))?;
    let name = object
        .get("n")
        .and_then(|value| value.as_str())
        .and_then(sanitize_provider_name);
    Ok(DecodedCrypt1 { url, name })
}

fn parse_incy_host(input: &str) -> Option<(String, String)> {
    let rest = input.strip_prefix("incy://")?;
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = &rest[..host_end];
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), rest[host_end..].to_owned()))
}

/// Разбирает `incy://...` ссылку: `crypt1`, `add`/`import` с https-URL.
/// Остальные действия (`connect`, `routing`, ...) → `UnsupportedDeepLink`.
pub fn decode_incy_link(input: &str) -> Result<IncyLink, SubscriptionError> {
    let trimmed = input.trim();
    if trimmed.starts_with(CRYPT1_PREFIX) {
        return decode_crypt1(trimmed).map(IncyLink::Crypt1);
    }
    let Some((host, rest)) = parse_incy_host(trimmed) else {
        return Err(SubscriptionError::InvalidScheme);
    };
    match host.as_str() {
        "crypt1" => decode_crypt1(trimmed).map(IncyLink::Crypt1),
        "add" | "import" => {
            let candidate = rest.trim_start_matches('/');
            let candidate = candidate.trim();
            if candidate.starts_with("https://") || candidate.starts_with("http://") {
                let url = validate_subscription_url(candidate)?;
                Ok(IncyLink::DirectUrl { url, action: host })
            } else {
                Err(SubscriptionError::UnsupportedDeepLink { action: host })
            }
        }
        other if other.starts_with("crypt") => Err(SubscriptionError::UnsupportedCryptScheme {
            host: other.to_owned(),
        }),
        other => Err(SubscriptionError::UnsupportedDeepLink {
            action: other.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED_LINK: &str = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";
    const PINNED_URL: &str = "https://sub.example.com/test-vector";
    const PINNED_IV: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

    fn encrypt_link(iv: [u8; 12], plaintext: &[u8]) -> String {
        let key_bytes = crypt1_key();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut in_out)
            .unwrap();
        let mut wire = iv.to_vec();
        wire.extend_from_slice(&in_out);
        format!("{CRYPT1_PREFIX}{}", base64url_encode_nopad(&wire))
    }

    #[test]
    fn key_fingerprint_matches_pinned_constant() {
        assert_eq!(crypt1_key_fingerprint_hex(), CRYPT1_KEY_FINGERPRINT);
    }

    #[test]
    fn decrypts_pinned_vector() {
        let decoded = decode_crypt1(PINNED_LINK).unwrap();
        assert_eq!(decoded.url, PINNED_URL);
        assert_eq!(decoded.name, None);
        // Хвостовые слэши допускаются.
        let with_slashes = format!("{PINNED_LINK}///");
        assert_eq!(decode_crypt1(&with_slashes).unwrap(), decoded);
        // Повторное шифрование тем же IV даёт бит-в-бит ту же ссылку.
        let plaintext = format!("{{\"url\":\"{PINNED_URL}\",\"v\":1}}");
        assert_eq!(encrypt_link(PINNED_IV, plaintext.as_bytes()), PINNED_LINK);
    }

    #[test]
    fn decrypts_name_and_sanitizes() {
        let long_name = "Провайдер ".to_owned() + &"x".repeat(300);
        let plaintext = format!(
            "{{\"n\":\"{}\",\"url\":\"{}\",\"v\":1}}",
            long_name, PINNED_URL
        );
        let link = encrypt_link(PINNED_IV, plaintext.as_bytes());
        let decoded = decode_crypt1(&link).unwrap();
        let name = decoded.name.unwrap();
        assert!(name.chars().count() <= MAX_NAME_CHARS);
        assert!(name.starts_with("Провайдер"));
    }

    #[test]
    fn rejects_malformed_links() {
        assert!(matches!(
            decode_crypt1("incy://crypt1/"),
            Err(SubscriptionError::Crypt1Malformed { .. })
        ));
        assert!(matches!(
            decode_crypt1("incy://crypt1/AAAA"),
            Err(SubscriptionError::Crypt1Malformed { .. })
        ));
        assert!(matches!(
            decode_crypt1("INCY://crypt1/AAAA"),
            Err(SubscriptionError::Crypt1Malformed { .. })
        ));
        assert!(matches!(
            decode_crypt1("incy://crypt1/!!!!"),
            Err(SubscriptionError::Crypt1Malformed { .. })
        ));
        assert!(matches!(
            decode_crypt1("incy://crypt2/AAAA"),
            Err(SubscriptionError::UnsupportedCryptScheme { host }) if host == "crypt2"
        ));
    }

    #[test]
    fn tampered_payload_fails_auth() {
        let mut bytes = PINNED_LINK.as_bytes().to_vec();
        // Меняем один символ в середине payload.
        let index = bytes.len() - 10;
        bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
        let mutated = String::from_utf8(bytes).unwrap();
        assert_eq!(
            decode_crypt1(&mutated),
            Err(SubscriptionError::Crypt1AuthFailed)
        );
    }

    #[test]
    fn rejects_invalid_plaintext_fields() {
        let cases = [
            (b"not json".as_slice(), "json"),
            (b"{\"v\":1}".as_slice(), "missing_url"),
            (b"{\"url\":\"\",\"v\":1}".as_slice(), "missing_url"),
            (
                b"{\"url\":\"https://a.example/x\",\"v\":2}".as_slice(),
                "version",
            ),
            (
                b"{\"url\":\"http://a.example/x\",\"v\":1}".as_slice(),
                "url",
            ),
            (
                b"{\"url\":\"https://user:pass@a.example/x\",\"v\":1}".as_slice(),
                "url",
            ),
        ];
        for (plaintext, _reason) in cases {
            let link = encrypt_link(PINNED_IV, plaintext);
            let error = decode_crypt1(&link).unwrap_err();
            assert!(
                matches!(error, SubscriptionError::Crypt1PayloadInvalid { .. }),
                "неожиданная ошибка {error:?} для {}",
                String::from_utf8_lossy(plaintext)
            );
        }
    }

    #[test]
    fn decodes_add_and_import_links() {
        match decode_incy_link("incy://add/https://sub.example.com/token").unwrap() {
            IncyLink::DirectUrl { url, action } => {
                assert_eq!(url, "https://sub.example.com/token");
                assert_eq!(action, "add");
            }
            other => panic!("неожиданный результат {other:?}"),
        }
        match decode_incy_link("incy://import/https://sub.example.com/token").unwrap() {
            IncyLink::DirectUrl { action, .. } => assert_eq!(action, "import"),
            other => panic!("неожиданный результат {other:?}"),
        }
        assert!(matches!(
            decode_incy_link("incy://import/vless://uuid@host:443"),
            Err(SubscriptionError::UnsupportedDeepLink { .. })
        ));
        assert!(matches!(
            decode_incy_link("incy://connect"),
            Err(SubscriptionError::UnsupportedDeepLink { .. })
        ));
        assert!(matches!(
            decode_incy_link("incy://add/http://insecure.example/x"),
            Err(SubscriptionError::InsecureScheme)
        ));
    }

    #[test]
    fn validates_urls() {
        assert_eq!(
            validate_subscription_url(" https://sub.example.com/path?token=abc ").unwrap(),
            "https://sub.example.com/path?token=abc"
        );
        assert!(matches!(
            validate_subscription_url("http://x.example/"),
            Err(SubscriptionError::InsecureScheme)
        ));
        for bad in [
            "",
            "https://",
            "https://user@host/path",
            "https://host/path with space",
            "ftp://host/x",
            "not a url",
        ] {
            assert!(
                validate_subscription_url(bad).is_err(),
                "должен быть отклонён: {bad:?}"
            );
        }
    }

    #[test]
    fn base64url_roundtrip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = base64url_encode_nopad(&data);
            if !data.is_empty() {
                assert_eq!(base64url_decode(&encoded).unwrap(), data);
            }
        }
    }
}
