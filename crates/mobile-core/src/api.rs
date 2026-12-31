//! JSON-API мобильного ядра (обёртки над `perehod_core::subscription` без сети).
//!
//! Все функции возвращают `serde_json::Value` в конверте:
//! - успех: `{"ok":true, ...}`;
//! - ошибка: `{"ok":false, "error":"<безопасный текст>"}`.
//!
//! Секреты подписки (UUID/пароли/ключи) возвращаются только в `servers`
//! (нужны приложению для сборки конфига/хранения в Keystore/Keychain);
//! `view` — безопасное представление без секретов. Ошибки не содержат
//! пользовательский ввод/тела ответов.

use std::collections::BTreeMap;

use perehod_common::redact::{mask_crypt1, mask_url, redact_text};
use perehod_common::SubscriptionError;
use perehod_core::subscription::{
    decode_incy_link, import_links, import_singbox_json, parse_subscription_response, IncyLink,
};
use serde_json::{json, Value};

use crate::config::build_config_from_json;
use crate::error::MobileError;

/// Конверт ошибки `{"ok":false,"error":"…"}`.
pub fn error_json(message: &str) -> Value {
    json!({"ok": false, "error": message})
}

fn error_from_mobile(error: &MobileError) -> Value {
    error_json(&error.to_string())
}

fn subscription_error_json(reason: &SubscriptionError) -> Value {
    error_json(&reason.to_string())
}

/// Редакция секретов в произвольном тексте (обёртка `perehod_common::redact::redact_text`).
pub fn redact_text_safe(input: &str) -> String {
    redact_text(input)
}

fn extract_incy_key(input: &str) -> Result<String, MobileError> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        let value: Value =
            serde_json::from_str(trimmed).map_err(|_| MobileError::InvalidRequest)?;
        let key = value
            .get("incy_key")
            .and_then(Value::as_str)
            .ok_or(MobileError::MissingField { field: "incy_key" })?;
        Ok(key.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Локальное декодирование ключа `incy://...` (без сети).
///
/// Вход: либо сама ссылка `incy://…`, либо JSON `{"incy_key":"incy://…"}`.
/// Успех: `{"ok":true,"kind":"crypt1","url":"https://…","name":<string|null>,"masked":"incy://crypt1/••••"}`
/// (или `"kind":"url"` для `incy://add/…`/`incy://import/…`). URL возвращается
/// приложению для загрузки подписки; в ошибках URL/payload не выводятся.
pub fn decode_incy(input: &str) -> Value {
    let key = match extract_incy_key(input) {
        Ok(key) => key,
        Err(error) => return error_from_mobile(&error),
    };
    if key.is_empty() {
        return error_from_mobile(&MobileError::Subscription(SubscriptionError::EmptyInput));
    }
    match decode_incy_link(&key) {
        Ok(IncyLink::Crypt1(decoded)) => json!({
            "ok": true,
            "kind": "crypt1",
            "url": decoded.url,
            "name": decoded.name,
            "masked": mask_crypt1(&key),
        }),
        Ok(IncyLink::DirectUrl { url, action }) => json!({
            "ok": true,
            "kind": "url",
            "action": action,
            "url": url,
            "name": Value::Null,
            "masked": mask_url(&url),
        }),
        Err(error) => subscription_error_json(&error),
    }
}

struct ResponseParts {
    url: Option<String>,
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    updated_at: Option<String>,
}

fn parse_response_parts(value: &Value) -> Result<ResponseParts, MobileError> {
    let object = value.as_object().ok_or(MobileError::InvalidRequest)?;
    let url = object.get("url").and_then(Value::as_str).map(str::to_owned);
    let status = object
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .ok_or(MobileError::MissingField { field: "status" })?;
    let headers = match object.get("headers") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Object(map)) => map
            .iter()
            .filter_map(|(name, value)| value.as_str().map(|text| (name.clone(), text.to_owned())))
            .collect(),
        Some(_) => return Err(MobileError::InvalidRequest),
    };
    let body = object
        .get("body")
        .and_then(Value::as_str)
        .ok_or(MobileError::MissingField { field: "body" })?
        .as_bytes()
        .to_vec();
    let updated_at = object
        .get("updated_at")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ResponseParts {
        url,
        status,
        headers,
        body,
        updated_at,
    })
}

fn subscription_result_json(result: perehod_core::subscription::ImportResult) -> Value {
    let view = match serde_json::to_value(&result.view) {
        Ok(view) => view,
        Err(_) => return error_from_mobile(&MobileError::Serialization),
    };
    let servers = match serde_json::to_value(&result.servers) {
        Ok(servers) => servers,
        Err(_) => return error_from_mobile(&MobileError::Serialization),
    };
    json!({"ok": true, "view": view, "servers": servers})
}

fn parse_response_with_url(parts: ResponseParts, forced_url: Option<&str>) -> Value {
    let url = match forced_url {
        Some(url) => url.to_owned(),
        None => match parts.url {
            Some(url) => url,
            None => return error_from_mobile(&MobileError::MissingField { field: "url" }),
        },
    };
    match parse_subscription_response(
        &url,
        parts.status,
        &parts.headers,
        &parts.body,
        parts.updated_at.as_deref(),
    ) {
        Ok(result) => subscription_result_json(result),
        Err(error) => subscription_error_json(&error),
    }
}

fn parse_links_request(object: &serde_json::Map<String, Value>, updated_at: Option<&str>) -> Value {
    let Some(items) = object.get("links").and_then(Value::as_array) else {
        return error_from_mobile(&MobileError::InvalidOptions {
            reason: "поле links должно быть массивом строк",
        });
    };
    let mut links: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str() {
            Some(link) => links.push(link.to_owned()),
            None => {
                return error_from_mobile(&MobileError::InvalidOptions {
                    reason: "поле links должно быть массивом строк",
                })
            }
        }
    }
    match import_links(&links, updated_at) {
        Ok(result) => subscription_result_json(result),
        Err(error) => subscription_error_json(&error),
    }
}

fn parse_singbox_request(
    object: &serde_json::Map<String, Value>,
    updated_at: Option<&str>,
) -> Value {
    let Some(value) = object.get("singbox_json") else {
        return error_from_mobile(&MobileError::MissingField {
            field: "singbox_json",
        });
    };
    let text = match value {
        Value::String(text) => text.clone(),
        other => match serde_json::to_string(other) {
            Ok(text) => text,
            Err(_) => return error_from_mobile(&MobileError::Serialization),
        },
    };
    match import_singbox_json(&text, updated_at) {
        Ok(result) => subscription_result_json(result),
        Err(error) => subscription_error_json(&error),
    }
}

/// Разбор локальной подписки без сети.
///
/// Вход — JSON-объект с одним из источников:
/// - `{"incy_key":"incy://…"}` — декодирование (ответ как у [`decode_incy`]);
/// - `{"incy_key":"incy://…","response":{…}}` — декодирование ключа и разбор
///   заранее скачанного ответа `{status, headers, body}`;
/// - `{"response":{"url":"https://…|incy://…","status":200,"headers":{…},"body":"…"}}`
///   — разбор заранее скачанного HTTP-ответа (тело: base64/plain ссылки,
///   JSON/outbounds, WireGuard `.conf`; заголовки `profile-title`,
///   `subscription-userinfo`, …);
/// - `{"links":["vless://…", …]}` — импорт share-ссылок;
/// - `{"singbox_json": {…}|"[…]"}` — импорт outbound-ов sing-box.
///
/// Успех для подписки/ссылок/JSON: `{"ok":true,"view":{…},"servers":[…ProxyServer…]}`
/// (секреты — только в `servers`; `view` безопасен). Ошибка: `{"ok":false,"error":"…"}`.
pub fn parse_subscription_json(input: &str) -> Value {
    let root: Value = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(_) => return error_from_mobile(&MobileError::InvalidRequest),
    };
    let Some(object) = root.as_object() else {
        return error_from_mobile(&MobileError::InvalidRequest);
    };
    let updated_at = object
        .get("updated_at")
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(key_value) = object.get("incy_key") {
        let Some(key) = key_value.as_str() else {
            return error_from_mobile(&MobileError::InvalidOptions {
                reason: "поле incy_key должно быть строкой",
            });
        };
        if let Some(response) = object.get("response").filter(|value| !value.is_null()) {
            return match parse_response_parts(response) {
                Ok(parts) => parse_response_with_url(parts, Some(key)),
                Err(error) => error_from_mobile(&error),
            };
        }
        return match extract_incy_key(key) {
            Ok(decoded_key) => decode_incy(&decoded_key),
            Err(error) => error_from_mobile(&error),
        };
    }
    if let Some(response) = object.get("response") {
        return match parse_response_parts(response) {
            Ok(parts) => parse_response_with_url(parts, None),
            Err(error) => error_from_mobile(&error),
        };
    }
    if object.contains_key("links") {
        return parse_links_request(object, updated_at.as_deref());
    }
    if object.contains_key("singbox_json") {
        return parse_singbox_request(object, updated_at.as_deref());
    }
    error_json("укажите одно из полей: incy_key, response, links или singbox_json")
}

/// Сборка мобильного конфига по JSON-запросу `{"servers":[…],"options":{…}}`.
///
/// Успех: сам JSON-конфиг sing-box (`{"log":…,"dns":…,"inbounds":…,…}`);
/// ошибка: `{"ok":false,"error":"…"}`.
pub fn build_config_response(input: &str) -> Value {
    match build_config_from_json(input) {
        Ok(config) => config,
        Err(error) => error_from_mobile(&error),
    }
}
