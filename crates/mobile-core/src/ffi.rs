//! C ABI мобильного ядра (`perehod_mobile_*`) для вызова из Kotlin/JNI-shim
//! (Android) и Swift (iOS) без дополнительных крейтов.
//!
//! Правила:
//! - каждая функция обёрнута в `catch_unwind`: паника не пересекает FFI;
//! - NULL или не-UTF-8 вход → строка `{"ok":false,"error":"…"}` (кроме
//!   `perehod_mobile_redact`, который для валидного UTF-8 возвращает
//!   отредактированный текст, а для NULL/не-UTF-8 — тот же JSON ошибки);
//! - все возвращаемые строки выделены крейтом и освобождаются
//!   [`perehod_mobile_free_string`]; повторное освобождение/чужой указатель — UB;
//! - ошибки не содержат пользовательский ввод/секреты.
//!
//! Прототипы — в `include/perehod_mobile.h`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::Value;

use crate::api::error_json;

fn read_c_string(ptr: *const c_char) -> Result<String, &'static str> {
    if ptr.is_null() {
        return Err("входной указатель NULL");
    }
    let text = unsafe { CStr::from_ptr(ptr) };
    text.to_str()
        .map(str::to_owned)
        .map_err(|_| "вход не является UTF-8")
}

fn string_to_c_string(text: &str) -> *mut c_char {
    match CString::new(text) {
        Ok(value) => value.into_raw(),
        Err(_) => match CString::new("{\"ok\":false,\"error\":\"внутренняя ошибка\"}")
        {
            Ok(value) => value.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
    }
}

fn json_to_c_string(value: &Value) -> *mut c_char {
    let text = serde_json::to_string(value)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"ошибка сериализации\"}".to_owned());
    string_to_c_string(&text)
}

fn guard_json<F: FnOnce() -> Value>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => json_to_c_string(&value),
        Err(_) => json_to_c_string(&error_json("внутренняя ошибка")),
    }
}

fn guard_text<F: FnOnce() -> String>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(text) => string_to_c_string(&text),
        Err(_) => string_to_c_string("{\"ok\":false,\"error\":\"внутренняя ошибка\"}"),
    }
}

/// Версия `perehod-mobile-core` (строка UTF-8; освобождать `perehod_mobile_free_string`).
#[no_mangle]
pub extern "C" fn perehod_mobile_version() -> *mut c_char {
    guard_text(|| crate::VERSION.to_owned())
}

/// Освобождает строку, ранее возвращённую любой функцией `perehod_mobile_*`.
///
/// `NULL` допустим (no-op). Указатель должен быть получен от `perehod_mobile_*`
/// и ещё не освобождён (повторное освобождение/чужой указатель — UB).
///
/// # Safety
/// `ptr` должен быть либо `NULL`, либо валидным указателем, возвращённым
/// `CString::into_raw` в этом крейте.
#[no_mangle]
pub unsafe extern "C" fn perehod_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(CString::from_raw(ptr));
    }));
}

/// Редактирует секреты в тексте (ссылки, UUID, токены, `incy://crypt1/…`).
///
/// Для валидной UTF-8 строки возвращает отредактированный текст; NULL/не-UTF-8/
/// паника → `{"ok":false,"error":"…"}`.
#[no_mangle]
pub extern "C" fn perehod_mobile_redact(input: *const c_char) -> *mut c_char {
    guard_text(|| match read_c_string(input) {
        Ok(text) => crate::api::redact_text_safe(&text),
        Err(error) => match serde_json::to_string(&error_json(error)) {
            Ok(text) => text,
            Err(_) => "{\"ok\":false,\"error\":\"внутренняя ошибка\"}".to_owned(),
        },
    })
}

/// Декодирует `incy://crypt1/…` локально без сети.
///
/// Вход: ссылка `incy://…` или JSON `{"incy_key":"incy://…"}`.
/// Выход: JSON `{"ok":true,"kind":"crypt1","url":"…","name":…,"masked":"incy://crypt1/••••"}`
/// либо `{"ok":false,"error":"…"}`.
#[no_mangle]
pub extern "C" fn perehod_mobile_decode_incy(input: *const c_char) -> *mut c_char {
    guard_json(|| match read_c_string(input) {
        Ok(text) => crate::api::decode_incy(&text),
        Err(error) => error_json(error),
    })
}

/// Разбирает локальную подписку без сети (см. [`crate::api::parse_subscription_json`]).
///
/// Вход: JSON `{incy_key?|links?|singbox_json?|response?}` (UTF-8).
/// Выход: JSON `{"ok":true,"view":…,"servers":[…]}` или `{"ok":false,"error":"…"}`.
#[no_mangle]
pub extern "C" fn perehod_mobile_parse_subscription(input_json: *const c_char) -> *mut c_char {
    guard_json(|| match read_c_string(input_json) {
        Ok(text) => crate::api::parse_subscription_json(&text),
        Err(error) => error_json(error),
    })
}

/// Собирает мобильный конфиг sing-box по запросу `{"servers":[…],"options":{…}}`.
///
/// Выход при успехе — сам JSON-конфиг sing-box (`{"log":…,"dns":…,…}`),
/// при ошибке — `{"ok":false,"error":"…"}`.
#[no_mangle]
pub extern "C" fn perehod_mobile_build_config(input_json: *const c_char) -> *mut c_char {
    guard_json(|| match read_c_string(input_json) {
        Ok(text) => crate::api::build_config_response(&text),
        Err(error) => error_json(error),
    })
}
