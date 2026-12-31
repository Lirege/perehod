//! `perehod-mobile-core` — общее мобильное ядро Perehod (Android/iOS/desktop).
//!
//! Чистый Rust без Windows-зависимостей: переиспользует `perehod-common` и
//! `perehod-core::subscription` (декодер `incy://crypt1/…`, разбор ссылок/
//! подписки/JSON sing-box, генерация outbound-ов), добавляет мобильный
//! JSON-конфиг sing-box 1.14.11 и C ABI/JSON для вызова из Kotlin/Swift.
//! Сеть ядро не использует: загрузку ответа подписки выполняет приложение,
//! ядро разбирает уже скачанный ответ (`parse_subscription_json`/`response`).
//!
//! Лицензия: GPL-3.0 (см. `LICENSE` в этом каталоге; `libbox`/sing-box в этот
//! крейт не входит). Секреты подписки не логируются; ошибки не содержат
//! пользовательский ввод.

#![warn(missing_docs)]

pub mod api;
pub mod config;
pub mod error;
pub mod ffi;
pub mod options;

/// Версия крейта (`perehod-mobile-core`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use api::{build_config_response, decode_incy, parse_subscription_json, redact_text_safe};
pub use config::{build_config_from_json, build_mobile_config};
pub use error::MobileError;
pub use options::{
    normalize_cidr, normalize_domain, normalize_domains, normalized_options, MobileOptions,
    NormalizedMobileOptions, DEFAULT_DIRECT_DOMAINS, DEFAULT_DOH_SERVER, DEFAULT_MTU,
    DEFAULT_PROXY_DOMAINS, MAX_DOMAINS_PER_LIST, MAX_DOMAIN_CHARS, MAX_MTU, MAX_TELEGRAM_CIDRS,
    MIN_MTU,
};
