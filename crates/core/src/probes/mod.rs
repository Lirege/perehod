//! Пробы сервисов Perehod: транспорт, STUN/YouTube-хелперы и исполнитель [`ProbeEngine`].
//!
//! Состав модуля:
//! - [`transport`] — трейт [`ProbeTransport`], типы [`HttpRequest`]/[`HttpResponse`]/
//!   [`TransportError`], классификатор [`classify_transport_error`] и реальный
//!   транспорт [`SystemTransport`] (`curl.exe` для HTTP(S), `std::net` для TCP/UDP/DNS);
//! - [`engine`] — [`ProbeEngine`] (реализует `ProbeExecutor` для оркестратора);
//! - [`stun`] — построение STUN Binding Request и разбор Binding Success Response;
//! - [`youtube`] — извлечение подписанного `videoplayback`-URL из watch-страницы
//!   (фолбэк) и константы пробы; основной путь `youtube_video` — InnerTube player API
//!   в [`engine`];
//! - [`curl`] — чистые хелперы HTTP-транспорта через `curl.exe` (argv, заголовки,
//!   коды выхода, чтение stdout с лимитом).
//!
//! В `cargo test` реальный транспорт не используется: тесты передают mock-реализацию
//! [`ProbeTransport`] и проверяют сценарии без сети.

pub mod curl;
pub mod engine;
pub mod stun;
pub mod transport;
pub mod youtube;

pub use engine::{
    ProbeEngine, DEFAULT_DISCORD_GATEWAY_URL, DEFAULT_STUN_HOST, DEFAULT_STUN_PORT,
    DEFAULT_TCP_PORT, HTTP_PROBE_MAX_BYTES, YOUTUBE_PLAYER_CLIENT_ID, YOUTUBE_PLAYER_CLIENT_NAME,
    YOUTUBE_PLAYER_CLIENT_VERSION, YOUTUBE_PLAYER_MAX_BYTES, YOUTUBE_PLAYER_TIMEOUT_CAP,
    YOUTUBE_PLAYER_URL, YOUTUBE_PLAYER_USER_AGENT,
};
pub use stun::{
    build_stun_binding_request, build_stun_binding_request_random,
    build_stun_binding_success_response, parse_stun_binding_success, random_transaction_id,
    StunError, STUN_BINDING_REQUEST, STUN_BINDING_SUCCESS, STUN_HEADER_LEN, STUN_MAGIC_COOKIE,
    STUN_TXID_LEN,
};
pub use transport::{
    classify_transport_error, HttpRequest, HttpResponse, ProbeTransport, SystemTransport,
    TransportError, DEFAULT_CONNECT_TIMEOUT, DEFAULT_TOTAL_TIMEOUT,
};
pub use youtube::{
    extract_videoplayback_url, DEFAULT_MIN_MBPS, VIDEO_RANGE_BYTES, WATCH_PAGE_MAX_BYTES,
    WATCH_USER_AGENT, YOUTUBE_WATCH_URL,
};
