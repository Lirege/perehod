//! Адаптеры внешних движков Perehod и установщик движков.
//!
//! Модули:
//! - [`install`] — загрузка, проверка размера/SHA-256, безопасная распаковка zip
//!   и post-install движка zapret;
//! - [`dpi`] — компиляция профиля стратегии и запуск/остановка `winws2.exe`
//!   через абстракцию процесса [`dpi::ProcessLauncher`];
//! - [`proxy`] — адаптер VPN-фолбэка: `sing-box check` и запуск/остановка
//!   `sing-box.exe`;
//! - [`telegram`] — адаптер Telegram-моста `tg-ws-proxy` (portable-данные,
//!   готовность, teardown);
//! - [`feed`] — подписанный Ed25519 feed и A/B-слоты с откатом (M3);
//! - [`profile_pack`] — профильные паки (feed v2) и их A/B-хранилище (M6.0).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dpi;
pub mod feed;
pub mod install;
pub mod profile_pack;
pub mod proxy;
pub mod telegram;
