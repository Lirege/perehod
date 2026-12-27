//! Адаптеры внешних движков Perehod и установщик движков.
//!
//! Модули:
//! - [`install`] — загрузка, проверка размера/SHA-256, безопасная распаковка zip
//!   и post-install движка zapret;
//! - [`dpi`] — компиляция профиля стратегии и запуск/остановка `winws2.exe`
//!   через абстракцию процесса [`dpi::ProcessLauncher`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dpi;
pub mod install;
