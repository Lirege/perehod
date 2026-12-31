//! Perehod UI: нативное окно egui/eframe, иконка в трее и IPC-клиент к службе.
//!
//! - [`model`] — [`model::UiModel`]: модель состояния, обновляемая из событий IPC;
//! - [`ipc_client`] — фоновый IPC-клиент named pipe (`hello`/`subscribe`/команды);
//! - [`view_model`] — чистые преобразования состояния в русские подписи и цвета;
//! - [`theme`] — тёмная палитра и переиспользуемые элементы интерфейса;
//! - [`single_instance`] — единственный экземпляр UI и показ существующего окна;
//! - [`tray`] — иконка и меню системного трея (`tray-icon`);
//! - [`app`] — окно eframe и экраны (Статус/Сервисы/Telegram/Диагностика/Настройки);
//! - [`cli`] — разбор аргументов (`--pipe-name`, `--version`, `--help`).
//!
//! GUI создаётся только в бинарной точке входа (`main.rs`); тесты работают без окна и трея.

#![warn(missing_docs)]

mod actions;
pub mod app;
pub mod cli;
pub mod home_model;
pub mod ipc_client;
mod mobile_export;
pub mod model;
mod panels;
/// Запуск UI из мультиколл-бинаря `perehod.exe` (включая `--tray`).
pub mod runner;
/// Локальные настройки UI (тема и т.п.), `%LocalAppData%\Perehod\ui-settings.json`.
pub mod settings;
pub mod single_instance;
mod telegram_open;
pub mod theme;
pub mod tray;
pub mod view_model;
mod widgets;
mod window_ops;
