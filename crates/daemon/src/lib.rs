//! Служба Perehod (`perehod-daemon`) и консольный режим `--console`.
//!
//! Модули:
//! - [`cli`] — разбор аргументов (`--console`, `--data-dir`, `--pipe-name`, ...);
//! - [`config`] — `config.json`/`state.json` с дефолтами, проверкой версий и
//!   атомарной записью;
//! - [`logging`] — `tracing`-логгер с redaction и ротацией 5×10 МБ;
//! - [`runtime`] — загрузка seed, DPI-адаптер поверх Job Object, заготовка proxy;
//! - [`report`] — zip-отчёт `export_report` без секретов;
//! - [`app`] — ядро демона: оркестратор, шина событий, фоновый цикл, NetGuard,
//!   persist, `run_daemon`;
//! - [`ipc_handler`] — диспетчер IPC-методов M1 поверх named pipe;
//! - [`service`] — режим службы Windows (`windows-service`);
//! - [`util`] — форматирование UTC-времени.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod app;
pub mod app_presets;
pub mod cli;
pub mod config;
/// Пользовательские сайты/приложения (домены в `list-general-user.txt`).
pub mod custom_sites;
/// Рантайм диагностики «Почему не работает» (`diagnose`).
pub mod diagnose_runtime;
/// Рантайм DNS-щита (M6.2, T6.2.5): локальный DoH-резолвер, DNS/NetGuard,
/// краш-восстановление и watchdog.
pub mod dns_shield_runtime;
/// Единая точка входа CLI/службы (используется мультиколл-бинарями `perehod.exe`).
pub mod entry;
pub mod feed_cli;
/// «Чёрный ящик» инцидентов: запись/ротация/редакция `incidents/*.json`.
pub mod incidents;
pub mod install_engines;
pub mod ipc_handler;
pub mod logging;
/// Рантайм замеров M6.1 (`metrics.run`: наборы, этапы, системный бэкенд).
pub mod metrics_runtime;
/// Хранилище замеров M6.1 (`metrics/runs.jsonl`, `latest.json`, `baselines/`).
pub mod metrics_store;
/// Сетевые профили v2 (`network-profiles.json`), watcher и источник сети.
pub mod network_profiles;
/// Рантайм оптимизатора M6.1 (`optimize.plan/apply/keep/rollback/status`).
pub mod optimize_runtime;
/// Хранилище оптимизаций M6.1 (`optimization/history.jsonl`, `pending.json`).
pub mod optimize_store;
/// Рантайм «Интернет-паспорта» M6.2 (`passport.scan`, классификация целей).
pub mod passport_runtime;
/// Кэш «Интернет-паспорта» по сетевым профилям (`passport/<id>.json`).
pub mod passport_store;
pub mod proxy_runtime;
/// Очередь отложенного пере-применения активной DPI-стратегии.
pub mod reapply_queue;
pub mod report;
pub mod runtime;
/// Seed-сценарии (`seed/scenarios.json`) с fallback на встроенный набор.
pub mod scenarios;
pub mod service;
/// Health-проверка CF-фронтов Telegram-моста (`telegram_health.json`, M6.2).
pub mod telegram_health;
pub mod telegram_runtime;
pub mod util;
