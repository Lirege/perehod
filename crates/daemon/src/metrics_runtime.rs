//! Рантайм замеров M6.1 (`metrics.run`): фоновый поток `perehod-metrics`,
//! этапы/прогресс, сборка [`MeasurementRunSummary`] по наборам `quick`/`full`/
//! `ping`/`speed`/`dns`/`route`/`ab`, A/B-эталоны и системный бэкенд.
//!
//! # Наборы и бюджеты
//!
//! - `ping` — включённые цели seed `latency-targets.json` (пользовательские
//!   `targets` идут первыми, id `custom-1..`), 10 замеров (или `samples`
//!   1..=20), общий бюджет [`PING_SUITE_BUDGET_MS`] = 20 с;
//! - `quick`/`ab` — первые [`QUICK_PING_TARGETS`] = 4 включённых цели пинга
//!   ([`PingOptions::quick`], бюджет 9 с), DNS по [`QUICK_DNS_DOMAINS`] = 3
//!   доменам (таймаут 1.5 с, бюджет 8 с), маршрут (PMTU одной цели и
//!   трассировка до 8 хопов) с мягким общим бюджетом
//!   [`QUICK_TOTAL_BUDGET_MS`] = 24 с (цель ≤ 25 с); скорость НЕ измеряется;
//! - `full` — все включённые цели пинга (10 замеров, бюджет 15 с), скорость
//!   (`SpeedOptions::default()`, 10 МБ/2.5 МБ), DNS по умолчанию (5 доменов,
//!   бюджет 12 с), маршрут (PMTU 2 цели, трассировка до 12 хопов) с мягким
//!   общим бюджетом [`FULL_TOTAL_BUDGET_MS`] = 60 с;
//! - `speed` — только скорость/bufferbloat; `dns` — только DNS-бенчмарк;
//!   `route` — PMTU/трассировка/Wi‑Fi (одна пользовательская цель-хост
//!   допустима, по умолчанию `www.youtube.com`);
//! - `ab` — быстрый набор без скорости; сравнивает результат с эталоном
//!   `MetricsStore::baseline(profile_id)`, при отсутствии эталона сохраняет
//!   его после записи замера.
//!
//! # Прогресс и этапы
//!
//! Этапы (английские идентификаторы): `ping`, `speed`, `dns`, `mtu`, `route`,
//! `quality`, `done` (+ `error` в `MetricsJobView` при ошибке). События
//! `metrics.progress` публикуются не чаще ~4 Гц
//! ([`PROGRESS_MIN_INTERVAL_MS`]), представление `get_state.metrics_job`
//! обновляется на каждом этапе. Задача одна: повторный запуск во время
//! активного — `Conflict`.
//!
//! # Ошибки
//!
//! `Err` бэкенда или ошибка сохранения — фатальная ошибка задачи
//! (`metrics.error`, `state = failed`); частичные результаты (пустая скорость,
//! DNS без успехов, пустой traceroute, отсутствие Wi‑Fi) — это `Ok` с
//! заметками. Секреты в заметки/события не попадают.

use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::dns::{
    load_dns_providers, seed_dns_providers, DnsProvidersFile, DNS_PROVIDERS_FILE_NAME,
};
use perehod_common::metrics::{
    DnsBenchEntry, DnsResolverKind, MeasurementKind, MeasurementRunSummary, MeasurementSnapshot,
    MtuResult, PingSeries, RouteResult, MAX_NOTES, MAX_NOTE_CHARS, MAX_PING_SERIES,
};
use perehod_common::netprobe::WifiInfo;
use perehod_common::ping::{
    load_latency_targets, parse_custom_target, seed_latency_targets, LatencyTargetError,
    LatencyTargetsFile, PingMethod, PingOptions, PingTarget, DEFAULT_PING_SAMPLES,
    LATENCY_TARGETS_FILE_NAME, MAX_PING_SAMPLES, MAX_TARGET_HOST_CHARS, MIN_PING_SAMPLES,
};
use perehod_common::speed::{
    load_speedtest_endpoints, seed_speedtest_endpoints, SpeedtestEndpointsFile,
    SPEEDTEST_ENDPOINTS_FILE_NAME,
};
use perehod_common::{
    format_rfc3339_utc, DaemonPaths, ErrorBody, ErrorCode, MetricsProgressEvent, MetricsRunParams,
    MetricsSuite, ProbeFamily, MAX_METRICS_TARGETS,
};
use perehod_core::dns_bench::{run_dns_benchmark, DnsBenchOptions, LiveDnsBenchBackend};
use perehod_core::metrics::{compare_runs, quality_score_v2};
use perehod_core::netprobe::{run_mtu_probe, run_traceroute};
use perehod_core::orchestrator::{DpiEngine, ProbeExecutor, ProxyStub};
use perehod_core::ping::{run_ping_targets_detailed, PingTargetOutcome};
use perehod_core::speed::{run_speedtest_at, SpeedOptions, SpeedtestOutcome, SpeedtestState};
use perehod_win::dnsbench::SystemDnsBackend;
use perehod_win::netdiag::{SystemPingBackend, SystemPmtuBackend, SystemTracerouteBackend};
use perehod_win::speedtest::SystemSpeedtestBackend;

use crate::app::DaemonShared;
use crate::runtime::DpiEngineDiagnostics;

/// Имя фонового потока замера (`metrics.run`).
pub const METRICS_JOB_THREAD_NAME: &str = "perehod-metrics";
/// Этап `ping`.
pub const STAGE_PING: &str = "ping";
/// Этап `speed`.
pub const STAGE_SPEED: &str = "speed";
/// Этап `dns`.
pub const STAGE_DNS: &str = "dns";
/// Этап `mtu` (PMTU/MTU).
pub const STAGE_MTU: &str = "mtu";
/// Этап `route` (трассировка и Wi‑Fi).
pub const STAGE_ROUTE: &str = "route";
/// Этап `quality` (оценка качества).
pub const STAGE_QUALITY: &str = "quality";
/// Этап `done` (замер сохранён).
pub const STAGE_DONE: &str = "done";
/// Этап `error` (в `get_state.metrics_job` при ошибке).
pub const STAGE_ERROR: &str = "error";
/// Минимальный интервал между событиями `metrics.progress`, мс (~4 Гц).
pub const PROGRESS_MIN_INTERVAL_MS: u64 = 250;
/// Сколько включённых целей пинга берёт `quick`.
pub const QUICK_PING_TARGETS: usize = 4;
/// Общий бюджет пинга в наборе `ping`, мс.
pub const PING_SUITE_BUDGET_MS: u32 = 20_000;
/// Бюджет пинга в наборе `full`, мс.
pub const FULL_PING_BUDGET_MS: u32 = 15_000;
/// Число тестовых доменов DNS в `quick`/`ab`.
pub const QUICK_DNS_DOMAINS: usize = 3;
/// Таймаут одного DNS-запроса в `quick`/`ab`, мс.
pub const QUICK_DNS_TIMEOUT_MS: u32 = 1_500;
/// Бюджет DNS-бенчмарка в `quick`/`ab`, мс.
pub const QUICK_DNS_BUDGET_MS: u32 = 8_000;
/// Мягкий общий бюджет `quick`/`ab`, мс (цель ≤ 25 с).
pub const QUICK_TOTAL_BUDGET_MS: u64 = 24_000;
/// Мягкий общий бюджет `full`, мс (цель ≤ 60 с).
pub const FULL_TOTAL_BUDGET_MS: u64 = 60_000;
/// Мягкий общий бюджет `route`, мс.
pub const ROUTE_TOTAL_BUDGET_MS: u64 = 27_000;
/// Таймаут одной DF-пробы PMTU в `quick`, мс.
pub const QUICK_PMTU_TIMEOUT_MS: u32 = 300;
/// Таймаут одной DF-пробы PMTU в `full`/`route`, мс.
pub const DEFAULT_RUNTIME_PMTU_TIMEOUT_MS: u32 = 400;
/// Максимум хопов трассировки в `quick`.
pub const QUICK_TRACE_MAX_HOPS: u8 = 8;
/// Максимум хопов трассировки в `full`/`route`.
pub const DEFAULT_RUNTIME_TRACE_MAX_HOPS: u8 = 12;
/// Верхняя граница таймаута хопа трассировки в `quick`, мс.
pub const QUICK_TRACE_HOP_TIMEOUT_MS: u32 = 250;
/// Таймаут хопа трассировки в `full`/`route`, мс.
pub const DEFAULT_RUNTIME_TRACE_HOP_TIMEOUT_MS: u32 = 500;
/// Цель трассировки по умолчанию.
pub const DEFAULT_TRACE_TARGET: &str = "www.youtube.com";
/// Цели PMTU по умолчанию (`route` без пользовательской цели, `full`).
pub const DEFAULT_PMTU_TARGETS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// Цель PMTU в `quick`/`ab`.
pub const QUICK_PMTU_TARGET: &str = "1.1.1.1";
/// Дополнительная цель PMTU при пользовательской цели маршрута.
pub const FALLBACK_PMTU_TARGET: &str = "1.1.1.1";

/// Бэкенд замеров: системная реализация — [`SystemMetricsBackend`], в тестах —
/// mock без сети.
///
/// `Err` означает фатальную ошибку этапа/задачи; частичные результаты (пустая
/// скорость, DNS без успехов, пустой traceroute, отсутствие Wi‑Fi) — это `Ok`
/// с заметками/пустыми полями.
pub trait MetricsBackend: Send + Sync {
    /// Пинг-набор: серии, сырые замеры и заметки по целям.
    fn run_ping(
        &self,
        targets: &[PingTarget],
        options: &PingOptions,
    ) -> Result<Vec<PingTargetOutcome>, String>;

    /// Скорость и bufferbloat.
    fn run_speed(
        &self,
        endpoints: &SpeedtestEndpointsFile,
        options: &SpeedOptions,
    ) -> Result<SpeedtestOutcome, String>;

    /// DNS-бенчмарк (системный резолвер + DoH-провайдеры).
    fn run_dns(
        &self,
        providers: &DnsProvidersFile,
        domains: &[String],
        options: &DnsBenchOptions,
    ) -> Result<Vec<DnsBenchEntry>, String>;

    /// PMTU-пробы по целям (read-only).
    fn run_mtu(
        &self,
        iface_mtu: Option<u32>,
        targets: &[String],
        timeout: Duration,
    ) -> Result<MtuResult, String>;

    /// Трассировка маршрута до цели (read-only).
    fn run_trace(
        &self,
        target: &str,
        max_hops: u8,
        timeout: Duration,
    ) -> Result<RouteResult, String>;

    /// Метрики текущего Wi‑Fi-подключения (`None` — Wi‑Fi не подключён).
    fn wifi(&self) -> Option<WifiInfo> {
        None
    }

    /// MTU активного интерфейса (байт), если известен.
    fn iface_mtu(&self) -> Option<u32> {
        None
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unix_now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

/// Системный бэкенд замеров: `win::netdiag` (`SystemPingBackend`,
/// `SystemPmtuBackend`, `SystemTracerouteBackend`, `wifi_info`),
/// `win::speedtest::SystemSpeedtestBackend` и `LiveDnsBenchBackend` поверх
/// `win::dnsbench::SystemDnsBackend`.
///
/// `SpeedtestState` (cooldown провайдеров после 429/503) хранится в мьютексе
/// бэкенда и переживает повторные запуски `metrics.run` в пределах сессии.
pub struct SystemMetricsBackend {
    speed_state: Mutex<SpeedtestState>,
}

impl SystemMetricsBackend {
    /// Создаёт системный бэкенд с чистым состоянием cooldown скорости.
    pub fn new() -> Self {
        Self {
            speed_state: Mutex::new(SpeedtestState::new()),
        }
    }
}

impl Default for SystemMetricsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SystemMetricsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemMetricsBackend")
            .finish_non_exhaustive()
    }
}

impl MetricsBackend for SystemMetricsBackend {
    fn run_ping(
        &self,
        targets: &[PingTarget],
        options: &PingOptions,
    ) -> Result<Vec<PingTargetOutcome>, String> {
        let mut backend = SystemPingBackend::new();
        Ok(run_ping_targets_detailed(&mut backend, targets, options))
    }

    fn run_speed(
        &self,
        endpoints: &SpeedtestEndpointsFile,
        options: &SpeedOptions,
    ) -> Result<SpeedtestOutcome, String> {
        let mut state = lock_unpoisoned(&self.speed_state);
        let mut backend = SystemSpeedtestBackend::new();
        let now_ms = unix_now_ms();
        Ok(run_speedtest_at(
            &mut backend,
            endpoints,
            options,
            &mut state,
            now_ms,
        ))
    }

    fn run_dns(
        &self,
        providers: &DnsProvidersFile,
        domains: &[String],
        options: &DnsBenchOptions,
    ) -> Result<Vec<DnsBenchEntry>, String> {
        let resolver = Box::new(SystemDnsBackend::new());
        let mut backend = LiveDnsBenchBackend::new(resolver, providers);
        Ok(run_dns_benchmark(&mut backend, providers, domains, options))
    }

    fn run_mtu(
        &self,
        iface_mtu: Option<u32>,
        targets: &[String],
        timeout: Duration,
    ) -> Result<MtuResult, String> {
        let mut backend = SystemPmtuBackend::new();
        Ok(run_mtu_probe(&mut backend, iface_mtu, targets, timeout))
    }

    fn run_trace(
        &self,
        target: &str,
        max_hops: u8,
        timeout: Duration,
    ) -> Result<RouteResult, String> {
        let mut backend = SystemTracerouteBackend::new();
        Ok(run_traceroute(&mut backend, target, max_hops, timeout))
    }

    fn wifi(&self) -> Option<WifiInfo> {
        perehod_win::netdiag::wifi_info()
    }

    fn iface_mtu(&self) -> Option<u32> {
        let info = perehod_win::netdiag::system_network_info();
        perehod_common::NetworkObservation::from_system_info(&info).mtu
    }
}

/// Разобранный и проверенный план запуска `metrics.run`.
#[derive(Debug, Clone)]
pub(crate) enum MetricsRunPlan {
    /// Быстрая проверка (пинг + DNS + маршрут, без скорости).
    Quick,
    /// Полный замер (пинг + скорость + DNS + маршрут).
    Full,
    /// Только пинг: пользовательские цели (уже валидированы) и `samples`.
    Ping {
        /// Свои цели пользователя (`custom-1..`).
        custom: Vec<PingTarget>,
        /// Число замеров на цель (1..=20; `None` — по умолчанию 10).
        samples: Option<u32>,
    },
    /// Только скорость и bufferbloat.
    Speed,
    /// Только DNS-бенчмарк.
    Dns,
    /// Только маршрут/PMTU/Wi‑Fi (опциональная пользовательская цель-хост).
    Route {
        /// Цель трассировки/PMTU (уже нормализована и проверена).
        target: Option<String>,
    },
    /// Сравнение с эталоном сети (быстрый набор без скорости).
    Ab,
}

fn bad_request(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, message)
}

/// Проверяет параметры `metrics.run` и строит план запуска.
///
/// Неизвестный набор отклоняется ещё при десериализации `MetricsSuite`
/// (`BadRequest`). `targets` допустимы только для `ping` (≤ 10 целей:
/// `host`, `host:port` или `http(s)://...` без учётных данных/query) и `route`
/// (одна цель-хост); `samples` (1..=20) — только для `ping`.
pub(crate) fn plan_from_params(params: &MetricsRunParams) -> Result<MetricsRunPlan, ErrorBody> {
    let targets: &[String] = params.targets.as_deref().unwrap_or(&[]);
    match params.suite {
        MetricsSuite::Ping => {
            if targets.len() > MAX_METRICS_TARGETS {
                return Err(bad_request(format!(
                    "слишком много целей ping: {} (максимум {MAX_METRICS_TARGETS})",
                    targets.len()
                )));
            }
            if let Some(samples) = params.samples {
                if !(MIN_PING_SAMPLES..=MAX_PING_SAMPLES).contains(&samples) {
                    return Err(bad_request(format!(
                        "samples должен быть в диапазоне {MIN_PING_SAMPLES}..={MAX_PING_SAMPLES}"
                    )));
                }
            }
            let mut custom = Vec::with_capacity(targets.len());
            for (index, raw) in targets.iter().enumerate() {
                let target = parse_ping_target(index + 1, raw).map_err(bad_request)?;
                custom.push(target);
            }
            Ok(MetricsRunPlan::Ping {
                custom,
                samples: params.samples,
            })
        }
        MetricsSuite::Route => {
            if params.samples.is_some() {
                return Err(bad_request("samples допустим только для набора ping"));
            }
            if targets.len() > 1 {
                return Err(bad_request(
                    "для набора route допустима только одна цель (host или IP)",
                ));
            }
            let target = match targets.first() {
                Some(raw) => Some(parse_route_target(raw).map_err(bad_request)?),
                None => None,
            };
            Ok(MetricsRunPlan::Route { target })
        }
        suite => {
            if !targets.is_empty() {
                return Err(bad_request(
                    "цели targets допустимы только для наборов ping и route",
                ));
            }
            if params.samples.is_some() {
                return Err(bad_request("samples допустим только для набора ping"));
            }
            Ok(match suite {
                MetricsSuite::Quick => MetricsRunPlan::Quick,
                MetricsSuite::Full => MetricsRunPlan::Full,
                MetricsSuite::Speed => MetricsRunPlan::Speed,
                MetricsSuite::Dns => MetricsRunPlan::Dns,
                MetricsSuite::Ab => MetricsRunPlan::Ab,
                MetricsSuite::Ping | MetricsSuite::Route => {
                    return Err(bad_request("неподдерживаемый набор замеров"));
                }
            })
        }
    }
}

fn target_error_reason(error: LatencyTargetError) -> String {
    match error {
        LatencyTargetError::InvalidTarget { reason, .. } => reason,
        other => other.to_string(),
    }
}

fn validate_common_target(index: usize, raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("цель №{index} пустая"));
    }
    if trimmed.chars().count() > MAX_TARGET_HOST_CHARS {
        return Err(format!(
            "цель №{index} длиннее {MAX_TARGET_HOST_CHARS} символов"
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!(
            "цель №{index} содержит пробелы или управляющие символы"
        ));
    }
    Ok(trimmed)
}

/// Разбирает пользовательскую цель `ping`: `host` (ICMP с TCP-fallback 443),
/// `host:port`/`[v6]:port` (TCP) или `http(s)://host/path` (HTTP TTFB).
fn parse_ping_target(index: usize, raw: &str) -> Result<PingTarget, String> {
    let trimmed = validate_common_target(index, raw)?;
    let id = format!("custom-{index}");
    let name = format!("Своя цель {index}");
    let (host, port, method) = if trimmed.starts_with("http://") || trimmed.starts_with("https://")
    {
        (trimmed.to_owned(), None, PingMethod::Http)
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(format!("цель №{index}: некорректный IPv6-адрес"));
        };
        if inside.parse::<Ipv6Addr>().is_err() {
            return Err(format!("цель №{index}: некорректный IPv6-адрес"));
        }
        if after.is_empty() {
            (inside.to_owned(), None, PingMethod::Icmp)
        } else {
            let Some(port_text) = after.strip_prefix(':') else {
                return Err(format!("цель №{index}: некорректный порт"));
            };
            let port = parse_target_port(index, port_text)?;
            (inside.to_owned(), Some(port), PingMethod::Tcp)
        }
    } else if trimmed.parse::<IpAddr>().is_ok() {
        (trimmed.to_owned(), None, PingMethod::Icmp)
    } else if trimmed.contains(':') {
        let Some((host_part, port_text)) = trimmed.rsplit_once(':') else {
            return Err(format!("цель №{index}: некорректный адрес или порт"));
        };
        if host_part.is_empty() || host_part.contains(':') {
            return Err(format!("цель №{index}: некорректный адрес или порт"));
        }
        let port = parse_target_port(index, port_text)?;
        (host_part.to_owned(), Some(port), PingMethod::Tcp)
    } else {
        (trimmed.to_owned(), None, PingMethod::Icmp)
    };
    parse_custom_target(&id, &name, &host, port, method, ProbeFamily::Any)
        .map_err(|error| format!("цель №{index}: {}", target_error_reason(error)))
}

fn parse_target_port(index: usize, text: &str) -> Result<u16, String> {
    if text.is_empty() || !text.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(format!("цель №{index}: некорректный порт"));
    }
    let port: u16 = text
        .parse()
        .map_err(|_| format!("цель №{index}: некорректный порт"))?;
    if port == 0 {
        return Err(format!("цель №{index}: порт 0 недопустим"));
    }
    Ok(port)
}

/// Проверяет цель `route`: один хост/IP без схемы, пути и порта.
fn parse_route_target(raw: &str) -> Result<String, String> {
    let trimmed = validate_common_target(1, raw)?;
    let normalized = if let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err("цель маршрута: некорректный IPv6-адрес".to_owned());
        }
        inner.to_owned()
    } else {
        trimmed.to_owned()
    };
    if normalized.starts_with('-') {
        return Err("цель маршрута не должна начинаться с дефиса".to_owned());
    }
    if normalized.contains("://")
        || normalized.contains('/')
        || normalized.contains('?')
        || normalized.contains('#')
    {
        return Err("цель маршрута должна быть хостом или IP без схемы/пути/порта".to_owned());
    }
    parse_custom_target(
        "route",
        "Маршрут",
        &normalized,
        Some(443),
        PingMethod::Tcp,
        ProbeFamily::Any,
    )
    .map_err(|error| format!("цель маршрута: {}", target_error_reason(error)))?;
    Ok(normalized)
}

/// Санитизирует заметку: без управляющих символов/переводов строк, ≤
/// [`MAX_NOTE_CHARS`] символов.
fn sanitize_note(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !text.is_empty() {
                text.push(' ');
                last_space = true;
            }
        } else {
            text.push(ch);
            last_space = false;
        }
    }
    let trimmed = text.trim();
    if trimmed.chars().count() <= MAX_NOTE_CHARS {
        trimmed.to_owned()
    } else {
        trimmed
            .chars()
            .take(MAX_NOTE_CHARS)
            .collect::<String>()
            .trim_end()
            .to_owned()
    }
}

/// Накопитель заметок замера: дедупликация, ≤ [`MAX_NOTES`] заметок, ≤
/// [`MAX_NOTE_CHARS`] символов каждая (как в `fit_run_summary`).
struct NoteSink {
    items: Vec<String>,
}

impl NoteSink {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    fn push(&mut self, note: impl AsRef<str>) {
        let clean = sanitize_note(note.as_ref());
        if clean.is_empty() || self.items.iter().any(|existing| existing == &clean) {
            return;
        }
        if self.items.len() < MAX_NOTES {
            self.items.push(clean);
        }
    }

    fn into_vec(self) -> Vec<String> {
        self.items
    }
}

fn wifi_note(info: &WifiInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ssid) = info
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let cleaned: String = ssid
            .chars()
            .filter(|ch| !ch.is_control())
            .take(32)
            .collect();
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }
    if let Some(signal) = info.signal_percent {
        parts.push(format!("сигнал {signal}%"));
    }
    match (info.channel, info.band_ghz) {
        (Some(channel), Some(band)) => {
            parts.push(format!("канал {channel} ({band} ГГц)"));
        }
        (Some(channel), None) => parts.push(format!("канал {channel}")),
        (None, Some(band)) => parts.push(format!("{band} ГГц")),
        (None, None) => {}
    }
    if let Some(link) = info.link_speed_mbps {
        parts.push(format!("линк {link} Мбит/с"));
    }
    if parts.is_empty() {
        "Wi‑Fi: подключён (нет деталей)".to_owned()
    } else {
        format!("Wi‑Fi: {}", parts.join(", "))
    }
}

fn push_dns_notes(entries: &[DnsBenchEntry], notes: &mut NoteSink) {
    for entry in entries {
        if let Some(error) = &entry.error {
            notes.push(format!("DNS {}: {error}", entry.resolver));
        }
        if entry.spoof_suspect {
            notes.push("DNS system: подозрение на подмену DNS-ответов");
        } else if entry.mismatch {
            if entry.kind == DnsResolverKind::System {
                notes.push("DNS system: ответы не совпадают с DoH — возможна подмена");
            } else {
                notes.push(format!(
                    "DNS {}: ответы отличаются от системного DNS",
                    entry.resolver
                ));
            }
        }
    }
}

fn load_seed_file<T>(
    path: &Path,
    label: &str,
    parse: impl Fn(&str) -> Result<T, String>,
    builtin: impl FnOnce() -> Result<T, String>,
    notes: &mut NoteSink,
) -> Result<T, String> {
    match fs::read_to_string(path) {
        Ok(text) => match parse(&text) {
            Ok(value) => Ok(value),
            Err(error) => {
                notes.push(format!(
                    "Файл {label} повреждён — использован встроенный набор"
                ));
                tracing::warn!("metrics: файл seed {label} повреждён: {error}");
                builtin()
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => builtin(),
        Err(error) => {
            notes.push(format!(
                "Файл {label} недоступен — использован встроенный набор"
            ));
            tracing::warn!("metrics: не удалось прочитать seed {label}: {error}");
            builtin()
        }
    }
}

fn load_latency_seed(
    paths: &DaemonPaths,
    notes: &mut NoteSink,
) -> Result<LatencyTargetsFile, String> {
    let path = paths.seed_latency_targets_file();
    load_seed_file(
        &path,
        LATENCY_TARGETS_FILE_NAME,
        |text| load_latency_targets(text).map_err(|error| error.to_string()),
        || {
            seed_latency_targets()
                .map_err(|error| format!("встроенный набор целей задержки недоступен: {error}"))
        },
        notes,
    )
}

fn load_speed_seed(
    paths: &DaemonPaths,
    notes: &mut NoteSink,
) -> Result<SpeedtestEndpointsFile, String> {
    let path = paths.seed_dir().join(SPEEDTEST_ENDPOINTS_FILE_NAME);
    load_seed_file(
        &path,
        SPEEDTEST_ENDPOINTS_FILE_NAME,
        |text| load_speedtest_endpoints(text).map_err(|error| error.to_string()),
        || {
            seed_speedtest_endpoints().map_err(|error| {
                format!("встроенный набор эндпоинтов скорости недоступен: {error}")
            })
        },
        notes,
    )
}

fn load_dns_seed(paths: &DaemonPaths, notes: &mut NoteSink) -> Result<DnsProvidersFile, String> {
    let path = paths.seed_dir().join(DNS_PROVIDERS_FILE_NAME);
    load_seed_file(
        &path,
        DNS_PROVIDERS_FILE_NAME,
        |text| load_dns_providers(text).map_err(|error| error.to_string()),
        || {
            seed_dns_providers()
                .map_err(|error| format!("встроенный набор DNS-провайдеров недоступен: {error}"))
        },
        notes,
    )
}

/// Выбирает цели пинга: свои цели идут первыми (`custom-1..`), затем
/// включённые цели seed (в `quick` — только первые [`QUICK_PING_TARGETS`]).
fn select_ping_targets(
    seed: &LatencyTargetsFile,
    custom: &[PingTarget],
    quick: bool,
) -> Vec<PingTarget> {
    let mut targets: Vec<PingTarget> = Vec::with_capacity(MAX_PING_SERIES);
    targets.extend(custom.iter().cloned());
    let mut enabled = seed.enabled_targets();
    if quick {
        enabled.truncate(QUICK_PING_TARGETS);
    }
    targets.extend(enabled);
    targets.truncate(MAX_PING_SERIES);
    targets
}

fn run_ping_stage(
    backend: &dyn MetricsBackend,
    targets: &[PingTarget],
    options: &PingOptions,
    notes: &mut NoteSink,
) -> Result<Vec<PingSeries>, String> {
    if targets.is_empty() {
        notes.push("Пинг: нет целей для замера");
        return Ok(Vec::new());
    }
    let outcomes = backend.run_ping(targets, options)?;
    if outcomes.len() < targets.len() {
        notes.push("Пинг: бюджет исчерпан — часть целей не измерена");
    }
    let mut series = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        for note in &outcome.notes {
            notes.push(format!("{}: {note}", outcome.target_id));
        }
        series.push(outcome.series);
    }
    Ok(series)
}

/// Проверяет, можно ли опубликовать событие прогресса (не чаще ~4 Гц).
fn progress_emit_allowed(last_ms: Option<u64>, now_ms: u64) -> bool {
    match last_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= PROGRESS_MIN_INTERVAL_MS,
    }
}

fn remaining_budget_ms(deadline: Instant) -> u64 {
    let millis = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Таймаут одной DF-пробы PMTU с учётом остатка бюджета и числа целей: `None`
/// — бюджет исчерпан (PMTU пропускается с заметкой). На цель закладывается до
/// 12 проб (max + min + бинарный поиск) по 100 мс минимум + запас 500 мс.
fn pmtu_timeout_ms(remaining_ms: u64, cap_ms: u32, targets: usize) -> Option<u32> {
    let targets = u64::try_from(targets.max(1)).unwrap_or(u64::MAX);
    let probes = 12u64.saturating_mul(targets);
    let min_needed = probes.saturating_mul(100).saturating_add(500);
    if remaining_ms < min_needed {
        return None;
    }
    let cap = u64::from(cap_ms.max(100));
    let available = remaining_ms.saturating_sub(500);
    let raw = (available / probes).clamp(100, cap);
    Some(u32::try_from(raw).unwrap_or(cap_ms))
}

/// Таймаут одного хопа трассировки с учётом остатка бюджета: `None` —
/// трассировка пропускается с заметкой. Общий таймаут процесса `tracert` —
/// `max_hops × 3 × hop_timeout + 2000` мс, поэтому минимум бюджета —
/// `2000 + max_hops × 3 × 100` мс + запас 500 мс.
fn trace_hop_timeout_ms(remaining_ms: u64, max_hops: u8, cap_ms: u32) -> Option<u32> {
    let hops = u64::from(max_hops.max(1));
    let min_needed = 2500u64.saturating_add(hops.saturating_mul(300));
    if remaining_ms < min_needed {
        return None;
    }
    let cap = u64::from(cap_ms.max(100));
    let budget_for_trace = remaining_ms.saturating_sub(500);
    let raw = (budget_for_trace.saturating_sub(2000) / (hops * 3)).clamp(100, cap);
    Some(u32::try_from(raw).unwrap_or(cap_ms))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteStageMode {
    Quick,
    Full,
    RouteOnly { target: Option<String> },
}

#[allow(clippy::too_many_arguments)]
fn run_route_stage(
    backend: &dyn MetricsBackend,
    mode: &RouteStageMode,
    deadline: Instant,
    report: &mut dyn FnMut(&str, u8),
    run: &mut MeasurementRunSummary,
    notes: &mut NoteSink,
) -> Result<(), String> {
    let (mtu_start, mtu_end, route_start, route_end) = match mode {
        RouteStageMode::Quick => (60u8, 72u8, 72u8, 95u8),
        RouteStageMode::Full => (70u8, 82u8, 82u8, 95u8),
        RouteStageMode::RouteOnly { .. } => (5u8, 45u8, 45u8, 90u8),
    };
    report(STAGE_MTU, mtu_start);
    let iface_mtu = backend.iface_mtu();
    let (pmtu_targets, trace_target, trace_max_hops, trace_hop_cap, pmtu_cap_ms) = match mode {
        RouteStageMode::Quick => (
            vec![QUICK_PMTU_TARGET.to_owned()],
            DEFAULT_TRACE_TARGET.to_owned(),
            QUICK_TRACE_MAX_HOPS,
            QUICK_TRACE_HOP_TIMEOUT_MS,
            QUICK_PMTU_TIMEOUT_MS,
        ),
        RouteStageMode::Full => (
            DEFAULT_PMTU_TARGETS
                .iter()
                .map(|target| (*target).to_owned())
                .collect(),
            DEFAULT_TRACE_TARGET.to_owned(),
            DEFAULT_RUNTIME_TRACE_MAX_HOPS,
            DEFAULT_RUNTIME_TRACE_HOP_TIMEOUT_MS,
            DEFAULT_RUNTIME_PMTU_TIMEOUT_MS,
        ),
        RouteStageMode::RouteOnly { target } => {
            let trace_target = target
                .clone()
                .unwrap_or_else(|| DEFAULT_TRACE_TARGET.to_owned());
            let pmtu_targets = match target {
                Some(target) => {
                    let mut targets = vec![target.clone()];
                    if target != FALLBACK_PMTU_TARGET {
                        targets.push(FALLBACK_PMTU_TARGET.to_owned());
                    }
                    targets
                }
                None => DEFAULT_PMTU_TARGETS
                    .iter()
                    .map(|value| (*value).to_owned())
                    .collect(),
            };
            (
                pmtu_targets,
                trace_target,
                DEFAULT_RUNTIME_TRACE_MAX_HOPS,
                DEFAULT_RUNTIME_TRACE_HOP_TIMEOUT_MS,
                DEFAULT_RUNTIME_PMTU_TIMEOUT_MS,
            )
        }
    };
    let remaining = remaining_budget_ms(deadline);
    match pmtu_timeout_ms(remaining, pmtu_cap_ms, pmtu_targets.len()) {
        Some(timeout_ms) => {
            let mtu = backend.run_mtu(
                iface_mtu,
                &pmtu_targets,
                Duration::from_millis(u64::from(timeout_ms)),
            )?;
            if let Some(recommended) = mtu.recommended {
                notes.push(format!("PMTU: рекомендуется MTU {recommended}"));
            }
            if mtu.pmtu_by_target.is_empty() {
                if iface_mtu.is_none() {
                    notes.push("MTU: активный интерфейс не определён — PMTU не измерялся");
                } else {
                    notes.push("PMTU: подтверждённых значений нет (ICMP может быть ограничен)");
                }
            }
            run.mtu = Some(mtu);
        }
        None => notes.push("PMTU пропущен: исчерпан бюджет времени"),
    }
    report(STAGE_MTU, mtu_end);
    report(STAGE_ROUTE, route_start);
    let remaining = remaining_budget_ms(deadline);
    match trace_hop_timeout_ms(remaining, trace_max_hops, trace_hop_cap) {
        Some(hop_timeout_ms) => {
            let trace = backend.run_trace(
                &trace_target,
                trace_max_hops,
                Duration::from_millis(u64::from(hop_timeout_ms)),
            )?;
            if let Some(note) = &trace.note {
                notes.push(format!("Маршрут: {note}"));
            } else if trace.hops.is_empty() {
                notes.push("Маршрут: хопы не получены");
            }
            run.trace = Some(trace);
        }
        None => notes.push("Маршрут: трассировка пропущена — исчерпан бюджет времени"),
    }
    report(STAGE_ROUTE, route_end);
    match backend.wifi() {
        Some(info) => notes.push(wifi_note(&info)),
        None => notes.push("Wi‑Fi: не подключён или недоступен"),
    }
    Ok(())
}

/// Выполняет фоновую задачу `metrics.run`: этапы выбранного набора, сборка
/// `MeasurementRunSummary`, оценка качества, A/B-эталон, запись в хранилище.
///
/// Возвращает сохранённый замер (с присвоенным `id`) либо безопасное русское
/// сообщение фатальной ошибки (для `metrics.error`).
pub(crate) fn execute_metrics_job<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    job_id: &str,
    suite: MetricsSuite,
    plan: MetricsRunPlan,
    started: Instant,
) -> Result<MeasurementRunSummary, String>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let paths = shared.paths();
    let backend = shared.metrics_backend();
    let profile_id = shared.current_metrics_profile_id();
    let route_snapshot = shared.capture_metrics_route_snapshot();
    let at = format_rfc3339_utc(SystemTime::now());
    let kind = match suite {
        MetricsSuite::Quick => MeasurementKind::Quick,
        MetricsSuite::Full => MeasurementKind::Full,
        MetricsSuite::Ping => MeasurementKind::PingOnly,
        MetricsSuite::Speed => MeasurementKind::SpeedOnly,
        MetricsSuite::Dns => MeasurementKind::DnsOnly,
        MetricsSuite::Route => MeasurementKind::RouteOnly,
        MetricsSuite::Ab => MeasurementKind::AbCompare,
    };
    let mut run = MeasurementRunSummary::new(kind, at, profile_id.clone());
    run.route_snapshot = route_snapshot;
    let mut notes = NoteSink::new();
    let mut last_emit_ms: Option<u64> = None;
    let mut report = |stage: &str, percent: u8| {
        let percent = percent.min(100);
        shared.update_metrics_job_progress(job_id, stage, percent);
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if stage == STAGE_DONE || progress_emit_allowed(last_emit_ms, elapsed_ms) {
            shared.publish_metrics_progress(&MetricsProgressEvent {
                job_id: job_id.to_owned(),
                stage: stage.to_owned(),
                percent,
            });
            last_emit_ms = Some(elapsed_ms);
        }
    };

    match plan {
        MetricsRunPlan::Quick | MetricsRunPlan::Ab => {
            let deadline = started + Duration::from_millis(QUICK_TOTAL_BUDGET_MS);
            report(STAGE_PING, 5);
            let latency_seed = load_latency_seed(paths, &mut notes)?;
            let targets = select_ping_targets(&latency_seed, &[], true);
            run.ping = run_ping_stage(
                backend.as_ref(),
                &targets,
                &PingOptions::quick(),
                &mut notes,
            )?;
            report(STAGE_PING, 30);
            report(STAGE_DNS, 30);
            let dns_seed = load_dns_seed(paths, &mut notes)?;
            let domains: Vec<String> = dns_seed
                .test_domains
                .iter()
                .take(QUICK_DNS_DOMAINS)
                .cloned()
                .collect();
            let dns_options = DnsBenchOptions {
                timeout_ms: QUICK_DNS_TIMEOUT_MS,
                budget_ms: QUICK_DNS_BUDGET_MS,
                ..DnsBenchOptions::default()
            };
            let dns = backend.run_dns(&dns_seed, &domains, &dns_options)?;
            push_dns_notes(&dns, &mut notes);
            run.dns = dns;
            report(STAGE_DNS, 60);
            run_route_stage(
                backend.as_ref(),
                &RouteStageMode::Quick,
                deadline,
                &mut report,
                &mut run,
                &mut notes,
            )?;
        }
        MetricsRunPlan::Full => {
            let deadline = started + Duration::from_millis(FULL_TOTAL_BUDGET_MS);
            report(STAGE_PING, 5);
            let latency_seed = load_latency_seed(paths, &mut notes)?;
            let targets = select_ping_targets(&latency_seed, &[], false);
            let ping_options = PingOptions {
                budget_ms: Some(FULL_PING_BUDGET_MS),
                ..PingOptions::default()
            }
            .normalized();
            run.ping = run_ping_stage(backend.as_ref(), &targets, &ping_options, &mut notes)?;
            report(STAGE_PING, 25);
            report(STAGE_SPEED, 25);
            let speed_seed = load_speed_seed(paths, &mut notes)?;
            let speed_outcome = backend.run_speed(&speed_seed, &SpeedOptions::default())?;
            for note in &speed_outcome.notes {
                notes.push(note);
            }
            run.speed = speed_outcome.result;
            report(STAGE_SPEED, 50);
            report(STAGE_DNS, 50);
            let dns_seed = load_dns_seed(paths, &mut notes)?;
            let dns = backend.run_dns(
                &dns_seed,
                &dns_seed.test_domains,
                &DnsBenchOptions::default(),
            )?;
            push_dns_notes(&dns, &mut notes);
            run.dns = dns;
            report(STAGE_DNS, 70);
            run_route_stage(
                backend.as_ref(),
                &RouteStageMode::Full,
                deadline,
                &mut report,
                &mut run,
                &mut notes,
            )?;
        }
        MetricsRunPlan::Ping { custom, samples } => {
            report(STAGE_PING, 5);
            let latency_seed = load_latency_seed(paths, &mut notes)?;
            let targets = select_ping_targets(&latency_seed, &custom, false);
            let ping_options = PingOptions {
                samples: samples.unwrap_or(DEFAULT_PING_SAMPLES),
                budget_ms: Some(PING_SUITE_BUDGET_MS),
                ..PingOptions::default()
            }
            .normalized();
            run.ping = run_ping_stage(backend.as_ref(), &targets, &ping_options, &mut notes)?;
            report(STAGE_PING, 95);
        }
        MetricsRunPlan::Speed => {
            report(STAGE_SPEED, 5);
            let speed_seed = load_speed_seed(paths, &mut notes)?;
            let speed_outcome = backend.run_speed(&speed_seed, &SpeedOptions::default())?;
            for note in &speed_outcome.notes {
                notes.push(note);
            }
            run.speed = speed_outcome.result;
            report(STAGE_SPEED, 95);
        }
        MetricsRunPlan::Dns => {
            report(STAGE_DNS, 5);
            let dns_seed = load_dns_seed(paths, &mut notes)?;
            let dns = backend.run_dns(
                &dns_seed,
                &dns_seed.test_domains,
                &DnsBenchOptions::default(),
            )?;
            push_dns_notes(&dns, &mut notes);
            run.dns = dns;
            report(STAGE_DNS, 95);
        }
        MetricsRunPlan::Route { target } => {
            let deadline = started + Duration::from_millis(ROUTE_TOTAL_BUDGET_MS);
            run_route_stage(
                backend.as_ref(),
                &RouteStageMode::RouteOnly { target },
                deadline,
                &mut report,
                &mut run,
                &mut notes,
            )?;
        }
    }

    let quality = quality_score_v2(&run);
    if quality.is_some() {
        report(STAGE_QUALITY, 98);
    }
    run.quality = quality;

    let mut baseline_to_save: Option<String> = None;
    if suite == MetricsSuite::Ab {
        match shared.metrics_baseline(&run.network_profile_id) {
            Some(baseline) => {
                let comparison = compare_runs(&baseline.latest, &run);
                notes.push(format!("A/B: {}", comparison.summary));
            }
            None => {
                notes.push("Эталон сохранён: следующий A/B покажет изменения");
                baseline_to_save = Some(profile_id.clone());
            }
        }
    }
    run.notes = notes.into_vec();

    let saved = shared
        .record_metrics_run(run)
        .map_err(|error| format!("не удалось сохранить замер: {}", error.message))?;
    if let Some(profile_id) = baseline_to_save {
        let snapshot =
            MeasurementSnapshot::new(format_rfc3339_utc(SystemTime::now()), saved.clone());
        if let Err(error) = shared.save_metrics_baseline(&profile_id, &snapshot) {
            tracing::warn!(
                "metrics: не удалось сохранить эталон для профиля {profile_id}: {}",
                error.message
            );
        }
    }
    Ok(saved)
}

/// Проверочный замер оптимизатора (`optimize.apply` → валидация эффекта):
/// тот же набор, что `quick` (пинг 4 целей включая `youtube`, DNS 3 домена,
/// PMTU/маршрут/Wi‑Fi), но без событий `metrics.progress/result` и без слота
/// `metrics_job`. Результат сохраняется в `MetricsStore` с заметкой
/// `note` (например, «проверочный замер оптимизации opt-…»).
pub(crate) fn run_optimize_validation_measurement<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    note: &str,
) -> Result<MeasurementRunSummary, String>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let paths = shared.paths();
    let backend = shared.metrics_backend();
    let profile_id = shared.current_metrics_profile_id();
    let route_snapshot = shared.capture_metrics_route_snapshot();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(QUICK_TOTAL_BUDGET_MS);
    let at = format_rfc3339_utc(SystemTime::now());
    let mut run = MeasurementRunSummary::new(MeasurementKind::Quick, at, profile_id);
    run.route_snapshot = route_snapshot;
    let mut notes = NoteSink::new();
    notes.push(note);

    let latency_seed = load_latency_seed(paths, &mut notes)?;
    let targets = select_ping_targets(&latency_seed, &[], true);
    run.ping = run_ping_stage(
        backend.as_ref(),
        &targets,
        &PingOptions::quick(),
        &mut notes,
    )?;

    let dns_seed = load_dns_seed(paths, &mut notes)?;
    let domains: Vec<String> = dns_seed
        .test_domains
        .iter()
        .take(QUICK_DNS_DOMAINS)
        .cloned()
        .collect();
    let dns_options = DnsBenchOptions {
        timeout_ms: QUICK_DNS_TIMEOUT_MS,
        budget_ms: QUICK_DNS_BUDGET_MS,
        ..DnsBenchOptions::default()
    };
    let dns = backend.run_dns(&dns_seed, &domains, &dns_options)?;
    push_dns_notes(&dns, &mut notes);
    run.dns = dns;

    let mut report = |_stage: &str, _percent: u8| {};
    run_route_stage(
        backend.as_ref(),
        &RouteStageMode::Quick,
        deadline,
        &mut report,
        &mut run,
        &mut notes,
    )?;

    run.quality = quality_score_v2(&run);
    run.notes = notes.into_vec();
    shared
        .record_metrics_run(run)
        .map_err(|error| format!("не удалось сохранить проверочный замер: {}", error.message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::metrics::{PingRtt, QualityScore};
    use perehod_common::ping::seed_latency_targets;

    fn custom_targets(count: usize) -> Vec<PingTarget> {
        (1..=count)
            .map(|index| {
                parse_custom_target(
                    &format!("custom-{index}"),
                    &format!("Своя цель {index}"),
                    "example.com",
                    Some(443),
                    PingMethod::Tcp,
                    ProbeFamily::Any,
                )
                .expect("custom target")
            })
            .collect()
    }

    #[test]
    fn parse_ping_target_shapes_and_errors() {
        let host = parse_ping_target(1, "example.com").expect("host");
        assert_eq!(host.id, "custom-1");
        assert_eq!(host.host, "example.com");
        assert_eq!(host.method, PingMethod::Icmp);
        assert!(host.port.is_none());

        let with_port = parse_ping_target(2, "example.com:8443").expect("host:port");
        assert_eq!(with_port.method, PingMethod::Tcp);
        assert_eq!(with_port.port, Some(8443));
        assert_eq!(with_port.host, "example.com");

        let url = parse_ping_target(3, "https://example.com/generate_204").expect("https url");
        assert_eq!(url.method, PingMethod::Http);
        assert_eq!(url.host, "https://example.com/generate_204");
        assert!(url.port.is_none());

        let v4 = parse_ping_target(4, "1.1.1.1").expect("ipv4");
        assert_eq!(v4.method, PingMethod::Icmp);
        let v6 = parse_ping_target(5, "2606:4700:4700::1111").expect("ipv6");
        assert_eq!(v6.method, PingMethod::Icmp);
        assert_eq!(v6.host, "2606:4700:4700::1111");
        let v6_port = parse_ping_target(6, "[2606:4700:4700::1111]:443").expect("v6 port");
        assert_eq!(v6_port.method, PingMethod::Tcp);
        assert_eq!(v6_port.host, "2606:4700:4700::1111");
        assert_eq!(v6_port.port, Some(443));
        let v6_bracket = parse_ping_target(7, "[2606:4700:4700::1111]").expect("v6 bracket");
        assert_eq!(v6_bracket.method, PingMethod::Icmp);
        assert_eq!(v6_bracket.host, "2606:4700:4700::1111");

        for bad in [
            "",
            "   ",
            "bad host",
            "ftp://example.com/",
            "https://user:pass@example.com/",
            "https://example.com/?token=secret",
            "https://example.com/#frag",
            "example.com:0",
            "example.com:bad",
            "example.com:70000",
            "[not-v6]:443",
            "[2606:4700::1]:bad",
            "[2606:4700::1",
            "-bad.example.com",
            &"a".repeat(256),
        ] {
            assert!(
                parse_ping_target(1, bad).is_err(),
                "должна быть ошибка для {bad:?}"
            );
        }
        // Секреты/сырые значения не попадают в текст ошибки.
        let error = parse_ping_target(1, "https://user:secret-pass@example.com/")
            .expect_err("userinfo запрещён");
        assert!(!error.contains("secret-pass"), "{error}");
        let query = parse_ping_target(1, "https://example.com/?token=topsecret")
            .expect_err("query запрещён");
        assert!(!query.contains("topsecret"), "{query}");
    }

    #[test]
    fn parse_route_target_rules() {
        assert_eq!(
            parse_route_target(" www.youtube.com ").unwrap(),
            "www.youtube.com"
        );
        assert_eq!(parse_route_target("1.1.1.1").unwrap(), "1.1.1.1");
        assert_eq!(
            parse_route_target("2606:4700:4700::1111").unwrap(),
            "2606:4700:4700::1111"
        );
        assert_eq!(
            parse_route_target("[2606:4700::1]").unwrap(),
            "2606:4700::1"
        );
        for bad in [
            "",
            "   ",
            "https://example.com/",
            "example.com/path",
            "example.com:443",
            "example.com?x=1",
            "-bad.example.com",
            "bad host",
            "a".repeat(256).as_str(),
        ] {
            assert!(
                parse_route_target(bad).is_err(),
                "должна быть ошибка для {bad:?}"
            );
        }
    }

    #[test]
    fn plan_validation_rejects_bad_params() {
        let quick_with_targets = MetricsRunParams {
            suite: MetricsSuite::Quick,
            targets: Some(vec!["example.com".into()]),
            samples: None,
        };
        assert_eq!(
            plan_from_params(&quick_with_targets).unwrap_err().code,
            ErrorCode::BadRequest
        );
        for suite in [
            MetricsSuite::Full,
            MetricsSuite::Speed,
            MetricsSuite::Dns,
            MetricsSuite::Ab,
        ] {
            let params = MetricsRunParams {
                suite,
                targets: Some(vec!["1.1.1.1".into()]),
                samples: None,
            };
            assert!(plan_from_params(&params).is_err(), "{suite:?}");
        }
        let quick_samples = MetricsRunParams {
            suite: MetricsSuite::Quick,
            targets: None,
            samples: Some(5),
        };
        assert!(plan_from_params(&quick_samples).is_err());
        let route_two = MetricsRunParams {
            suite: MetricsSuite::Route,
            targets: Some(vec!["a.example".into(), "b.example".into()]),
            samples: None,
        };
        assert!(plan_from_params(&route_two).is_err());
        let route_url = MetricsRunParams {
            suite: MetricsSuite::Route,
            targets: Some(vec!["https://example.com/".into()]),
            samples: None,
        };
        assert!(plan_from_params(&route_url).is_err());
        let route_samples = MetricsRunParams {
            suite: MetricsSuite::Route,
            targets: None,
            samples: Some(3),
        };
        assert!(plan_from_params(&route_samples).is_err());
        let too_many = MetricsRunParams {
            suite: MetricsSuite::Ping,
            targets: Some(vec!["example.com".into(); MAX_METRICS_TARGETS + 1]),
            samples: None,
        };
        assert!(plan_from_params(&too_many).is_err());
        for samples in [Some(0), Some(21), Some(100)] {
            let params = MetricsRunParams {
                suite: MetricsSuite::Ping,
                targets: None,
                samples,
            };
            assert!(plan_from_params(&params).is_err(), "samples={samples:?}");
        }
        let valid = MetricsRunParams {
            suite: MetricsSuite::Ping,
            targets: Some(vec!["example.com".into(), "example.com:443".into()]),
            samples: Some(5),
        };
        match plan_from_params(&valid).unwrap() {
            MetricsRunPlan::Ping { custom, samples } => {
                assert_eq!(custom.len(), 2);
                assert_eq!(custom[0].id, "custom-1");
                assert_eq!(custom[1].id, "custom-2");
                assert_eq!(samples, Some(5));
            }
            other => panic!("ожидался план Ping, получено {other:?}"),
        }
        let quick = MetricsRunParams {
            suite: MetricsSuite::Quick,
            targets: None,
            samples: None,
        };
        assert!(matches!(
            plan_from_params(&quick).unwrap(),
            MetricsRunPlan::Quick
        ));
        let route = MetricsRunParams {
            suite: MetricsSuite::Route,
            targets: Some(vec![" example.com ".into()]),
            samples: None,
        };
        match plan_from_params(&route).unwrap() {
            MetricsRunPlan::Route { target } => assert_eq!(target.as_deref(), Some("example.com")),
            other => panic!("ожидался план Route, получено {other:?}"),
        }
    }

    #[test]
    fn select_ping_targets_quick_full_and_custom_first() {
        let seed = seed_latency_targets().expect("seed");
        let quick = select_ping_targets(&seed, &[], true);
        let quick_ids: Vec<&str> = quick.iter().map(|target| target.id.as_str()).collect();
        assert_eq!(quick_ids, vec!["gateway", "dns", "youtube", "discord"]);

        let full = select_ping_targets(&seed, &[], false);
        let full_ids: Vec<&str> = full.iter().map(|target| target.id.as_str()).collect();
        assert_eq!(
            full_ids,
            vec!["gateway", "dns", "youtube", "discord", "twitch", "steam"]
        );

        let custom = custom_targets(2);
        let ping = select_ping_targets(&seed, &custom, false);
        assert_eq!(ping.len(), 8);
        assert_eq!(ping[0].id, "custom-1");
        assert_eq!(ping[1].id, "custom-2");
        assert_eq!(ping[2].id, "gateway");

        let mut many = custom_targets(10);
        many.truncate(10);
        let capped = select_ping_targets(&seed, &many, false);
        assert!(capped.len() <= MAX_PING_SERIES);
        assert_eq!(capped.len(), MAX_PING_SERIES);
    }

    #[test]
    fn progress_throttle_and_budget_helpers() {
        assert!(progress_emit_allowed(None, 0));
        assert!(!progress_emit_allowed(Some(1000), 1249));
        assert!(progress_emit_allowed(Some(1000), 1250));
        assert!(progress_emit_allowed(Some(1000), 5000));

        // PMTU: 1 цель — минимум 12×100+500 = 1700 мс; 2 цели — 2900 мс.
        assert_eq!(pmtu_timeout_ms(1699, 300, 1), None);
        assert_eq!(pmtu_timeout_ms(1700, 300, 1), Some(100));
        assert_eq!(pmtu_timeout_ms(5000, 300, 1), Some(300));
        assert_eq!(pmtu_timeout_ms(2899, 400, 2), None);
        assert_eq!(pmtu_timeout_ms(2900, 400, 2), Some(100));
        assert_eq!(pmtu_timeout_ms(20_000, 400, 2), Some(400));

        // Трассировка: 8 хопов — минимум 2500+2400 = 4900 мс; 12 — 6100 мс.
        assert_eq!(trace_hop_timeout_ms(4899, 8, 250), None);
        assert_eq!(trace_hop_timeout_ms(4900, 8, 250), Some(100));
        assert_eq!(trace_hop_timeout_ms(10_000, 8, 250), Some(250));
        assert_eq!(trace_hop_timeout_ms(6099, 12, 500), None);
        assert_eq!(trace_hop_timeout_ms(6100, 12, 500), Some(100));
        assert_eq!(trace_hop_timeout_ms(30_000, 12, 500), Some(500));
    }

    #[test]
    fn notes_sanitize_dedupe_and_cap() {
        let mut sink = NoteSink::new();
        sink.push("  строка\nс\tпереводом  ");
        assert_eq!(sink.items[0], "строка с переводом");
        sink.push("строка с переводом");
        assert_eq!(sink.items.len(), 1);
        sink.push("x".repeat(300));
        assert_eq!(sink.items[1].chars().count(), MAX_NOTE_CHARS);
        for index in 0..20 {
            sink.push(format!("заметка {index}"));
        }
        assert_eq!(sink.items.len(), MAX_NOTES);
        sink.push("   ");
        assert_eq!(sink.items.len(), MAX_NOTES);
    }

    #[test]
    fn wifi_note_formats_parts() {
        let info = WifiInfo {
            ssid: Some("HomeNet\n".to_owned()),
            bssid_hash: Some("sha256:ignored".to_owned()),
            signal_percent: Some(82),
            band_ghz: Some(5.0),
            channel: Some(36),
            link_speed_mbps: Some(867),
        };
        let note = wifi_note(&info);
        assert_eq!(
            note,
            "Wi‑Fi: HomeNet, сигнал 82%, канал 36 (5 ГГц), линк 867 Мбит/с"
        );
        let empty = WifiInfo::default();
        assert_eq!(wifi_note(&empty), "Wi‑Fi: подключён (нет деталей)");
    }

    #[test]
    fn seed_file_fallback_on_broken_json() {
        let mut sink = NoteSink::new();
        let parsed: Result<LatencyTargetsFile, String> = load_seed_file(
            Path::new("definitely-missing-seed-file.json"),
            "latency-targets.json",
            |text| load_latency_targets(text).map_err(|error| error.to_string()),
            || seed_latency_targets().map_err(|error| error.to_string()),
            &mut sink,
        );
        assert!(parsed.is_ok());
        assert!(sink.items.is_empty(), "отсутствие файла — без заметки");

        let dir = std::env::temp_dir().join(format!(
            "perehod-metrics-runtime-seed-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let broken = dir.join("broken.json");
        fs::write(&broken, "{not json").expect("write");
        let mut sink = NoteSink::new();
        let parsed: Result<LatencyTargetsFile, String> = load_seed_file(
            &broken,
            "latency-targets.json",
            |text| load_latency_targets(text).map_err(|error| error.to_string()),
            || seed_latency_targets().map_err(|error| error.to_string()),
            &mut sink,
        );
        assert!(parsed.is_ok());
        assert_eq!(sink.items.len(), 1);
        assert!(sink.items[0].contains("повреждён"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quality_and_kind_constants_are_consistent() {
        // Заглушек нет: проверяем, что базовые типы метрик доступны рантайму.
        let _ = (PingRtt::default(), QualityScore::default());
        assert_eq!(QUICK_PING_TARGETS, 4);
        assert_eq!(QUICK_TOTAL_BUDGET_MS, 24_000);
        assert_eq!(FULL_TOTAL_BUDGET_MS, 60_000);
    }
}
