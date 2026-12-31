//! Скорость и bufferbloat M6.1 (T6.1.3): алгоритм замера поверх
//! [`SpeedtestBackend`] из `perehod_common::speed`.
//!
//! Чистый модуль без I/O и WinAPI: curl/ICMP-вызовы и паузы приходят через
//! бэкенд (в тестах — mock с fake-clock). Формулы Мбит/с и медианы RTT
//! считаются здесь (не в mock): `speed_mbps = bytes·8 / max(1 мс, duration)·10⁻⁶`,
//! медиана — R-7 через `core::metrics::ping_stats`.
//!
//! # Правила замера
//!
//! - **Idle RTT**: до `idle_samples` замеров `latency_sample` до цели
//!   задержки (паузы `latency_interval_ms` между ними), медиана успешных.
//! - **Скачивание**: кандидаты — эндпоинты `kind = download` по возрастанию
//!   `priority`. Основной пропускается, если его провайдер в cooldown после
//!   429/503 (`SpeedtestState`, ключ — `provider`). При ошибке/не-2xx/429 —
//!   заметка и переход к следующему кандидату. Если у основного задан
//!   `fallback_url`, а отдельного эндпоинта с таким URL нет, резерв
//!   синтезируется (провайдер — первый сегмент хоста URL, например
//!   `cachefly.cachefly.net` → `cachefly`). Если ни один download не удался —
//!   `result = None` и заметки с причинами.
//! - **429/503**: `retry_after_secs` из бэкенда сохраняется в cooldown
//!   (`now + Retry-After`, при отсутствии заголовка у 429 — 60 с), в заметку
//!   пишется провайдер/код/Retry-After (без URL с query).
//! - **Bufferbloat**: при наличии цели задержки скачивание идёт через
//!   `latency_during_download`; `idle_rtt_ms` и `loaded_rtt_ms` — медианы;
//!   `bufferbloat_delta_ms = loaded − idle` (фактическая разница, может быть
//!   отрицательной), `grade = bufferbloat_grade(delta)` только если есть оба
//!   RTT; пустой `loaded_rtts` → `loaded_rtt_ms = delta = grade = None`.
//! - **Отдача**: один POST на upload-эндпоинт (`up_bytes`); ошибка не
//!   обнуляет результат — `up_mbps = None` и заметка.
//! - **`SpeedResult.endpoint`** — `provider` выбранного download-эндпоинта
//!   (`cloudflare`/`cachefly`); `bytes` — суммарный трафик попыток;
//!   `duration_ms` — суммарная длительность idle-пауз, скачивания и отдачи.

use std::collections::BTreeMap;
use std::time::Duration;

use perehod_common::metrics::{BufferbloatGrade, SpeedResult, MAX_NOTE_CHARS};
use perehod_common::speed::{
    DownloadOutcome, LoadOutcome, SpeedEndpoint, SpeedEndpointKind, SpeedtestBackend,
    SpeedtestEndpointsFile, DEFAULT_IDLE_SAMPLES, DEFAULT_LATENCY_INTERVAL_MS,
    DEFAULT_MAX_LATENCY_SAMPLES, DEFAULT_SPEED_DOWN_BYTES, DEFAULT_SPEED_TIMEOUT_MS,
    DEFAULT_SPEED_UP_BYTES, MAX_SPEED_BYTES,
};

use crate::metrics::{bufferbloat_grade, ping_stats};

/// Размер скачивания в quick-режиме, байт (1 000 000 — разрешённый размер
/// Cloudflare по S4).
pub const QUICK_SPEED_DOWN_BYTES: u64 = 1_000_000;
/// Размер отдачи в quick-режиме, байт.
pub const QUICK_SPEED_UP_BYTES: u64 = 1_000_000;
/// Таймаут одного этапа в quick-режиме, мс.
pub const QUICK_SPEED_TIMEOUT_MS: u32 = 4_000;
/// Интервал замеров задержки под нагрузкой в quick-режиме, мс.
pub const QUICK_LATENCY_INTERVAL_MS: u32 = 150;
/// Максимум замеров задержки под нагрузкой в quick-режиме.
pub const QUICK_MAX_LATENCY_SAMPLES: u32 = 8;
/// Число idle-замеров в quick-режиме.
pub const QUICK_IDLE_SAMPLES: u32 = 2;

/// Минимальный размер передачи в опциях, байт.
pub const MIN_SPEED_OPTION_BYTES: u64 = 100_000;
/// Минимальный таймаут этапа в опциях, мс.
pub const MIN_SPEED_OPTION_TIMEOUT_MS: u32 = 500;
/// Максимальный таймаут этапа в опциях, мс.
pub const MAX_SPEED_OPTION_TIMEOUT_MS: u32 = 60_000;
/// Минимальный интервал замеров задержки под нагрузкой, мс.
pub const MIN_LATENCY_INTERVAL_MS: u32 = 50;
/// Максимальный интервал замеров задержки под нагрузкой, мс.
pub const MAX_LATENCY_INTERVAL_MS: u32 = 1000;
/// Минимальное число замеров задержки под нагрузкой.
pub const MIN_LATENCY_SAMPLES: u32 = 1;
/// Максимальное число замеров задержки под нагрузкой.
pub const MAX_LATENCY_SAMPLES: u32 = 100;
/// Минимальное число idle-замеров.
pub const MIN_IDLE_SAMPLES: u32 = 1;
/// Максимальное число idle-замеров.
pub const MAX_IDLE_SAMPLES: u32 = 10;
/// Cooldown по умолчанию при HTTP 429 без `Retry-After`, с.
pub const DEFAULT_429_COOLDOWN_SECS: u64 = 60;
/// Максимальный учитываемый cooldown, с (сутки).
pub const MAX_COOLDOWN_SECS: u64 = 86_400;
/// Разрешённые размеры `bytes=` для Cloudflare `__down` (S4: только
/// проверенные значения; произвольные дают 403).
pub const ALLOWED_CLOUDFLARE_DOWN_BYTES: [u64; 3] = [1_000_000, 10_000_000, 20_000_000];

/// Опции одного прогона замера скорости.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeedOptions {
    /// Желаемый размер скачивания, байт (влияет на `bytes=` Cloudflare из
    /// белого списка; для остальных URL фактический размер задаёт эндпоинт).
    pub down_bytes: u64,
    /// Размер отдачи, байт.
    pub up_bytes: u64,
    /// Таймаут одного этапа (скачивание/отдача/задержка), мс.
    pub timeout_ms: u32,
    /// Интервал замеров задержки под нагрузкой, мс.
    pub latency_interval_ms: u32,
    /// Максимум замеров задержки под нагрузкой.
    pub max_latency_samples: u32,
    /// Число idle-замеров задержки до нагрузки.
    pub idle_samples: u32,
}

impl Default for SpeedOptions {
    fn default() -> Self {
        Self {
            down_bytes: DEFAULT_SPEED_DOWN_BYTES,
            up_bytes: DEFAULT_SPEED_UP_BYTES,
            timeout_ms: DEFAULT_SPEED_TIMEOUT_MS,
            latency_interval_ms: DEFAULT_LATENCY_INTERVAL_MS,
            max_latency_samples: DEFAULT_MAX_LATENCY_SAMPLES,
            idle_samples: DEFAULT_IDLE_SAMPLES,
        }
    }
}

impl SpeedOptions {
    /// Опции quick-режима: 1 МБ down/up, таймаут этапа 4 с, 2 idle-замера,
    /// задержка под нагрузкой каждые 150 мс (до 8 замеров).
    pub fn quick() -> Self {
        Self {
            down_bytes: QUICK_SPEED_DOWN_BYTES,
            up_bytes: QUICK_SPEED_UP_BYTES,
            timeout_ms: QUICK_SPEED_TIMEOUT_MS,
            latency_interval_ms: QUICK_LATENCY_INTERVAL_MS,
            max_latency_samples: QUICK_MAX_LATENCY_SAMPLES,
            idle_samples: QUICK_IDLE_SAMPLES,
        }
    }

    /// Приводит значения к допустимым лимитам.
    pub fn normalized(mut self) -> Self {
        self.down_bytes = self
            .down_bytes
            .clamp(MIN_SPEED_OPTION_BYTES, MAX_SPEED_BYTES);
        self.up_bytes = self.up_bytes.clamp(MIN_SPEED_OPTION_BYTES, MAX_SPEED_BYTES);
        self.timeout_ms = self
            .timeout_ms
            .clamp(MIN_SPEED_OPTION_TIMEOUT_MS, MAX_SPEED_OPTION_TIMEOUT_MS);
        self.latency_interval_ms = self
            .latency_interval_ms
            .clamp(MIN_LATENCY_INTERVAL_MS, MAX_LATENCY_INTERVAL_MS);
        self.max_latency_samples = self
            .max_latency_samples
            .clamp(MIN_LATENCY_SAMPLES, MAX_LATENCY_SAMPLES);
        self.idle_samples = self.idle_samples.clamp(MIN_IDLE_SAMPLES, MAX_IDLE_SAMPLES);
        self
    }
}

/// Cooldown провайдеров после HTTP 429/503 (состояние между запусками в
/// пределах сессии; ключ — `provider` эндпоинта).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpeedtestState {
    cooldown_until_ms: BTreeMap<String, u64>,
}

impl SpeedtestState {
    /// Пустое состояние (нет cooldown).
    pub fn new() -> Self {
        Self::default()
    }

    /// Активен ли cooldown провайдера на момент `now_ms` (unix-мс).
    pub fn is_cooling(&self, provider: &str, now_ms: u64) -> bool {
        self.cooldown_until_ms
            .get(provider)
            .is_some_and(|until| now_ms < *until)
    }

    /// Остаток cooldown провайдера в секундах (ceil, ≥ 1), если активен.
    pub fn cooldown_remaining_secs(&self, provider: &str, now_ms: u64) -> Option<u64> {
        let until = *self.cooldown_until_ms.get(provider)?;
        if now_ms >= until {
            return None;
        }
        let remaining_ms = until - now_ms;
        Some(remaining_ms.div_ceil(1000).max(1))
    }

    /// Ставит cooldown провайдеру на `retry_after_secs` секунд от `now_ms`
    /// (значение ограничивается [`MAX_COOLDOWN_SECS`]).
    pub fn set_cooldown(&mut self, provider: &str, retry_after_secs: u64, now_ms: u64) {
        let secs = retry_after_secs.min(MAX_COOLDOWN_SECS);
        let until = now_ms.saturating_add(secs.saturating_mul(1000));
        if until > now_ms {
            self.cooldown_until_ms.insert(provider.to_owned(), until);
        }
    }

    /// Снимает cooldown провайдера.
    pub fn clear_cooldown(&mut self, provider: &str) {
        self.cooldown_until_ms.remove(provider);
    }

    /// Удаляет истёкшие cooldown.
    pub fn clear_expired(&mut self, now_ms: u64) {
        self.cooldown_until_ms.retain(|_, until| now_ms < *until);
    }

    /// Момент окончания cooldown провайдера (unix-мс), если он задан.
    pub fn cooldown_until_ms(&self, provider: &str) -> Option<u64> {
        self.cooldown_until_ms.get(provider).copied()
    }
}

/// Итог замера скорости: результат (если скачивание удалось) и безопасные
/// заметки по-русски (без секретов и URL с query).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SpeedtestOutcome {
    /// Результат для `MeasurementRunSummary.speed`; `None`, если скачивание не
    /// удалось ни на одном эндпоинте.
    pub result: Option<SpeedResult>,
    /// Заметки (429/Retry-After, резерв, недоступные этапы, ошибки).
    pub notes: Vec<String>,
}

/// Скорость в Мбит/с по фактическим байтам и длительности: `bytes·8 /
/// max(1 мс, duration_ms) · 1000 / 1e6`, округление до 0.01.
///
/// 10 000 000 байт за 1500 мс → 53.33 Мбит/с.
pub fn speed_mbps(bytes: u64, duration_ms: u64) -> f64 {
    if bytes == 0 {
        return 0.0;
    }
    let seconds = duration_ms.max(1) as f64 / 1000.0;
    let value = bytes as f64 * 8.0 / seconds / 1_000_000.0;
    if value.is_finite() {
        (value * 100.0).round() / 100.0
    } else {
        0.0
    }
}

/// Медиана валидных (конечных неотрицательных) значений, мс (R-7).
pub fn median_ms(samples: &[f64]) -> Option<f64> {
    let clean: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(ping_stats(&clean).rtt_ms.p50)
    }
}

/// Подставляет `down_bytes` в query-параметр `bytes=` URL, только если это
/// разрешённый размер Cloudflare `__down` ([`ALLOWED_CLOUDFLARE_DOWN_BYTES`])
/// и в URL уже есть `bytes=<число>`; иначе возвращает URL без изменений.
pub fn apply_down_bytes(url: &str, down_bytes: u64) -> String {
    if !ALLOWED_CLOUDFLARE_DOWN_BYTES.contains(&down_bytes) {
        return url.to_owned();
    }
    let Some((before_query, query)) = url.split_once('?') else {
        return url.to_owned();
    };
    let mut changed = false;
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((key, value)) = pair.split_once('=') {
                if key == "bytes" && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
                {
                    changed = true;
                    return format!("{key}={down_bytes}");
                }
            }
            pair.to_owned()
        })
        .collect();
    if changed {
        format!("{before_query}?{}", pairs.join("&"))
    } else {
        url.to_owned()
    }
}

fn provider_from_url(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    let first = host.split('.').next().unwrap_or("");
    let lowered = first.to_ascii_lowercase();
    if lowered.is_empty() {
        "fallback".to_owned()
    } else {
        lowered
    }
}

fn build_download_candidates(endpoints: &SpeedtestEndpointsFile) -> Vec<SpeedEndpoint> {
    let mut candidates: Vec<SpeedEndpoint> = endpoints
        .endpoints_of_kind(SpeedEndpointKind::Download)
        .into_iter()
        .cloned()
        .collect();
    if let Some(primary) = candidates.first().cloned() {
        if let Some(fallback_url) = primary.fallback_url.as_deref() {
            if !candidates.iter().any(|ep| ep.url == fallback_url) {
                let provider = provider_from_url(fallback_url);
                candidates.push(SpeedEndpoint {
                    id: format!("{}-fallback", primary.id),
                    name: format!("{} (резерв)", primary.provider),
                    kind: SpeedEndpointKind::Download,
                    provider,
                    url: fallback_url.to_owned(),
                    fallback_url: None,
                    size_bytes: primary.size_bytes,
                    timeout_ms: primary.timeout_ms,
                    range: primary.range,
                    priority: primary.priority.saturating_add(1),
                });
                candidates.sort_by_key(|ep| ep.priority);
            }
        }
    }
    candidates
}

fn sanitize_error(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(120)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "ошибка замера".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn truncate_note(note: &str) -> String {
    let cleaned: String = note.chars().filter(|ch| !ch.is_control()).collect();
    if cleaned.chars().count() <= MAX_NOTE_CHARS {
        cleaned
    } else {
        cleaned.chars().take(MAX_NOTE_CHARS).collect()
    }
}

/// Запускает замер скорости без сохранения cooldown между запусками
/// (эквивалент [`run_speedtest_at`] с чистым состоянием и `now_ms = 0`).
pub fn run_speedtest(
    backend: &mut dyn SpeedtestBackend,
    endpoints: &SpeedtestEndpointsFile,
    options: &SpeedOptions,
) -> SpeedtestOutcome {
    let mut state = SpeedtestState::default();
    run_speedtest_at(backend, endpoints, options, &mut state, 0)
}

/// Запускает замер скорости с учётом состояния cooldown [`SpeedtestState`] и
/// момента времени `now_ms` (unix-мс; для тестов инжектируется).
///
/// См. правила в описании модуля. Никаких паник: ошибки бэкенда превращаются
/// в заметки, при отсутствии успешного скачивания `result = None`.
pub fn run_speedtest_at(
    backend: &mut dyn SpeedtestBackend,
    endpoints: &SpeedtestEndpointsFile,
    options: &SpeedOptions,
    state: &mut SpeedtestState,
    now_ms: u64,
) -> SpeedtestOutcome {
    let options = options.normalized();
    state.clear_expired(now_ms);
    let mut notes: Vec<String> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut stage_duration_ms: u64 = 0;

    // 1. Цель задержки и idle RTT до нагрузки.
    let latency_endpoint = endpoints
        .endpoints_of_kind(SpeedEndpointKind::Latency)
        .into_iter()
        .next()
        .cloned();
    let latency_timeout_ms = latency_endpoint
        .as_ref()
        .map(|ep| options.timeout_ms.min(ep.timeout_ms).max(1))
        .unwrap_or(1500);
    let mut idle_rtts: Vec<f64> = Vec::new();
    if let Some(ep) = &latency_endpoint {
        for index in 0..options.idle_samples {
            if index > 0 {
                let wait_ms = u64::from(options.latency_interval_ms);
                backend.sleep(Duration::from_millis(wait_ms));
                stage_duration_ms = stage_duration_ms.saturating_add(wait_ms);
            }
            match backend.latency_sample(&ep.url, latency_timeout_ms) {
                Ok(rtt) if rtt.is_finite() && rtt >= 0.0 => idle_rtts.push(rtt),
                _ => {}
            }
        }
        if idle_rtts.is_empty() {
            notes.push(truncate_note(&format!(
                "Не удалось измерить задержку до {} — bufferbloat не оценён",
                ep.url
            )));
        }
    } else {
        notes.push("Цель задержки не задана — bufferbloat не оценён".to_owned());
    }
    let idle_rtt_ms = median_ms(&idle_rtts);

    // 2. Скачивание: основной эндпоинт → резерв при ошибке/429/cooldown.
    let candidates = build_download_candidates(endpoints);
    if candidates.is_empty() {
        notes.push("Нет эндпоинтов загрузки скорости".to_owned());
        return SpeedtestOutcome {
            result: None,
            notes,
        };
    }
    let mut chosen: Option<(SpeedEndpoint, DownloadOutcome, Vec<f64>)> = None;
    let mut last_error: Option<String> = None;
    let mut tried_any = false;
    for ep in &candidates {
        if let Some(remaining) = state.cooldown_remaining_secs(&ep.provider, now_ms) {
            notes.push(truncate_note(&format!(
                "{}: пауза после 429, осталось ~{remaining} с — пропуск",
                ep.provider
            )));
            continue;
        }
        tried_any = true;
        let url = apply_down_bytes(&ep.url, options.down_bytes);
        let timeout_ms = options.timeout_ms.min(ep.timeout_ms).max(1);
        let attempt: Result<(DownloadOutcome, Vec<f64>), String> =
            if let Some(latency_ep) = &latency_endpoint {
                match backend.latency_during_download(
                    &url,
                    timeout_ms,
                    ep.range,
                    &latency_ep.url,
                    options.latency_interval_ms,
                    options.max_latency_samples,
                ) {
                    Ok(LoadOutcome {
                        download,
                        loaded_rtts,
                    }) => Ok((download, loaded_rtts)),
                    Err(message) => Err(message),
                }
            } else {
                backend
                    .download(&url, timeout_ms, ep.range)
                    .map(|download| (download, Vec::new()))
            };
        match attempt {
            Ok((outcome, loaded_rtts)) => {
                stage_duration_ms = stage_duration_ms.saturating_add(outcome.duration_ms);
                total_bytes = total_bytes.saturating_add(outcome.bytes);
                if (200..300).contains(&outcome.http_code)
                    && outcome.bytes > 0
                    && outcome.duration_ms > 0
                {
                    chosen = Some((ep.clone(), outcome, loaded_rtts));
                    break;
                }
                let http_code = outcome.http_code;
                if http_code == 429 || http_code == 503 {
                    let retry = outcome.retry_after_secs;
                    let cooldown = match (http_code, retry) {
                        (_, Some(secs)) if secs > 0 => {
                            state.set_cooldown(&ep.provider, secs, now_ms);
                            Some(secs)
                        }
                        (429, _) => {
                            state.set_cooldown(&ep.provider, DEFAULT_429_COOLDOWN_SECS, now_ms);
                            Some(DEFAULT_429_COOLDOWN_SECS)
                        }
                        _ => None,
                    };
                    let note = match cooldown {
                        Some(secs) => format!(
                            "{}: HTTP {http_code} (Retry-After {secs} с) — переключение на резерв",
                            ep.provider
                        ),
                        None => {
                            format!("{}: HTTP {http_code} — переключение на резерв", ep.provider)
                        }
                    };
                    notes.push(truncate_note(&note));
                    last_error = Some(format!("HTTP {http_code}"));
                } else if (200..300).contains(&http_code) {
                    let reason = if outcome.bytes == 0 {
                        "пустой ответ"
                    } else {
                        "некорректные тайминги"
                    };
                    notes.push(truncate_note(&format!(
                        "{}: HTTP {http_code} ({reason}) — переключение на резерв",
                        ep.provider
                    )));
                    last_error = Some(reason.to_owned());
                } else {
                    notes.push(truncate_note(&format!(
                        "{}: HTTP {http_code} — переключение на резерв",
                        ep.provider
                    )));
                    last_error = Some(format!("HTTP {http_code}"));
                }
            }
            Err(message) => {
                let safe = sanitize_error(&message);
                notes.push(truncate_note(&format!(
                    "{}: {safe} — переключение на резерв",
                    ep.provider
                )));
                last_error = Some(safe);
            }
        }
    }
    let Some((endpoint, download, loaded_rtts)) = chosen else {
        let reason = if !tried_any {
            "все эндпоинты загрузки на паузе после 429".to_owned()
        } else {
            format!(
                "Не удалось измерить скорость скачивания: {}",
                last_error.unwrap_or_else(|| "нет доступных эндпоинтов".to_owned())
            )
        };
        notes.push(truncate_note(&reason));
        return SpeedtestOutcome {
            result: None,
            notes,
        };
    };

    let down_mbps = speed_mbps(download.bytes, download.duration_ms);

    // 3. Bufferbloat по idle/loaded медианам (только если есть оба).
    let loaded_rtt_ms = median_ms(&loaded_rtts);
    let (bufferbloat_delta_ms, grade): (Option<f64>, Option<BufferbloatGrade>) =
        match (idle_rtt_ms, loaded_rtt_ms) {
            (Some(idle), Some(loaded)) => {
                let delta = ((loaded - idle) * 100.0).round() / 100.0;
                (Some(delta), Some(bufferbloat_grade(delta)))
            }
            (Some(_), None) => {
                notes.push("Задержка под нагрузкой не измерена — bufferbloat не оценён".to_owned());
                (None, None)
            }
            (None, Some(_)) => (None, None),
            (None, None) => (None, None),
        };

    // 4. Отдача: ошибка не обнуляет результат.
    let mut up_mbps: Option<f64> = None;
    let upload_endpoint = endpoints
        .endpoints_of_kind(SpeedEndpointKind::Upload)
        .into_iter()
        .next()
        .cloned();
    match upload_endpoint {
        Some(ep) => {
            let timeout_ms = options.timeout_ms.min(ep.timeout_ms).max(1);
            let mut urls: Vec<String> = vec![ep.url.clone()];
            if let Some(fallback) = &ep.fallback_url {
                if !urls.contains(fallback) {
                    urls.push(fallback.clone());
                }
            }
            let mut last_upload_error: Option<String> = None;
            for url in urls {
                match backend.upload(&url, options.up_bytes, timeout_ms) {
                    Ok(outcome) => {
                        total_bytes = total_bytes.saturating_add(outcome.bytes);
                        stage_duration_ms = stage_duration_ms.saturating_add(outcome.duration_ms);
                        if (200..300).contains(&outcome.http_code)
                            && outcome.bytes > 0
                            && outcome.duration_ms > 0
                        {
                            up_mbps = Some(speed_mbps(outcome.bytes, outcome.duration_ms));
                            last_upload_error = None;
                            break;
                        }
                        last_upload_error = Some(format!("HTTP {}", outcome.http_code));
                    }
                    Err(message) => {
                        last_upload_error = Some(sanitize_error(&message));
                    }
                }
            }
            if up_mbps.is_none() {
                match last_upload_error {
                    Some(reason) => notes.push(truncate_note(&format!(
                        "Скорость отдачи не измерена: {reason}"
                    ))),
                    None => notes.push("Скорость отдачи не измерена".to_owned()),
                }
            }
        }
        None => {
            notes.push("Эндпоинт отдачи не задан — скорость отдачи не измерена".to_owned());
        }
    }

    let result = SpeedResult {
        down_mbps,
        up_mbps,
        idle_rtt_ms,
        loaded_rtt_ms,
        bufferbloat_delta_ms,
        grade,
        endpoint: endpoint.provider,
        bytes: total_bytes,
        duration_ms: stage_duration_ms,
    };
    SpeedtestOutcome {
        result: Some(result),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use perehod_common::metrics::MeasurementRunSummary;
    use perehod_common::speed::UploadOutcome;

    struct MockBackend {
        idle: VecDeque<Result<f64, String>>,
        default_idle: Result<f64, String>,
        downloads: VecDeque<Result<DownloadOutcome, String>>,
        loaded: VecDeque<Vec<f64>>,
        uploads: VecDeque<Result<UploadOutcome, String>>,
        download_calls: Vec<(String, u32, bool)>,
        upload_calls: Vec<(String, u64, u32)>,
        latency_calls: Vec<(String, u32)>,
        loads: Vec<(String, u32, bool, String, u32, u32)>,
        sleeps: Vec<Duration>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                idle: VecDeque::new(),
                default_idle: Ok(20.0),
                downloads: VecDeque::new(),
                loaded: VecDeque::new(),
                uploads: VecDeque::new(),
                download_calls: Vec::new(),
                upload_calls: Vec::new(),
                latency_calls: Vec::new(),
                loads: Vec::new(),
                sleeps: Vec::new(),
            }
        }

        fn push_download(&mut self, outcome: Result<DownloadOutcome, String>) {
            self.downloads.push_back(outcome);
        }

        fn push_loaded(&mut self, rtts: Vec<f64>) {
            self.loaded.push_back(rtts);
        }

        fn push_upload(&mut self, outcome: Result<UploadOutcome, String>) {
            self.uploads.push_back(outcome);
        }
    }

    impl SpeedtestBackend for MockBackend {
        fn download(
            &mut self,
            url: &str,
            timeout_ms: u32,
            range: bool,
        ) -> Result<DownloadOutcome, String> {
            self.download_calls
                .push((url.to_owned(), timeout_ms, range));
            self.downloads
                .pop_front()
                .unwrap_or_else(|| Err("нет ответа mock".to_owned()))
        }

        fn upload(
            &mut self,
            url: &str,
            bytes: u64,
            timeout_ms: u32,
        ) -> Result<UploadOutcome, String> {
            self.upload_calls.push((url.to_owned(), bytes, timeout_ms));
            self.uploads
                .pop_front()
                .unwrap_or_else(|| Err("нет ответа mock".to_owned()))
        }

        fn latency_sample(&mut self, target: &str, timeout_ms: u32) -> Result<f64, String> {
            self.latency_calls.push((target.to_owned(), timeout_ms));
            self.idle
                .pop_front()
                .unwrap_or_else(|| self.default_idle.clone())
        }

        fn latency_during_download(
            &mut self,
            url: &str,
            timeout_ms: u32,
            range: bool,
            latency_target: &str,
            interval_ms: u32,
            max_samples: u32,
        ) -> Result<LoadOutcome, String> {
            self.loads.push((
                url.to_owned(),
                timeout_ms,
                range,
                latency_target.to_owned(),
                interval_ms,
                max_samples,
            ));
            let download = self
                .downloads
                .pop_front()
                .unwrap_or_else(|| Err("нет ответа mock".to_owned()))?;
            let loaded_rtts = self.loaded.pop_front().unwrap_or_default();
            Ok(LoadOutcome {
                download,
                loaded_rtts,
            })
        }

        fn sleep(&mut self, duration: Duration) {
            self.sleeps.push(duration);
        }
    }

    fn endpoint(
        id: &str,
        kind: SpeedEndpointKind,
        provider: &str,
        url: &str,
        priority: u32,
    ) -> SpeedEndpoint {
        SpeedEndpoint {
            id: id.to_owned(),
            name: id.to_owned(),
            kind,
            provider: provider.to_owned(),
            url: url.to_owned(),
            fallback_url: None,
            size_bytes: if kind == SpeedEndpointKind::Latency {
                0
            } else {
                10_000_000
            },
            timeout_ms: if kind == SpeedEndpointKind::Latency {
                1500
            } else {
                15_000
            },
            range: false,
            priority,
        }
    }

    fn std_endpoints() -> SpeedtestEndpointsFile {
        let mut cf_down = endpoint(
            "cloudflare-download",
            SpeedEndpointKind::Download,
            "cloudflare",
            "https://speed.cloudflare.com/__down?bytes=10000000",
            1,
        );
        cf_down.fallback_url = Some("https://cachefly.cachefly.net/10mb.test".to_owned());
        SpeedtestEndpointsFile::new(vec![
            cf_down,
            endpoint(
                "cachefly-download",
                SpeedEndpointKind::Download,
                "cachefly",
                "https://cachefly.cachefly.net/10mb.test",
                2,
            ),
            endpoint(
                "cloudflare-upload",
                SpeedEndpointKind::Upload,
                "cloudflare",
                "https://speed.cloudflare.com/__up",
                1,
            ),
            endpoint(
                "cloudflare-latency",
                SpeedEndpointKind::Latency,
                "cloudflare",
                "1.1.1.1",
                1,
            ),
        ])
    }

    fn down_ok(bytes: u64, duration_ms: u64, http_code: u16) -> DownloadOutcome {
        DownloadOutcome {
            bytes,
            duration_ms,
            http_code,
            retry_after_secs: None,
            speed_mbps: 0.0,
        }
    }

    fn status_down(http_code: u16, retry_after: Option<u64>) -> DownloadOutcome {
        DownloadOutcome {
            bytes: 1,
            duration_ms: 150,
            http_code,
            retry_after_secs: retry_after,
            speed_mbps: 0.0,
        }
    }

    fn up_ok(bytes: u64, duration_ms: u64) -> UploadOutcome {
        UploadOutcome {
            bytes,
            duration_ms,
            http_code: 200,
            speed_mbps: 0.0,
        }
    }

    #[test]
    fn speed_formula_and_median() {
        assert_eq!(speed_mbps(10_000_000, 1500), 53.33);
        assert_eq!(speed_mbps(2_500_000, 1720), 11.63);
        assert_eq!(speed_mbps(0, 1000), 0.0);
        assert_eq!(speed_mbps(1_000_000, 0), 8000.0);
        assert_eq!(median_ms(&[20.0, 80.0, 50.0]), Some(50.0));
        assert_eq!(median_ms(&[20.0, 30.0]), Some(25.0));
        assert_eq!(median_ms(&[f64::NAN, -1.0]), None);
        assert_eq!(median_ms(&[]), None);
    }

    #[test]
    fn down_10mb_in_1_5s_gives_53_33_mbps_and_full_result() {
        let mut mock = MockBackend::new();
        mock.idle = VecDeque::from(vec![Ok(20.0), Ok(20.0), Ok(20.0)]);
        mock.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock.push_loaded(vec![21.0, 22.0, 23.0]);
        mock.push_upload(Ok(up_ok(2_500_000, 1720)));
        let endpoints = std_endpoints();
        let options = SpeedOptions::default();
        let mut state = SpeedtestState::new();
        let outcome = run_speedtest_at(&mut mock, &endpoints, &options, &mut state, 1_000);

        let result = outcome.result.expect("скачивание успешно");
        assert_eq!(result.down_mbps, 53.33);
        assert_eq!(result.up_mbps, Some(11.63));
        assert_eq!(result.idle_rtt_ms, Some(20.0));
        assert_eq!(result.loaded_rtt_ms, Some(22.0));
        assert_eq!(result.bufferbloat_delta_ms, Some(2.0));
        assert_eq!(result.grade, Some(BufferbloatGrade::A));
        assert_eq!(result.endpoint, "cloudflare");
        assert_eq!(result.bytes, 12_500_000);
        // Idle: 2 паузы по 200 + скачивание 1500 + отдача 1720 = 3620 мс.
        assert_eq!(result.duration_ms, 3_620);
        assert!(outcome.notes.is_empty(), "notes={:?}", outcome.notes);
        assert_eq!(mock.latency_calls.len(), 3);
        assert!(mock
            .latency_calls
            .iter()
            .all(|c| c == &("1.1.1.1".to_owned(), 1500)));
        assert_eq!(mock.sleeps, vec![Duration::from_millis(200); 2]);
        assert_eq!(mock.loads.len(), 1);
        assert_eq!(
            mock.loads[0],
            (
                "https://speed.cloudflare.com/__down?bytes=10000000".to_owned(),
                15_000,
                false,
                "1.1.1.1".to_owned(),
                200,
                20
            )
        );
        assert_eq!(
            mock.upload_calls,
            vec![(
                "https://speed.cloudflare.com/__up".to_owned(),
                2_500_000,
                15_000
            )]
        );
        // SpeedResult сериализуется в summary без ошибок.
        let run = MeasurementRunSummary {
            speed: Some(result),
            ..MeasurementRunSummary::default()
        };
        let json = serde_json::to_value(&run).unwrap();
        assert_eq!(json["speed"]["grade"], "A");
    }

    #[test]
    fn http_429_primary_uses_fallback_cachefly_and_sets_cooldown() {
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(25.0);
        mock.push_download(Ok(status_down(429, Some(3053))));
        mock.push_loaded(vec![28.0]);
        mock.push_download(Ok(down_ok(10_485_760, 1200, 200)));
        mock.push_loaded(vec![29.0]);
        mock.push_upload(Ok(up_ok(2_500_000, 1700)));
        let endpoints = std_endpoints();
        let options = SpeedOptions::default();
        let mut state = SpeedtestState::new();
        let outcome = run_speedtest_at(&mut mock, &endpoints, &options, &mut state, 10_000);

        let result = outcome.result.expect("резерв сработал");
        assert_eq!(result.endpoint, "cachefly");
        assert_eq!(result.down_mbps, 69.91); // 10_485_760*8/1.2/1e6 = 69.905 -> 69.91
        assert_eq!(result.grade, Some(BufferbloatGrade::A));
        let note = outcome
            .notes
            .iter()
            .find(|n| n.contains("429"))
            .expect("заметка про 429");
        assert!(note.contains("Retry-After 3053"), "note={note}");
        assert!(!note.contains("speed.cloudflare.com"), "без URL: {note}");
        assert_eq!(
            state.cooldown_until_ms("cloudflare"),
            Some(10_000 + 3_053_000)
        );
        assert!(state.is_cooling("cloudflare", 10_000));
        assert!(!state.is_cooling("cachefly", 10_000));
        assert_eq!(
            state.cooldown_remaining_secs("cloudflare", 11_000),
            Some(3052)
        );

        // Повторный запуск в ту же сессию: cloudflare в cooldown → сразу резерв.
        let mut second = MockBackend::new();
        second.default_idle = Ok(25.0);
        second.push_download(Ok(down_ok(10_485_760, 1200, 200)));
        second.push_loaded(vec![29.0]);
        second.push_upload(Ok(up_ok(2_500_000, 1700)));
        let outcome2 = run_speedtest_at(&mut second, &endpoints, &options, &mut state, 12_000);
        assert_eq!(outcome2.result.unwrap().endpoint, "cachefly");
        assert_eq!(second.loads.len(), 1);
        assert!(second.loads[0].0.contains("cachefly.cachefly.net"));
        assert!(outcome2
            .notes
            .iter()
            .any(|n| n.contains("пауза после 429") && n.contains("cloudflare")));

        // После окончания cooldown основной эндпоинт снова пробуется.
        let mut third = MockBackend::new();
        third.default_idle = Ok(25.0);
        third.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        third.push_loaded(vec![26.0]);
        third.push_upload(Ok(up_ok(2_500_000, 1700)));
        let outcome3 = run_speedtest_at(
            &mut third,
            &endpoints,
            &options,
            &mut state,
            10_000 + 3_053_001,
        );
        assert_eq!(outcome3.result.unwrap().endpoint, "cloudflare");
        assert!(third.loads[0].0.contains("speed.cloudflare.com"));
    }

    #[test]
    fn http_429_without_retry_after_uses_default_cooldown_and_503_honors_header() {
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(20.0);
        mock.push_download(Ok(status_down(429, None)));
        mock.push_loaded(Vec::new());
        mock.push_download(Ok(down_ok(10_485_760, 1200, 200)));
        mock.push_loaded(Vec::new());
        mock.push_upload(Err("таймаут отдачи".to_owned()));
        let endpoints = std_endpoints();
        let mut state = SpeedtestState::new();
        let outcome = run_speedtest_at(
            &mut mock,
            &endpoints,
            &SpeedOptions::default(),
            &mut state,
            1_000,
        );
        assert_eq!(outcome.result.as_ref().unwrap().endpoint, "cachefly");
        assert_eq!(
            state.cooldown_until_ms("cloudflare"),
            Some(1_000 + DEFAULT_429_COOLDOWN_SECS * 1000)
        );
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("HTTP 429") && n.contains("Retry-After 60")));

        let mut mock503 = MockBackend::new();
        mock503.default_idle = Ok(20.0);
        mock503.push_download(Ok(status_down(503, Some(17))));
        mock503.push_download(Ok(down_ok(10_485_760, 1200, 200)));
        mock503.push_upload(Err("нет".to_owned()));
        let mut state503 = SpeedtestState::new();
        let outcome503 = run_speedtest_at(
            &mut mock503,
            &endpoints,
            &SpeedOptions::default(),
            &mut state503,
            5_000,
        );
        assert_eq!(outcome503.result.unwrap().endpoint, "cachefly");
        assert_eq!(
            state503.cooldown_until_ms("cloudflare"),
            Some(5_000 + 17_000)
        );
    }

    #[test]
    fn both_downloads_fail_gives_none_with_notes() {
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(20.0);
        mock.push_download(Err("таймаут загрузки".to_owned()));
        mock.push_loaded(Vec::new());
        mock.push_download(Err("ошибка TLS (curl 35)".to_owned()));
        mock.push_loaded(Vec::new());
        let endpoints = std_endpoints();
        let outcome = run_speedtest(&mut mock, &endpoints, &SpeedOptions::default());
        assert!(outcome.result.is_none());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("cloudflare") && n.contains("таймаут загрузки")));
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("cachefly") && n.contains("ошибка TLS")));
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("Не удалось измерить скорость скачивания")));
        assert!(mock.upload_calls.is_empty());
    }

    #[test]
    fn upload_failure_keeps_down_and_grade() {
        let mut mock = MockBackend::new();
        mock.idle = VecDeque::from(vec![Ok(20.0), Ok(20.0), Ok(20.0)]);
        mock.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock.push_loaded(vec![80.0]);
        mock.push_upload(Err("таймаут отдачи".to_owned()));
        let outcome = run_speedtest(&mut mock, &std_endpoints(), &SpeedOptions::default());
        let result = outcome.result.expect("down есть");
        assert_eq!(result.down_mbps, 53.33);
        assert_eq!(result.up_mbps, None);
        assert_eq!(result.endpoint, "cloudflare");
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("Скорость отдачи не измерена: таймаут отдачи")));

        // Upload HTTP 500 тоже не обнуляет результат.
        let mut mock500 = MockBackend::new();
        mock500.default_idle = Ok(20.0);
        mock500.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock500.push_upload(Ok(UploadOutcome {
            bytes: 0,
            duration_ms: 100,
            http_code: 500,
            speed_mbps: 0.0,
        }));
        let outcome500 = run_speedtest(&mut mock500, &std_endpoints(), &SpeedOptions::default());
        let result500 = outcome500.result.unwrap();
        assert_eq!(result500.up_mbps, None);
        assert!(outcome500.notes.iter().any(|n| n.contains("HTTP 500")));
    }

    #[test]
    fn bufferbloat_idle_20_loaded_80_is_delta_60_grade_b() {
        let mut mock = MockBackend::new();
        mock.idle = VecDeque::from(vec![Ok(20.0), Ok(10.0), Ok(40.0)]);
        mock.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock.push_loaded(vec![70.0, 80.0, 90.0]);
        mock.push_upload(Err("нет".to_owned()));
        let outcome = run_speedtest(&mut mock, &std_endpoints(), &SpeedOptions::default());
        let result = outcome.result.unwrap();
        assert_eq!(result.idle_rtt_ms, Some(20.0));
        assert_eq!(result.loaded_rtt_ms, Some(80.0));
        assert_eq!(result.bufferbloat_delta_ms, Some(60.0));
        assert_eq!(result.grade, Some(BufferbloatGrade::B));
    }

    #[test]
    fn negative_delta_is_grade_a_and_empty_loaded_has_no_grade() {
        let mut negative = MockBackend::new();
        negative.default_idle = Ok(50.0);
        negative.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        negative.push_loaded(vec![30.0]);
        negative.push_upload(Err("нет".to_owned()));
        let outcome = run_speedtest(&mut negative, &std_endpoints(), &SpeedOptions::default());
        let result = outcome.result.unwrap();
        assert_eq!(result.bufferbloat_delta_ms, Some(-20.0));
        assert_eq!(result.grade, Some(BufferbloatGrade::A));

        let mut empty = MockBackend::new();
        empty.default_idle = Ok(20.0);
        empty.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        empty.push_loaded(Vec::new());
        empty.push_upload(Err("нет".to_owned()));
        let outcome = run_speedtest(&mut empty, &std_endpoints(), &SpeedOptions::default());
        let result = outcome.result.unwrap();
        assert_eq!(result.idle_rtt_ms, Some(20.0));
        assert_eq!(result.loaded_rtt_ms, None);
        assert_eq!(result.bufferbloat_delta_ms, None);
        assert_eq!(result.grade, None);
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("Задержка под нагрузкой не измерена")));
    }

    #[test]
    fn no_latency_endpoint_uses_plain_download_without_grade() {
        let mut mock = MockBackend::new();
        mock.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock.push_upload(Ok(up_ok(2_500_000, 1700)));
        let endpoints = SpeedtestEndpointsFile::new(vec![
            endpoint(
                "down",
                SpeedEndpointKind::Download,
                "cloudflare",
                "https://speed.cloudflare.com/__down?bytes=10000000",
                1,
            ),
            endpoint(
                "up",
                SpeedEndpointKind::Upload,
                "cloudflare",
                "https://speed.cloudflare.com/__up",
                1,
            ),
        ]);
        let outcome = run_speedtest(&mut mock, &endpoints, &SpeedOptions::default());
        let result = outcome.result.unwrap();
        assert_eq!(result.down_mbps, 53.33);
        assert!(result.idle_rtt_ms.is_none());
        assert!(result.loaded_rtt_ms.is_none());
        assert!(result.grade.is_none());
        assert!(mock.loads.is_empty());
        assert_eq!(mock.download_calls.len(), 1);
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("Цель задержки не задана")));
    }

    #[test]
    fn fallback_url_is_used_when_no_explicit_fallback_endpoint() {
        let mut cf = endpoint(
            "cloudflare-download",
            SpeedEndpointKind::Download,
            "cloudflare",
            "https://speed.cloudflare.com/__down?bytes=10000000",
            1,
        );
        cf.fallback_url = Some("https://cachefly.cachefly.net/10mb.test".to_owned());
        let endpoints = SpeedtestEndpointsFile::new(vec![cf]);
        let mut mock = MockBackend::new();
        mock.push_download(Ok(status_down(429, Some(10))));
        mock.push_download(Ok(down_ok(10_485_760, 1000, 200)));
        let outcome = run_speedtest(&mut mock, &endpoints, &SpeedOptions::default());
        let result = outcome.result.expect("синтезированный резерв");
        assert_eq!(result.endpoint, "cachefly");
        assert_eq!(mock.download_calls.len(), 2);
        assert_eq!(
            mock.download_calls[1].0,
            "https://cachefly.cachefly.net/10mb.test"
        );
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("Эндпоинт отдачи не задан")));
    }

    #[test]
    fn all_endpoints_in_cooldown_gives_none_without_calls() {
        let mut state = SpeedtestState::new();
        state.set_cooldown("cloudflare", 100, 0);
        state.set_cooldown("cachefly", 100, 0);
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(20.0);
        let outcome = run_speedtest_at(
            &mut mock,
            &std_endpoints(),
            &SpeedOptions::default(),
            &mut state,
            1_000,
        );
        assert!(outcome.result.is_none());
        assert!(mock.loads.is_empty());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.contains("все эндпоинты загрузки на паузе")));
    }

    #[test]
    fn quick_options_use_1mb_url_and_limits() {
        let quick = SpeedOptions::quick();
        assert_eq!(quick.down_bytes, 1_000_000);
        assert_eq!(quick.up_bytes, 1_000_000);
        assert_eq!(quick.timeout_ms, 4_000);
        assert_eq!(quick.idle_samples, 2);
        assert_eq!(quick.latency_interval_ms, 150);
        assert_eq!(quick.max_latency_samples, 8);

        let clamped = SpeedOptions {
            down_bytes: 1,
            up_bytes: u64::MAX,
            timeout_ms: 1,
            latency_interval_ms: 999_999,
            max_latency_samples: 0,
            idle_samples: 0,
        }
        .normalized();
        assert_eq!(clamped.down_bytes, MIN_SPEED_OPTION_BYTES);
        assert_eq!(clamped.up_bytes, MAX_SPEED_BYTES);
        assert_eq!(clamped.timeout_ms, MIN_SPEED_OPTION_TIMEOUT_MS);
        assert_eq!(clamped.latency_interval_ms, MAX_LATENCY_INTERVAL_MS);
        assert_eq!(clamped.max_latency_samples, MIN_LATENCY_SAMPLES);
        assert_eq!(clamped.idle_samples, MIN_IDLE_SAMPLES);

        let upper = SpeedOptions {
            down_bytes: u64::MAX,
            up_bytes: 0,
            timeout_ms: 999_999,
            latency_interval_ms: 0,
            max_latency_samples: 999,
            idle_samples: 99,
        }
        .normalized();
        assert_eq!(upper.down_bytes, MAX_SPEED_BYTES);
        assert_eq!(upper.up_bytes, MIN_SPEED_OPTION_BYTES);
        assert_eq!(upper.timeout_ms, MAX_SPEED_OPTION_TIMEOUT_MS);
        assert_eq!(upper.latency_interval_ms, MIN_LATENCY_INTERVAL_MS);
        assert_eq!(upper.max_latency_samples, MAX_LATENCY_SAMPLES);
        assert_eq!(upper.idle_samples, MAX_IDLE_SAMPLES);

        // В quick URL Cloudflare получает bytes=1000000 (разрешённый размер).
        let mut mock = MockBackend::new();
        mock.idle = VecDeque::from(vec![Ok(20.0), Ok(20.0)]);
        mock.push_download(Ok(down_ok(1_000_000, 150, 200)));
        mock.push_loaded(vec![22.0]);
        mock.push_upload(Ok(up_ok(1_000_000, 400)));
        let outcome = run_speedtest(&mut mock, &std_endpoints(), &quick);
        let result = outcome.result.unwrap();
        assert_eq!(result.down_mbps, 53.33);
        assert_eq!(mock.loads.len(), 1);
        assert_eq!(
            mock.loads[0].0,
            "https://speed.cloudflare.com/__down?bytes=1000000"
        );
        assert_eq!(mock.loads[0].1, 4_000);
        assert_eq!(mock.loads[0].4, 150);
        assert_eq!(mock.loads[0].5, 8);
        assert_eq!(mock.upload_calls[0].1, 1_000_000);
        assert_eq!(mock.upload_calls[0].2, 4_000);
        assert_eq!(mock.sleeps.len(), 1);
    }

    #[test]
    fn apply_down_bytes_only_rewrites_allowed_cloudflare_sizes() {
        let url = "https://speed.cloudflare.com/__down?bytes=10000000&x=1";
        assert_eq!(
            apply_down_bytes(url, 1_000_000),
            "https://speed.cloudflare.com/__down?bytes=1000000&x=1"
        );
        assert_eq!(
            apply_down_bytes(url, 20_000_000),
            "https://speed.cloudflare.com/__down?bytes=20000000&x=1"
        );
        // Произвольный размер (не из белого списка) не подставляется (S4: 403).
        assert_eq!(apply_down_bytes(url, 2_000_000), url);
        assert_eq!(
            apply_down_bytes("https://cachefly.cachefly.net/10mb.test", 1_000_000),
            "https://cachefly.cachefly.net/10mb.test"
        );
        assert_eq!(
            apply_down_bytes("https://example.com/x?bytes=abc", 1_000_000),
            "https://example.com/x?bytes=abc"
        );
    }

    #[test]
    fn state_cooldown_helpers() {
        let mut state = SpeedtestState::new();
        assert!(!state.is_cooling("cloudflare", 0));
        assert_eq!(state.cooldown_remaining_secs("cloudflare", 0), None);
        state.set_cooldown("cloudflare", 3, 1_000);
        assert_eq!(state.cooldown_until_ms("cloudflare"), Some(4_000));
        assert!(state.is_cooling("cloudflare", 1_000));
        assert!(state.is_cooling("cloudflare", 3_999));
        assert!(!state.is_cooling("cloudflare", 4_000));
        assert_eq!(state.cooldown_remaining_secs("cloudflare", 4_000), None);
        assert_eq!(state.cooldown_remaining_secs("cloudflare", 1_001), Some(3));
        // Огромный Retry-After ограничивается сутками.
        state.set_cooldown("x", u64::MAX, 0);
        assert_eq!(state.cooldown_until_ms("x"), Some(MAX_COOLDOWN_SECS * 1000));
        // Нулевой Retry-After не ставит cooldown.
        state.set_cooldown("zero", 0, 100);
        assert_eq!(state.cooldown_until_ms("zero"), None);
        state.clear_expired(4_000);
        assert_eq!(state.cooldown_until_ms("cloudflare"), None);
        assert!(state.cooldown_until_ms("x").is_some());
        state.clear_cooldown("x");
        assert_eq!(state.cooldown_until_ms("x"), None);
    }

    #[test]
    fn errors_are_sanitized_and_notes_truncated() {
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(20.0);
        mock.push_download(Err(format!("  ошибка\n{}", "я".repeat(300))));
        mock.push_download(Err("таймаут".to_owned()));
        let outcome = run_speedtest(&mut mock, &std_endpoints(), &SpeedOptions::default());
        for note in &outcome.notes {
            assert!(note.chars().count() <= MAX_NOTE_CHARS);
            assert!(!note.contains('\n'));
        }
        // Заметка о цели задержки (1.1.1.1) тоже безопасна.
        assert!(outcome.notes.iter().any(|n| n.contains("ошибка")));
    }

    #[test]
    fn seed_endpoints_work_with_mock_defaults() {
        let seed = perehod_common::speed::seed_speedtest_endpoints().unwrap();
        let mut mock = MockBackend::new();
        mock.default_idle = Ok(27.0);
        mock.push_download(Ok(down_ok(10_000_000, 1500, 200)));
        mock.push_loaded(vec![28.0]);
        mock.push_upload(Ok(up_ok(2_500_000, 1720)));
        let outcome = run_speedtest(&mut mock, &seed, &SpeedOptions::default());
        let result = outcome.result.unwrap();
        assert_eq!(result.endpoint, "cloudflare");
        assert_eq!(result.grade, Some(BufferbloatGrade::A));
    }
}
