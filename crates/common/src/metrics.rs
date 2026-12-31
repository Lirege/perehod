//! Модели метрик и замеров M6.1 — единый язык для `core::metrics`, хранилища
//! daemon (`metrics/*`), IPC `metrics.*`, UI и CLI. Модуль чистый: без I/O,
//! WinAPI и сети.
//!
//! # Формат хранения (§5.5)
//!
//! - `runs.jsonl` — по одной строке JSON [`MeasurementRunSummary`] (≤
//!   [`MAX_RUN_SUMMARY_BYTES`]); при записи summary детерминированно обрезается
//!   (`core::metrics::fit_run_summary`) и проверяется лимит размера.
//! - `latest.json` — [`MeasurementSnapshot`] (`schema_version = 1`,
//!   ≤ [`MAX_LATEST_SNAPSHOT_BYTES`]); содержит только последний summary, без
//!   сырых выборок.
//! - `baselines/<network_profile_id>.json` — [`MeasurementSnapshot`] эталона
//!   «до» для A/B (≤ [`MAX_BASELINE_SNAPSHOT_BYTES`]).
//!
//! Все поля массивов/опций аддитивны (`#[serde(default)]`,
//! `skip_serializing_if`), поэтому старые и частичные JSON читаются.
//!
//! # Гистограмма RTT (`PingSeries::buckets_ms`)
//!
//! Всегда [`PING_BUCKET_COUNT`] = 24 бакета (или пустой вектор, если данных
//! нет). Первые 23 бакета — полуинтервалы `[prev, upper)` с верхними
//! границами из [`PING_BUCKET_UPPER_MS`] (мс):
//! `<1`, `1–2`, `2–5`, `5–10`, `10–15`, `15–20`, `20–30`, `30–40`, `40–50`,
//! `50–60`, `60–80`, `80–100`, `100–120`, `120–150`, `150–200`, `200–250`,
//! `250–300`, `300–400`, `400–500`, `500–600`, `600–800`, `800–1000`,
//! `1000–1500`; 24-й бакет — всё `≥ 1500` мс. Индекс бакета считает
//! `core::metrics::ping_bucket_index`.
//!
//! # Лимиты summary
//!
//! [`MAX_PING_SERIES`] серий пинга, [`MAX_DNS_ENTRIES`] записей DNS,
//! [`MAX_TRACE_HOPS`] хопов, [`MAX_MTU_TARGETS`] целей PMTU, [`MAX_NOTES`]
//! заметок по [`MAX_NOTE_CHARS`] символов; строковые поля — не длиннее
//! [`MAX_TEXT_CHARS`] символов.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::service::ProbeFamily;
use crate::state::QuicPolicy;

/// Версия схемы файлов хранилища метрик (`latest.json`, `baselines/*.json`).
pub const METRICS_SCHEMA_VERSION: u32 = 1;
/// Максимальный размер сериализованного `MeasurementRunSummary` (без `\n`), байт.
pub const MAX_RUN_SUMMARY_BYTES: usize = 4 * 1024;
/// Максимальный размер файла `latest.json`, байт (256 КиБ).
pub const MAX_LATEST_SNAPSHOT_BYTES: usize = 256 * 1024;
/// Максимальный размер файла эталона `baselines/<id>.json`, байт (128 КиБ).
pub const MAX_BASELINE_SNAPSHOT_BYTES: usize = 128 * 1024;
/// Число бакетов гистограммы RTT (`PingSeries::buckets_ms`).
pub const PING_BUCKET_COUNT: usize = 24;
/// Верхние границы первых [`PING_BUCKET_COUNT`] − 1 бакетов RTT, мс.
///
/// Бакет `i` — полуинтервал `[prev_upper, PING_BUCKET_UPPER_MS[i])`; последний
/// (24-й) бакет — всё, что `≥ 1500` мс.
pub const PING_BUCKET_UPPER_MS: [u32; PING_BUCKET_COUNT - 1] = [
    1, 2, 5, 10, 15, 20, 30, 40, 50, 60, 80, 100, 120, 150, 200, 250, 300, 400, 500, 600, 800,
    1000, 1500,
];
/// Максимальное число серий пинга в одном summary.
pub const MAX_PING_SERIES: usize = 16;
/// Максимальное число записей DNS-бенчмарка в одном summary.
pub const MAX_DNS_ENTRIES: usize = 16;
/// Максимальное число хопов трассировки в одном summary.
pub const MAX_TRACE_HOPS: usize = 32;
/// Максимальное число целей PMTU в одном summary.
pub const MAX_MTU_TARGETS: usize = 16;
/// Максимальное число заметок в одном summary.
pub const MAX_NOTES: usize = 8;
/// Максимальная длина одной заметки, символов.
pub const MAX_NOTE_CHARS: usize = 200;
/// Максимальная длина строковых полей summary (цель, резолвер, эндпоинт и т.п.), символов.
pub const MAX_TEXT_CHARS: usize = 128;
/// Лимит истории по умолчанию для `metrics.history` (`runs`).
pub const DEFAULT_HISTORY_LIMIT: usize = 50;
/// Максимальный лимит истории для `metrics.history` (`runs`).
pub const MAX_HISTORY_LIMIT: usize = 500;

/// Вид замера (`MeasurementRunSummary.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementKind {
    /// Быстрая проверка (пинг + DNS + маршрут, без скорости).
    #[default]
    Quick,
    /// Полный замер (всё, включая скорость и bufferbloat).
    Full,
    /// Только пинг-серии.
    PingOnly,
    /// Только скорость и bufferbloat.
    SpeedOnly,
    /// Только DNS-бенчмарк.
    DnsOnly,
    /// Только маршрут/PMTU.
    RouteOnly,
    /// Сравнение «до/после» (A/B).
    AbCompare,
}

impl MeasurementKind {
    /// Строковое имя вида замера (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Full => "full",
            Self::PingOnly => "ping_only",
            Self::SpeedOnly => "speed_only",
            Self::DnsOnly => "dns_only",
            Self::RouteOnly => "route_only",
            Self::AbCompare => "ab_compare",
        }
    }
}

impl fmt::Display for MeasurementKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Вид резервного туннеля на момент замера (`RouteSnapshot.backup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// VPN по подписке (sing-box, INCY).
    Vpn,
    /// Бесплатный резерв Cloudflare WARP (M6.3).
    Warp,
}

impl BackupKind {
    /// Строковое имя вида резерва (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vpn => "vpn",
            Self::Warp => "warp",
        }
    }
}

/// Тип DNS-резолвера в DNS-бенчмарке (`DnsBenchEntry.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsResolverKind {
    /// Системный DNS.
    #[default]
    System,
    /// DNS-over-HTTPS.
    Doh,
    /// DNS-over-TLS.
    Dot,
}

impl DnsResolverKind {
    /// Строковое имя типа резолвера (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Doh => "doh",
            Self::Dot => "dot",
        }
    }
}

/// Оценка bufferbloat (прибавка задержки под нагрузкой), шкала §5.3/S4.
///
/// Пороги: `A ≤ 30 мс`, `B ≤ 60`, `C ≤ 100`, `D ≤ 200`, `E ≤ 400`,
/// `F > 400` (см. `core::metrics::bufferbloat_grade`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BufferbloatGrade {
    /// Нет заметной прибавки задержки (≤ 30 мс).
    A,
    /// Небольшая прибавка (≤ 60 мс).
    B,
    /// Умеренная прибавка (≤ 100 мс).
    C,
    /// Заметная прибавка (≤ 200 мс).
    D,
    /// Большая прибавка (≤ 400 мс).
    E,
    /// Очень большая прибавка (> 400 мс).
    F,
}

impl BufferbloatGrade {
    /// Буква оценки (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
            Self::F => "F",
        }
    }
}

impl fmt::Display for BufferbloatGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Снимок маршрута/обхода на момент замера (метрики M6.1).
///
/// Не путать с `diagnose::RouteSnapshot` (у диагностики свой набор полей);
/// в корне крейта этот тип реэкспортирован как `MetricsRouteSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteSnapshot {
    /// Идентификатор активной DPI-стратегии (если есть).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_id: Option<String>,
    /// Идентификатор рецепта композитора (M6.2, если есть).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_id: Option<String>,
    /// Активен ли DPI-обход.
    pub dpi: bool,
    /// Резервный туннель, если активен.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupKind>,
    /// Политика QUIC на момент замера (`fake` / `block_udp443`).
    pub quic_policy: QuicPolicy,
    /// Включён ли DNS-щит (M6.2; по умолчанию выключен).
    pub dns_guard: bool,
    /// Режим IPv6 (свободная строка; рекомендуется `system`, `prefer_ipv4`, `off`).
    pub ipv6_mode: String,
}

impl Default for RouteSnapshot {
    fn default() -> Self {
        Self {
            strategy_id: None,
            recipe_id: None,
            dpi: false,
            backup: None,
            quic_policy: QuicPolicy::Fake,
            dns_guard: false,
            ipv6_mode: "system".to_owned(),
        }
    }
}

/// Статистика RTT серии (мс): min/avg/p50/p95/max.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PingRtt {
    /// Минимальный RTT, мс.
    pub min: f64,
    /// Средний RTT, мс.
    pub avg: f64,
    /// Медиана RTT (линейная интерполяция), мс.
    pub p50: f64,
    /// 95-й процентиль RTT (линейная интерполяция), мс.
    pub p95: f64,
    /// Максимальный RTT, мс.
    pub max: f64,
}

/// Серия пингов до одной цели (только агрегаты, без сырых выборок).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PingSeries {
    /// Цель замера (хост/URL/идентификатор цели, без секретов).
    pub target: String,
    /// Вид пробы/транспорта (например `icmp`, `tcp`, `http`), если известен.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Семейство IP (`any` опускается при сериализации).
    #[serde(skip_serializing_if = "ProbeFamily::is_any")]
    pub family: ProbeFamily,
    /// Сколько пакетов/замеров отправлено.
    pub sent: u32,
    /// Сколько ответов получено.
    pub recv: u32,
    /// Потери, % (`(sent − recv) / sent × 100`, 0 при `sent = 0`).
    pub loss_pct: f64,
    /// Статистика RTT по успешным замерам.
    pub rtt_ms: PingRtt,
    /// Джиттер, мс: среднее `|rtt_i − rtt_{i−1}|` по успешным подряд.
    pub jitter_ms: f64,
    /// Гистограмма 24 бакета (см. модуль) или пустой вектор, если данных нет.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub buckets_ms: Vec<u16>,
}

/// Результат замера скорости и bufferbloat.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SpeedResult {
    /// Скорость скачивания, Мбит/с.
    pub down_mbps: f64,
    /// Скорость отдачи, Мбит/с (если измерялась).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<f64>,
    /// RTT без нагрузки (p50 idle), мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_rtt_ms: Option<f64>,
    /// RTT под нагрузкой (p50 loaded), мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_rtt_ms: Option<f64>,
    /// Прибавка задержки под нагрузкой (`loaded − idle`), мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bufferbloat_delta_ms: Option<f64>,
    /// Оценка bufferbloat (`A`–`F`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grade: Option<BufferbloatGrade>,
    /// Эндпоинт(ы) замера (без секретов).
    pub endpoint: String,
    /// Суммарный трафик замера, байт.
    pub bytes: u64,
    /// Длительность замера, мс.
    pub duration_ms: u64,
}

/// Запись DNS-бенчмарка по одному резолверу.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsBenchEntry {
    /// Имя/адрес резолвера (`system`, `dns.google`, `192.168.1.1`, …).
    pub resolver: String,
    /// Тип резолвера (`system` / `doh` / `dot`).
    pub kind: DnsResolverKind,
    /// Медиана времени ответа, мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f64>,
    /// 95-й процентиль времени ответа, мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    /// Был ли хотя бы один успешный ответ.
    pub ok: bool,
    /// Ответы не совпали с эталоном.
    pub mismatch: bool,
    /// Подозрение на подмену DNS-ответов.
    pub spoof_suspect: bool,
    /// Безопасный текст ошибки (без секретов).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Результат PMTU/MTU замеров.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MtuResult {
    /// MTU активного интерфейса, байт.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface_mtu: Option<u32>,
    /// PMTU по целям (цель → размер, байт); BTreeMap для детерминированного JSON.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub pmtu_by_target: BTreeMap<String, u32>,
    /// Рекомендуемый MTU, байт (если есть рекомендация).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended: Option<u32>,
}

/// Один хоп трассировки.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TraceHop {
    /// TTL (1..=255).
    pub ttl: u8,
    /// Адрес/имя хопа, если ответил.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Средний RTT до хопа, мс (`None`, если хоп не ответил).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Потери по хопам, % (`None`, если неизвестны).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<f64>,
}

/// Результат трассировки маршрута.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteResult {
    /// Цель трассировки (хост/IP, без секретов).
    pub target: String,
    /// Хопы по возрастанию TTL.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<TraceHop>,
    /// Безопасная заметка (например, «ICMP ограничен провайдером»).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Составляющие оценки качества соединения (каждая 0..1, `None` — не измерялась).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QualityComponents {
    /// Оценка задержки (по p50): `clamp((100 − p50_ms) / 100)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping: Option<f64>,
    /// Оценка джиттера: `clamp((30 − jitter_ms) / 30)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter: Option<f64>,
    /// Оценка скорости: `clamp(down_mbps / 100)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<f64>,
    /// Стабильность: `clamp(1 − loss_pct / 100)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stability: Option<f64>,
}

/// Оценка качества соединения 0..10 (только для отображения, §5.3).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QualityScore {
    /// Итоговая оценка 0..10 (например, 7.8).
    pub total: f64,
    /// Составляющие 0..1 (веса: ping 0.35, jitter 0.20, speed 0.25, stability 0.20).
    pub components: QualityComponents,
}

/// Итог одного замера (`MeasurementRunSummary` в §5.5, строка `runs.jsonl`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MeasurementRunSummary {
    /// Идентификатор запуска `run-<unix_ms>-<n>`.
    pub id: String,
    /// Вид замера.
    pub kind: MeasurementKind,
    /// Время замера (RFC3339 UTC, `YYYY-MM-DDTHH:MM:SSZ`).
    pub at: String,
    /// Идентификатор сетевого профиля (`np-…` или пусто).
    pub network_profile_id: String,
    /// Снимок маршрута/обхода на момент замера.
    pub route_snapshot: RouteSnapshot,
    /// Серии пинга (до [`MAX_PING_SERIES`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ping: Vec<PingSeries>,
    /// Скорость и bufferbloat (если измерялись).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<SpeedResult>,
    /// DNS-бенчмарк (до [`MAX_DNS_ENTRIES`] записей).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<DnsBenchEntry>,
    /// PMTU/MTU (если измерялись).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<MtuResult>,
    /// Трассировка маршрута (если выполнялась).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<RouteResult>,
    /// Оценка качества 0..10 (если рассчитана/сохранена).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityScore>,
    /// Предупреждения (до [`MAX_NOTES`] заметок по [`MAX_NOTE_CHARS`] символов).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl MeasurementRunSummary {
    /// Создаёт пустой summary заданного вида/времени/сети (маршрут — по умолчанию).
    pub fn new(
        kind: MeasurementKind,
        at: impl Into<String>,
        network_profile_id: impl Into<String>,
    ) -> Self {
        Self {
            id: String::new(),
            kind,
            at: at.into(),
            network_profile_id: network_profile_id.into(),
            route_snapshot: RouteSnapshot::default(),
            ping: Vec::new(),
            speed: None,
            dns: Vec::new(),
            mtu: None,
            trace: None,
            quality: None,
            notes: Vec::new(),
        }
    }
}

/// Снимок для `latest.json` и `baselines/<id>.json`.
///
/// Хранит только последний summary (без сырых выборок): при лимите summary
/// 4 КиБ фактический размер ~4‚5 КиБ, а лимиты [`MAX_LATEST_SNAPSHOT_BYTES`]
/// (256 КиБ) и [`MAX_BASELINE_SNAPSHOT_BYTES`] (128 КиБ) оставляют запас под
/// будущие аддитивные поля без смены `schema_version`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MeasurementSnapshot {
    /// Версия схемы файла (1).
    pub schema_version: u32,
    /// Время сохранения снимка (RFC3339 UTC).
    pub saved_at: String,
    /// Последний/эталонный замер.
    pub latest: MeasurementRunSummary,
}

impl Default for MeasurementSnapshot {
    fn default() -> Self {
        Self {
            schema_version: METRICS_SCHEMA_VERSION,
            saved_at: String::new(),
            latest: MeasurementRunSummary::default(),
        }
    }
}

impl MeasurementSnapshot {
    /// Создаёт снимок актуальной схемы с заданным временем и замером.
    pub fn new(saved_at: impl Into<String>, latest: MeasurementRunSummary) -> Self {
        Self {
            schema_version: METRICS_SCHEMA_VERSION,
            saved_at: saved_at.into(),
            latest,
        }
    }
}

/// Вердикт сравнения двух замеров (`metrics.compare`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareVerdict {
    /// Второй замер (b) лучше первого (a).
    Better,
    /// Второй замер (b) хуже первого (a).
    Worse,
    /// Существенных отличий нет.
    #[default]
    Same,
}

impl CompareVerdict {
    /// Строковое имя вердикта (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Better => "better",
            Self::Worse => "worse",
            Self::Same => "same",
        }
    }

    /// Русская подпись вердикта.
    pub fn title_ru(&self) -> &'static str {
        match self {
            Self::Better => "стало лучше",
            Self::Worse => "стало хуже",
            Self::Same => "без изменений",
        }
    }
}

impl fmt::Display for CompareVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Числовые разницы `b − a` между двумя замерами.
///
/// Все поля опциональны: `None`, если хотя бы у одного замера метрика не
/// измерялась. Для пинга/джиттера/потерь/bufferbloat отрицательная разница —
/// улучшение; для скорости и оценки качества — положительная.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CompareDelta {
    /// Разница p50 пинга (агрегат по сериям), мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_p50_ms: Option<f64>,
    /// Разница p95 пинга, мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_p95_ms: Option<f64>,
    /// Разница джиттера, мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// Разница потерь, процентных пунктов.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<f64>,
    /// Разница скорости скачивания, Мбит/с.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<f64>,
    /// Разница скорости отдачи, Мбит/с.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<f64>,
    /// Разница прибавки задержки под нагрузкой, мс.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bufferbloat_delta_ms: Option<f64>,
    /// Разница оценки качества (0..10), баллов.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<f64>,
}

/// Результат `metrics.compare` / `core::metrics::compare_runs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareResult {
    /// Числовые разницы `b − a`.
    pub delta: CompareDelta,
    /// Итоговый вердикт `better` | `worse` | `same`.
    pub verdict: CompareVerdict,
    /// Краткое объяснение по-русски (без секретов).
    pub summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn measurement_kind_serde_names() {
        let cases = [
            (MeasurementKind::Quick, "quick"),
            (MeasurementKind::Full, "full"),
            (MeasurementKind::PingOnly, "ping_only"),
            (MeasurementKind::SpeedOnly, "speed_only"),
            (MeasurementKind::DnsOnly, "dns_only"),
            (MeasurementKind::RouteOnly, "route_only"),
            (MeasurementKind::AbCompare, "ab_compare"),
        ];
        for (kind, name) in cases {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<MeasurementKind>(json!(name)).unwrap(),
                kind
            );
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
        }
        assert_eq!(MeasurementKind::default(), MeasurementKind::Quick);
        assert!(serde_json::from_value::<MeasurementKind>(json!("bad")).is_err());
    }

    #[test]
    fn enum_names_for_aux_types() {
        assert_eq!(serde_json::to_value(BackupKind::Vpn).unwrap(), json!("vpn"));
        assert_eq!(
            serde_json::to_value(BackupKind::Warp).unwrap(),
            json!("warp")
        );
        for (kind, name) in [
            (DnsResolverKind::System, "system"),
            (DnsResolverKind::Doh, "doh"),
            (DnsResolverKind::Dot, "dot"),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(kind.as_str(), name);
        }
        for (grade, letter) in [
            (BufferbloatGrade::A, "A"),
            (BufferbloatGrade::B, "B"),
            (BufferbloatGrade::C, "C"),
            (BufferbloatGrade::D, "D"),
            (BufferbloatGrade::E, "E"),
            (BufferbloatGrade::F, "F"),
        ] {
            assert_eq!(serde_json::to_value(grade).unwrap(), json!(letter));
            assert_eq!(
                serde_json::from_value::<BufferbloatGrade>(json!(letter)).unwrap(),
                grade
            );
            assert_eq!(grade.as_str(), letter);
            assert_eq!(grade.to_string(), letter);
        }
        for (verdict, name) in [
            (CompareVerdict::Better, "better"),
            (CompareVerdict::Worse, "worse"),
            (CompareVerdict::Same, "same"),
        ] {
            assert_eq!(serde_json::to_value(verdict).unwrap(), json!(name));
            assert_eq!(verdict.as_str(), name);
            assert!(!verdict.title_ru().is_empty());
        }
    }

    #[test]
    fn route_snapshot_defaults_and_partial_json() {
        let snapshot = RouteSnapshot::default();
        assert!(snapshot.strategy_id.is_none());
        assert!(!snapshot.dpi);
        assert!(snapshot.backup.is_none());
        assert_eq!(snapshot.quic_policy, QuicPolicy::Fake);
        assert!(!snapshot.dns_guard);
        assert_eq!(snapshot.ipv6_mode, "system");

        let minimal: RouteSnapshot = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal, snapshot);

        let full = RouteSnapshot {
            strategy_id: Some("general-mixed".into()),
            recipe_id: None,
            dpi: true,
            backup: Some(BackupKind::Vpn),
            quic_policy: QuicPolicy::BlockUdp443,
            dns_guard: true,
            ipv6_mode: "prefer_ipv4".into(),
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(value["strategy_id"], "general-mixed");
        assert!(value.get("recipe_id").is_none());
        assert_eq!(value["dpi"], true);
        assert_eq!(value["backup"], "vpn");
        assert_eq!(value["quic_policy"], "block_udp443");
        assert_eq!(value["dns_guard"], true);
        assert_eq!(value["ipv6_mode"], "prefer_ipv4");
        assert_eq!(
            serde_json::from_value::<RouteSnapshot>(value).unwrap(),
            full
        );
    }

    #[test]
    fn run_summary_roundtrip_and_old_json_defaults() {
        let run = MeasurementRunSummary::new(
            MeasurementKind::Quick,
            "2026-12-31T10:00:00Z",
            "np-1234567890abcdef",
        );
        assert!(run.id.is_empty());
        let minimal = serde_json::to_value(&run).unwrap();
        assert_eq!(minimal["kind"], "quick");
        assert!(minimal.get("ping").is_none());
        assert!(minimal.get("speed").is_none());
        assert!(minimal.get("dns").is_none());
        assert!(minimal.get("notes").is_none());
        assert_eq!(minimal["route_snapshot"]["ipv6_mode"], "system");
        let back: MeasurementRunSummary = serde_json::from_value(minimal).unwrap();
        assert_eq!(back, run);

        // Частичный/старый JSON без необязательных полей читается.
        let old: MeasurementRunSummary = serde_json::from_str(
            r#"{"id":"run-1","kind":"full","at":"2026-12-31T10:00:00Z","network_profile_id":""}"#,
        )
        .unwrap();
        assert_eq!(old.kind, MeasurementKind::Full);
        assert!(old.ping.is_empty());
        assert!(old.quality.is_none());
        assert_eq!(old.route_snapshot, RouteSnapshot::default());

        let full = MeasurementRunSummary {
            id: "run-1798365600000-1".into(),
            kind: MeasurementKind::Full,
            at: "2026-12-31T10:00:00Z".into(),
            network_profile_id: "np-1234567890abcdef".into(),
            route_snapshot: RouteSnapshot {
                strategy_id: Some("general-mixed".into()),
                dpi: true,
                ..RouteSnapshot::default()
            },
            ping: vec![PingSeries {
                target: "youtube.com".into(),
                kind: Some("tcp".into()),
                family: ProbeFamily::V4,
                sent: 10,
                recv: 9,
                loss_pct: 10.0,
                rtt_ms: PingRtt {
                    min: 25.0,
                    avg: 31.0,
                    p50: 30.0,
                    p95: 41.0,
                    max: 45.0,
                },
                jitter_ms: 3.5,
                buckets_ms: vec![1; PING_BUCKET_COUNT],
            }],
            speed: Some(SpeedResult {
                down_mbps: 62.5,
                up_mbps: Some(12.0),
                idle_rtt_ms: Some(27.0),
                loaded_rtt_ms: Some(29.0),
                bufferbloat_delta_ms: Some(2.0),
                grade: Some(BufferbloatGrade::A),
                endpoint: "https://speed.cloudflare.com/__down".into(),
                bytes: 10_000_000,
                duration_ms: 1800,
            }),
            dns: vec![DnsBenchEntry {
                resolver: "dns.google".into(),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(35.0),
                p95_ms: Some(41.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: None,
            }],
            mtu: Some(MtuResult {
                iface_mtu: Some(1500),
                pmtu_by_target: BTreeMap::from([("1.1.1.1".into(), 1500)]),
                recommended: None,
            }),
            trace: Some(RouteResult {
                target: "1.1.1.1".into(),
                hops: vec![TraceHop {
                    ttl: 1,
                    addr: Some("192.168.1.1".into()),
                    rtt_ms: Some(1.2),
                    loss_pct: None,
                }],
                note: Some("ICMP ограничен".into()),
            }),
            quality: Some(QualityScore {
                total: 7.8,
                components: QualityComponents {
                    ping: Some(0.7),
                    jitter: Some(0.88),
                    speed: Some(0.625),
                    stability: Some(0.9),
                },
            }),
            notes: vec!["мобильная сеть".into()],
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(value["ping"][0]["family"], "v4");
        assert_eq!(value["ping"][0]["buckets_ms"].as_array().unwrap().len(), 24);
        assert!(value.get("mtr").is_none());
        assert_eq!(value["speed"]["grade"], "A");
        assert_eq!(value["dns"][0]["kind"], "doh");
        assert!(value["dns"][0].get("error").is_none());
        assert_eq!(value["mtu"]["pmtu_by_target"]["1.1.1.1"], 1500);
        assert_eq!(value["trace"]["hops"][0]["ttl"], 1);
        assert!(value["trace"]["hops"][0].get("loss_pct").is_none());
        assert_eq!(value["quality"]["total"], 7.8);
        let back: MeasurementRunSummary = serde_json::from_value(value).unwrap();
        assert_eq!(back, full);
    }

    #[test]
    fn snapshot_schema_and_partial_json() {
        let snapshot = MeasurementSnapshot::new(
            "2026-12-31T10:00:00Z",
            MeasurementRunSummary::new(MeasurementKind::Quick, "2026-12-31T10:00:00Z", "np-1"),
        );
        assert_eq!(snapshot.schema_version, 1);
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["saved_at"], "2026-12-31T10:00:00Z");
        assert_eq!(value["latest"]["kind"], "quick");
        let back: MeasurementSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(back, snapshot);

        let minimal: MeasurementSnapshot =
            serde_json::from_str(r#"{"latest":{"id":"run-1"}}"#).unwrap();
        assert_eq!(minimal.schema_version, METRICS_SCHEMA_VERSION);
        assert_eq!(minimal.latest.id, "run-1");
    }

    #[test]
    fn compare_result_and_delta_serde() {
        let result = CompareResult {
            delta: CompareDelta {
                ping_p50_ms: Some(-8.0),
                down_mbps: Some(12.5),
                ..CompareDelta::default()
            },
            verdict: CompareVerdict::Better,
            summary: "Стало лучше: пинг p50 -8.0 мс".into(),
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["verdict"], "better");
        assert_eq!(value["delta"]["ping_p50_ms"], -8.0);
        assert!(value["delta"].get("jitter_ms").is_none());
        let back: CompareResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);
    }

    #[test]
    fn bucket_constants_are_sane() {
        assert_eq!(PING_BUCKET_COUNT, 24);
        assert_eq!(PING_BUCKET_UPPER_MS.len(), 23);
        assert!(PING_BUCKET_UPPER_MS
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        assert_eq!(*PING_BUCKET_UPPER_MS.last().unwrap(), 1500);
        assert_eq!(MAX_RUN_SUMMARY_BYTES, 4096);
        assert_eq!(MAX_LATEST_SNAPSHOT_BYTES, 262_144);
        assert_eq!(MAX_BASELINE_SNAPSHOT_BYTES, 131_072);
    }
}
