//! Модели «Интернет-паспорта» сети (M6.2, T6.2.6): сводка, цели, вердикты,
//! кэш по сетевому профилю, экспорт и IPC-типы.
//!
//! Модуль чистый: без I/O, WinAPI и сети. Классификация и сборка отчёта —
//! в `perehod-core::passport`, хранение кэша — в daemon (`passport_store`).
//! В отчёт не попадают секреты и URL с query/токенами: `target` — только
//! безопасный хост/домен.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::diagnose::BlockerClass;

/// Версия схемы отчёта и файла кэша паспорта.
pub const PASSPORT_SCHEMA_VERSION: u32 = 1;
/// Максимальное число целей в одном паспорте.
pub const MAX_PASSPORT_TARGETS: usize = 200;
/// Максимальный размер сериализованного отчёта паспорта, байт (128 КиБ).
pub const MAX_PASSPORT_REPORT_BYTES: usize = 128 * 1024;
/// Максимальный размер файла кэша сети, байт (256 КиБ).
pub const MAX_PASSPORT_CACHE_BYTES: usize = 256 * 1024;
/// Сколько последних отчётов хранится на одну сеть.
pub const MAX_PASSPORT_HISTORY: usize = 3;
/// Максимальное число рекомендаций в отчёте.
pub const MAX_PASSPORT_RECOMMENDATIONS: usize = 12;
/// Максимальное число заметок/предупреждений в отчёте.
pub const MAX_PASSPORT_NOTES: usize = 12;
/// Максимальная длина заметки/рекомендации, символов.
pub const MAX_PASSPORT_TEXT_CHARS: usize = 200;
/// Максимальная длина названия цели, символов.
pub const MAX_PASSPORT_NAME_CHARS: usize = 80;
/// Максимальная длина строки цели (хост/домен), символов.
pub const MAX_PASSPORT_TARGET_CHARS: usize = 128;
/// Идентификатор сети, когда профиль сети ещё не определён.
pub const PASSPORT_UNKNOWN_NETWORK_ID: &str = "unknown";

/// Вердикт паспорта по одной цели (человекочитаемая категория).
///
/// JSON — `snake_case`: `ok`, `blocked`, `ip_blocked`, `ipv6_broken`, `dns`,
/// `geo`, `unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassportVerdict {
    /// Доступ работает.
    Ok,
    /// Блокировка по SNI/TLS/QUIC — нужен DPI-обход.
    Blocked,
    /// Сервер недоступен по IP — нужен резервный туннель.
    IpBlocked,
    /// IPv6 в сети не работает при рабочем IPv4.
    Ipv6Broken,
    /// Проблема DNS (нет ответа или подмена).
    Dns,
    /// Ограничение самого сайта (гео/авторизация/капча).
    Geo,
    /// Причина не определена.
    #[default]
    Unknown,
}

impl PassportVerdict {
    /// Строковое имя вердикта (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Blocked => "blocked",
            Self::IpBlocked => "ip_blocked",
            Self::Ipv6Broken => "ipv6_broken",
            Self::Dns => "dns",
            Self::Geo => "geo",
            Self::Unknown => "unknown",
        }
    }

    /// Короткая русская подпись вердикта.
    pub fn title_ru(&self) -> &'static str {
        match self {
            Self::Ok => "Работает",
            Self::Blocked => "Нужен обход DPI",
            Self::IpBlocked => "Заблокировано по IP",
            Self::Ipv6Broken => "IPv6 сломан",
            Self::Dns => "Проблема DNS",
            Self::Geo => "Ограничение сайта",
            Self::Unknown => "Не определено",
        }
    }

    /// Визуальный класс вердикта: `ok`, `warn`, `error` или `muted`.
    pub fn severity(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Blocked | Self::Dns | Self::Ipv6Broken => "warn",
            Self::IpBlocked => "error",
            Self::Geo | Self::Unknown => "muted",
        }
    }

    /// Соответствие классу блокировки `core::diagnose`.
    pub fn from_blocker(blocker: BlockerClass) -> Self {
        match blocker {
            BlockerClass::OkDirect => Self::Ok,
            BlockerClass::IpBlocked => Self::IpBlocked,
            BlockerClass::Ipv6Broken => Self::Ipv6Broken,
            BlockerClass::DnsFailure | BlockerClass::DnsSpoofed => Self::Dns,
            BlockerClass::GeoOrAuth => Self::Geo,
            BlockerClass::SniReset
            | BlockerClass::SniTimeout
            | BlockerClass::TlsBlocked
            | BlockerClass::QuicBlocked => Self::Blocked,
            BlockerClass::CaptivePortal
            | BlockerClass::Throttled
            | BlockerClass::NoInternet
            | BlockerClass::EngineFailed
            | BlockerClass::Unknown => Self::Unknown,
        }
    }

    /// Требует ли вердикт резервного туннеля (IP-блокировка).
    pub fn needs_reserve(&self) -> bool {
        matches!(self, Self::IpBlocked)
    }
}

impl fmt::Display for PassportVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Сводка паспорта по категориям целей.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportSummary {
    /// Цели, которые работают (напрямую или через активный обход).
    pub direct_ok: usize,
    /// Цели с DPI-блокировкой (SNI/TLS/QUIC), которым нужен обход.
    pub dpi_bypass: usize,
    /// Цели, заблокированные по IP.
    pub blocked_ip: usize,
    /// Цели со сломанным IPv6.
    pub broken_ipv6: usize,
    /// Цели с ограничением сайта (гео/авторизация).
    pub geo: usize,
    /// Цели с проблемой DNS (ошибка/подмена).
    pub dns_issue: usize,
    /// Прочие причины (нет сети, captive portal, движок, неизвестно).
    pub other: usize,
    /// Всего проверенных целей.
    pub total: usize,
}

impl PassportSummary {
    /// Считает сводку по списку целей.
    pub fn from_targets(targets: &[PassportTargetReport]) -> Self {
        let mut summary = Self {
            total: targets.len(),
            ..Self::default()
        };
        for target in targets {
            match target.blocker {
                BlockerClass::OkDirect => summary.direct_ok += 1,
                BlockerClass::IpBlocked => summary.blocked_ip += 1,
                BlockerClass::Ipv6Broken => summary.broken_ipv6 += 1,
                BlockerClass::DnsFailure | BlockerClass::DnsSpoofed => summary.dns_issue += 1,
                BlockerClass::GeoOrAuth => summary.geo += 1,
                BlockerClass::SniReset
                | BlockerClass::SniTimeout
                | BlockerClass::TlsBlocked
                | BlockerClass::QuicBlocked => summary.dpi_bypass += 1,
                BlockerClass::CaptivePortal
                | BlockerClass::Throttled
                | BlockerClass::NoInternet
                | BlockerClass::EngineFailed
                | BlockerClass::Unknown => summary.other += 1,
            }
        }
        summary
    }

    /// Краткая сводка по-русски (для txt-экспорта и подсказок).
    pub fn summary_line_ru(&self) -> String {
        format!(
            "Работает напрямую: {} · Обходится DPI: {} · Заблокировано по IP: {} · Сломано по IPv6: {} · Требует резерв: {}",
            self.direct_ok,
            self.dpi_bypass,
            self.blocked_ip,
            self.broken_ipv6,
            self.blocked_ip
        )
    }
}

/// Разобранное описание одной цели паспорта (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportTargetSpec {
    /// Идентификатор цели (`youtube-web`, `discord-gateway`, `custom-1`, …).
    pub id: String,
    /// Человекочитаемое название цели.
    pub name: String,
    /// Идентификатор сервиса каталога (если цель из каталога).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Цель добавлена из «Моих сайтов».
    #[serde(default)]
    pub custom: bool,
    /// Безопасная строка цели для отчёта (хост/домен без query/токенов).
    pub target: String,
    /// Внутренний URL для диагностики (не попадает в отчёт).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Контрольный (protected) сервис: должен идти напрямую.
    #[serde(default)]
    pub protected: bool,
    /// Ключевая цель для быстрого режима.
    #[serde(default)]
    pub key: bool,
}

/// Пользовательская цель из «Моих сайтов» для паспорта (первый домен записи).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportCustomTarget {
    /// Идентификатор цели (`custom-<id записи>`).
    pub id: String,
    /// Название записи (уже без секретов/управляющих символов).
    pub name: String,
    /// Домен записи.
    pub domain: String,
}

/// Результат проверки одной цели в паспорте.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportTargetReport {
    /// Идентификатор цели.
    pub id: String,
    /// Название цели.
    pub name: String,
    /// Идентификатор сервиса каталога (если есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Цель из «Моих сайтов».
    pub custom: bool,
    /// Безопасная строка цели (хост/домен).
    pub target: String,
    /// Класс блокировки из диагностики.
    pub blocker: BlockerClass,
    /// Человекочитаемый вердикт.
    pub verdict: PassportVerdict,
    /// Короткая заметка по-русски.
    pub note_ru: String,
    /// Задержка основного запроса, мс (если известна).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// Краткое безопасное доказательство (без секретов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_short: Option<String>,
}

/// Краткая запись истории паспортов текущей сети для `passport.get`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportHistoryEntry {
    /// Идентификатор отчёта (`passport-…`).
    pub id: String,
    /// Время генерации (RFC3339 UTC).
    pub generated_at: String,
    /// Идентификатор сетевого профиля.
    pub network_profile_id: String,
    /// Название сети (если известно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_label: Option<String>,
    /// Быстрый ли был режим.
    pub fast: bool,
    /// Сводка по категориям.
    pub summary: PassportSummary,
}

/// Полный отчёт «Интернет-паспорта» сети (≤ 128 КиБ, без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportReport {
    /// Версия схемы (1).
    pub schema_version: u32,
    /// Идентификатор отчёта (`passport-<метка времени>`).
    pub id: String,
    /// Время генерации (RFC3339 UTC).
    pub generated_at: String,
    /// Идентификатор сетевого профиля (`np-…` или `unknown`).
    pub network_profile_id: String,
    /// Название сети (если известно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_label: Option<String>,
    /// Быстрый режим (сокращённый набор целей и таймауты).
    pub fast: bool,
    /// Сводка по категориям.
    pub summary: PassportSummary,
    /// Проверенные цели.
    pub targets: Vec<PassportTargetReport>,
    /// Рекомендации по-русски.
    pub recommendations: Vec<String>,
    /// Предупреждения/заметки по-русски.
    pub notes: Vec<String>,
}

impl PassportReport {
    /// Краткая запись истории по этому отчёту.
    pub fn history_entry(&self) -> PassportHistoryEntry {
        PassportHistoryEntry {
            id: self.id.clone(),
            generated_at: self.generated_at.clone(),
            network_profile_id: self.network_profile_id.clone(),
            network_label: self.network_label.clone(),
            fast: self.fast,
            summary: self.summary.clone(),
        }
    }

    /// Названия целей, требующих резервного туннеля (IP-блокировка).
    pub fn reserve_names(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| target.verdict.needs_reserve())
            .map(|target| target.name.clone())
            .collect()
    }
}

/// Файл кэша паспортов одной сети (`%ProgramData%\Perehod\passport\<id>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportCacheFile {
    /// Версия схемы (1).
    pub schema_version: u32,
    /// Идентификатор сети (имя файла без `.json`).
    pub network_profile_id: String,
    /// Отчёты от новых к старым (≤ [`MAX_PASSPORT_HISTORY`]).
    pub reports: Vec<PassportReport>,
}

/// Формат экспорта паспорта (`passport.export`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PassportExportFormat {
    /// JSON-отчёт (`PassportReport`).
    #[default]
    Json,
    /// Читаемый текстовый отчёт.
    Txt,
}

impl PassportExportFormat {
    /// Строковое имя формата (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Txt => "txt",
        }
    }

    /// Расширение файла экспорта.
    pub fn extension(&self) -> &'static str {
        self.as_str()
    }

    /// Разбирает формат (`json`/`txt`).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "txt" | "text" => Some(Self::Txt),
            _ => None,
        }
    }
}

impl fmt::Display for PassportExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PassportExportFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "неизвестный формат экспорта «{raw}» (ожидается json или txt)"
            ))
        })
    }
}

/// Имя файла экспорта для отчёта (`passport-<ts>.json|txt`, без путей).
pub fn passport_export_filename(report: &PassportReport, format: PassportExportFormat) -> String {
    let base: String = report
        .id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .collect();
    let base = if base.is_empty() {
        "passport".to_owned()
    } else {
        base
    };
    format!("{base}.{}", format.extension())
}

/// Русская заметка по классу блокировки (короткая, для таблицы целей).
pub fn blocker_note_ru(blocker: BlockerClass) -> &'static str {
    match blocker {
        BlockerClass::OkDirect => "Доступ работает",
        BlockerClass::DnsFailure => "DNS не определяет адрес",
        BlockerClass::DnsSpoofed => "DNS-ответ подменён",
        BlockerClass::IpBlocked => "Сервер недоступен по IP — DPI не поможет",
        BlockerClass::SniReset => "Сброс TLS (блокировка по SNI)",
        BlockerClass::SniTimeout => "Таймаут TLS (блокировка по SNI)",
        BlockerClass::TlsBlocked => "TLS-соединение заблокировано",
        BlockerClass::QuicBlocked => "UDP/QUIC блокируется",
        BlockerClass::Ipv6Broken => "IPv6 сломан, IPv4 работает",
        BlockerClass::CaptivePortal => "Wi-Fi требует входа (captive portal)",
        BlockerClass::GeoOrAuth => "Ограничение сайта (гео/авторизация)",
        BlockerClass::Throttled => "Низкая скорость соединения",
        BlockerClass::NoInternet => "Нет доступа в интернет",
        BlockerClass::EngineFailed => "Движок обхода не работает",
        BlockerClass::Unknown => "Причина не определена",
    }
}

/// Читаемый текстовый отчёт паспорта (без секретов и URL с query).
pub fn render_passport_txt(report: &PassportReport) -> String {
    let mut out = String::new();
    out.push_str("Паспорт сети Perehod\n");
    let network = match &report.network_label {
        Some(label) if !label.trim().is_empty() => {
            format!("{label} ({})", report.network_profile_id)
        }
        _ => report.network_profile_id.clone(),
    };
    out.push_str(&format!("Сеть: {network}\n"));
    out.push_str(&format!("Дата: {}\n", report.generated_at));
    out.push_str(&format!(
        "Режим: {}\n",
        if report.fast {
            "быстрый"
        } else {
            "полный"
        }
    ));
    out.push_str(&format!("Отчёт: {}\n", report.id));
    let reserve = report.reserve_names();
    out.push_str(&format!(
        "Сводка: Работает напрямую: {} · Обходится DPI: {} · Заблокировано по IP: {} · Сломано по IPv6: {}",
        report.summary.direct_ok,
        report.summary.dpi_bypass,
        report.summary.blocked_ip,
        report.summary.broken_ipv6
    ));
    if !reserve.is_empty() {
        out.push_str(&format!(" · Требует резерв: {}", reserve.join(", ")));
    }
    out.push('\n');
    out.push_str("\nЦели:\n");
    for target in &report.targets {
        let marker = match target.verdict {
            PassportVerdict::Ok => "OK",
            PassportVerdict::Blocked | PassportVerdict::Dns | PassportVerdict::Ipv6Broken => {
                "ВНИМАНИЕ"
            }
            PassportVerdict::IpBlocked => "БЛОК",
            PassportVerdict::Geo | PassportVerdict::Unknown => "?",
        };
        let mut line = format!(
            "  [{marker}] {} — {} — {} ({})",
            target.name,
            target.target,
            target.note_ru,
            target.verdict.title_ru()
        );
        if let Some(latency) = target.latency_ms {
            line.push_str(&format!(", {latency} мс"));
        }
        out.push_str(&line);
        out.push('\n');
    }
    if !report.recommendations.is_empty() {
        out.push_str("\nРекомендации:\n");
        for item in &report.recommendations {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    if !report.notes.is_empty() {
        out.push_str("\nПримечания:\n");
        for item in &report.notes {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    out.push_str(
        "\nПаспорт — проверка выбранных целей (каталог + свои сайты), а не аудит всего интернета.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(id: &str, blocker: BlockerClass) -> PassportTargetReport {
        PassportTargetReport {
            id: id.to_owned(),
            name: format!("Цель {id}"),
            service_id: None,
            custom: false,
            target: format!("{id}.example.com"),
            blocker,
            verdict: PassportVerdict::from_blocker(blocker),
            note_ru: blocker_note_ru(blocker).to_owned(),
            latency_ms: Some(42),
            evidence_short: None,
        }
    }

    #[test]
    fn verdict_mapping_covers_all_blockers() {
        let cases = [
            (BlockerClass::OkDirect, PassportVerdict::Ok, "ok"),
            (BlockerClass::DnsFailure, PassportVerdict::Dns, "dns"),
            (BlockerClass::DnsSpoofed, PassportVerdict::Dns, "dns"),
            (
                BlockerClass::IpBlocked,
                PassportVerdict::IpBlocked,
                "ip_blocked",
            ),
            (BlockerClass::SniReset, PassportVerdict::Blocked, "blocked"),
            (
                BlockerClass::SniTimeout,
                PassportVerdict::Blocked,
                "blocked",
            ),
            (
                BlockerClass::TlsBlocked,
                PassportVerdict::Blocked,
                "blocked",
            ),
            (
                BlockerClass::QuicBlocked,
                PassportVerdict::Blocked,
                "blocked",
            ),
            (
                BlockerClass::Ipv6Broken,
                PassportVerdict::Ipv6Broken,
                "ipv6_broken",
            ),
            (BlockerClass::GeoOrAuth, PassportVerdict::Geo, "geo"),
            (
                BlockerClass::CaptivePortal,
                PassportVerdict::Unknown,
                "unknown",
            ),
            (
                BlockerClass::NoInternet,
                PassportVerdict::Unknown,
                "unknown",
            ),
            (
                BlockerClass::EngineFailed,
                PassportVerdict::Unknown,
                "unknown",
            ),
            (BlockerClass::Throttled, PassportVerdict::Unknown, "unknown"),
            (BlockerClass::Unknown, PassportVerdict::Unknown, "unknown"),
        ];
        for (blocker, verdict, name) in cases {
            let mapped = PassportVerdict::from_blocker(blocker);
            assert_eq!(mapped, verdict, "класс {blocker:?}");
            assert_eq!(mapped.as_str(), name);
            assert_eq!(
                serde_json::to_value(mapped).unwrap(),
                serde_json::json!(name)
            );
            assert!(!mapped.title_ru().is_empty());
            assert!(!blocker_note_ru(blocker).is_empty());
        }
        assert!(PassportVerdict::IpBlocked.needs_reserve());
        assert!(!PassportVerdict::Blocked.needs_reserve());
    }

    #[test]
    fn summary_counts_and_report_roundtrip() {
        let targets = vec![
            sample_target("a", BlockerClass::OkDirect),
            sample_target("b", BlockerClass::SniReset),
            sample_target("c", BlockerClass::IpBlocked),
            sample_target("d", BlockerClass::Ipv6Broken),
            sample_target("e", BlockerClass::DnsSpoofed),
            sample_target("f", BlockerClass::GeoOrAuth),
            sample_target("g", BlockerClass::CaptivePortal),
            sample_target("h", BlockerClass::QuicBlocked),
        ];
        let summary = PassportSummary::from_targets(&targets);
        assert_eq!(summary.direct_ok, 1);
        assert_eq!(summary.dpi_bypass, 2);
        assert_eq!(summary.blocked_ip, 1);
        assert_eq!(summary.broken_ipv6, 1);
        assert_eq!(summary.dns_issue, 1);
        assert_eq!(summary.geo, 1);
        assert_eq!(summary.other, 1);
        assert_eq!(summary.total, 8);
        assert!(summary.summary_line_ru().contains("Требует резерв: 1"));

        let report = PassportReport {
            schema_version: PASSPORT_SCHEMA_VERSION,
            id: "passport-1".to_owned(),
            generated_at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-test".to_owned(),
            network_label: Some("Wi-Fi Home".to_owned()),
            fast: false,
            summary,
            targets,
            recommendations: vec!["Нужен резервный туннель".to_owned()],
            notes: vec!["Заметка".to_owned()],
        };
        assert_eq!(report.reserve_names(), vec!["Цель c".to_owned()]);
        let json = serde_json::to_string(&report).unwrap();
        let back: PassportReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
        let history = report.history_entry();
        assert_eq!(history.id, report.id);
        assert_eq!(history.summary, report.summary);

        let txt = render_passport_txt(&report);
        assert!(txt.contains("Паспорт сети Perehod"));
        assert!(txt.contains("Wi-Fi Home (np-test)"));
        assert!(txt.contains("Требует резерв: Цель c"));
        assert!(txt.contains("а не аудит всего интернета"));
    }

    #[test]
    fn export_format_parsing_and_filename_and_old_json() {
        assert_eq!(PassportExportFormat::default(), PassportExportFormat::Json);
        assert_eq!(
            PassportExportFormat::parse("JSON"),
            Some(PassportExportFormat::Json)
        );
        assert_eq!(
            PassportExportFormat::parse("txt"),
            Some(PassportExportFormat::Txt)
        );
        assert_eq!(PassportExportFormat::parse("pdf"), None);
        let bad = serde_json::from_str::<PassportExportFormat>("\"pdf\"");
        assert!(bad.is_err());
        assert!(bad.unwrap_err().to_string().contains("json или txt"));

        let report = PassportReport {
            id: "passport-123/../x".to_owned(),
            ..PassportReport::default()
        };
        assert_eq!(
            passport_export_filename(&report, PassportExportFormat::Txt),
            "passport-123x.txt"
        );
        assert_eq!(
            passport_export_filename(&PassportReport::default(), PassportExportFormat::Json),
            "passport.json"
        );

        // Минимальный старый/частичный JSON читается с дефолтами.
        let minimal: PassportReport = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal.schema_version, 0);
        assert!(minimal.targets.is_empty());
        assert!(minimal.recommendations.is_empty());
        assert_eq!(minimal.summary.total, 0);
        let target: PassportTargetReport = serde_json::from_str("{}").unwrap();
        assert_eq!(target.verdict, PassportVerdict::Unknown);
        assert_eq!(target.blocker, BlockerClass::Unknown);
    }
}
