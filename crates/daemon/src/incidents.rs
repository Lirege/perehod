//! «Чёрный ящик» инцидентов: атомарная запись
//! `%ProgramData%\Perehod\incidents\incident-<UTC timestamp>.json` (≤ 64 КиБ),
//! ротация до 20 последних файлов, редакция секретов.
//!
//! Модуль не читает `proxy.log` и секреты: хвост лога формирует демон из
//! кольцевого буфера уже отредактированных сообщений, а [`write_incident`]
//! дополнительно прогоняет сообщение и хвост через
//! [`perehod_common::redact::redact_text`].

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use perehod_common::{redact::redact_text, IncidentAction, IncidentOutcome, IncidentRecord};
use serde::Serialize;
use thiserror::Error;

use crate::util::format_file_timestamp;

/// Максимальное число хранимых файлов инцидентов.
pub const MAX_INCIDENTS: usize = 20;
/// Максимальный размер файла инцидента, байт (64 КиБ).
pub const MAX_INCIDENT_BYTES: usize = 64 * 1024;
/// Максимальное число строк лога в инциденте.
pub const INCIDENT_LOG_TAIL_LINES: usize = 20;

/// Ошибка записи инцидента.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IncidentError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы инцидента ({path}): {reason}")]
    Io {
        /// Путь.
        path: String,
        /// Описание ошибки без секретов.
        reason: String,
    },
    /// Ошибка сериализации JSON.
    #[error("ошибка сериализации инцидента: {0}")]
    Json(String),
}

/// Краткая сводка инцидента для отчёта (без хвоста лога/проб).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncidentSummary {
    /// Имя файла (идентификатор инцидента).
    pub id: String,
    /// Время события (RFC3339 UTC).
    pub at: String,
    /// Действие.
    pub action: IncidentAction,
    /// Исход.
    pub outcome: IncidentOutcome,
    /// Активная стратегия.
    pub active_strategy: Option<String>,
    /// Кандидат.
    pub candidate: Option<String>,
    /// Профиль сети (id).
    pub network_id: Option<String>,
}

/// Компактная метка времени UTC для имени файла: `YYYYMMDDTHHMMSSZ`.
pub fn format_incident_stamp(time: SystemTime) -> String {
    let base = format_file_timestamp(time).replace('-', "T");
    format!("{base}Z")
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    }
}

/// Разбор `YYYYMMDDTHHMMSSZ` в Unix-секунды.
fn parse_stamp_seconds(stamp: &str) -> Option<i64> {
    if stamp.len() != 16 || !stamp.ends_with('Z') {
        return None;
    }
    let bytes = stamp.as_bytes();
    if bytes[8] != b'T' {
        return None;
    }
    let year: i64 = stamp[0..4].parse().ok()?;
    let month: u32 = stamp[4..6].parse().ok()?;
    let day: u32 = stamp[6..8].parse().ok()?;
    let hour: u32 = stamp[9..11].parse().ok()?;
    let minute: u32 = stamp[11..13].parse().ok()?;
    let second: u32 = stamp[13..15].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

/// Дни от 1970-01-01 (обратный алгоритму Howard Hinnant).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_incident_filename(name: &str) -> Option<(i64, u32)> {
    let rest = name.strip_prefix("incident-")?;
    let rest = rest.strip_suffix(".json")?;
    let (stamp, suffix) = match rest.split_once('-') {
        Some((stamp, suffix)) => (stamp, suffix.parse::<u32>().ok()?),
        None => (rest, 0),
    };
    let seconds = parse_stamp_seconds(stamp)?;
    Some((seconds, suffix))
}

/// Чистая функция: готовит JSON-байты инцидента (с редакцией и лимитом 64 КиБ).
pub fn render_incident(record: &IncidentRecord) -> Result<Vec<u8>, IncidentError> {
    let mut sanitized = record.clone();
    sanitized.message = sanitized.message.as_deref().map(redact_text);
    let mut tail: Vec<String> = sanitized
        .log_tail
        .iter()
        .map(|line| redact_text(line))
        .collect();
    if tail.len() > INCIDENT_LOG_TAIL_LINES {
        tail = tail.split_off(tail.len() - INCIDENT_LOG_TAIL_LINES);
    }
    sanitized.log_tail = tail;
    loop {
        let mut bytes = serde_json::to_vec_pretty(&sanitized)
            .map_err(|error| IncidentError::Json(error.to_string()))?;
        bytes.push(b'\n');
        if bytes.len() <= MAX_INCIDENT_BYTES {
            return Ok(bytes);
        }
        if !sanitized.log_tail.is_empty() {
            // Сначала отбрасываем самые старые строки лога, затем сообщение/пробы.
            let drop_count = (sanitized.log_tail.len() / 2).max(1);
            sanitized.log_tail.drain(0..drop_count);
            continue;
        }
        if sanitized.message.is_some() {
            sanitized.message = None;
            continue;
        }
        if !sanitized.probes.is_empty() {
            sanitized.probes.remove(0);
            continue;
        }
        // Крайний случай (аномально длинные поля): усекаем строковые поля.
        if sanitized.at.len() > 64 {
            sanitized.at.truncate(64);
        }
        for value in sanitized.engine_versions.values_mut() {
            if value.len() > 128 {
                value.truncate(128);
            }
        }
        let bytes = serde_json::to_vec_pretty(&sanitized)
            .map_err(|error| IncidentError::Json(error.to_string()))?;
        if bytes.len() < MAX_INCIDENT_BYTES {
            let mut bytes = bytes;
            bytes.push(b'\n');
            return Ok(bytes);
        }
        // Не должно случаться на реальных данных; возвращаем безопасный минимум.
        let fallback = IncidentRecord::default();
        let mut bytes = serde_json::to_vec_pretty(&fallback)
            .map_err(|error| IncidentError::Json(error.to_string()))?;
        bytes.push(b'\n');
        return Ok(bytes);
    }
}

/// Записывает инцидент атомарно (temp + sync + rename) и ротирует каталог до
/// [`MAX_INCIDENTS`] последних файлов. Возвращает путь к созданному файлу.
pub fn write_incident(
    dir: &Path,
    record: &IncidentRecord,
    now: SystemTime,
) -> Result<PathBuf, IncidentError> {
    fs::create_dir_all(dir).map_err(|error| IncidentError::Io {
        path: dir.display().to_string(),
        reason: error.to_string(),
    })?;
    let bytes = render_incident(record)?;
    let stamp = format_incident_stamp(now);
    let mut path = dir.join(format!("incident-{stamp}.json"));
    let mut suffix = 1u32;
    while path.exists() && suffix < 10_000 {
        path = dir.join(format!("incident-{stamp}-{suffix}.json"));
        suffix += 1;
    }
    let temp = dir.join(format!(
        ".incident-{stamp}-{}-{}.tmp",
        std::process::id(),
        suffix
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(IncidentError::Io {
            path: dir.display().to_string(),
            reason: error.to_string(),
        });
    }
    if let Err(error) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(IncidentError::Io {
            path: path.display().to_string(),
            reason: error.to_string(),
        });
    }
    let _ = prune_incidents(dir, MAX_INCIDENTS);
    Ok(path)
}

fn incident_files(dir: &Path) -> Vec<(i64, u32, PathBuf)> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some((seconds, suffix)) = parse_incident_filename(name) else {
            continue;
        };
        let path = entry.path();
        if path.is_file() {
            files.push((seconds, suffix, path));
        }
    }
    files.sort_by_key(|(seconds, suffix, _)| (*seconds, *suffix));
    files
}

/// Удаляет старые инциденты, оставляя `keep` последних. Ошибки игнорируются.
pub fn prune_incidents(dir: &Path, keep: usize) -> usize {
    let files = incident_files(dir);
    if files.len() <= keep {
        return 0;
    }
    let remove_count = files.len() - keep;
    let mut removed = 0;
    for (_, _, path) in files.into_iter().take(remove_count) {
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Считает инциденты за последние 24 часа относительно `now`. Битый каталог/файлы
/// не ломают подсчёт (возвращается 0/частичный результат).
pub fn count_incidents_24h(dir: &Path, now: SystemTime) -> u32 {
    let now_seconds = unix_seconds(now);
    let cutoff = now_seconds.saturating_sub(24 * 60 * 60);
    incident_files(dir)
        .into_iter()
        .filter(|(seconds, _, _)| *seconds >= cutoff && *seconds <= now_seconds + 60)
        .count() as u32
}

/// Последние `limit` инцидентов в виде сводок (для отчёта; битые файлы
/// пропускаются). Хвост лога/пробы в сводку не попадают.
pub fn recent_incident_summaries(dir: &Path, limit: usize) -> Vec<IncidentSummary> {
    let mut files = incident_files(dir);
    files.sort_by_key(|(seconds, suffix, _)| (*seconds, *suffix));
    let mut summaries = Vec::new();
    for (_, _, path) in files.into_iter().rev().take(limit) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<IncidentRecord>(&text) else {
            continue;
        };
        let id = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        summaries.push(IncidentSummary {
            id,
            at: record.at,
            action: record.action,
            outcome: record.outcome,
            active_strategy: record.active_strategy,
            candidate: record.candidate,
            network_id: record.network.id,
        });
    }
    summaries.reverse();
    summaries
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{IncidentNetwork, IncidentProbe, ProbeClass};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-incidents-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_record(at: &str) -> IncidentRecord {
        IncidentRecord {
            at: at.to_owned(),
            schema_version: 1,
            network: IncidentNetwork {
                id: Some("np-12345678".to_owned()),
                label: Some("Домашний Wi-Fi".to_owned()),
            },
            active_strategy: Some("alpha".to_owned()),
            candidate: Some("beta".to_owned()),
            probes: vec![IncidentProbe {
                service: "youtube".to_owned(),
                probe: "canary".to_owned(),
                status: "fail".to_owned(),
                class: Some(ProbeClass::Timeout),
                latency_ms: Some(3000),
                mbps: None,
            }],
            action: IncidentAction::CanaryFailure,
            outcome: IncidentOutcome::SwitchedStandby,
            message: Some("переключение на standby".to_owned()),
            engine_versions: BTreeMap::from([("zapret".to_owned(), "2.0.0".to_owned())]),
            log_tail: vec!["INFO канарейка зелёная".to_owned()],
        }
    }

    #[test]
    fn stamp_roundtrip_and_parse() {
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        assert_eq!(format_incident_stamp(t), "20261227T100000Z");
        assert_eq!(
            parse_incident_filename("incident-20261227T100000Z.json"),
            Some((1_798_365_600, 0))
        );
        assert_eq!(
            parse_incident_filename("incident-20261227T100000Z-2.json"),
            Some((1_798_365_600, 2))
        );
        assert_eq!(parse_incident_filename("incident-broken.json"), None);
        assert_eq!(parse_incident_filename("other.json"), None);
        assert_eq!(parse_stamp_seconds("20261227T100000Z"), Some(1_798_365_600));
    }

    #[test]
    fn write_incident_roundtrip_and_redacts_secrets() {
        let dir = TempDir::new("redact");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let fake_hex = "00112233445566778899aabbccddeeff";
        let mut record = sample_record("2026-12-27T10:00:00Z");
        record.message = Some(format!(
            "token=fixture-secret-token tg://proxy?server=127.0.0.1&port=1443&secret=dd{fake_hex}"
        ));
        record.log_tail = vec![format!(
            "WARN tg://proxy?server=127.0.0.1&port=1443&secret=dd{fake_hex} token=fixture-log-token"
        )];
        let path = write_incident(&dir.path, &record, now).expect("write");
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "incident-20261227T100000Z.json"
        );
        let text = fs::read_to_string(&path).expect("read");
        for secret in [
            "fixture-secret-token",
            "fixture-log-token",
            fake_hex,
            "tg://proxy?server=127.0.0.1",
        ] {
            assert!(!text.contains(secret), "секрет {secret} попал в инцидент");
        }
        assert!(text.contains("••••"));
        let parsed: IncidentRecord = serde_json::from_str(&text).expect("json");
        assert_eq!(parsed.action, IncidentAction::CanaryFailure);
        assert_eq!(parsed.outcome, IncidentOutcome::SwitchedStandby);
        assert_eq!(parsed.network.id.as_deref(), Some("np-12345678"));
        assert_eq!(
            parsed.engine_versions.get("zapret").map(String::as_str),
            Some("2.0.0")
        );
    }

    #[test]
    fn incidents_rotate_to_last_twenty() {
        let dir = TempDir::new("rotate");
        let base = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        for index in 0..25u64 {
            let now = base + std::time::Duration::from_secs(index);
            let at = crate::util::format_rfc3339(now);
            write_incident(&dir.path, &sample_record(&at), now).expect("write");
        }
        let files = incident_files(&dir.path);
        assert_eq!(files.len(), MAX_INCIDENTS);
        assert_eq!(files.first().unwrap().0, 1_798_365_600 + 5);
        assert_eq!(files.last().unwrap().0, 1_798_365_600 + 24);
        let count = count_incidents_24h(&dir.path, base + std::time::Duration::from_secs(24));
        assert_eq!(count, MAX_INCIDENTS as u32);
        // Старые (>24 ч) не считаются.
        let later =
            base + std::time::Duration::from_secs(25) + std::time::Duration::from_secs(86_400);
        assert_eq!(count_incidents_24h(&dir.path, later), 0);
    }

    #[test]
    fn incident_size_is_capped_and_keeps_latest_log_lines() {
        let dir = TempDir::new("size");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let mut record = sample_record("2026-12-27T10:00:00Z");
        record.log_tail = (0..20)
            .map(|index| format!("line-{index:02} {}", "x".repeat(5_000)))
            .collect();
        let path = write_incident(&dir.path, &record, now).expect("write");
        let bytes = fs::read(&path).expect("read bytes");
        assert!(bytes.len() <= MAX_INCIDENT_BYTES);
        let parsed: IncidentRecord = serde_json::from_slice(&bytes).expect("json");
        assert!(parsed.log_tail.len() <= INCIDENT_LOG_TAIL_LINES);
    }

    #[test]
    fn broken_directory_does_not_panic() {
        let dir = TempDir::new("broken");
        let file_path = dir.path.join("incidents");
        fs::write(&file_path, b"not a directory").expect("file");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let result = write_incident(&file_path, &sample_record("2026-12-27T10:00:00Z"), now);
        assert!(matches!(result, Err(IncidentError::Io { .. })));
        assert_eq!(count_incidents_24h(&file_path, now), 0);
        assert_eq!(prune_incidents(&file_path, 20), 0);
        assert!(recent_incident_summaries(&file_path, 5).is_empty());
    }

    #[test]
    fn recent_summaries_skip_broken_files() {
        let dir = TempDir::new("summary");
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        write_incident(&dir.path, &sample_record("2026-12-27T10:00:00Z"), now).expect("write");
        fs::write(dir.path.join("incident-20261227T100001Z.json"), b"{broken")
            .expect("broken file");
        let summaries = recent_incident_summaries(&dir.path, 10);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].action, IncidentAction::CanaryFailure);
        assert_eq!(summaries[0].active_strategy.as_deref(), Some("alpha"));
    }
}
