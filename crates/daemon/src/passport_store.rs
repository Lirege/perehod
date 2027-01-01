//! Кэш «Интернет-паспорта» по сетевым профилям (M6.2, T6.2.6):
//! `%ProgramData%\Perehod\passport\<network_id>.json`.
//!
//! - имя файла — нормализованный id сети (`[A-Za-z0-9_-]{1,64}`, иначе
//!   `unknown`) — защита от path traversal;
//! - в файле хранятся последние [`MAX_PASSPORT_HISTORY`] отчёта (новые первыми),
//!   размер файла ≤ [`MAX_PASSPORT_CACHE_BYTES`] (256 КиБ), отчёта ≤
//!   [`MAX_PASSPORT_REPORT_BYTES`] (128 КиБ);
//! - запись атомарная (temp в том же каталоге + `sync_all` + rename);
//! - битый JSON/чужая версия/несовпадение сети → `None` без падения;
//! - при смене сети используется свой файл; при отсутствии сети — `unknown.json`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use perehod_common::{
    DaemonPaths, ErrorBody, ErrorCode, PassportCacheFile, PassportHistoryEntry, PassportReport,
    MAX_PASSPORT_CACHE_BYTES, MAX_PASSPORT_HISTORY, MAX_PASSPORT_REPORT_BYTES,
    PASSPORT_SCHEMA_VERSION,
};
use perehod_core::passport::normalize_network_id;
use thiserror::Error;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка операций кэша паспорта (сообщения по-русски, без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PassportStoreError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы паспорта ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки.
        reason: String,
    },
    /// Ошибка сериализации/десериализации JSON.
    #[error("ошибка JSON паспорта: {0}")]
    Json(String),
    /// Отчёт или файл кэша превышает лимит размера.
    #[error("паспорт превышает лимит {limit} байт ({bytes} байт)")]
    TooLarge {
        /// Фактический размер, байт.
        bytes: usize,
        /// Лимит, байт.
        limit: usize,
    },
}

impl PassportStoreError {
    /// Код ошибки IPC: `internal` для I/O/JSON/лимита.
    pub fn error_code(&self) -> ErrorCode {
        ErrorCode::Internal
    }

    /// Безопасное тело ошибки IPC.
    pub fn to_error_body(&self) -> ErrorBody {
        ErrorBody::new(self.error_code(), self.to_string())
    }
}

fn io_error(path: &Path, error: io::Error) -> PassportStoreError {
    PassportStoreError::Io {
        path: path.display().to_string(),
        reason: error.to_string(),
    }
}

fn temp_path(dir: &Path, label: &str) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    dir.join(format!(".{label}-{}-{counter}.tmp", std::process::id()))
}

/// Атомарная запись файла: temp в том же каталоге + `sync_all` + rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), PassportStoreError> {
    let Some(parent) = path.parent() else {
        return Err(PassportStoreError::Io {
            path: path.display().to_string(),
            reason: "нет родительского каталога".to_owned(),
        });
    };
    fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
    let label = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("passport");
    let temp = temp_path(parent, label);
    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(io_error(&temp, error));
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(path, error));
    }
    Ok(())
}

/// Хранилище кэша паспортов (файлы по сетям); не `Sync`, доступ через мьютекс.
#[derive(Debug, Clone)]
pub struct PassportStore {
    dir: PathBuf,
}

impl PassportStore {
    /// Открывает хранилище в `%ProgramData%\Perehod\passport`.
    pub fn open(paths: &DaemonPaths) -> Self {
        Self {
            dir: paths.passport_dir(),
        }
    }

    /// Открывает хранилище в заданном каталоге (для тестов).
    pub fn open_at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Каталог кэша.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Путь к файлу кэша сети (id нормализуется; небезопасный → `unknown`).
    pub fn cache_path(&self, network_id: &str) -> PathBuf {
        let id = normalize_network_id(network_id);
        self.dir.join(format!("{id}.json"))
    }

    fn read_cache(&self, network_id: &str) -> Option<PassportCacheFile> {
        let id = normalize_network_id(network_id);
        let path = self.dir.join(format!("{id}.json"));
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => {
                tracing::warn!("passport: не удалось прочитать метаданные кэша: {error}");
                return None;
            }
        };
        if metadata.len() > MAX_PASSPORT_CACHE_BYTES as u64 {
            tracing::warn!(
                "passport: файл кэша сети {id} превышает лимит {} байт — игнорируется",
                MAX_PASSPORT_CACHE_BYTES
            );
            return None;
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!("passport: не удалось прочитать кэш сети {id}: {error}");
                return None;
            }
        };
        let mut cache: PassportCacheFile = match serde_json::from_str(&text) {
            Ok(cache) => cache,
            Err(error) => {
                tracing::warn!("passport: кэш сети {id} повреждён: {error}");
                return None;
            }
        };
        if cache.schema_version != PASSPORT_SCHEMA_VERSION
            || cache.network_profile_id != id
            || cache.reports.is_empty()
        {
            tracing::warn!("passport: кэш сети {id} несовместим или пуст — игнорируется");
            return None;
        }
        cache.reports.retain(|report| {
            report.schema_version == PASSPORT_SCHEMA_VERSION && !report.id.is_empty()
        });
        if cache.reports.is_empty() {
            return None;
        }
        cache.reports.truncate(MAX_PASSPORT_HISTORY);
        Some(cache)
    }

    /// Последний отчёт паспорта для сети (или `None`, если кэша нет/он битый).
    pub fn latest(&self, network_id: &str) -> Option<PassportReport> {
        self.read_cache(network_id)
            .and_then(|cache| cache.reports.into_iter().next())
    }

    /// История отчётов сети (сводки, новые первыми, ≤ [`MAX_PASSPORT_HISTORY`]).
    pub fn history(&self, network_id: &str) -> Vec<PassportHistoryEntry> {
        self.read_cache(network_id)
            .map(|cache| {
                cache
                    .reports
                    .iter()
                    .map(PassportReport::history_entry)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Сохраняет отчёт в кэш сети (новый первым, хранятся последние 3).
    pub fn save(
        &self,
        network_id: &str,
        report: &PassportReport,
    ) -> Result<(), PassportStoreError> {
        let id = normalize_network_id(network_id);
        let report_bytes = serde_json::to_vec(report)
            .map_err(|error| PassportStoreError::Json(error.to_string()))?;
        if report_bytes.len() > MAX_PASSPORT_REPORT_BYTES {
            return Err(PassportStoreError::TooLarge {
                bytes: report_bytes.len(),
                limit: MAX_PASSPORT_REPORT_BYTES,
            });
        }
        let mut reports = self
            .read_cache(&id)
            .map(|cache| cache.reports)
            .unwrap_or_default();
        reports.retain(|existing| existing.id != report.id);
        reports.insert(0, report.clone());
        reports.truncate(MAX_PASSPORT_HISTORY);
        let mut cache = PassportCacheFile {
            schema_version: PASSPORT_SCHEMA_VERSION,
            network_profile_id: id.clone(),
            reports,
        };
        loop {
            let bytes = serde_json::to_vec(&cache)
                .map_err(|error| PassportStoreError::Json(error.to_string()))?;
            if bytes.len() <= MAX_PASSPORT_CACHE_BYTES {
                return write_atomic(&self.dir.join(format!("{id}.json")), &bytes);
            }
            if cache.reports.len() <= 1 {
                return Err(PassportStoreError::TooLarge {
                    bytes: bytes.len(),
                    limit: MAX_PASSPORT_CACHE_BYTES,
                });
            }
            cache.reports.pop();
        }
    }

    /// Удаляет кэш сети; возвращает `true`, если файл существовал.
    pub fn invalidate(&self, network_id: &str) -> Result<bool, PassportStoreError> {
        let id = normalize_network_id(network_id);
        let path = self.dir.join(format!("{id}.json"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io_error(&path, error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{
        BlockerClass, PassportSummary, PassportTargetReport, PassportVerdict,
        PASSPORT_UNKNOWN_NETWORK_ID,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "perehod-passport-store-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_report(id: &str, network: &str) -> PassportReport {
        let target = PassportTargetReport {
            id: "youtube-web".to_owned(),
            name: "YouTube".to_owned(),
            service_id: Some("youtube".to_owned()),
            custom: false,
            target: "www.youtube.com".to_owned(),
            blocker: BlockerClass::OkDirect,
            verdict: PassportVerdict::Ok,
            note_ru: "Доступ работает".to_owned(),
            latency_ms: Some(80),
            evidence_short: Some("HTTP 200".to_owned()),
        };
        let summary = PassportSummary {
            direct_ok: 1,
            total: 1,
            ..PassportSummary::default()
        };
        PassportReport {
            schema_version: PASSPORT_SCHEMA_VERSION,
            id: id.to_owned(),
            generated_at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: network.to_owned(),
            network_label: Some("Wi-Fi Home".to_owned()),
            fast: false,
            summary,
            targets: vec![target],
            recommendations: vec!["Всё работает".to_owned()],
            notes: Vec::new(),
        }
    }

    #[test]
    fn save_latest_history_and_per_network_isolation() {
        let dir = temp_dir("history");
        let store = PassportStore::open_at(&dir);
        assert!(store.latest("np-a").is_none());
        assert!(store.history("np-a").is_empty());

        for index in 1..=4 {
            let report = sample_report(&format!("passport-{index}"), "np-a");
            store.save("np-a", &report).expect("сохранение");
        }
        let latest = store.latest("np-a").expect("последний отчёт");
        assert_eq!(latest.id, "passport-4");
        let history = store.history("np-a");
        assert_eq!(history.len(), MAX_PASSPORT_HISTORY);
        assert_eq!(history[0].id, "passport-4");
        assert_eq!(history[1].id, "passport-3");
        assert_eq!(history[2].id, "passport-2");
        assert_eq!(history[0].summary.direct_ok, 1);

        // Другая сеть — свой кэш; неизвестная/небезопасная сеть → unknown.json.
        let other = sample_report("passport-other", "np-b");
        store.save("np-b", &other).expect("сохранение b");
        assert_eq!(store.latest("np-b").unwrap().id, "passport-other");
        assert_eq!(store.latest("np-a").unwrap().id, "passport-4");
        assert!(store.cache_path("../escape").ends_with("unknown.json"));
        assert!(store.cache_path("np bad/id").ends_with("unknown.json"));
        assert!(dir.join("np-a.json").exists());
        assert!(dir.join("np-b.json").exists());

        // Повторное сохранение того же id не дублирует историю.
        store
            .save("np-a", &sample_report("passport-4", "np-a"))
            .unwrap();
        assert_eq!(store.history("np-a").len(), MAX_PASSPORT_HISTORY);
        assert_eq!(store.history("np-a")[0].id, "passport-4");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_network_and_invalidate() {
        let dir = temp_dir("unknown");
        let store = PassportStore::open_at(&dir);
        let report = sample_report("passport-u", PASSPORT_UNKNOWN_NETWORK_ID);
        store.save("", &report).unwrap();
        assert_eq!(
            store.latest("нет сети").map(|report| report.id),
            Some("passport-u".to_owned())
        );
        assert!(store.invalidate("").unwrap());
        assert!(!store.invalidate("").unwrap());
        assert!(store.latest("unknown").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_oversized_and_wrong_schema_are_ignored() {
        let dir = temp_dir("corrupt");
        let store = PassportStore::open_at(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("np-badjson.json"), "{ not json").unwrap();
        assert!(store.latest("np-badjson").is_none());

        let mut wrong = sample_report("passport-w", "np-wrong");
        wrong.schema_version = 99;
        fs::write(
            dir.join("np-wrong.json"),
            serde_json::to_vec(&PassportCacheFile {
                schema_version: 99,
                network_profile_id: "np-wrong".to_owned(),
                reports: vec![wrong],
            })
            .unwrap(),
        )
        .unwrap();
        assert!(store.latest("np-wrong").is_none());

        let mismatch = serde_json::to_vec(&PassportCacheFile {
            schema_version: PASSPORT_SCHEMA_VERSION,
            network_profile_id: "np-other".to_owned(),
            reports: vec![sample_report("passport-m", "np-other")],
        })
        .unwrap();
        fs::write(dir.join("np-mismatch.json"), mismatch).unwrap();
        assert!(store.latest("np-mismatch").is_none());

        // Файл больше лимита кэша игнорируется.
        let big = vec![b' '; MAX_PASSPORT_CACHE_BYTES + 1];
        fs::write(dir.join("np-big.json"), big).unwrap();
        assert!(store.latest("np-big").is_none());

        // Битый кэш перезаписывается новым сохранением.
        store
            .save("np-badjson", &sample_report("passport-new", "np-badjson"))
            .unwrap();
        assert_eq!(
            store.latest("np-badjson").unwrap().id,
            "passport-new".to_owned()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_report_is_rejected_and_cache_fits_limit() {
        let dir = temp_dir("limits");
        let store = PassportStore::open_at(&dir);
        let mut huge = sample_report("passport-huge", "np-huge");
        huge.notes = vec!["x".repeat(200); 12];
        huge.recommendations = vec!["y".repeat(200); 12];
        // Много целей, чтобы отчёт превысил 128 КиБ (в обход core-лимита).
        huge.targets = (0..600)
            .map(|index| PassportTargetReport {
                id: format!("t-{index}"),
                name: "Название цели ".repeat(8),
                service_id: Some("service".to_owned()),
                custom: false,
                target: format!("target-{index}.example.com"),
                blocker: BlockerClass::Unknown,
                verdict: PassportVerdict::Unknown,
                note_ru: "Причина не определена ".repeat(8),
                latency_ms: Some(index),
                evidence_short: Some("Доказательство ".repeat(10)),
            })
            .collect();
        let error = store.save("np-huge", &huge).unwrap_err();
        assert!(matches!(error, PassportStoreError::TooLarge { .. }));
        assert!(error.to_string().contains("131072"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }
}
