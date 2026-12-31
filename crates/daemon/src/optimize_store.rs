//! Хранилище оптимизатора M6.1 (T6.1.7b): `%ProgramData%\Perehod\optimization\`:
//! - `history.jsonl` — терминальные [`OptimizeRecord`] (`Kept`/`RolledBack`/
//!   `RollbackFailed`) по одной строке JSON; append с ротацией при > 2 МиБ
//!   (`history.jsonl.1`, `history.jsonl.2`), лимиты: не более 200 записей и
//!   30 дней по `finished_at`/`applied_at`; при превышении лимитов/битых
//!   строках/дубликатах id файл атомарно переписывается (компактация);
//! - `pending.json` — текущая незавершённая запись (`Applying`/`PendingKeep`)
//!   в формате `{"schema_version":1,"record":{...}}`, атомарная запись
//!   temp + `sync_all` + rename; удаляется при завершении/откате.
//!
//! При чтении битые строки/файлы и чужая версия схемы пропускаются с
//! `tracing::warn` (без падения). Секретов в записях нет. Конкурентный доступ
//! обеспечивает мьютекс владельца (`DaemonShared.optimize`); сам
//! [`OptimizeStore`] не является `Sync`.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use perehod_common::{DaemonPaths, ErrorBody, ErrorCode, OptimizeRecord};
use perehod_core::parse_rfc3339_utc_seconds;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Порог ротации `history.jsonl` по умолчанию, байт (2 МиБ).
pub const DEFAULT_MAX_OPTIMIZE_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Максимальное число хранимых записей истории по умолчанию (200).
pub const DEFAULT_MAX_OPTIMIZE_RECORDS: usize = 200;
/// Срок хранения записей по умолчанию, дней (30).
pub const DEFAULT_MAX_OPTIMIZE_AGE_DAYS: u64 = 30;
/// Версия схемы `pending.json`.
pub const OPTIMIZE_PENDING_SCHEMA_VERSION: u32 = 1;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ограничения хранилища оптимизаций (параметризуется для тестов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizeLimits {
    /// Порог ротации `history.jsonl`, байт (по умолчанию 2 МиБ).
    pub max_file_bytes: u64,
    /// Максимум хранимых записей (по умолчанию 200).
    pub max_records: usize,
    /// Срок хранения по `finished_at`/`applied_at`, дней (по умолчанию 30).
    pub max_age_days: u64,
}

impl Default for OptimizeLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_OPTIMIZE_FILE_BYTES,
            max_records: DEFAULT_MAX_OPTIMIZE_RECORDS,
            max_age_days: DEFAULT_MAX_OPTIMIZE_AGE_DAYS,
        }
    }
}

/// Ошибка операций хранилища оптимизаций (сообщения по-русски, без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OptimizeStoreError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы оптимизаций ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки.
        reason: String,
    },
    /// Ошибка сериализации/десериализации JSON.
    #[error("ошибка JSON оптимизаций: {0}")]
    Json(String),
    /// Попытка записать в историю незавершённую запись.
    #[error("запись оптимизации «{0}» ещё не завершена")]
    NotFinished(String),
}

impl OptimizeStoreError {
    /// Код ошибки IPC (`internal` для I/O/JSON, `bad_request` для состояния).
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::NotFinished(_) => ErrorCode::BadRequest,
            Self::Io { .. } | Self::Json(_) => ErrorCode::Internal,
        }
    }

    /// Безопасное тело ошибки IPC.
    pub fn to_error_body(&self) -> ErrorBody {
        ErrorBody::new(self.error_code(), self.to_string())
    }
}

fn io_error(path: &Path, error: io::Error) -> OptimizeStoreError {
    OptimizeStoreError::Io {
        path: path.display().to_string(),
        reason: error.to_string(),
    }
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn temp_path(dir: &Path, label: &str) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    dir.join(format!(".{label}-{}-{counter}.tmp", std::process::id()))
}

/// Атомарная запись файла: temp в том же каталоге + `sync_all` + rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), OptimizeStoreError> {
    let Some(parent) = path.parent() else {
        return Err(OptimizeStoreError::Io {
            path: path.display().to_string(),
            reason: "нет родительского каталога".to_owned(),
        });
    };
    fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
    let label = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("optimization");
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

fn sync_file(path: &Path) -> Result<(), OptimizeStoreError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| io_error(path, error))?;
    file.sync_all().map_err(|error| io_error(path, error))
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingFile {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    record: Option<OptimizeRecord>,
}

/// Хранилище оптимизаций в каталоге `optimization/`.
#[derive(Debug)]
pub struct OptimizeStore {
    dir: PathBuf,
    limits: OptimizeLimits,
    records: Vec<OptimizeRecord>,
}

impl OptimizeStore {
    /// Открывает хранилище в `%ProgramData%\Perehod\optimization` с лимитами
    /// по умолчанию.
    pub fn open(paths: &DaemonPaths) -> Self {
        Self::open_at(paths.optimization_dir(), OptimizeLimits::default())
    }

    /// Открывает хранилище в явном каталоге с заданными лимитами (для тестов).
    pub fn open_at(dir: impl Into<PathBuf>, limits: OptimizeLimits) -> Self {
        let mut store = Self {
            dir: dir.into(),
            limits,
            records: Vec::new(),
        };
        if let Err(error) = fs::create_dir_all(&store.dir) {
            tracing::warn!(
                "optimize: не удалось создать каталог {}: {error}",
                store.dir.display()
            );
        }
        store.load(SystemTime::now());
        store
    }

    /// Каталог хранилища.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Ограничения хранилища.
    pub fn limits(&self) -> &OptimizeLimits {
        &self.limits
    }

    /// Путь к `history.jsonl`.
    pub fn history_file(&self) -> PathBuf {
        self.dir.join(perehod_common::OPTIMIZATION_HISTORY_FILE)
    }

    /// Путь к архиву ротации `history.jsonl.<n>` (`n` = 1 или 2).
    pub fn rotated_file(&self, index: u32) -> PathBuf {
        self.dir.join(format!(
            "{}.{index}",
            perehod_common::OPTIMIZATION_HISTORY_FILE
        ))
    }

    /// Путь к `pending.json`.
    pub fn pending_file(&self) -> PathBuf {
        self.dir.join(perehod_common::OPTIMIZATION_PENDING_FILE)
    }

    /// Число записей истории в памяти (≤ `max_records`).
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Пуста ли история.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn load(&mut self, now: SystemTime) {
        let mut collected: Vec<OptimizeRecord> = Vec::new();
        let mut needs_compact = false;
        // Порядок от старых к новым: .2 → .1 → history.jsonl.
        let files = [
            self.rotated_file(2),
            self.rotated_file(1),
            self.history_file(),
        ];
        for path in &files {
            let text = match fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    tracing::warn!(
                        "optimize: не удалось прочитать {}: {error} — файл пропущен",
                        path.display()
                    );
                    continue;
                }
            };
            for (index, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<OptimizeRecord>(line) {
                    Ok(record) => {
                        if record.id.trim().is_empty() || record.state.is_pending() {
                            tracing::warn!(
                                "optimize: {}:{} — некорректный id или незавершённая запись в истории, строка пропущена",
                                path.display(),
                                index + 1
                            );
                            needs_compact = true;
                            continue;
                        }
                        let timestamp = record
                            .finished_at
                            .as_deref()
                            .or(Some(record.applied_at.as_str()));
                        if timestamp.and_then(parse_rfc3339_utc_seconds).is_none() {
                            tracing::warn!(
                                "optimize: {}:{} — некорректная метка времени, строка пропущена",
                                path.display(),
                                index + 1
                            );
                            needs_compact = true;
                            continue;
                        }
                        collected.push(record);
                    }
                    Err(error) => {
                        tracing::warn!(
                            "optimize: пропущена битая строка {}:{}: {error}",
                            path.display(),
                            index + 1
                        );
                        needs_compact = true;
                    }
                }
            }
        }
        // Дубликаты id: оставляем последнее (самое свежее) вхождение.
        let mut seen: HashSet<String> = HashSet::new();
        let mut deduped_rev: Vec<OptimizeRecord> = Vec::with_capacity(collected.len());
        for record in collected.into_iter().rev() {
            if seen.insert(record.id.clone()) {
                deduped_rev.push(record);
            } else {
                needs_compact = true;
            }
        }
        deduped_rev.reverse();
        let mut records = deduped_rev;

        // Удаляем записи старше max_age_days по finished_at/applied_at.
        let now_secs = unix_seconds(now);
        let max_age_secs =
            i64::try_from(self.limits.max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let before = records.len();
        records.retain(|record| {
            let timestamp = record
                .finished_at
                .as_deref()
                .unwrap_or(record.applied_at.as_str());
            match parse_rfc3339_utc_seconds(timestamp) {
                Some(at) => now_secs.saturating_sub(at) <= max_age_secs,
                None => false,
            }
        });
        if records.len() != before {
            needs_compact = true;
        }
        if records.len() > self.limits.max_records {
            let excess = records.len() - self.limits.max_records;
            records.drain(0..excess);
            needs_compact = true;
        }
        self.records = records;
        if needs_compact {
            if let Err(error) = self.compact() {
                tracing::warn!("optimize: не удалось уплотнить history.jsonl: {error}");
            }
        }
    }

    /// Переписывает `history.jsonl` из памяти (temp + sync + rename) и удаляет `.1`/`.2`.
    fn compact(&mut self) -> Result<(), OptimizeStoreError> {
        let history_path = self.history_file();
        fs::create_dir_all(&self.dir).map_err(|error| io_error(&self.dir, error))?;
        let mut bytes: Vec<u8> = Vec::new();
        for record in &self.records {
            let line = serde_json::to_vec(record)
                .map_err(|error| OptimizeStoreError::Json(error.to_string()))?;
            bytes.extend_from_slice(&line);
            bytes.push(b'\n');
        }
        write_atomic(&history_path, &bytes)?;
        for index in [1u32, 2] {
            let rotated = self.rotated_file(index);
            match fs::remove_file(&rotated) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(
                        "optimize: не удалось удалить архив {}: {error}",
                        rotated.display()
                    );
                }
            }
        }
        Ok(())
    }

    /// Ротация: `.2` удаляется (его записи убираются из памяти), `.1` → `.2`,
    /// `history.jsonl` → `.1`; перед переименованием текущий файл синхронизируется.
    fn rotate(&mut self) -> Result<(), OptimizeStoreError> {
        let current = self.history_file();
        let metadata = match fs::metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error(&current, error)),
        };
        if metadata.len() == 0 {
            return Ok(());
        }
        sync_file(&current)?;
        let second = self.rotated_file(2);
        if second.exists() {
            let mut dropped_ids: HashSet<String> = HashSet::new();
            match fs::read_to_string(&second) {
                Ok(text) => {
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() {
                            continue;
                        }
                        if let Ok(record) = serde_json::from_str::<OptimizeRecord>(line) {
                            dropped_ids.insert(record.id);
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        "optimize: не удалось прочитать {} перед ротацией: {error}",
                        second.display()
                    );
                }
            }
            fs::remove_file(&second).map_err(|error| io_error(&second, error))?;
            if !dropped_ids.is_empty() {
                self.records
                    .retain(|record| !dropped_ids.contains(&record.id));
            }
        }
        let first = self.rotated_file(1);
        if first.exists() {
            fs::rename(&first, &second).map_err(|error| io_error(&first, error))?;
        }
        fs::rename(&current, &first).map_err(|error| io_error(&current, error))?;
        Ok(())
    }

    fn append_line(&mut self, line: &[u8]) -> Result<(), OptimizeStoreError> {
        fs::create_dir_all(&self.dir).map_err(|error| io_error(&self.dir, error))?;
        let current = self.history_file();
        let current_len = match fs::metadata(&current) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(io_error(&current, error)),
        };
        let max_bytes = self.limits.max_file_bytes.max(1);
        if current_len > 0 && current_len.saturating_add(line.len() as u64) > max_bytes {
            self.rotate()?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&current)
            .map_err(|error| io_error(&current, error))?;
        file.write_all(line)
            .map_err(|error| io_error(&current, error))?;
        file.flush().map_err(|error| io_error(&current, error))?;
        file.sync_all().map_err(|error| io_error(&current, error))?;
        Ok(())
    }

    fn apply_limits(&mut self, now: SystemTime) -> bool {
        let mut changed = false;
        let now_secs = unix_seconds(now);
        let max_age_secs =
            i64::try_from(self.limits.max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let before = self.records.len();
        self.records.retain(|record| {
            let timestamp = record
                .finished_at
                .as_deref()
                .unwrap_or(record.applied_at.as_str());
            match parse_rfc3339_utc_seconds(timestamp) {
                Some(at) => now_secs.saturating_sub(at) <= max_age_secs,
                None => false,
            }
        });
        if self.records.len() != before {
            changed = true;
        }
        if self.records.len() > self.limits.max_records {
            let excess = self.records.len() - self.limits.max_records;
            self.records.drain(0..excess);
            changed = true;
        }
        changed
    }

    /// Добавляет терминальную запись в историю (`history.jsonl`).
    ///
    /// Если запись с таким `id` уже есть — заменяет её (дедупликация) и
    /// атомарно переписывает файл. После записи применяются лимиты
    /// `max_records` / `max_age_days`; при превышении файл компактится.
    pub fn append_finished(&mut self, record: OptimizeRecord) -> Result<(), OptimizeStoreError> {
        if record.state.is_pending() {
            return Err(OptimizeStoreError::NotFinished(record.id));
        }
        let line = serde_json::to_vec(&record)
            .map_err(|error| OptimizeStoreError::Json(error.to_string()))?;
        if let Some(index) = self.records.iter().position(|item| item.id == record.id) {
            self.records[index] = record;
            self.compact()?;
        } else {
            let mut line = line;
            line.push(b'\n');
            self.append_line(&line)?;
            self.records.push(record);
            if self.apply_limits(SystemTime::now()) {
                self.compact()?;
            }
        }
        Ok(())
    }

    /// История записей (свежие первыми), не более `limit` штук.
    pub fn history(&self, limit: usize) -> Vec<OptimizeRecord> {
        self.records.iter().rev().take(limit).cloned().collect()
    }

    /// Последние `limit` записей (свежие первыми) — для отчёта (`20`) и статуса.
    pub fn last_records(&self, limit: usize) -> Vec<OptimizeRecord> {
        self.history(limit)
    }

    /// Сохраняет незавершённую запись в `pending.json` (атомарно).
    pub fn save_pending(&self, record: &OptimizeRecord) -> Result<(), OptimizeStoreError> {
        let file = PendingFile {
            schema_version: OPTIMIZE_PENDING_SCHEMA_VERSION,
            record: Some(record.clone()),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|error| OptimizeStoreError::Json(error.to_string()))?;
        bytes.push(b'\n');
        write_atomic(&self.pending_file(), &bytes)
    }

    /// Читает незавершённую запись из `pending.json`.
    ///
    /// Битый файл, чужая версия схемы или завершённая запись → `None` с
    /// предупреждением в лог (без падения).
    pub fn load_pending(&self) -> Option<OptimizeRecord> {
        let path = self.pending_file();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => {
                tracing::warn!("optimize: не удалось прочитать {}: {error}", path.display());
                return None;
            }
        };
        let file: PendingFile = match serde_json::from_str(&text) {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(
                    "optimize: {} повреждён ({error}) — запись пропущена",
                    path.display()
                );
                return None;
            }
        };
        if file.schema_version != OPTIMIZE_PENDING_SCHEMA_VERSION {
            tracing::warn!(
                "optimize: {} неподдерживаемая schema_version={} (ожидается {}) — запись пропущена",
                path.display(),
                file.schema_version,
                OPTIMIZE_PENDING_SCHEMA_VERSION
            );
            return None;
        }
        let Some(record) = file.record else {
            tracing::warn!("optimize: {} не содержит записи — пропущен", path.display());
            return None;
        };
        if record.id.trim().is_empty() || !record.state.is_pending() {
            tracing::warn!(
                "optimize: {} содержит некорректную/завершённую запись — пропущен",
                path.display()
            );
            return None;
        }
        Some(record)
    }

    /// Удаляет `pending.json` (отсутствие файла — не ошибка).
    pub fn clear_pending(&self) -> Result<(), OptimizeStoreError> {
        let path = self.pending_file();
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_error(&path, error)),
        }
    }

    /// Синхронизирует `history.jsonl` с диском (для shutdown/тестов).
    pub fn flush(&self) -> Result<(), OptimizeStoreError> {
        let path = self.history_file();
        match sync_file(&path) {
            Ok(()) => Ok(()),
            Err(OptimizeStoreError::Io { .. }) if !path.exists() => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{
        format_rfc3339_utc, OptimizeAction, OptimizeOutcome, OptimizeProposal,
        OptimizeProposalKind, OptimizeState, QuicPolicy, RiskLevel,
    };
    use std::time::Duration;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-optstore-{tag}-{}-{n}",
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

    fn record_at(id: &str, state: OptimizeState, finished: Option<SystemTime>) -> OptimizeRecord {
        let applied = finished.unwrap_or(SystemTime::now());
        OptimizeRecord {
            id: id.to_owned(),
            proposal: OptimizeProposal {
                id: "prop-run-1-1".into(),
                kind: OptimizeProposalKind::QuicPolicy,
                title: "Переключить QUIC на TCP".into(),
                reason: "Причина без секретов".into(),
                expected_effect: "Эффект".into(),
                risk: RiskLevel::Low,
                reversible: true,
                requires_confirm: false,
                before: serde_json::json!({"quic_policy": "fake"}),
                action: OptimizeAction::SetQuicPolicy {
                    policy: QuicPolicy::BlockUdp443,
                },
            },
            before_run_id: "run-1".into(),
            after_run_id: None,
            state,
            outcome: Some(match state {
                OptimizeState::Kept => OptimizeOutcome::Kept,
                OptimizeState::RolledBack => OptimizeOutcome::RolledBackNoEffect,
                OptimizeState::RollbackFailed => OptimizeOutcome::RollbackFailed,
                OptimizeState::PendingKeep | OptimizeState::Applying => OptimizeOutcome::Kept,
            }),
            applied_at: format_rfc3339_utc(applied),
            rollback_at: None,
            finished_at: finished.map(format_rfc3339_utc),
            error: None,
            effect_confirmed: None,
            effect_summary: None,
        }
    }

    #[test]
    fn pending_roundtrip_save_load_clear_and_atomic() {
        let dir = TempDir::new("pending");
        let store = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        assert!(store.load_pending().is_none());
        let rec = record_at("opt-1-1", OptimizeState::PendingKeep, None);
        store.save_pending(&rec).expect("save pending");
        assert!(store.pending_file().is_file());
        // Временных файлов не осталось.
        let leftovers: Vec<_> = fs::read_dir(&dir.path)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let text = fs::read_to_string(store.pending_file()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["record"]["id"], "opt-1-1");

        // Другой экземпляр читает с диска.
        let reopened = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        assert_eq!(reopened.load_pending(), Some(rec.clone()));
        reopened.clear_pending().expect("clear");
        assert!(!reopened.pending_file().exists());
        assert!(reopened.load_pending().is_none());
        // Повторный clear — не ошибка.
        reopened.clear_pending().expect("clear again");
    }

    #[test]
    fn pending_corrupt_and_unknown_version_return_none() {
        let dir = TempDir::new("pending-bad");
        let store = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        fs::write(store.pending_file(), "{broken").unwrap();
        assert!(store.load_pending().is_none());
        fs::write(
            store.pending_file(),
            serde_json::json!({"schema_version": 99, "record": record_at("opt-1-1", OptimizeState::PendingKeep, None)}).to_string(),
        )
        .unwrap();
        assert!(store.load_pending().is_none());
        // Завершённая запись в pending.json не считается незавершённой.
        fs::write(
            store.pending_file(),
            serde_json::json!({"schema_version": 1, "record": record_at("opt-1-1", OptimizeState::Kept, Some(SystemTime::now()))}).to_string(),
        )
        .unwrap();
        assert!(store.load_pending().is_none());
    }

    #[test]
    fn history_append_order_dedup_and_last_records() {
        let dir = TempDir::new("history");
        let mut store = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        assert!(store.is_empty());
        // Незавершённую запись в историю писать нельзя.
        let pending = record_at("opt-p", OptimizeState::PendingKeep, None);
        assert_eq!(
            store.append_finished(pending),
            Err(OptimizeStoreError::NotFinished("opt-p".into()))
        );
        for index in 1..=25u32 {
            let rec = record_at(
                &format!("opt-{index}-1"),
                OptimizeState::Kept,
                Some(SystemTime::now()),
            );
            store.append_finished(rec).expect("append");
        }
        assert_eq!(store.len(), 25);
        let last20 = store.last_records(20);
        assert_eq!(last20.len(), 20);
        assert_eq!(last20[0].id, "opt-25-1");
        assert_eq!(last20[19].id, "opt-6-1");
        let all = store.history(100);
        assert_eq!(all.len(), 25);
        assert_eq!(all[0].id, "opt-25-1");
        assert_eq!(all[24].id, "opt-1-1");
        assert!(store.history(0).is_empty());

        // Обновление по id: заменяет запись, не дублирует.
        let mut updated = record_at(
            "opt-25-1",
            OptimizeState::RolledBack,
            Some(SystemTime::now()),
        );
        updated.error = Some("откат".into());
        store.append_finished(updated).expect("dedup append");
        assert_eq!(store.len(), 25);
        let after = store.history(1);
        assert_eq!(after[0].state, OptimizeState::RolledBack);
        assert_eq!(after[0].error.as_deref(), Some("откат"));
        let file_lines = fs::read_to_string(store.history_file())
            .unwrap()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        assert_eq!(file_lines, 25, "дубликат не должен оставаться в файле");

        // Переоткрытие читает историю с диска.
        let reopened = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        assert_eq!(reopened.len(), 25);
        assert_eq!(reopened.history(1)[0].state, OptimizeState::RolledBack);
    }

    #[test]
    fn history_limits_max_records_and_age() {
        let dir = TempDir::new("limits");
        let limits = OptimizeLimits {
            max_file_bytes: DEFAULT_MAX_OPTIMIZE_FILE_BYTES,
            max_records: 5,
            max_age_days: 30,
        };
        let mut store = OptimizeStore::open_at(&dir.path, limits);
        for index in 1..=8u32 {
            store
                .append_finished(record_at(
                    &format!("opt-{index}-1"),
                    OptimizeState::Kept,
                    Some(SystemTime::now()),
                ))
                .expect("append");
        }
        assert_eq!(store.len(), 5);
        let ids: Vec<String> = store.history(10).into_iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            vec!["opt-8-1", "opt-7-1", "opt-6-1", "opt-5-1", "opt-4-1"]
        );
        // На диске после компактации тоже только 5 строк.
        let reopened = OptimizeStore::open_at(&dir.path, store.limits().clone());
        assert_eq!(reopened.len(), 5);

        // Запись старше 30 дней отбрасывается.
        let old_time = SystemTime::now() - Duration::from_secs(40 * 86_400);
        store
            .append_finished(record_at("opt-old-1", OptimizeState::Kept, Some(old_time)))
            .expect("append old");
        assert!(store.history(10).iter().all(|r| r.id != "opt-old-1"));
        assert_eq!(store.len(), 5);

        // Старый файл на диске отбрасывается при открытии.
        let dir2 = TempDir::new("age-load");
        let old_rec = record_at(
            "opt-old-1",
            OptimizeState::Kept,
            Some(SystemTime::now() - Duration::from_secs(40 * 86_400)),
        );
        let fresh = record_at("opt-new-1", OptimizeState::Kept, Some(SystemTime::now()));
        let store2 = OptimizeStore::open_at(&dir2.path, OptimizeLimits::default());
        fs::write(
            store2.history_file(),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&old_rec).unwrap(),
                serde_json::to_string(&fresh).unwrap()
            ),
        )
        .unwrap();
        let reopened2 = OptimizeStore::open_at(&dir2.path, OptimizeLimits::default());
        let ids: Vec<String> = reopened2.history(10).into_iter().map(|r| r.id).collect();
        assert_eq!(ids, vec!["opt-new-1"]);
        let text = fs::read_to_string(reopened2.history_file()).unwrap();
        assert_eq!(text.lines().count(), 1);
    }

    #[test]
    fn history_rotation_keeps_two_archives_and_drops_oldest() {
        let dir = TempDir::new("rotate");
        let limits = OptimizeLimits {
            max_file_bytes: 200,
            max_records: 200,
            max_age_days: 30,
        };
        let mut store = OptimizeStore::open_at(&dir.path, limits);
        for index in 1..=5u32 {
            store
                .append_finished(record_at(
                    &format!("opt-{index}-1"),
                    OptimizeState::Kept,
                    Some(SystemTime::now()),
                ))
                .expect("append");
        }
        // Ротация произошла: есть текущий файл и архивы .1/.2 (не больше двух).
        assert!(store.history_file().is_file());
        assert!(store.rotated_file(1).is_file());
        assert!(store.rotated_file(2).is_file());
        assert!(!store.rotated_file(3).exists());
        // Каждая строка больше порога: в текущем файле и двух архивах
        // остаются три самые свежие записи, старые выпали из .2 и памяти.
        let ids: Vec<String> = store.history(10).into_iter().map(|r| r.id).collect();
        assert!(!ids.contains(&"opt-1-1".to_owned()), "{ids:?}");
        assert!(!ids.contains(&"opt-2-1".to_owned()), "{ids:?}");
        let newest = ["opt-5-1", "opt-4-1", "opt-3-1"];
        for id in newest {
            assert!(ids.contains(&id.to_owned()), "нет {id} в {ids:?}");
        }
        // Переоткрытие собирает историю из .2 → .1 → текущего файла.
        let reopened = OptimizeStore::open_at(&dir.path, store.limits().clone());
        let ids2: Vec<String> = reopened.history(10).into_iter().map(|r| r.id).collect();
        assert_eq!(ids2, vec!["opt-5-1", "opt-4-1", "opt-3-1"]);
    }

    #[test]
    fn history_skips_broken_lines_and_compacts() {
        let dir = TempDir::new("broken");
        let store = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        let good = record_at("opt-good-1", OptimizeState::Kept, Some(SystemTime::now()));
        let good_line = serde_json::to_string(&good).unwrap();
        fs::write(
            store.history_file(),
            format!("{good_line}\n{{broken json\n\n\"not-a-record\"\n"),
        )
        .unwrap();
        let reopened = OptimizeStore::open_at(&dir.path, OptimizeLimits::default());
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.history(10)[0].id, "opt-good-1");
        let text = fs::read_to_string(reopened.history_file()).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("opt-good-1"));
    }
}
