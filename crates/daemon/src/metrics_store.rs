//! Хранилище замеров M6.1: `%ProgramData%\Perehod\metrics\`:
//! - `runs.jsonl` — история [`MeasurementRunSummary`] по строке JSON (≤ 4 КиБ),
//!   append, ротация при > 2 МиБ (`runs.jsonl.1`, `runs.jsonl.2`), не более 500
//!   последних запусков, удаление старше 90 дней по `at`; `fsync` при
//!   ротации/`flush`/`Drop`;
//! - `latest.json` — последний [`MeasurementSnapshot`] (атомарная запись
//!   temp + `sync_all` + rename, чтение без падений: битый/отсутствующий → `None`);
//! - `baselines/<network_profile_id>.json` — эталон «до» для A/B (≤ 128 КиБ,
//!   атомарно; id профиля проверяется на безопасный набор символов).
//!
//! При открытии битые строки и строки с некорректным `at`/размером
//! пропускаются с `tracing::warn`; дубликаты id схлопываются (остаётся
//! последний). Если при открытии что-то отброшено (битые строки, просроченные
//! запуски, превышение лимита), `runs.jsonl` детерминированно переписывается
//! (компактация) с удалением архивов `.1`/`.2`. При превышении лимита запусков
//! (`max_runs`, по умолчанию 500) после записи выполняется компактация в один
//! `runs.jsonl` с самыми свежими запусками.
//!
//! Конкурентный доступ обеспечивает мьютекс владельца (`DaemonShared`), сам
//! [`MetricsStore`] не является `Sync`. Секретов в файлах нет.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use perehod_common::metrics::{
    MeasurementKind, MeasurementRunSummary, MeasurementSnapshot, DEFAULT_HISTORY_LIMIT,
    MAX_BASELINE_SNAPSHOT_BYTES, MAX_HISTORY_LIMIT, MAX_LATEST_SNAPSHOT_BYTES,
    METRICS_SCHEMA_VERSION,
};
use perehod_common::{format_rfc3339_utc, DaemonPaths, ErrorBody, ErrorCode};
use perehod_core::metrics::{fit_run_summary_to, parse_rfc3339_utc_seconds};
use thiserror::Error;

/// Порог ротации `runs.jsonl` по умолчанию, байт (2 МиБ).
pub const DEFAULT_MAX_RUNS_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Максимальное число хранимых запусков по умолчанию (500).
pub const DEFAULT_MAX_RUNS: usize = 500;
/// Срок хранения запусков по умолчанию, дней (90).
pub const DEFAULT_MAX_AGE_DAYS: u64 = 90;
/// Максимальная длина id запуска (символов).
pub const MAX_RUN_ID_CHARS: usize = 64;
/// Максимальная длина id сетевого профиля для имени файла эталона (символов).
pub const MAX_PROFILE_ID_CHARS: usize = 64;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ограничения хранилища метрик (параметризуется для тестов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsLimits {
    /// Порог ротации `runs.jsonl`, байт (по умолчанию 2 МиБ).
    pub max_file_bytes: u64,
    /// Максимум хранимых запусков (по умолчанию 500).
    pub max_runs: usize,
    /// Срок хранения по `at`, дней (по умолчанию 90).
    pub max_age_days: u64,
    /// Максимальный размер JSON summary, байт (по умолчанию 4 КиБ).
    pub max_summary_bytes: usize,
}

impl Default for MetricsLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_RUNS_FILE_BYTES,
            max_runs: DEFAULT_MAX_RUNS,
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            max_summary_bytes: perehod_common::metrics::MAX_RUN_SUMMARY_BYTES,
        }
    }
}

/// Ошибка операций хранилища метрик (сообщения по-русски, без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetricsError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы метрик ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки.
        reason: String,
    },
    /// Ошибка сериализации/десериализации JSON.
    #[error("ошибка JSON метрик: {0}")]
    Json(String),
    /// Некорректная или неподдерживаемая метка времени `at`.
    #[error("некорректная метка времени замера: «{0}»")]
    InvalidTimestamp(String),
    /// Метка времени `at` старше срока хранения (`max_age_days`).
    #[error("метка времени замера «{at}» старше срока хранения ({days} дн.)")]
    ExpiredTimestamp {
        /// Метка времени из запроса.
        at: String,
        /// Срок хранения, дней.
        days: u64,
    },
    /// Запуск с таким id уже есть в истории.
    #[error("запуск с идентификатором «{0}» уже существует")]
    DuplicateId(String),
    /// Некорректный идентификатор запуска.
    #[error("некорректный идентификатор запуска: «{0}»")]
    InvalidId(String),
    /// Некорректный идентификатор профиля сети (небезопасное имя файла).
    #[error("некорректный идентификатор профиля сети: «{0}»")]
    InvalidProfileId(String),
    /// Снимок/строка превышает допустимый размер.
    #[error("снимок метрик превышает лимит {limit} байт ({bytes} байт)")]
    TooLarge {
        /// Фактический размер, байт.
        bytes: usize,
        /// Лимит, байт.
        limit: usize,
    },
}

impl MetricsError {
    /// Код ошибки IPC: `bad_request` для валидации, `internal` для I/O/JSON.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Io { .. } | Self::Json(_) => ErrorCode::Internal,
            Self::InvalidTimestamp(_)
            | Self::ExpiredTimestamp { .. }
            | Self::DuplicateId(_)
            | Self::InvalidId(_)
            | Self::InvalidProfileId(_)
            | Self::TooLarge { .. } => ErrorCode::BadRequest,
        }
    }

    /// Безопасное тело ошибки IPC (русское сообщение).
    pub fn to_error_body(&self) -> ErrorBody {
        ErrorBody::new(self.error_code(), self.to_string())
    }
}

fn io_error(path: &Path, error: io::Error) -> MetricsError {
    MetricsError::Io {
        path: path.display().to_string(),
        reason: error.to_string(),
    }
}

fn json_error(error: serde_json::Error) -> MetricsError {
    MetricsError::Json(error.to_string())
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn unix_millis(time: SystemTime) -> u128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis(),
        Err(_) => 0,
    }
}

fn is_safe_profile_id(profile_id: &str) -> bool {
    !profile_id.is_empty()
        && profile_id.chars().count() <= MAX_PROFILE_ID_CHARS
        && profile_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
}

fn temp_path(dir: &Path, label: &str) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    dir.join(format!(".{label}-{}-{counter}.tmp", std::process::id()))
}

/// Атомарная запись файла: temp в том же каталоге + `sync_all` + rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), MetricsError> {
    let Some(parent) = path.parent() else {
        return Err(MetricsError::Io {
            path: path.display().to_string(),
            reason: "нет родительского каталога".to_owned(),
        });
    };
    fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
    let label = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("metrics");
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

fn sync_file(path: &Path) -> Result<(), MetricsError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| io_error(path, error))?;
    file.sync_all().map_err(|error| io_error(path, error))
}

fn parse_generated_id(id: &str) -> Option<(u128, u64)> {
    let rest = id.strip_prefix("run-")?;
    let (millis, suffix) = rest.split_once('-')?;
    Some((millis.parse().ok()?, suffix.parse().ok()?))
}

/// Хранилище метрик в каталоге `metrics/`.
#[derive(Debug)]
pub struct MetricsStore {
    dir: PathBuf,
    limits: MetricsLimits,
    runs: Vec<MeasurementRunSummary>,
    last_id_millis: u128,
    last_id_suffix: u64,
    runs_dirty: bool,
    warned_corrupt_latest: bool,
    warned_corrupt_baseline: Option<String>,
}

impl MetricsStore {
    /// Открывает хранилище в `%ProgramData%\Perehod\metrics` с лимитами по умолчанию.
    pub fn open(paths: &DaemonPaths) -> Self {
        Self::open_at(paths.metrics_dir(), MetricsLimits::default())
    }

    /// Открывает хранилище в явном каталоге (для тестов) с текущим временем.
    pub fn open_at(dir: impl Into<PathBuf>, limits: MetricsLimits) -> Self {
        Self::open_at_with_now(dir, limits, SystemTime::now())
    }

    /// Открывает хранилище с явным «текущим» временем (для тестов/проверки срока).
    pub fn open_at_with_now(
        dir: impl Into<PathBuf>,
        limits: MetricsLimits,
        now: SystemTime,
    ) -> Self {
        let mut store = Self {
            dir: dir.into(),
            limits,
            runs: Vec::new(),
            last_id_millis: 0,
            last_id_suffix: 0,
            runs_dirty: false,
            warned_corrupt_latest: false,
            warned_corrupt_baseline: None,
        };
        store.ensure_dirs_best_effort();
        store.load_runs(now);
        for run in &store.runs {
            if let Some((millis, suffix)) = parse_generated_id(&run.id) {
                if millis > store.last_id_millis
                    || (millis == store.last_id_millis && suffix > store.last_id_suffix)
                {
                    store.last_id_millis = millis;
                    store.last_id_suffix = suffix;
                }
            }
        }
        store
    }

    /// Каталог хранилища.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Ограничения хранилища.
    pub fn limits(&self) -> &MetricsLimits {
        &self.limits
    }

    /// Число запусков в памяти (≤ `max_runs`).
    pub fn len(&self) -> usize {
        self.runs.len()
    }

    /// Пуста ли история запусков.
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// Путь к `runs.jsonl`.
    pub fn runs_file(&self) -> PathBuf {
        self.dir.join(perehod_common::METRICS_RUNS_FILE)
    }

    /// Путь к архиву ротации `runs.jsonl.<n>` (`n` = 1 или 2).
    pub fn rotated_file(&self, index: u32) -> PathBuf {
        self.dir
            .join(format!("{}.{index}", perehod_common::METRICS_RUNS_FILE))
    }

    /// Путь к `latest.json`.
    pub fn latest_file(&self) -> PathBuf {
        self.dir.join(perehod_common::METRICS_LATEST_FILE)
    }

    /// Каталог эталонов `baselines`.
    pub fn baselines_dir(&self) -> PathBuf {
        self.dir.join(perehod_common::METRICS_BASELINES_DIR_NAME)
    }

    fn baseline_file(&self, profile_id: &str) -> PathBuf {
        self.baselines_dir().join(format!("{profile_id}.json"))
    }

    fn ensure_dirs_best_effort(&self) {
        if let Err(error) = fs::create_dir_all(&self.dir) {
            tracing::warn!(
                "metrics: не удалось создать каталог {}: {error}",
                self.dir.display()
            );
        }
        let baselines = self.baselines_dir();
        if let Err(error) = fs::create_dir_all(&baselines) {
            tracing::warn!(
                "metrics: не удалось создать каталог {}: {error}",
                baselines.display()
            );
        }
    }

    fn load_runs(&mut self, now: SystemTime) {
        let mut collected: Vec<MeasurementRunSummary> = Vec::new();
        let mut needs_compact = false;
        // Порядок от старых к новым: .2 → .1 → runs.jsonl.
        let files = [self.rotated_file(2), self.rotated_file(1), self.runs_file()];
        for path in &files {
            let text = match fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    tracing::warn!(
                        "metrics: не удалось прочитать {}: {error} — файл пропущен",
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
                if line.len() > self.limits.max_summary_bytes {
                    tracing::warn!(
                        "metrics: {}:{} превышает лимит {} байт — строка пропущена",
                        path.display(),
                        index + 1,
                        self.limits.max_summary_bytes
                    );
                    needs_compact = true;
                    continue;
                }
                match serde_json::from_str::<MeasurementRunSummary>(line) {
                    Ok(run) => {
                        if run.id.trim().is_empty() || parse_rfc3339_utc_seconds(&run.at).is_none()
                        {
                            tracing::warn!(
                                "metrics: {}:{} — некорректный id или at, строка пропущена",
                                path.display(),
                                index + 1
                            );
                            needs_compact = true;
                            continue;
                        }
                        collected.push(run);
                    }
                    Err(error) => {
                        tracing::warn!(
                            "metrics: пропущена битая строка {}:{}: {error}",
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
        let mut deduped_rev: Vec<MeasurementRunSummary> = Vec::with_capacity(collected.len());
        for run in collected.into_iter().rev() {
            if seen.insert(run.id.clone()) {
                deduped_rev.push(run);
            } else {
                needs_compact = true;
            }
        }
        deduped_rev.reverse();
        let mut runs = deduped_rev;

        // Удаляем запуски старше max_age_days по `at` относительно `now`.
        let now_secs = unix_seconds(now);
        let max_age_secs =
            i64::try_from(self.limits.max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let before = runs.len();
        runs.retain(|run| match parse_rfc3339_utc_seconds(&run.at) {
            Some(at) => now_secs.saturating_sub(at) <= max_age_secs,
            None => false,
        });
        if runs.len() != before {
            needs_compact = true;
        }
        if runs.len() > self.limits.max_runs {
            let excess = runs.len() - self.limits.max_runs;
            runs.drain(0..excess);
            needs_compact = true;
        }
        self.runs = runs;
        if needs_compact {
            if let Err(error) = self.compact() {
                tracing::warn!("metrics: не удалось уплотнить runs.jsonl: {error}");
            }
        }
    }

    /// Переписывает `runs.jsonl` из памяти (temp + sync + rename) и удаляет `.1`/`.2`.
    fn compact(&mut self) -> Result<(), MetricsError> {
        let runs_path = self.runs_file();
        fs::create_dir_all(&self.dir).map_err(|error| io_error(&self.dir, error))?;
        let mut bytes: Vec<u8> = Vec::new();
        for run in &self.runs {
            let line = serde_json::to_vec(run).map_err(json_error)?;
            if line.len() > self.limits.max_summary_bytes {
                return Err(MetricsError::TooLarge {
                    bytes: line.len(),
                    limit: self.limits.max_summary_bytes,
                });
            }
            bytes.extend_from_slice(&line);
            bytes.push(b'\n');
        }
        write_atomic(&runs_path, &bytes)?;
        for index in [1u32, 2] {
            let rotated = self.rotated_file(index);
            match fs::remove_file(&rotated) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(
                        "metrics: не удалось удалить архив {}: {error}",
                        rotated.display()
                    );
                }
            }
        }
        self.runs_dirty = false;
        Ok(())
    }

    /// Ротация: `.2` удаляется (его запуски убираются из памяти), `.1` → `.2`,
    /// `runs.jsonl` → `.1`; перед переименованием текущий файл синхронизируется.
    fn rotate(&mut self) -> Result<(), MetricsError> {
        let current = self.runs_file();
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
                        if let Ok(run) = serde_json::from_str::<MeasurementRunSummary>(line) {
                            dropped_ids.insert(run.id);
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        "metrics: не удалось прочитать {} перед ротацией: {error}",
                        second.display()
                    );
                }
            }
            fs::remove_file(&second).map_err(|error| io_error(&second, error))?;
            if !dropped_ids.is_empty() {
                self.runs.retain(|run| !dropped_ids.contains(&run.id));
            }
        }
        let first = self.rotated_file(1);
        if first.exists() {
            fs::rename(&first, &second).map_err(|error| io_error(&first, error))?;
        }
        fs::rename(&current, &first).map_err(|error| io_error(&current, error))?;
        self.runs_dirty = false;
        Ok(())
    }

    fn append_line(&mut self, line: &[u8]) -> Result<(), MetricsError> {
        fs::create_dir_all(&self.dir).map_err(|error| io_error(&self.dir, error))?;
        let current = self.runs_file();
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
        self.runs_dirty = true;
        Ok(())
    }

    fn generate_id(&mut self, now: SystemTime) -> String {
        let millis = unix_millis(now);
        let mut suffix = if millis == self.last_id_millis {
            self.last_id_suffix.saturating_add(1)
        } else {
            1
        };
        loop {
            let id = format!("run-{millis}-{suffix}");
            if !self.runs.iter().any(|run| run.id == id) {
                if millis > self.last_id_millis
                    || (millis == self.last_id_millis && suffix > self.last_id_suffix)
                {
                    self.last_id_millis = millis;
                    self.last_id_suffix = suffix;
                }
                return id;
            }
            suffix = suffix.wrapping_add(1);
        }
    }

    /// Записывает замер с текущим временем (см. [`MetricsStore::record_run_at`]).
    pub fn record_run(
        &mut self,
        run: MeasurementRunSummary,
    ) -> Result<MeasurementRunSummary, MetricsError> {
        self.record_run_at(run, SystemTime::now())
    }

    /// Записывает замер: генерирует `id` (`run-<unix_ms>-<n>`), если он пуст;
    /// проверяет `at` (пустой заполняется `now`, иначе RFC3339 UTC), id и размер
    /// summary (обрезка [`fit_run_summary_to`] до `max_summary_bytes`), делает
    /// append в `runs.jsonl` (с ротацией), применяет лимиты 500/90 дней и
    /// атомарно обновляет `latest.json`. Возвращает сохранённый summary.
    pub fn record_run_at(
        &mut self,
        mut run: MeasurementRunSummary,
        now: SystemTime,
    ) -> Result<MeasurementRunSummary, MetricsError> {
        if run.at.trim().is_empty() {
            run.at = format_rfc3339_utc(now);
        } else if parse_rfc3339_utc_seconds(&run.at).is_none() {
            return Err(MetricsError::InvalidTimestamp(run.at));
        }
        // Замер, который уже старше срока хранения, не принимаем: иначе он
        // выпал бы из истории, но попал в latest.json.
        if let Some(at_secs) = parse_rfc3339_utc_seconds(&run.at) {
            let max_age_secs =
                i64::try_from(self.limits.max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
            if unix_seconds(now).saturating_sub(at_secs) > max_age_secs {
                return Err(MetricsError::ExpiredTimestamp {
                    at: run.at,
                    days: self.limits.max_age_days,
                });
            }
        }
        run.id = run.id.trim().to_owned();
        if run.id.is_empty() {
            run.id = self.generate_id(now);
        } else {
            if run.id.chars().count() > MAX_RUN_ID_CHARS
                || !run
                    .id
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            {
                return Err(MetricsError::InvalidId(run.id));
            }
            if self.runs.iter().any(|existing| existing.id == run.id) {
                return Err(MetricsError::DuplicateId(run.id));
            }
        }
        let outcome = fit_run_summary_to(&mut run, self.limits.max_summary_bytes);
        if outcome.trimmed {
            tracing::debug!(
                "metrics: summary {} обрезан до {} байт",
                run.id,
                outcome.bytes
            );
        }
        let json = serde_json::to_vec(&run).map_err(json_error)?;
        if json.len() > self.limits.max_summary_bytes {
            return Err(MetricsError::TooLarge {
                bytes: json.len(),
                limit: self.limits.max_summary_bytes,
            });
        }
        let mut line = json;
        line.push(b'\n');
        self.append_line(&line)?;
        self.runs.push(run.clone());

        // Срок хранения и лимит числа запусков.
        let mut needs_compact = false;
        let now_secs = unix_seconds(now);
        let max_age_secs =
            i64::try_from(self.limits.max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let before = self.runs.len();
        self.runs
            .retain(|existing| match parse_rfc3339_utc_seconds(&existing.at) {
                Some(at) => now_secs.saturating_sub(at) <= max_age_secs,
                None => false,
            });
        if self.runs.len() != before {
            needs_compact = true;
        }
        if self.runs.len() > self.limits.max_runs {
            let excess = self.runs.len() - self.limits.max_runs;
            self.runs.drain(0..excess);
            needs_compact = true;
        }
        if needs_compact {
            self.compact()?;
        }

        let snapshot = MeasurementSnapshot::new(format_rfc3339_utc(now), run.clone());
        let snapshot_json = serde_json::to_vec(&snapshot).map_err(json_error)?;
        if snapshot_json.len() > MAX_LATEST_SNAPSHOT_BYTES {
            return Err(MetricsError::TooLarge {
                bytes: snapshot_json.len(),
                limit: MAX_LATEST_SNAPSHOT_BYTES,
            });
        }
        write_atomic(&self.latest_file(), &snapshot_json)?;
        self.warned_corrupt_latest = false;
        Ok(run)
    }

    /// История запусков (свежие первыми), опционально по виду и с лимитом
    /// (по умолчанию [`DEFAULT_HISTORY_LIMIT`], не больше [`MAX_HISTORY_LIMIT`]).
    pub fn history(
        &self,
        kind: Option<MeasurementKind>,
        limit: Option<usize>,
    ) -> Vec<MeasurementRunSummary> {
        let limit = limit
            .unwrap_or(DEFAULT_HISTORY_LIMIT)
            .min(MAX_HISTORY_LIMIT);
        self.runs
            .iter()
            .rev()
            .filter(|run| kind.is_none_or(|kind| run.kind == kind))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Запуск по идентификатору.
    pub fn get_run(&self, id: &str) -> Option<MeasurementRunSummary> {
        let id = id.trim();
        if id.is_empty() {
            return None;
        }
        self.runs.iter().rev().find(|run| run.id == id).cloned()
    }

    fn warn_corrupt_latest(&mut self, message: String) {
        if !self.warned_corrupt_latest {
            tracing::warn!("metrics: {message}");
            self.warned_corrupt_latest = true;
        } else {
            tracing::debug!("metrics: {message}");
        }
    }

    /// Читает `latest.json`; отсутствие/повреждение/чужая версия → `None`
    /// (предупреждение в лог один раз до восстановления файла).
    pub fn latest(&mut self) -> Option<MeasurementSnapshot> {
        let path = self.latest_file();
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => {
                self.warn_corrupt_latest(format!(
                    "не удалось прочитать latest.json ({}): {error}",
                    path.display()
                ));
                return None;
            }
        };
        if metadata.len() > MAX_LATEST_SNAPSHOT_BYTES as u64 {
            self.warn_corrupt_latest(format!(
                "latest.json превышает лимит {MAX_LATEST_SNAPSHOT_BYTES} байт — игнорируется"
            ));
            return None;
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                self.warn_corrupt_latest(format!(
                    "не удалось прочитать latest.json ({}): {error}",
                    path.display()
                ));
                return None;
            }
        };
        let snapshot: MeasurementSnapshot = match serde_json::from_str(&text) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.warn_corrupt_latest(format!("latest.json повреждён: {error}"));
                return None;
            }
        };
        if snapshot.schema_version != METRICS_SCHEMA_VERSION {
            self.warn_corrupt_latest(format!(
                "latest.json: неподдерживаемая schema_version={} (ожидается {METRICS_SCHEMA_VERSION})",
                snapshot.schema_version
            ));
            return None;
        }
        self.warned_corrupt_latest = false;
        Some(snapshot)
    }

    fn warn_corrupt_baseline(&mut self, profile_id: &str, message: String) {
        if self.warned_corrupt_baseline.as_deref() == Some(profile_id) {
            tracing::debug!("metrics: {message}");
        } else {
            tracing::warn!("metrics: {message}");
            self.warned_corrupt_baseline = Some(profile_id.to_owned());
        }
    }

    /// Читает эталон `baselines/<id>.json`; отсутствие/повреждение → `None`.
    pub fn baseline(&mut self, profile_id: &str) -> Option<MeasurementSnapshot> {
        if !is_safe_profile_id(profile_id) {
            return None;
        }
        let path = self.baseline_file(profile_id);
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => {
                self.warn_corrupt_baseline(
                    profile_id,
                    format!("не удалось прочитать эталон {}: {error}", path.display()),
                );
                return None;
            }
        };
        if metadata.len() > MAX_BASELINE_SNAPSHOT_BYTES as u64 {
            self.warn_corrupt_baseline(
                profile_id,
                format!(
                    "эталон {} превышает лимит {MAX_BASELINE_SNAPSHOT_BYTES} байт — игнорируется",
                    path.display()
                ),
            );
            return None;
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                self.warn_corrupt_baseline(
                    profile_id,
                    format!("не удалось прочитать эталон {}: {error}", path.display()),
                );
                return None;
            }
        };
        let snapshot: MeasurementSnapshot = match serde_json::from_str(&text) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.warn_corrupt_baseline(
                    profile_id,
                    format!("эталон {} повреждён: {error}", path.display()),
                );
                return None;
            }
        };
        if snapshot.schema_version != METRICS_SCHEMA_VERSION {
            self.warn_corrupt_baseline(
                profile_id,
                format!(
                    "эталон {profile_id}: неподдерживаемая schema_version={}",
                    snapshot.schema_version
                ),
            );
            return None;
        }
        if self.warned_corrupt_baseline.as_deref() == Some(profile_id) {
            self.warned_corrupt_baseline = None;
        }
        Some(snapshot)
    }

    /// Атомарно сохраняет эталон «до» для профиля сети (`baselines/<id>.json`,
    /// ≤ [`MAX_BASELINE_SNAPSHOT_BYTES`]).
    pub fn save_baseline(
        &mut self,
        profile_id: &str,
        snapshot: &MeasurementSnapshot,
    ) -> Result<(), MetricsError> {
        if !is_safe_profile_id(profile_id) {
            return Err(MetricsError::InvalidProfileId(profile_id.to_owned()));
        }
        let json = serde_json::to_vec(snapshot).map_err(json_error)?;
        if json.len() > MAX_BASELINE_SNAPSHOT_BYTES {
            return Err(MetricsError::TooLarge {
                bytes: json.len(),
                limit: MAX_BASELINE_SNAPSHOT_BYTES,
            });
        }
        let path = self.baseline_file(profile_id);
        write_atomic(&path, &json)?;
        if self.warned_corrupt_baseline.as_deref() == Some(profile_id) {
            self.warned_corrupt_baseline = None;
        }
        Ok(())
    }

    /// Синхронизирует `runs.jsonl` на диск (`sync_all`), если были append-записи.
    pub fn flush(&mut self) -> Result<(), MetricsError> {
        if !self.runs_dirty {
            return Ok(());
        }
        let path = self.runs_file();
        match fs::metadata(&path) {
            Ok(_) => {
                sync_file(&path)?;
                self.runs_dirty = false;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.runs_dirty = false;
                Ok(())
            }
            Err(error) => Err(io_error(&path, error)),
        }
    }
}

impl Drop for MetricsStore {
    fn drop(&mut self) {
        if self.runs_dirty {
            let _ = self.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use perehod_common::metrics::{PingRtt, PingSeries, QualityScore, SpeedResult};
    use perehod_common::ProbeFamily;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("perehod-metrics-{tag}-{}-{n}", std::process::id()));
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

    fn fixed_now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn sample_run(kind: MeasurementKind) -> MeasurementRunSummary {
        let mut run = MeasurementRunSummary::new(kind, "2026-12-31T10:00:00Z", "np-abc123");
        run.route_snapshot.strategy_id = Some("general-mixed".into());
        run.route_snapshot.dpi = true;
        run.ping.push(PingSeries {
            target: "1.1.1.1".into(),
            kind: Some("icmp".into()),
            family: ProbeFamily::V4,
            sent: 10,
            recv: 10,
            loss_pct: 0.0,
            rtt_ms: PingRtt {
                min: 25.0,
                avg: 28.0,
                p50: 27.0,
                p95: 31.0,
                max: 33.0,
            },
            jitter_ms: 1.2,
            buckets_ms: vec![0; 24],
        });
        run.speed = Some(SpeedResult {
            down_mbps: 62.5,
            up_mbps: Some(12.0),
            idle_rtt_ms: Some(27.0),
            loaded_rtt_ms: Some(29.0),
            bufferbloat_delta_ms: Some(2.0),
            grade: Some(perehod_common::BufferbloatGrade::A),
            endpoint: "https://speed.cloudflare.com/__down".into(),
            bytes: 10_000_000,
            duration_ms: 1800,
        });
        run.quality = Some(QualityScore {
            total: 7.8,
            ..QualityScore::default()
        });
        run
    }

    #[test]
    fn record_roundtrip_history_latest_and_reopen() {
        let dir = TempDir::new("roundtrip");
        let now = fixed_now();
        let mut store = MetricsStore::open_at(&dir.path, MetricsLimits::default());
        assert!(store.is_empty());
        assert!(store.latest().is_none());
        assert!(store.history(None, None).is_empty());
        assert!(store.get_run("run-1").is_none());

        let mut first = sample_run(MeasurementKind::Quick);
        first.id.clear();
        first.at.clear();
        let saved_first = store.record_run_at(first, now).unwrap();
        let millis = now.duration_since(UNIX_EPOCH).unwrap().as_millis();
        assert_eq!(saved_first.id, format!("run-{millis}-1"));
        assert_eq!(saved_first.at, format_rfc3339_utc(now));

        let mut second = sample_run(MeasurementKind::Full);
        second.id.clear();
        second.at.clear();
        let saved_second = store.record_run_at(second, now).unwrap();
        assert_eq!(saved_second.id, format!("run-{millis}-2"));
        assert_eq!(store.len(), 2);

        let snapshot = store.latest().unwrap();
        assert_eq!(snapshot.schema_version, METRICS_SCHEMA_VERSION);
        assert_eq!(snapshot.saved_at, format_rfc3339_utc(now));
        assert_eq!(snapshot.latest, saved_second);

        let history = store.history(None, None);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].id, saved_second.id);
        assert_eq!(history[1].id, saved_first.id);

        let full_only = store.history(Some(MeasurementKind::Full), None);
        assert_eq!(full_only.len(), 1);
        assert_eq!(full_only[0].id, saved_second.id);
        assert!(store
            .history(Some(MeasurementKind::PingOnly), None)
            .is_empty());
        assert_eq!(store.history(None, Some(1)).len(), 1);
        assert_eq!(store.history(None, Some(1))[0].id, saved_second.id);
        assert!(store.history(None, Some(0)).is_empty());
        assert_eq!(store.get_run(&saved_first.id).unwrap(), saved_first);

        // runs.jsonl — по строке валидного JSON.
        let runs_text = fs::read_to_string(store.runs_file()).unwrap();
        let lines: Vec<&str> = runs_text.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let parsed: MeasurementRunSummary = serde_json::from_str(line).unwrap();
            assert!(matches!(
                parsed.kind,
                MeasurementKind::Quick | MeasurementKind::Full
            ));
        }
        store.flush().unwrap();
        drop(store);

        // Повторное открытие видит те же данные.
        let mut reopened = MetricsStore::open_at_with_now(&dir.path, MetricsLimits::default(), now);
        assert_eq!(reopened.len(), 2);
        let history = reopened.history(None, None);
        assert_eq!(history[0].id, saved_second.id);
        assert_eq!(history[1].id, saved_first.id);
        assert_eq!(reopened.latest().unwrap().latest, saved_second);
        assert!(fs::read_dir(&dir.path)
            .unwrap()
            .flatten()
            .all(|entry| !entry.file_name().to_string_lossy().ends_with(".tmp")));
    }

    #[test]
    fn record_validates_ids_and_timestamps() {
        let dir = TempDir::new("validate");
        let now = fixed_now();
        let mut store = MetricsStore::open_at(&dir.path, MetricsLimits::default());

        let mut bad_at = sample_run(MeasurementKind::Quick);
        bad_at.at = "not-a-date".into();
        let error = store.record_run_at(bad_at, now).unwrap_err();
        assert!(matches!(error, MetricsError::InvalidTimestamp(_)));
        assert_eq!(error.error_code(), ErrorCode::BadRequest);

        let mut expired = sample_run(MeasurementKind::Quick);
        expired.at = format_rfc3339_utc(now - Duration::from_secs(91 * 86_400));
        let error = store.record_run_at(expired, now).unwrap_err();
        assert!(matches!(error, MetricsError::ExpiredTimestamp { .. }));
        assert_eq!(error.error_code(), ErrorCode::BadRequest);

        let mut bad_id = sample_run(MeasurementKind::Quick);
        bad_id.id = "bad/id".into();
        assert!(matches!(
            store.record_run_at(bad_id, now).unwrap_err(),
            MetricsError::InvalidId(_)
        ));

        let mut custom_id = sample_run(MeasurementKind::Quick);
        custom_id.id = "my-run_1".into();
        let saved = store.record_run_at(custom_id.clone(), now).unwrap();
        assert_eq!(saved.id, "my-run_1");
        assert!(matches!(
            store.record_run_at(custom_id, now).unwrap_err(),
            MetricsError::DuplicateId(_)
        ));
    }

    #[test]
    fn rotation_keeps_two_archives_and_all_files_consistent() {
        let dir = TempDir::new("rotation");
        let now = fixed_now();
        let millis = now.duration_since(UNIX_EPOCH).unwrap().as_millis();
        let mut probe = sample_run(MeasurementKind::Quick);
        probe.id = format!("run-{millis}-1");
        probe.at = format_rfc3339_utc(now);
        let line_len = serde_json::to_vec(&probe).unwrap().len() as u64 + 1;
        let max_file_bytes = line_len * 2;
        let limits = MetricsLimits {
            max_file_bytes,
            ..MetricsLimits::default()
        };
        let mut store = MetricsStore::open_at(&dir.path, limits.clone());
        let mut ids = Vec::new();
        for _ in 0..8 {
            let mut run = sample_run(MeasurementKind::Quick);
            run.id.clear();
            let saved = store.record_run_at(run, now).unwrap();
            ids.push(saved.id);
        }
        assert!(store.runs_file().exists());
        assert!(store.rotated_file(1).exists());
        assert!(store.rotated_file(2).exists());
        assert!(!store.rotated_file(3).exists());
        let unique: HashSet<&String> = ids.iter().collect();
        assert_eq!(
            unique.len(),
            8,
            "id запусков должны быть уникальны: {ids:?}"
        );

        let in_memory: Vec<String> = store
            .history(None, Some(100))
            .into_iter()
            .map(|run| run.id)
            .collect();
        assert!(
            in_memory.len() < 8,
            "часть старых запусков вытеснена ротацией"
        );
        assert_eq!(in_memory[0], *ids.last().unwrap());
        assert!(in_memory.contains(&ids[2]));
        assert!(!in_memory.contains(&ids[0]));

        drop(store);
        let mut reopened = MetricsStore::open_at_with_now(&dir.path, limits, now);
        let after_reopen: Vec<String> = reopened
            .history(None, Some(100))
            .into_iter()
            .map(|run| run.id)
            .collect();
        assert_eq!(after_reopen, in_memory);
        assert!(reopened.latest().is_some());
        let mut extra = sample_run(MeasurementKind::Quick);
        extra.id.clear();
        let saved = reopened.record_run_at(extra, now).unwrap();
        assert_eq!(saved.id, format!("run-{millis}-9"));
    }

    #[test]
    fn corrupt_lines_are_skipped_and_compacted() {
        let dir = TempDir::new("corrupt-lines");
        let now = fixed_now();
        let mut store = MetricsStore::open_at(&dir.path, MetricsLimits::default());
        let saved_a = store
            .record_run_at(sample_run(MeasurementKind::Quick), now)
            .unwrap();
        let saved_b = store
            .record_run_at(sample_run(MeasurementKind::Full), now)
            .unwrap();
        drop(store);

        // Строка с мусором в текущем файле + валидная строка и мусор в архиве .1.
        let runs_path = dir.path.join("runs.jsonl");
        let mut text = fs::read_to_string(&runs_path).unwrap();
        text.push_str("not json at all\n");
        text.push_str("{\"id\":\"broken\",\"at\":\"bad\"}\n");
        text.push('\n');
        fs::write(&runs_path, text).unwrap();
        let rotated_a = serde_json::to_string(&saved_a).unwrap();
        fs::write(
            dir.path.join("runs.jsonl.1"),
            format!("{rotated_a}\ngarbage-line\n"),
        )
        .unwrap();

        let reopened = MetricsStore::open_at_with_now(&dir.path, MetricsLimits::default(), now);
        let history = reopened.history(None, None);
        let ids: Vec<&str> = history.iter().map(|run| run.id.as_str()).collect();
        assert_eq!(ids, vec![saved_b.id.as_str(), saved_a.id.as_str()]);

        // После компактации битые строки и архив .1 удалены.
        let cleaned = fs::read_to_string(reopened.runs_file()).unwrap();
        assert!(!cleaned.contains("not json"));
        assert!(!cleaned.contains("garbage"));
        assert_eq!(cleaned.lines().count(), 2);
        assert!(!reopened.rotated_file(1).exists());
    }

    #[test]
    fn latest_corrupt_missing_version_mismatch_and_recovery() {
        let dir = TempDir::new("latest");
        let now = fixed_now();
        let mut store = MetricsStore::open_at(&dir.path, MetricsLimits::default());
        assert!(store.latest().is_none());
        let saved = store
            .record_run_at(sample_run(MeasurementKind::Quick), now)
            .unwrap();
        assert_eq!(store.latest().unwrap().latest, saved);

        // Битый JSON → None, история не пострадала.
        fs::write(store.latest_file(), "{broken").unwrap();
        assert!(store.latest().is_none());
        assert_eq!(store.history(None, None).len(), 1);

        // Чужая версия схемы → None.
        fs::write(
            store.latest_file(),
            serde_json::to_vec(&perehod_common::metrics::MeasurementSnapshot {
                schema_version: 99,
                ..MeasurementSnapshot::default()
            })
            .unwrap(),
        )
        .unwrap();
        assert!(store.latest().is_none());

        // Слишком большой latest.json (с пробелами-паддингом) → None.
        let mut big = serde_json::to_vec(&MeasurementSnapshot::new("x", saved.clone())).unwrap();
        big.resize(MAX_LATEST_SNAPSHOT_BYTES + 1, b' ');
        fs::write(store.latest_file(), big).unwrap();
        assert!(store.latest().is_none());

        // Новая запись восстанавливает latest.json.
        let mut second = sample_run(MeasurementKind::Full);
        second.id.clear();
        let saved_second = store.record_run_at(second, now).unwrap();
        assert_eq!(store.latest().unwrap().latest, saved_second);

        // Отсутствие файла → None без падения.
        fs::remove_file(store.latest_file()).unwrap();
        assert!(store.latest().is_none());
    }

    #[test]
    fn baselines_roundtrip_validation_corruption_and_limits() {
        let dir = TempDir::new("baselines");
        let now = fixed_now();
        let mut store = MetricsStore::open_at(&dir.path, MetricsLimits::default());
        assert!(store.baseline("np-abc123").is_none());

        let snapshot =
            MeasurementSnapshot::new(format_rfc3339_utc(now), sample_run(MeasurementKind::Full));
        store.save_baseline("np-abc123", &snapshot).unwrap();
        assert_eq!(store.baseline("np-abc123").unwrap(), snapshot);
        let file = dir.path.join("baselines").join("np-abc123.json");
        assert!(file.exists());
        let parsed: MeasurementSnapshot =
            serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(parsed, snapshot);

        // Небезопасные id отклоняются (path traversal и т.п.).
        for bad in [
            "",
            "../evil",
            "a/b",
            r"a\b",
            "..",
            "np abc",
            &"x".repeat(65),
        ] {
            assert!(matches!(
                store.save_baseline(bad, &snapshot).unwrap_err(),
                MetricsError::InvalidProfileId(_)
            ));
            assert!(store.baseline(bad).is_none());
        }
        assert!(!dir.path.join("evil.json").exists());

        // Битый файл/чужая версия → None; повторное сохранение чинит.
        fs::write(&file, "broken").unwrap();
        assert!(store.baseline("np-abc123").is_none());
        fs::write(
            &file,
            serde_json::to_vec(&MeasurementSnapshot {
                schema_version: 0,
                ..snapshot.clone()
            })
            .unwrap(),
        )
        .unwrap();
        assert!(store.baseline("np-abc123").is_none());
        store.save_baseline("np-abc123", &snapshot).unwrap();
        assert_eq!(store.baseline("np-abc123").unwrap(), snapshot);

        // Слишком большой эталон (> 128 КиБ) отклоняется, старый файл не тронут.
        let mut huge = snapshot.clone();
        huge.latest.notes = vec!["x".repeat(200_000)];
        let error = store.save_baseline("np-abc123", &huge).unwrap_err();
        assert!(matches!(error, MetricsError::TooLarge { .. }));
        assert_eq!(store.baseline("np-abc123").unwrap(), snapshot);

        drop(store);
        let mut reopened = MetricsStore::open_at_with_now(&dir.path, MetricsLimits::default(), now);
        assert_eq!(reopened.baseline("np-abc123").unwrap(), snapshot);
    }

    #[test]
    fn max_runs_and_age_limits_with_fake_now() {
        let dir = TempDir::new("limits");
        let now = fixed_now();
        let limits = MetricsLimits {
            max_runs: 5,
            max_file_bytes: DEFAULT_MAX_RUNS_FILE_BYTES,
            ..MetricsLimits::default()
        };
        let mut store = MetricsStore::open_at(&dir.path, limits.clone());
        let mut ids = Vec::new();
        for _ in 0..8 {
            let mut run = sample_run(MeasurementKind::Quick);
            run.id.clear();
            ids.push(store.record_run_at(run, now).unwrap().id);
        }
        assert_eq!(store.len(), 5);
        let history: Vec<String> = store
            .history(None, Some(100))
            .into_iter()
            .map(|run| run.id)
            .collect();
        assert_eq!(history, ids[3..8].iter().rev().cloned().collect::<Vec<_>>());
        let lines = fs::read_to_string(store.runs_file()).unwrap();
        assert_eq!(lines.lines().count(), 5);
        drop(store);
        let reopened = MetricsStore::open_at_with_now(&dir.path, limits, now);
        assert_eq!(reopened.len(), 5);

        // Срок хранения 90 дней по `at`.
        let dir_age = TempDir::new("age");
        let age_limits = MetricsLimits {
            max_runs: 500,
            max_age_days: 90,
            ..MetricsLimits::default()
        };
        let mut store = MetricsStore::open_at(&dir_age.path, age_limits.clone());
        let t0 = now;
        let mut run_a = sample_run(MeasurementKind::Quick);
        run_a.id = "run-a".into();
        run_a.at = format_rfc3339_utc(t0);
        store.record_run_at(run_a, t0).unwrap();

        let day = Duration::from_secs(86_400);
        let t1 = t0 + day * 90;
        let mut run_b = sample_run(MeasurementKind::Quick);
        run_b.id = "run-b".into();
        run_b.at = format_rfc3339_utc(t1);
        store.record_run_at(run_b, t1).unwrap();
        // Ровно 90 дней — ещё хранится.
        assert_eq!(store.len(), 2);

        let t2 = t0 + day * 90 + Duration::from_secs(1);
        let mut run_c = sample_run(MeasurementKind::Quick);
        run_c.id = "run-c".into();
        run_c.at = format_rfc3339_utc(t2);
        store.record_run_at(run_c, t2).unwrap();
        let ids: Vec<String> = store
            .history(None, Some(100))
            .into_iter()
            .map(|run| run.id)
            .collect();
        assert_eq!(ids, vec!["run-c".to_owned(), "run-b".to_owned()]);
        let text = fs::read_to_string(store.runs_file()).unwrap();
        assert!(!text.contains("run-a"));
        drop(store);

        // Открытие в будущем (fake now) удаляет просроченные запуски.
        let reopened = MetricsStore::open_at_with_now(&dir_age.path, age_limits, t2 + day * 100);
        assert!(reopened.is_empty());
        let text = fs::read_to_string(reopened.runs_file()).unwrap();
        assert!(text.is_empty());
    }

    #[test]
    fn oversized_summary_is_trimmed_to_configured_limit() {
        let dir = TempDir::new("trim");
        let now = fixed_now();
        let limits = MetricsLimits {
            max_summary_bytes: 1024,
            ..MetricsLimits::default()
        };
        let mut store = MetricsStore::open_at(&dir.path, limits.clone());
        let mut run = sample_run(MeasurementKind::Full);
        run.id.clear();
        for index in 0..30 {
            run.ping.push(PingSeries {
                target: format!("target-{index}-{}", "z".repeat(200)),
                sent: 10,
                recv: 10,
                ..PingSeries::default()
            });
        }
        run.notes = (0..20).map(|index| format!("note-{index}")).collect();
        let saved = store.record_run_at(run, now).unwrap();
        let json = serde_json::to_vec(&saved).unwrap();
        assert!(json.len() <= 1024, "len={}", json.len());
        assert!(saved.notes.len() <= 8);
        assert!(saved.ping.len() <= 16);
        let line = fs::read_to_string(store.runs_file()).unwrap();
        assert!(line.trim_end().len() <= 1024);
        assert_eq!(store.get_run(&saved.id).unwrap(), saved);

        // С дефолтным лимитом 4 КиБ огромный summary тоже укладывается.
        let dir_default = TempDir::new("trim-default");
        let mut default_store = MetricsStore::open_at(&dir_default.path, MetricsLimits::default());
        let mut huge = sample_run(MeasurementKind::Full);
        huge.id.clear();
        for index in 0..30 {
            huge.dns.push(perehod_common::metrics::DnsBenchEntry {
                resolver: format!("resolver-{index}-{}", "q".repeat(200)),
                ..perehod_common::metrics::DnsBenchEntry::default()
            });
        }
        let saved = default_store.record_run_at(huge, now).unwrap();
        let json = serde_json::to_vec(&saved).unwrap();
        assert!(json.len() <= perehod_common::metrics::MAX_RUN_SUMMARY_BYTES);
        assert!(saved.dns.len() <= perehod_common::metrics::MAX_DNS_ENTRIES);
    }

    #[test]
    fn store_does_not_panic_on_unwritable_dir_and_maps_errors() {
        let dir = TempDir::new("error-map");
        // Путь-файл вместо каталога: open не падает, запись возвращает Io/Internal.
        let file_path = dir.path.join("not-a-dir");
        fs::write(&file_path, b"x").unwrap();
        let mut store = MetricsStore::open_at(&file_path, MetricsLimits::default());
        let error = store
            .record_run_at(sample_run(MeasurementKind::Quick), fixed_now())
            .unwrap_err();
        assert!(matches!(error, MetricsError::Io { .. }));
        assert_eq!(error.error_code(), ErrorCode::Internal);
        let body = error.to_error_body();
        assert_eq!(body.code, ErrorCode::Internal);
        assert!(!body.message.is_empty());
    }
}
