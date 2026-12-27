//! Логирование демона через `tracing`: файл `logs\daemon.log` с ротацией
//! 5×10 МБ, redaction каждой строки через [`perehod_common::redact::redact_text`]
//! до записи в файл и консоль.
//!
//! Формат строки: `<timestamp> <LEVEL> <target> <message> [key=value ...]`.
//! Уровень задаётся `--log-level` / `PEREHOD_LOG_LEVEL` / `config.json:log_level`
//! (по умолчанию `info`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use perehod_common::paths::DAEMON_LOG_FILE;
use perehod_common::redact::redact_text;
use perehod_common::{LOG_MAX_FILES, LOG_MAX_FILE_BYTES};
use thiserror::Error;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

use crate::util::format_log_timestamp;

/// Имя переменной окружения для уровня логирования.
pub const LOG_LEVEL_ENV: &str = "PEREHOD_LOG_LEVEL";

/// Ошибка инициализации логирования.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LoggingError {
    /// Ошибка файловой системы при создании каталога/открытии файла лога.
    #[error("ошибка файловой системы лога ({path}): {reason}")]
    Io {
        /// Путь файла/каталога.
        path: String,
        /// Описание ошибки.
        reason: String,
    },
    /// Не удалось установить глобальный подписчик `tracing`.
    #[error("не удалось установить подписчик tracing: {0}")]
    Subscriber(String),
}

/// Разбирает уровень логирования (`trace|debug|info|warn|warning|error|off`).
pub fn parse_log_level(text: &str) -> Option<LevelFilter> {
    match text.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(LevelFilter::TRACE),
        "debug" => Some(LevelFilter::DEBUG),
        "info" => Some(LevelFilter::INFO),
        "warn" | "warning" => Some(LevelFilter::WARN),
        "error" => Some(LevelFilter::ERROR),
        "off" => Some(LevelFilter::OFF),
        _ => None,
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Файл лога с ротацией по размеру: активный `<base>` и архивы `<stem>.1.<ext>` ..
/// `<stem>.(max_files-1).<ext>` (всего не более `max_files` файлов).
struct RotatingFile {
    dir: PathBuf,
    base_name: String,
    max_bytes: u64,
    max_files: usize,
    file: Option<File>,
    current_size: u64,
}

impl RotatingFile {
    fn new(
        dir: PathBuf,
        base_name: &str,
        max_bytes: u64,
        max_files: usize,
    ) -> Result<Self, LoggingError> {
        fs::create_dir_all(&dir).map_err(|error| LoggingError::Io {
            path: dir.display().to_string(),
            reason: error.to_string(),
        })?;
        let active = dir.join(base_name);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active)
            .map_err(|error| LoggingError::Io {
                path: active.display().to_string(),
                reason: error.to_string(),
            })?;
        let current_size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
        Ok(Self {
            dir,
            base_name: base_name.to_owned(),
            max_bytes: max_bytes.max(1),
            max_files: max_files.max(1),
            file: Some(file),
            current_size,
        })
    }

    fn archive_name(&self, index: usize) -> PathBuf {
        let path = Path::new(&self.base_name);
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("daemon");
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("log");
        self.dir.join(format!("{stem}.{index}.{extension}"))
    }

    fn rotate(&mut self) -> Result<(), LoggingError> {
        let active = self.dir.join(&self.base_name);
        // Закрываем активный файл перед переименованием (важно для Windows).
        self.file.take();
        if self.max_files <= 1 {
            let _ = fs::remove_file(&active);
        } else {
            let oldest = self.archive_name(self.max_files - 1);
            let _ = fs::remove_file(&oldest);
            for index in (1..self.max_files - 1).rev() {
                let from = self.archive_name(index);
                if from.exists() {
                    let to = self.archive_name(index + 1);
                    let _ = fs::remove_file(&to);
                    let _ = fs::rename(&from, &to);
                }
            }
            let first = self.archive_name(1);
            let _ = fs::remove_file(&first);
            let _ = fs::rename(&active, &first);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active)
            .map_err(|error| LoggingError::Io {
                path: active.display().to_string(),
                reason: error.to_string(),
            })?;
        self.file = Some(file);
        self.current_size = 0;
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> Result<(), LoggingError> {
        let mut data = Vec::with_capacity(line.len() + 1);
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let needed = data.len() as u64;
        if self.current_size > 0 && self.current_size.saturating_add(needed) > self.max_bytes {
            self.rotate()?;
        }
        let active = self.dir.join(&self.base_name);
        let Some(file) = self.file.as_mut() else {
            return Err(LoggingError::Io {
                path: active.display().to_string(),
                reason: "файл лога закрыт".to_owned(),
            });
        };
        file.write_all(&data).map_err(|error| LoggingError::Io {
            path: active.display().to_string(),
            reason: error.to_string(),
        })?;
        self.current_size = self.current_size.saturating_add(needed);
        Ok(())
    }
}

/// Потокобезопасный приёмник строк лога: redaction → ротация/файл → консоль.
pub struct LogSink {
    file: Mutex<RotatingFile>,
    console: bool,
}

impl LogSink {
    /// Создаёт приёмник с записью в `<dir>/<base_name>` (ротация `max_files` × `max_bytes`).
    pub fn new(
        dir: &Path,
        base_name: &str,
        max_bytes: u64,
        max_files: usize,
        console: bool,
    ) -> Result<Arc<Self>, LoggingError> {
        let file = RotatingFile::new(dir.to_path_buf(), base_name, max_bytes, max_files)?;
        Ok(Arc::new(Self {
            file: Mutex::new(file),
            console,
        }))
    }

    /// Записывает одну строку (redaction выполняется до файла и консоли).
    pub fn write_line(&self, line: &str) {
        let redacted = redact_text(line);
        {
            let mut guard = lock_unpoisoned(&self.file);
            if let Err(error) = guard.write_line(&redacted) {
                let _ = writeln!(
                    io::stderr().lock(),
                    "perehod-daemon: ошибка записи лога: {error}"
                );
            }
        }
        if self.console {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{redacted}");
        }
    }
}

impl fmt::Debug for LogSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSink")
            .field("console", &self.console)
            .finish_non_exhaustive()
    }
}

/// Форматирует строку лога: `timestamp LEVEL target message`.
pub fn format_log_line(timestamp: &str, level: Level, target: &str, message: &str) -> String {
    format!("{timestamp} {:<5} {target} {message}", level.as_str())
}

#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl FieldVisitor {
    fn finish(self) -> String {
        let message = self.message.unwrap_or_default();
        if self.fields.is_empty() {
            message
        } else if message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} {}", message, self.fields.join(" "))
        }
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

struct LogLayer {
    sink: Arc<LogSink>,
    max_level: LevelFilter,
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        *metadata.level() <= self.max_level
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        if !(*metadata.level() <= self.max_level) {
            return;
        }
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let message = visitor.finish();
        let line = format_log_line(
            &format_log_timestamp(SystemTime::now()),
            *metadata.level(),
            metadata.target(),
            &message,
        );
        self.sink.write_line(&line);
    }
}

/// Устанавливает глобальный `tracing`-подписчик: файл `daemon.log` (ротация
/// [`LOG_MAX_FILES`] × [`LOG_MAX_FILE_BYTES`]) и, при `console`, вывод в stdout.
pub fn init_logging(dir: &Path, level: LevelFilter, console: bool) -> Result<(), LoggingError> {
    let sink = LogSink::new(
        dir,
        DAEMON_LOG_FILE,
        LOG_MAX_FILE_BYTES,
        LOG_MAX_FILES,
        console,
    )?;
    let layer = LogLayer {
        sink,
        max_level: level,
    };
    tracing_subscriber::registry()
        .with(layer)
        .try_init()
        .map_err(|error| LoggingError::Subscriber(error.to_string()))
}

/// Читает хвост текстового файла (не более `max_bytes` байт), декодируя UTF-8 lossy.
pub fn read_log_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let Ok(metadata) = file.metadata() else {
        return String::new();
    };
    let len = metadata.len();
    if len > max_bytes as u64 && file.seek(SeekFrom::Start(len - max_bytes as u64)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::redact::MASK;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-log-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    const SECRET_URL: &str = "https://sub.example.com/token-fixture-secret-123";
    const SECRET_HEX: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn parse_levels() {
        assert_eq!(parse_log_level("information"), None);
        assert_eq!(parse_log_level("WARN"), Some(LevelFilter::WARN));
        assert_eq!(parse_log_level(" debug "), Some(LevelFilter::DEBUG));
        assert_eq!(parse_log_level("error"), Some(LevelFilter::ERROR));
        assert_eq!(parse_log_level("off"), Some(LevelFilter::OFF));
    }

    #[test]
    fn sink_redacts_lines_before_write() {
        let dir = TempDir::new("redact");
        let sink = LogSink::new(&dir.path, "daemon.log", 1024 * 1024, 5, false).unwrap();
        sink.write_line(&format!(
            "2026-12-27T10:00:00.000Z INFO  test подключение {SECRET_URL} key secret={SECRET_HEX}"
        ));
        let text = fs::read_to_string(dir.path.join("daemon.log")).unwrap();
        assert!(!text.contains("token-fixture-secret-123"));
        assert!(!text.contains(SECRET_HEX));
        assert!(text.contains(&format!("https://sub.example.com/{MASK}")));
        assert!(text.contains("2026-12-27T10:00:00.000Z INFO  test"));
    }

    #[test]
    fn rotation_keeps_max_files_and_drops_oldest() {
        let dir = TempDir::new("rotate");
        // 3 файла по 100 байт; каждая строка ~40 байт → ротация после 2 строк.
        let sink = LogSink::new(&dir.path, "daemon.log", 100, 3, false).unwrap();
        for index in 0..12 {
            sink.write_line(&format!("line-{index:02} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));
        }
        let names: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"daemon.log".to_owned()), "names={names:?}");
        assert!(
            names.contains(&"daemon.1.log".to_owned()),
            "names={names:?}"
        );
        assert!(
            names.contains(&"daemon.2.log".to_owned()),
            "names={names:?}"
        );
        assert_eq!(names.len(), 3, "должно быть ровно 3 файла: {names:?}");
        let active = fs::read_to_string(dir.path.join("daemon.log")).unwrap();
        assert!(active.contains("line-11"), "active={active:?}");
        assert!(!active.contains("line-00"));
        let first = fs::read_to_string(dir.path.join("daemon.1.log")).unwrap();
        assert!(
            first.contains("line-10") || first.contains("line-09"),
            "first={first:?}"
        );
        let second = fs::read_to_string(dir.path.join("daemon.2.log")).unwrap();
        assert!(
            !second.contains("line-00"),
            "oldest должен быть удалён: {second:?}"
        );
    }

    #[test]
    fn tracing_layer_formats_filters_and_redacts() {
        let dir = TempDir::new("layer");
        let sink = LogSink::new(&dir.path, "daemon.log", 1024 * 1024, 5, false).unwrap();
        let layer = LogLayer {
            sink,
            max_level: LevelFilter::INFO,
        };
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("это не должно попасть в лог");
            tracing::info!(target: "perehod_daemon::test", count = 3, "подключение {SECRET_URL}");
            tracing::warn!(target: "perehod_daemon::test", "секрет dd{SECRET_HEX}");
        });
        let text = fs::read_to_string(dir.path.join("daemon.log")).unwrap();
        assert!(!text.contains("это не должно попасть"), "text={text}");
        assert!(!text.contains("token-fixture-secret-123"), "text={text}");
        assert!(!text.contains(SECRET_HEX), "text={text}");
        assert!(text.contains("INFO  perehod_daemon::test подключение"));
        assert!(text.contains("count=3"), "text={text}");
        assert!(text.contains("WARN  perehod_daemon::test"), "text={text}");
        assert!(
            text.contains("dd••••") || text.contains("dd••••"),
            "text={text}"
        );
    }

    #[test]
    fn read_log_tail_limits_bytes() {
        let dir = TempDir::new("tail");
        let path = dir.path.join("daemon.log");
        fs::write(&path, b"0123456789abcdef").unwrap();
        assert_eq!(read_log_tail(&path, 4), "cdef");
        assert_eq!(read_log_tail(&path, 100), "0123456789abcdef");
        assert_eq!(read_log_tail(&dir.path.join("missing.log"), 100), "");
    }
}
