//! Типизированные ошибки Perehod: валидация сервисов, подписка, Telegram, установка
//! движков, IPC-конверт и секрет TG.
//!
//! `Display` всех ошибок безопасен: без URL, токенов и payload. Для логов и IPC
//! предусмотрены стабильные snake_case-коды ([`SubscriptionError::code`] и др.).

use thiserror::Error;

use crate::redact::redact_text;

/// Ошибка валидации [`crate::ServiceDef`] или списка сервисов.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServiceValidationError {
    /// `id` не соответствует `[a-z0-9-]+`.
    #[error("Некорректный id сервиса: {0}")]
    InvalidId(String),
    /// Пустое человекочитаемое название.
    #[error("Пустое название сервиса (id={0})")]
    EmptyTitle(String),
    /// Домен содержит схему/путь/пробелы или пуст.
    #[error("Некорректный домен сервиса {service}: {domain}")]
    InvalidDomain {
        /// Идентификатор сервиса.
        service: String,
        /// Некорректное значение.
        domain: String,
    },
    /// IP/CIDR пуст или содержит пробелы.
    #[error("Некорректный IP/CIDR сервиса {service}: {value}")]
    InvalidIp {
        /// Идентификатор сервиса.
        service: String,
        /// Некорректное значение.
        value: String,
    },
    /// Недопустимый порт (0).
    #[error("Некорректный порт сервиса {service}: {port}")]
    InvalidPort {
        /// Идентификатор сервиса.
        service: String,
        /// Некорректный порт.
        port: u16,
    },
    /// Дублирующийся `id` в списке сервисов.
    #[error("Дублирующийся id сервиса: {0}")]
    DuplicateId(String),
    /// Пустое имя пробы.
    #[error("Некорректное имя пробы {probe} сервиса {service}")]
    InvalidProbeName {
        /// Идентификатор сервиса.
        service: String,
        /// Имя пробы.
        probe: String,
    },
    /// Имя пробы повторяется внутри сервиса.
    #[error("Дублирующееся имя пробы {probe} сервиса {service}")]
    DuplicateProbeName {
        /// Идентификатор сервиса.
        service: String,
        /// Имя пробы.
        probe: String,
    },
    /// Проба не заполнена в соответствии со своим `kind`.
    #[error("Некорректная проба {probe} сервиса {service}: {reason}")]
    InvalidProbe {
        /// Идентификатор сервиса.
        service: String,
        /// Имя пробы.
        probe: String,
        /// Безопасная причина.
        reason: String,
    },
    /// Protected-сервис не может иметь `prefer=proxy` или `proxy_fallback=true`.
    #[error("Protected-сервис {0} не может иметь prefer=proxy или proxy_fallback=true")]
    ProtectedPolicyConflict(String),
    /// В списке нет ни одного protected-сервиса с пробами.
    #[error("Нет ни одного protected-сервиса с пробами")]
    NoProtectedService,
    /// Protected-сервис без проб.
    #[error("Protected-сервис {0} не имеет проб")]
    ProtectedWithoutProbes(String),
    /// Неподдерживаемая версия схемы `services.json`.
    #[error("Неподдерживаемая версия схемы сервисов: {version}")]
    UnsupportedSchemaVersion {
        /// Версия схемы из файла.
        version: u32,
    },
}

/// Ошибка импорта/обновления подписки (безопасный `Display` и код для IPC).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SubscriptionError {
    /// Пустая строка или пустой список.
    #[error("Пустой ключ или ссылка")]
    EmptyInput,
    /// Вход не похож ни на https://, ни на incy://, ни на список ссылок/JSON.
    #[error("Неподдерживаемая схема входных данных")]
    InvalidScheme,
    /// Неподдерживаемое действие deep link (`connect`, `routing`, ...).
    #[error("Неподдерживаемое действие ссылки incy://{action}")]
    UnsupportedDeepLink {
        /// Имя действия без payload.
        action: String,
    },
    /// Неизвестная схема `incy://cryptN/...`.
    #[error("Неподдерживаемая схема incy://{host}")]
    UnsupportedCryptScheme {
        /// Имя схемы (например, `crypt2`).
        host: String,
    },
    /// Повреждённая ссылка crypt1 (префикс, base64, длина).
    #[error("Повреждённая ссылка crypt1 ({reason})")]
    Crypt1Malformed {
        /// Безопасная причина (`prefix`, `empty_payload`, `base64`, `short`).
        reason: String,
    },
    /// Не прошла проверка тега AES-256-GCM.
    #[error("Не удалось расшифровать ссылку crypt1")]
    Crypt1AuthFailed,
    /// Расшифрованный payload не соответствует схеме.
    #[error("Некорректное содержимое ссылки crypt1 ({reason})")]
    Crypt1PayloadInvalid {
        /// Безопасная причина без содержимого payload.
        reason: String,
    },
    /// Некорректный URL подписки.
    #[error("Некорректный адрес подписки")]
    UrlInvalid,
    /// URL подписки не https.
    #[error("Разрешён только https")]
    InsecureScheme,
    /// Превышен лимит размера.
    #[error("Превышен размер данных (лимит {limit} байт)")]
    TooLarge {
        /// Лимит в байтах.
        limit: usize,
    },
    /// Таймаут HTTP-запроса.
    #[error("Таймаут запроса подписки")]
    HttpTimeout,
    /// Сетевая/TLS-ошибка HTTP-запроса.
    #[error("Ошибка сети/транспорта при запросе подписки")]
    HttpTransport,
    /// Сервер вернул не-2xx статус.
    #[error("Сервер подписки вернул HTTP {status}")]
    HttpStatus {
        /// HTTP-статус.
        status: u16,
    },
    /// Подписка удалена или истекла (404/410).
    #[error("Подписка удалена или истекла (404/410)")]
    SubscriptionGone,
    /// Не удалось декодировать тело подписки.
    #[error("Не удалось декодировать тело подписки ({reason})")]
    BodyDecode {
        /// Безопасная причина без содержимого тела.
        reason: String,
    },
    /// Некорректный JSON подписки.
    #[error("Некорректный JSON подписки ({reason})")]
    JsonInvalid {
        /// Безопасная причина/позиция без содержимого.
        reason: String,
    },
    /// После разбора нет ни одного поддерживаемого сервера.
    #[error("В подписке нет поддерживаемых серверов")]
    NoSupportedServers,
    /// Провайдер требует HWID или вернул 401/403.
    #[error("Провайдер требует HWID")]
    HwidRequired,
    /// Ошибка записи/чтения хранилища секретов.
    #[error("Ошибка хранилища секретов")]
    Storage,
    /// Ошибка DPAPI.
    #[error("Ошибка шифрования/расшифровки DPAPI")]
    Dpapi,
    /// Входной формат (`SingBoxJson` и т.п.) не содержит поддерживаемых данных.
    #[error("Неподдерживаемый формат входных данных")]
    UnsupportedInput,
}

impl SubscriptionError {
    /// Стабильный snake_case-код для IPC/логов.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyInput => "empty_input",
            Self::InvalidScheme => "invalid_scheme",
            Self::UnsupportedDeepLink { .. } => "unsupported_deep_link",
            Self::UnsupportedCryptScheme { .. } => "unsupported_crypt_scheme",
            Self::Crypt1Malformed { .. } => "crypt1_malformed",
            Self::Crypt1AuthFailed => "crypt1_auth_failed",
            Self::Crypt1PayloadInvalid { .. } => "crypt1_payload_invalid",
            Self::UrlInvalid => "url_invalid",
            Self::InsecureScheme => "insecure_scheme",
            Self::TooLarge { .. } => "too_large",
            Self::HttpTimeout => "http_timeout",
            Self::HttpTransport => "http_transport",
            Self::HttpStatus { .. } => "http_status",
            Self::SubscriptionGone => "subscription_gone",
            Self::BodyDecode { .. } => "body_decode",
            Self::JsonInvalid { .. } => "json_invalid",
            Self::NoSupportedServers => "no_supported_servers",
            Self::HwidRequired => "hwid_required",
            Self::Storage => "storage",
            Self::Dpapi => "dpapi",
            Self::UnsupportedInput => "unsupported_input",
        }
    }
}

/// Ошибка адаптера Telegram-моста (`tg-ws-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TelegramError {
    /// Нет exe/LICENSE движка в `install_dir`.
    #[error("Движок tg-ws-proxy не установлен")]
    EngineNotInstalled,
    /// SHA-256 скачанного/установленного exe не совпал с манифестом.
    #[error("Несовпадение SHA-256 движка")]
    HashMismatch,
    /// Не удалось создать каталог данных или записать `config.json`.
    #[error("Не удалось записать конфигурацию tg-ws-proxy")]
    ConfigWriteFailed,
    /// Порт уже занят (предпроверка или `proxy.log`).
    #[error("Порт tg-ws-proxy занят")]
    PortBusy,
    /// Обнаружен другой экземпляр `TgWsProxy*.exe`/lock/мьютекс.
    #[error("tg-ws-proxy уже запущен")]
    AlreadyRunning,
    /// Нет интерактивной сессии пользователя для запуска tray-exe.
    #[error(
        "Не удалось запустить tg-ws-proxy в сессии пользователя (нет активной сессии или недостаточно прав службы)"
    )]
    SessionUnavailable,
    /// Процесс не стал готов за 8–10 с (порт/`Listening on`).
    #[error("tg-ws-proxy не готов за отведённое время")]
    StartTimeout,
    /// Процесс завершился; хвост лога передаётся уже прошедшим redaction.
    #[error(
        "Процесс tg-ws-proxy завершился с кодом {code}{}",
        format_process_exit_tail(.log_tail_redacted)
    )]
    ProcessExited {
        /// Код выхода процесса.
        code: i32,
        /// Хвост `proxy.log`, прошедший redaction.
        log_tail_redacted: String,
    },
    /// После kill процесс/порт не освободились за 3–5 с.
    #[error("Не удалось остановить tg-ws-proxy за отведённое время")]
    StopTimeout,
}

/// Форматирует хвост лога завершившегося процесса для `Display`:
/// пустой (или пробельный) хвост заменяется на «(лог пуст)», непустой
/// выводится после двоеточия и проходит redaction.
fn format_process_exit_tail(tail: &str) -> String {
    let redacted = redact_text(tail);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        " (лог пуст)".to_owned()
    } else {
        format!(": {trimmed}")
    }
}

impl TelegramError {
    /// Стабильный snake_case-код для IPC/логов.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EngineNotInstalled => "engine_not_installed",
            Self::HashMismatch => "hash_mismatch",
            Self::ConfigWriteFailed => "config_write_failed",
            Self::PortBusy => "port_busy",
            Self::AlreadyRunning => "already_running",
            Self::SessionUnavailable => "session_unavailable",
            Self::StartTimeout => "start_timeout",
            Self::ProcessExited { .. } => "process_exited",
            Self::StopTimeout => "stop_timeout",
        }
    }
}

/// Ошибка установки/проверки движка.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InstallError {
    /// SHA-256 скачанного файла не совпал с манифестом.
    #[error("Несовпадение SHA-256 файла движка")]
    HashMismatch,
    /// Размер скачанного файла не совпал с манифестом.
    #[error("Несовпадение размера файла движка")]
    SizeMismatch,
    /// Архив небезопасен (path traversal, абсолютный путь, выход из каталога).
    #[error("Небезопасный архив движка")]
    ArchiveUnsafe,
    /// Неподдерживаемый тип архива/ассета.
    #[error("Неподдерживаемый тип архива: {kind}")]
    UnsupportedArchive {
        /// Значение `archive` из манифеста.
        kind: String,
    },
    /// В архиве/после распаковки нет точки входа или LICENSE.
    #[error("В установке движка отсутствует обязательный файл: {path}")]
    MissingEntry {
        /// Ожидаемый относительный путь.
        path: String,
    },
    /// Манифест движков не прошёл базовую проверку.
    #[error("Некорректный манифест движков: {reason}")]
    InvalidManifest {
        /// Безопасная причина.
        reason: String,
    },
    /// `install_dir` не совпадает с `engines/<id>/<version>`.
    #[error("Некорректный каталог установки движка: {dir}")]
    InvalidInstallDir {
        /// Значение `install_dir` из записи.
        dir: String,
    },
    /// Относительный путь точки входа небезопасен.
    #[error("Некорректный относительный путь в движке: {path}")]
    InvalidEntryPath {
        /// Некорректный путь.
        path: String,
    },
    /// Таймаут загрузки.
    #[error("Таймаут загрузки движка")]
    HttpTimeout,
    /// Сетевая ошибка загрузки.
    #[error("Сетевая ошибка загрузки движка")]
    HttpTransport,
    /// HTTP-статус загрузки не 2xx.
    #[error("Сервер загрузки вернул HTTP {status}")]
    HttpStatus {
        /// HTTP-статус.
        status: u16,
    },
    /// Ошибка файловой системы.
    #[error("Ошибка файловой системы при установке движка: {reason}")]
    Io {
        /// Безопасное описание ошибки.
        reason: String,
    },
}

impl InstallError {
    /// Стабильный snake_case-код для IPC/логов.
    pub fn code(&self) -> &'static str {
        match self {
            Self::HashMismatch => "hash_mismatch",
            Self::SizeMismatch => "size_mismatch",
            Self::ArchiveUnsafe => "archive_unsafe",
            Self::UnsupportedArchive { .. } => "unsupported_archive",
            Self::MissingEntry { .. } => "missing_entry",
            Self::InvalidManifest { .. } => "invalid_manifest",
            Self::InvalidInstallDir { .. } => "invalid_install_dir",
            Self::InvalidEntryPath { .. } => "invalid_entry_path",
            Self::HttpTimeout => "http_timeout",
            Self::HttpTransport => "http_transport",
            Self::HttpStatus { .. } => "http_status",
            Self::Io { .. } => "io",
        }
    }
}

/// Ошибка разбора/валидации 32-hex секрета (Telegram).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretHexError {
    /// Длина не равна 32 hex-символам.
    #[error("Ожидалось 32 hex-символа, получено {len}")]
    InvalidLength {
        /// Фактическая длина строки.
        len: usize,
    },
    /// Недопустимый символ.
    #[error("Недопустимый hex-символ в позиции {index}")]
    InvalidChar {
        /// Позиция символа (0-based).
        index: usize,
    },
}

/// Ошибка валидации IPC-конверта.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IpcValidationError {
    /// Версия конверта не равна 1.
    #[error("Неподдерживаемая версия конверта IPC: {version}")]
    UnsupportedVersion {
        /// Значение поля `v`.
        version: u32,
    },
    /// Пустой или пробельный `id`.
    #[error("Пустой id сообщения IPC")]
    EmptyId,
    /// Сериализованный конверт больше лимита 1 МиБ.
    #[error("Сообщение IPC больше лимита: {size} > {limit} байт")]
    TooLarge {
        /// Фактический размер, байт.
        size: usize,
        /// Лимит, байт.
        limit: usize,
    },
    /// Не удалось сериализовать конверт для проверки длины.
    #[error("Не удалось сериализовать конверт IPC: {reason}")]
    Serialize {
        /// Причина без секретов.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_process_exited_display_handles_empty_tail() {
        let error = TelegramError::ProcessExited {
            code: -1,
            log_tail_redacted: "   \n".to_owned(),
        };
        let text = error.to_string();
        assert!(text.contains("кодом -1"), "текст: {text}");
        assert!(text.contains("(лог пуст)"), "текст: {text}");
        assert!(!text.ends_with(": "), "текст: {text}");

        const SECRET: &str = "00112233445566778899aabbccddeeff";
        let error = TelegramError::ProcessExited {
            code: 3,
            log_tail_redacted: format!("Config: {{'secret': '{SECRET}'}}\n"),
        };
        let text = error.to_string();
        assert!(text.contains("кодом 3"), "текст: {text}");
        assert!(text.contains("Config:"), "текст: {text}");
        assert!(!text.contains(SECRET), "секрет утёк в Display: {text}");
    }

    #[test]
    fn telegram_session_unavailable_display_is_readable() {
        let text = TelegramError::SessionUnavailable.to_string();
        assert!(text.contains("сессии пользователя"), "текст: {text}");
        assert!(text.contains("службы"), "текст: {text}");
    }
}
