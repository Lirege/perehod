//! Модели Telegram-моста (`tg-ws-proxy` 1.12.0): конфигурация адаптера,
//! структура `config.json`, состояние моста, секрет 32 hex и генерация `tg://`-ссылки.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::error::SecretHexError;
use crate::paths::{DEFAULT_TELEGRAM_HOST, DEFAULT_TELEGRAM_PORT, TELEGRAM_SECRET_FILE};

/// Секрет MTProto-прокси: ровно 16 байт (32 hex-символа).
///
/// `Debug` не показывает значение. Сериализуется как строка нижнего регистра
/// (это нужно для `config.json` tg-ws-proxy); при разборе принимаются оба регистра.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretHex32([u8; 16]);

impl SecretHex32 {
    /// Создаёт секрет из 16 байт.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Разбирает 32 hex-символа (регистр не важен).
    pub fn from_hex(value: &str) -> Result<Self, SecretHexError> {
        let bytes = value.as_bytes();
        if bytes.len() != 32 {
            return Err(SecretHexError::InvalidLength { len: bytes.len() });
        }
        let mut out = [0u8; 16];
        for (index, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[index * 2])
                .ok_or(SecretHexError::InvalidChar { index: index * 2 })?;
            let lo = hex_nibble(bytes[index * 2 + 1]).ok_or(SecretHexError::InvalidChar {
                index: index * 2 + 1,
            })?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Возвращает 32 hex-символа нижнего регистра.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    /// Байты секрета.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl fmt::Debug for SecretHex32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHex32(••••)")
    }
}

impl FromStr for SecretHex32 {
    type Err = SecretHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for SecretHex32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SecretHex32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::from_hex(&value).map_err(de::Error::custom)
    }
}

/// Собирает `tg://proxy?server=<host>&port=<port>&secret=dd<32hex>`.
///
/// Содержит секрет: результат нельзя писать в общие логи/отчёты/события
/// (только ответ `telegram.get_link` для UI).
pub fn tg_proxy_link(host: &str, port: u16, secret: &SecretHex32) -> String {
    format!(
        "tg://proxy?server={host}&port={port}&secret=dd{}",
        secret.to_hex()
    )
}

/// Проверяет hex-секрет и собирает `tg://`-ссылку.
pub fn tg_proxy_link_from_hex(
    host: &str,
    port: u16,
    secret_hex: &str,
) -> Result<String, SecretHexError> {
    let secret = SecretHex32::from_hex(secret_hex)?;
    Ok(tg_proxy_link(host, port, &secret))
}

/// Опции `config.json` tg-ws-proxy 1.12.0 (все ключи, кроме `host`/`port`/`secret`).
///
/// Значения по умолчанию рассчитаны на работу через CF-прокси с обходом DPI:
/// `cfproxy: true`, `h2: true`, `no_secure: false`, `verbose: false`,
/// `check_updates: false`, `pool_size: 0` (прямой WS-пул к IP Telegram отключён:
/// на целевых сетях IP Telegram заблокированы, а пул только создаёт шум
/// `WS pool refill failed` и ошибки в `stats.err`; CF-фолбэк и встроенный
/// TCP-фолбэк движка при этом продолжают работать; `dc_ip` остаётся для
/// явного включения прямого пула при `pool_size > 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramOptions {
    /// Прямые IP дата-центров Telegram (`"DC:IPv4"`) для пула прямых WS.
    ///
    /// Используются только при `pool_size > 0`; по умолчанию пул отключён
    /// (`pool_size: 0`), и мост идёт через CF-прокси (`.co.uk` через DPI).
    pub dc_ip: Vec<String>,
    /// Подробный лог.
    pub verbose: bool,
    /// Проверка обновлений (в Perehod всегда `false`).
    pub check_updates: bool,
    /// Максимальный размер `proxy.log`, МБ.
    pub log_max_mb: u32,
    /// Размер буфера сокета, КБ.
    pub buf_kb: u32,
    /// Размер пула WebSocket-соединений.
    pub pool_size: u32,
    /// Использовать Cloudflare-прокси-домены.
    pub cfproxy: bool,
    /// HTTP/2-мультиплексирование медиа через Cloudflare.
    pub h2: bool,
    /// Пользовательский CF-домен включён.
    pub cfproxy_user_domain_enabled: bool,
    /// Список пользовательских CF-доменов.
    pub cfproxy_user_domain: Vec<String>,
    /// Cloudflare Worker включён.
    pub cfproxy_worker_enabled: bool,
    /// Список доменов Cloudflare Worker.
    pub cfproxy_worker_domain: Vec<String>,
    /// Принудительно использовать тестовые DC Telegram.
    pub force_test_dc: bool,
    /// Отключить TLS (порт 80 для CF).
    pub no_secure: bool,
    /// Тема оформления GUI.
    pub appearance: String,
    /// Язык GUI.
    pub language: String,
    /// Автозапуск (в Perehod выключен).
    pub autostart: bool,
}

impl Default for TelegramOptions {
    fn default() -> Self {
        Self {
            dc_ip: vec![
                "2:149.154.167.220".to_owned(),
                "4:149.154.167.220".to_owned(),
            ],
            verbose: false,
            check_updates: false,
            log_max_mb: 5,
            buf_kb: 256,
            pool_size: 0,
            cfproxy: true,
            h2: true,
            cfproxy_user_domain_enabled: false,
            cfproxy_user_domain: Vec::new(),
            cfproxy_worker_enabled: false,
            cfproxy_worker_domain: Vec::new(),
            force_test_dc: false,
            no_secure: false,
            appearance: "auto".to_owned(),
            language: "ru".to_owned(),
            autostart: false,
        }
    }
}

/// Конфигурация адаптера Telegram-моста.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramConfig {
    /// Каталог установленного движка (`%ProgramData%\Perehod\engines\tg-ws-proxy\<ver>`).
    pub install_dir: PathBuf,
    /// Каталог данных (`TgWsProxy_data`).
    pub data_dir: PathBuf,
    /// Хост прослушивания (`127.0.0.1`).
    pub host: String,
    /// Порт прослушивания (по умолчанию 1443).
    pub port: u16,
    /// Ссылка на DPAPI-секрет (имя ключа/файла `tg-ws-proxy.bin`).
    pub secret_ref: String,
    /// Опции `config.json` tg-ws-proxy.
    pub options: TelegramOptions,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            install_dir: PathBuf::new(),
            data_dir: PathBuf::new(),
            host: DEFAULT_TELEGRAM_HOST.to_owned(),
            port: DEFAULT_TELEGRAM_PORT,
            secret_ref: TELEGRAM_SECRET_FILE.to_owned(),
            options: TelegramOptions::default(),
        }
    }
}

/// Полная структура `config.json` tg-ws-proxy (все ключи явно, включая секрет).
///
/// Содержит секрет: файл пишется только в каталог данных с ограниченным ACL;
/// `Debug` безопасен (секрет скрыт [`SecretHex32`]), но сериализованный JSON
/// нельзя логировать.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgWsProxyConfig {
    /// Хост прослушивания.
    pub host: String,
    /// Порт прослушивания.
    pub port: u16,
    /// Постоянный секрет (32 hex).
    pub secret: SecretHex32,
    /// Остальные опции tg-ws-proxy.
    #[serde(flatten)]
    pub options: TelegramOptions,
}

impl TgWsProxyConfig {
    /// Собирает `config.json` из [`TelegramConfig`] и секрета из DPAPI.
    pub fn from_config(config: &TelegramConfig, secret: SecretHex32) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            secret,
            options: config.options.clone(),
        }
    }

    /// Возвращает `tg://`-ссылку для этого конфига (секрет внутри).
    pub fn proxy_link(&self) -> String {
        tg_proxy_link(&self.host, self.port, &self.secret)
    }
}

/// Максимум CF-фронтов, проверяемых health-проверкой Telegram-моста.
pub const TELEGRAM_HEALTH_MAX_HOSTS: usize = 3;
/// Максимальная длина пользовательского CF-домена (RFC 1035).
pub const TELEGRAM_CF_DOMAIN_MAX_CHARS: usize = 253;
/// Максимум пользовательских CF-доменов в списке.
pub const MAX_CF_USER_DOMAINS: usize = 8;
/// Домены CF-прокси по умолчанию (из встроенного списка tg-ws-proxy `*.co.uk`).
pub const TELEGRAM_CF_DEFAULT_DOMAINS: &[&str] = &["pclead.co.uk"];

/// Состояние подключения клиента Telegram по безопасной статистике моста.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramClientState {
    /// Мост не запущен или данных недостаточно.
    #[default]
    Unknown,
    /// Клиент подключён и есть активные соединения.
    Connected,
    /// Клиент подключался, но активных соединений сейчас нет.
    Seen,
    /// Мост запущен, клиент ещё ни разу не подключался.
    Never,
    /// В Telegram указан старый прокси или неверный секрет (есть `bad`).
    BadSecret,
}

impl TelegramClientState {
    /// Строковое имя состояния (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Connected => "connected",
            Self::Seen => "seen",
            Self::Never => "never",
            Self::BadSecret => "bad_secret",
        }
    }
}

/// Итоговая оценка доступности CF-фронтов Telegram-моста.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramCfVerdict {
    /// Проверка ещё не выполнялась.
    #[default]
    Unknown,
    /// Доступны все проверенные фронты.
    Ok,
    /// Доступна только часть фронтов.
    Degraded,
    /// Недоступен ни один фронт.
    Down,
}

impl TelegramCfVerdict {
    /// Строковое имя вердикта (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }

    /// Понятная русская подпись вердикта.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::Unknown => "не проверялись",
            Self::Ok => "доступны",
            Self::Degraded => "частично доступны",
            Self::Down => "недоступны",
        }
    }
}

/// Результат проверки одного CF-фронта (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramCfHostCheck {
    /// Проверенный хост (`kws2.<domain>`).
    pub host: String,
    /// Доступен ли фронт.
    pub ok: bool,
    /// Задержка проверки, мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// Безопасная причина ошибки (без URL/секретов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Сводка последней проверки CF-фронтов Telegram-моста.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramCfHealth {
    /// Время проверки (RFC3339 UTC), если она выполнялась.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// Результаты по фронтам (не больше [`TELEGRAM_HEALTH_MAX_HOSTS`]).
    pub hosts: Vec<TelegramCfHostCheck>,
    /// Сколько фронтов доступно.
    pub ok_count: u32,
    /// Сколько фронтов проверялось.
    pub total: u32,
    /// Итоговый вердикт.
    pub verdict: TelegramCfVerdict,
}

impl TelegramCfHealth {
    /// Собирает сводку из результатов проверки (пересчитывает счётчики/вердикт).
    pub fn from_results(checked_at: Option<String>, mut hosts: Vec<TelegramCfHostCheck>) -> Self {
        if hosts.len() > TELEGRAM_HEALTH_MAX_HOSTS {
            hosts.truncate(TELEGRAM_HEALTH_MAX_HOSTS);
        }
        let total = u32::try_from(hosts.len()).unwrap_or(u32::MAX);
        let ok_count =
            u32::try_from(hosts.iter().filter(|host| host.ok).count()).unwrap_or(u32::MAX);
        let verdict = if total == 0 {
            if checked_at.is_some() {
                TelegramCfVerdict::Down
            } else {
                TelegramCfVerdict::Unknown
            }
        } else if ok_count == 0 {
            TelegramCfVerdict::Down
        } else if ok_count == total {
            TelegramCfVerdict::Ok
        } else {
            TelegramCfVerdict::Degraded
        };
        Self {
            checked_at,
            hosts,
            ok_count,
            total,
            verdict,
        }
    }

    /// Проверка ещё не выполнялась.
    pub fn is_unchecked(&self) -> bool {
        self.checked_at.is_none() && self.total == 0
    }

    /// Короткая строка состояния фронтов для UI.
    pub fn summary_ru(&self) -> String {
        if self.is_unchecked() {
            return "CF-фронты: ещё не проверялись".to_owned();
        }
        if self.total == 0 {
            return "CF-фронты: список пуст".to_owned();
        }
        format!(
            "CF-фронты: {} из {} доступны ({})",
            self.ok_count,
            self.total,
            self.verdict.label_ru()
        )
    }
}

/// Понятный статус Telegram Smart Mode (без секретов/ссылок).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramSmartStatus {
    /// Состояние моста.
    pub bridge_state: TelegramBridgeState,
    /// Последняя проверка CF-фронтов.
    pub cf_health: TelegramCfHealth,
    /// Состояние клиента Telegram.
    pub client_state: TelegramClientState,
    /// Проблемы по-русски (для карточки моста).
    #[serde(default)]
    pub problems: Vec<String>,
    /// Подсказки, что сделать.
    #[serde(default)]
    pub hints: Vec<String>,
    /// Можно ли сейчас получить/открыть ссылку (мост запущен).
    pub can_open_link: bool,
    /// Главная строка статуса по-русски.
    pub summary: String,
    /// Текущий пользовательский CF-домен (если задан).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_user_domain: Option<String>,
    /// Включён ли пользовательский CF-домен.
    #[serde(default)]
    pub cf_domain_enabled: bool,
    /// Порт локального прокси.
    pub port: u16,
    /// Настроен ли секрет в DPAPI.
    pub secret_configured: bool,
}

/// Валидирует пользовательский CF-домен: ASCII, нижний регистр, без схемы/пути/
/// порта, ≤ 253 символов, корректные метки и TLD. Возвращает нормализованный
/// домен либо русскую ошибку.
pub fn validate_cf_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Укажите домен, например example.com".to_owned());
    }
    if !trimmed.is_ascii() {
        return Err("Домен должен быть в ASCII (без кириллицы)".to_owned());
    }
    if trimmed.len() > TELEGRAM_CF_DOMAIN_MAX_CHARS {
        return Err(format!(
            "Домен слишком длинный (максимум {TELEGRAM_CF_DOMAIN_MAX_CHARS} символа)"
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("Домен указывается без схемы, пути и порта — например, example.com".to_owned());
    }
    let domain = trimmed.to_ascii_lowercase();
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(
            "Домен не должен начинаться/заканчиваться точкой или содержать две точки подряд"
                .to_owned(),
        );
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("Домен должен содержать зону, например example.com".to_owned());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("Метка домена должна быть от 1 до 63 символов".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Метка домена не может начинаться или заканчиваться дефисом".to_owned());
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        {
            return Err(
                "Домен может содержать только латинские буквы, цифры, дефис и точку".to_owned(),
            );
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return Err("Зона домена должна состоять из букв (например, .com или .co.uk)".to_owned());
    }
    Ok(domain)
}

/// Валидирует и нормализует список пользовательских CF-доменов.
pub fn validate_cf_domains(list: &[String]) -> Result<Vec<String>, String> {
    if list.is_empty() {
        return Err("Список доменов пуст".to_owned());
    }
    if list.len() > MAX_CF_USER_DOMAINS {
        return Err(format!(
            "Слишком много доменов Cloudflare (максимум {MAX_CF_USER_DOMAINS})"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let domain = validate_cf_domain(raw)?;
        if !out.contains(&domain) {
            out.push(domain);
        }
    }
    Ok(out)
}

/// Строит понятный статус Telegram Smart Mode из `get_state.telegram`, health
/// CF-фронтов и пользовательского домена. Без секретов и ссылок.
pub fn build_telegram_smart_status(
    status: &crate::ipc::TelegramStatusView,
    cf_health: Option<&TelegramCfHealth>,
    cf_user_domain: Option<String>,
    cf_domain_enabled: bool,
) -> TelegramSmartStatus {
    let cf_health = cf_health.cloned().unwrap_or_default();
    let running = matches!(status.state, TelegramBridgeState::Running { .. });
    let stats = status.client_stats.as_ref();
    let bad = stats.map(|stats| stats.bad).unwrap_or(0);
    let active = stats.map(|stats| stats.active).unwrap_or(0);
    let cf = stats.map(|stats| stats.cf).unwrap_or(0);
    let err_count = stats.map(|stats| stats.err).unwrap_or(0);
    let connections = stats
        .map(|stats| {
            stats
                .cf
                .saturating_add(stats.ws)
                .saturating_add(stats.h2)
                .saturating_add(stats.tcp_fb)
        })
        .unwrap_or(0);
    let client_state = if running {
        if bad > 0 && !status.client_seen && active == 0 {
            TelegramClientState::BadSecret
        } else if active > 0 && (status.client_seen || connections > 0) {
            TelegramClientState::Connected
        } else if status.client_seen {
            TelegramClientState::Seen
        } else if bad > 0 {
            TelegramClientState::BadSecret
        } else {
            TelegramClientState::Never
        }
    } else {
        TelegramClientState::Unknown
    };

    let mut problems: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();
    let summary: String;

    match &status.state {
        TelegramBridgeState::Running { .. } => match client_state {
            TelegramClientState::Connected => {
                summary =
                    format!("Telegram подключён · {active} соединений · через Cloudflare {cf}");
            }
            TelegramClientState::BadSecret => {
                summary = "Мост работает, но в Telegram указан старый прокси".to_owned();
            }
            TelegramClientState::Never => {
                summary = "Мост работает, Telegram ещё не подключался".to_owned();
            }
            TelegramClientState::Seen => {
                summary = "Мост работает, Telegram подключался ранее".to_owned();
            }
            TelegramClientState::Unknown => {
                summary = "Мост работает".to_owned();
            }
        },
        TelegramBridgeState::Stopped => {
            summary = "Мост остановлен — нажмите «Подключить»".to_owned();
        }
        TelegramBridgeState::Starting => {
            summary = "Мост запускается…".to_owned();
        }
        TelegramBridgeState::Stopping => {
            summary = "Мост останавливается…".to_owned();
        }
        TelegramBridgeState::Degraded { reason } => {
            summary = if reason.trim().is_empty() {
                "Мост перезапускается…".to_owned()
            } else {
                format!("Мост перезапускается: {}", reason.trim())
            };
        }
        TelegramBridgeState::Failed { reason } => {
            let trimmed = reason.trim();
            let lower = trimmed.to_lowercase();
            let session_wait = (lower.contains("сесси") && lower.contains("пользовател"))
                || trimmed.contains("Ждём входа")
                || trimmed.contains("войдите в Windows");
            if session_wait {
                summary = "Ждём входа в Windows".to_owned();
                problems.push("Мост запустится автоматически после входа в Windows.".to_owned());
                hints.push("Войдите в Windows — служба повторит запуск сама.".to_owned());
            } else if trimmed.is_empty() {
                summary = "Мост не запущен".to_owned();
                hints.push("Проверьте журнал и раздел «Диагностика».".to_owned());
            } else {
                summary = format!("Мост не запущен: {trimmed}");
                problems.push(format!("Мост не запущен: {trimmed}"));
                hints.push("Проверьте журнал и раздел «Диагностика».".to_owned());
            }
        }
    }

    if running {
        if cf_health.verdict == TelegramCfVerdict::Down {
            problems.push(
                "CF-фронты недоступны: проверьте обход co.uk/DPI или укажите свой CF-домен."
                    .to_owned(),
            );
            hints.push("В разделе «Дополнительно» можно указать свой домен Cloudflare.".to_owned());
        } else if cf_health.verdict == TelegramCfVerdict::Degraded {
            hints.push(
                "Часть CF-фронтов недоступна — проверьте обход или укажите свой CF-домен."
                    .to_owned(),
            );
        }
        if bad > 0 {
            problems.push(
                "В Telegram указан старый прокси: удалите старый и откройте ссылку заново."
                    .to_owned(),
            );
            hints.push(
                "Telegram → Настройки → Продвинутые → Прокси: удалите старую запись и откройте ссылку заново."
                    .to_owned(),
            );
        }
        if !status.client_seen && active == 0 {
            if cf_health.verdict == TelegramCfVerdict::Down
                || (cf == 0 && stats.is_some() && err_count > 0)
            {
                problems.push(format!(
                    "Мост работает, но соединения не проходят: CF 0, ошибок {err_count} — откройте ссылку заново / проверьте обход."
                ));
            }
            if client_state != TelegramClientState::BadSecret {
                hints.push("Нажмите «Показать ссылку», затем «Открыть в Telegram».".to_owned());
            }
        }
        if client_state == TelegramClientState::Seen {
            hints.push("Откройте Telegram — соединение восстановится автоматически.".to_owned());
        }
        if client_state == TelegramClientState::Connected && active == 0 {
            hints.push("Откройте Telegram и проверьте соединение.".to_owned());
        }
    }
    if !running && matches!(status.state, TelegramBridgeState::Stopped) {
        hints.push("Нажмите «Подключить», затем откройте ссылку в Telegram.".to_owned());
    }
    if matches!(status.state, TelegramBridgeState::Degraded { .. }) {
        hints.push("Если мост не восстановится — нажмите «Отключить» и «Подключить».".to_owned());
    }

    TelegramSmartStatus {
        bridge_state: status.state.clone(),
        cf_health,
        client_state,
        problems,
        hints,
        can_open_link: running,
        summary,
        cf_user_domain,
        cf_domain_enabled,
        port: status.port,
        secret_configured: status.secret_configured,
    }
}

/// Состояние Telegram-моста.
///
/// JSON: внутренне тегировано по `status` (`{"status":"running","pid":123,"port":1443}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TelegramBridgeState {
    /// Мост остановлен.
    #[default]
    Stopped,
    /// Идёт запуск/ожидание готовности.
    Starting,
    /// Процесс работает и порт слушается.
    Running {
        /// PID процесса `TgWsProxy_windows.exe`.
        pid: u32,
        /// Порт локального прокси.
        port: u16,
    },
    /// Watchdog зафиксировал деградацию.
    Degraded {
        /// Безопасная причина.
        reason: String,
    },
    /// Идёт остановка.
    Stopping,
    /// Мост не удалось запустить/удержать.
    Failed {
        /// Безопасная причина.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TelegramError;
    use crate::ipc::TelegramClientStats;
    use serde_json::json;

    const HEX: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn secret_hex32_validation() {
        let secret = SecretHex32::from_hex(HEX).unwrap();
        assert_eq!(secret.to_hex(), HEX);
        assert_eq!(secret.as_bytes().len(), 16);
        assert_eq!(secret.as_bytes()[0], 0x00);
        assert_eq!(secret.as_bytes()[15], 0xff);

        let upper = SecretHex32::from_hex("00112233445566778899AABBCCDDEEFF").unwrap();
        assert_eq!(upper, secret);

        assert_eq!(
            SecretHex32::from_hex("abcd"),
            Err(SecretHexError::InvalidLength { len: 4 })
        );
        assert_eq!(
            SecretHex32::from_hex("zz112233445566778899aabbccddeeff"),
            Err(SecretHexError::InvalidChar { index: 0 })
        );
        assert_eq!(
            SecretHex32::from_hex("00112233445566778899aabbccddeefg"),
            Err(SecretHexError::InvalidChar { index: 31 })
        );
        assert_eq!(HEX.parse::<SecretHex32>().unwrap(), secret);
    }

    #[test]
    fn secret_hex32_debug_and_serde() {
        let secret = SecretHex32::from_hex(HEX).unwrap();
        let debug = format!("{secret:?}");
        assert!(!debug.contains(HEX));
        assert!(debug.contains("••••"));

        let value = serde_json::to_value(secret).unwrap();
        assert_eq!(value, json!(HEX));
        let back: SecretHex32 = serde_json::from_value(value).unwrap();
        assert_eq!(back, secret);
        assert!(serde_json::from_value::<SecretHex32>(json!("1234")).is_err());
    }

    #[test]
    fn tg_link_formula() {
        let secret = SecretHex32::from_hex(HEX).unwrap();
        assert_eq!(
            tg_proxy_link("127.0.0.1", 1443, &secret),
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
        assert_eq!(
            tg_proxy_link_from_hex("127.0.0.1", 1443, HEX).unwrap(),
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
        assert!(tg_proxy_link_from_hex("127.0.0.1", 1443, "bad").is_err());
    }

    #[test]
    fn telegram_options_defaults_and_json_shape() {
        let options = TelegramOptions::default();
        let value = serde_json::to_value(&options).unwrap();
        assert_eq!(
            value,
            json!({
                "dc_ip": ["2:149.154.167.220", "4:149.154.167.220"],
                "verbose": false,
                "check_updates": false,
                "log_max_mb": 5,
                "buf_kb": 256,
                "pool_size": 0,
                "cfproxy": true,
                "h2": true,
                "cfproxy_user_domain_enabled": false,
                "cfproxy_user_domain": [],
                "cfproxy_worker_enabled": false,
                "cfproxy_worker_domain": [],
                "force_test_dc": false,
                "no_secure": false,
                "appearance": "auto",
                "language": "ru",
                "autostart": false
            })
        );
        let from_empty: TelegramOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, options);
    }

    #[test]
    fn tg_ws_proxy_config_has_all_keys() {
        let config = TelegramConfig {
            install_dir: PathBuf::from(r"C:\PD\Perehod\engines\tg-ws-proxy\1.12.0"),
            data_dir: PathBuf::from(r"C:\LAD\Perehod\tg-ws-proxy\TgWsProxy_data"),
            ..TelegramConfig::default()
        };
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 1443);
        assert_eq!(config.secret_ref, "tg-ws-proxy.bin");

        let secret = SecretHex32::from_hex(HEX).unwrap();
        let tg_config = TgWsProxyConfig::from_config(&config, secret);
        let value = serde_json::to_value(&tg_config).unwrap();
        let object = value.as_object().unwrap();
        for key in [
            "host",
            "port",
            "secret",
            "dc_ip",
            "verbose",
            "check_updates",
            "log_max_mb",
            "buf_kb",
            "pool_size",
            "cfproxy",
            "h2",
            "cfproxy_user_domain_enabled",
            "cfproxy_user_domain",
            "cfproxy_worker_enabled",
            "cfproxy_worker_domain",
            "force_test_dc",
            "no_secure",
            "appearance",
            "language",
            "autostart",
        ] {
            assert!(object.contains_key(key), "нет ключа {key}");
        }
        assert_eq!(object.len(), 20);
        assert_eq!(object["host"], json!("127.0.0.1"));
        assert_eq!(object["port"], json!(1443));
        assert_eq!(object["secret"], json!(HEX));
        assert_eq!(object["check_updates"], json!(false));
        // Конфиг для работы через CF-прокси под DPI: прямой WS-пул отключён
        // (pool_size=0), TLS включён (no_secure=false), CF-прокси и H2 медиа включены.
        assert_eq!(
            object["dc_ip"],
            json!(["2:149.154.167.220", "4:149.154.167.220"])
        );
        assert_eq!(object["cfproxy"], json!(true));
        assert_eq!(object["h2"], json!(true));
        assert_eq!(object["no_secure"], json!(false));
        assert_eq!(object["verbose"], json!(false));
        assert_eq!(object["pool_size"], json!(0));

        let back: TgWsProxyConfig = serde_json::from_value(value).unwrap();
        assert_eq!(back, tg_config);
        assert_eq!(
            tg_config.proxy_link(),
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
        let debug = format!("{tg_config:?}");
        assert!(!debug.contains(HEX));
    }

    #[test]
    fn bridge_state_roundtrip() {
        let cases = [
            (TelegramBridgeState::Stopped, json!({"status": "stopped"})),
            (TelegramBridgeState::Starting, json!({"status": "starting"})),
            (
                TelegramBridgeState::Running {
                    pid: 42,
                    port: 1443,
                },
                json!({"status": "running", "pid": 42, "port": 1443}),
            ),
            (
                TelegramBridgeState::Degraded {
                    reason: "watchdog".to_owned(),
                },
                json!({"status": "degraded", "reason": "watchdog"}),
            ),
            (TelegramBridgeState::Stopping, json!({"status": "stopping"})),
            (
                TelegramBridgeState::Failed {
                    reason: "port busy".to_owned(),
                },
                json!({"status": "failed", "reason": "port busy"}),
            ),
        ];
        for (state, expected) in cases {
            let value = serde_json::to_value(&state).unwrap();
            assert_eq!(value, expected);
            assert_eq!(
                serde_json::from_value::<TelegramBridgeState>(value).unwrap(),
                state
            );
        }
    }

    #[test]
    fn telegram_error_codes_and_redacted_tail() {
        let cases = [
            (TelegramError::EngineNotInstalled, "engine_not_installed"),
            (TelegramError::HashMismatch, "hash_mismatch"),
            (TelegramError::ConfigWriteFailed, "config_write_failed"),
            (TelegramError::PortBusy, "port_busy"),
            (TelegramError::AlreadyRunning, "already_running"),
            (TelegramError::SessionUnavailable, "session_unavailable"),
            (TelegramError::StartTimeout, "start_timeout"),
            (
                TelegramError::ProcessExited {
                    code: 1,
                    log_tail_redacted: String::new(),
                },
                "process_exited",
            ),
            (TelegramError::StopTimeout, "stop_timeout"),
        ];
        for (error, code) in cases {
            assert_eq!(error.code(), code);
            assert!(!error.to_string().is_empty());
        }

        let error = TelegramError::ProcessExited {
            code: 3,
            log_tail_redacted: format!("Config: {{'secret': '{HEX}'}}\n"),
        };
        let text = error.to_string();
        assert!(!text.contains(HEX), "секрет утёк в Display: {text}");
        assert!(text.contains("кодом 3"));
    }

    #[test]
    fn validate_cf_domain_accepts_and_normalizes_valid_domains() {
        assert_eq!(validate_cf_domain(" Example.COM ").unwrap(), "example.com");
        assert_eq!(
            validate_cf_domain("my-cf.example.co.uk").unwrap(),
            "my-cf.example.co.uk"
        );

        for bad in [
            "",
            "   ",
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "exa mple.com",
            "пример.рф",
            "localhost",
            "example",
            "-bad.example.com",
            "bad-.example.com",
            "a..b.com",
            ".example.com",
            "example.com.",
            "example.c",
            "127.0.0.1",
        ] {
            assert!(
                validate_cf_domain(bad).is_err(),
                "домен «{bad}» должен быть отклонён"
            );
        }
        assert!(validate_cf_domain(&format!("{}.com", "a".repeat(64))).is_err());
        let oversized = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        assert!(oversized.len() > TELEGRAM_CF_DOMAIN_MAX_CHARS);
        assert!(validate_cf_domain(&oversized).is_err());

        let list = validate_cf_domains(&[
            "Example.com".to_owned(),
            "example.com".to_owned(),
            "second.org".to_owned(),
        ])
        .unwrap();
        assert_eq!(list, vec!["example.com", "second.org"]);
        assert!(validate_cf_domains(&[]).is_err());
        let too_many: Vec<String> = (0..=MAX_CF_USER_DOMAINS)
            .map(|index| format!("d{index}.example.com"))
            .collect();
        assert!(validate_cf_domains(&too_many).is_err());
    }

    fn view(
        state: TelegramBridgeState,
        stats: Option<TelegramClientStats>,
        seen: bool,
    ) -> crate::ipc::TelegramStatusView {
        crate::ipc::TelegramStatusView {
            state,
            port: 1443,
            secret_configured: true,
            client_stats: stats,
            client_seen: seen,
        }
    }

    #[test]
    fn smart_status_maps_client_states_and_messages() {
        let running = TelegramBridgeState::Running { pid: 1, port: 1443 };

        let connected_stats = TelegramClientStats {
            total: 10,
            active: 2,
            cf: 5,
            ..TelegramClientStats::default()
        };
        let connected = build_telegram_smart_status(
            &view(running.clone(), Some(connected_stats), true),
            None,
            Some("example.com".to_owned()),
            true,
        );
        assert_eq!(connected.client_state, TelegramClientState::Connected);
        assert!(connected.can_open_link);
        assert!(connected
            .summary
            .contains("Telegram подключён · 2 соединений · через Cloudflare 5"));
        assert!(connected.cf_user_domain.as_deref() == Some("example.com"));
        assert!(connected.cf_domain_enabled);
        assert!(connected.problems.is_empty(), "{:?}", connected.problems);

        let never =
            build_telegram_smart_status(&view(running.clone(), None, false), None, None, false);
        assert_eq!(never.client_state, TelegramClientState::Never);
        assert!(never.summary.contains("Telegram ещё не подключался"));
        assert!(never
            .hints
            .iter()
            .any(|hint| hint.contains("Показать ссылку")));

        let seen_stats = TelegramClientStats {
            total: 10,
            active: 0,
            cf: 3,
            ..TelegramClientStats::default()
        };
        let seen = build_telegram_smart_status(
            &view(running.clone(), Some(seen_stats), true),
            None,
            None,
            false,
        );
        assert_eq!(seen.client_state, TelegramClientState::Seen);
        assert!(seen
            .hints
            .iter()
            .any(|hint| hint.contains("Откройте Telegram")));

        let bad_stats = TelegramClientStats {
            total: 5,
            bad: 3,
            ..TelegramClientStats::default()
        };
        let bad = build_telegram_smart_status(
            &view(running.clone(), Some(bad_stats), false),
            None,
            None,
            false,
        );
        assert_eq!(bad.client_state, TelegramClientState::BadSecret);
        assert!(bad
            .problems
            .iter()
            .any(|text| text.contains("старый прокси")));
        assert!(bad.summary.contains("старый прокси"));

        let down_health = TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![TelegramCfHostCheck {
                host: "kws2.pclead.co.uk".to_owned(),
                ok: false,
                latency_ms: Some(3000),
                error: Some("таймаут".to_owned()),
            }],
        );
        let cf_error_stats = TelegramClientStats {
            total: 1,
            err: 5,
            ..TelegramClientStats::default()
        };
        let cf_down = build_telegram_smart_status(
            &view(running, Some(cf_error_stats), false),
            Some(&down_health),
            None,
            false,
        );
        assert_eq!(cf_down.cf_health.verdict, TelegramCfVerdict::Down);
        assert!(cf_down
            .problems
            .iter()
            .any(|text| text.contains("CF-фронты недоступны")));
        assert!(cf_down
            .problems
            .iter()
            .any(|text| text.contains("CF 0, ошибок 5")));

        let failed_session = build_telegram_smart_status(
            &view(
                TelegramBridgeState::Failed {
                    reason: "Нет активной сессии пользователя — войдите в Windows".to_owned(),
                },
                None,
                false,
            ),
            None,
            None,
            false,
        );
        assert_eq!(failed_session.client_state, TelegramClientState::Unknown);
        assert_eq!(failed_session.summary, "Ждём входа в Windows");
        assert!(!failed_session.can_open_link);

        let stopped = build_telegram_smart_status(
            &view(TelegramBridgeState::Stopped, None, false),
            None,
            None,
            false,
        );
        assert!(!stopped.can_open_link);
        assert!(stopped.hints.iter().any(|hint| hint.contains("Подключить")));

        // JSON не содержит ссылки/секрета и читается обратно.
        let json = serde_json::to_value(&stopped).unwrap();
        assert_eq!(json["client_state"], json!("unknown"));
        assert_eq!(json["cf_health"]["verdict"], json!("unknown"));
        let back: TelegramSmartStatus = serde_json::from_value(json).unwrap();
        assert_eq!(back, stopped);
    }

    #[test]
    fn cf_health_aggregates_verdicts_and_roundtrip() {
        let empty = TelegramCfHealth::default();
        assert_eq!(empty.verdict, TelegramCfVerdict::Unknown);
        assert!(empty.is_unchecked());

        let ok = TelegramCfHealth::from_results(
            Some("t".to_owned()),
            vec![
                TelegramCfHostCheck {
                    host: "kws2.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(120),
                    error: None,
                },
                TelegramCfHostCheck {
                    host: "kws4.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(150),
                    error: None,
                },
            ],
        );
        assert_eq!(ok.verdict, TelegramCfVerdict::Ok);
        assert_eq!((ok.ok_count, ok.total), (2, 2));
        assert!(ok.summary_ru().contains("2 из 2"));

        let degraded = TelegramCfHealth::from_results(
            Some("t".to_owned()),
            vec![
                TelegramCfHostCheck {
                    host: "kws2.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(100),
                    error: None,
                },
                TelegramCfHostCheck {
                    host: "kws4.example.com".to_owned(),
                    ok: false,
                    latency_ms: Some(3000),
                    error: Some("таймаут".to_owned()),
                },
            ],
        );
        assert_eq!(degraded.verdict, TelegramCfVerdict::Degraded);
        assert_eq!((degraded.ok_count, degraded.total), (1, 2));

        let down = TelegramCfHealth::from_results(
            Some("t".to_owned()),
            vec![TelegramCfHostCheck {
                host: "kws2.example.com".to_owned(),
                ok: false,
                latency_ms: None,
                error: Some("нет соединения".to_owned()),
            }],
        );
        assert_eq!(down.verdict, TelegramCfVerdict::Down);
        assert_eq!(down.verdict.as_str(), "down");

        // Лишние хосты обрезаются до лимита.
        let many = TelegramCfHealth::from_results(
            Some("t".to_owned()),
            (0..10)
                .map(|index| TelegramCfHostCheck {
                    host: format!("kws{index}.example.com"),
                    ok: true,
                    latency_ms: None,
                    error: None,
                })
                .collect(),
        );
        assert_eq!(many.hosts.len(), TELEGRAM_HEALTH_MAX_HOSTS);
        assert_eq!(many.total as usize, TELEGRAM_HEALTH_MAX_HOSTS);
    }
}
