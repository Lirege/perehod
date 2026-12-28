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
}
