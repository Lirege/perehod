//! Пробы: виды, классы сбоев и результат пробы.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Вид пробы сервиса (значение `kind` в `ServiceDef.probes[]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// HTTPS-хендшейк + HTTP GET; успех — статус ≤ 499.
    Http,
    /// Загрузка фрагмента тестового видео YouTube (`videoplayback`).
    YoutubeVideo,
    /// GET `https://discord.com/api/v9/gateway` (+ опционально WSS).
    DiscordGateway,
    /// STUN Binding Request/Response (UDP).
    UdpStun,
    /// TCP-connect с таймаутом.
    TcpConnect,
    /// Внутренний DNS-резолв.
    Dns,
}

impl ProbeKind {
    /// Строковое имя вида пробы (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::YoutubeVideo => "youtube_video",
            Self::DiscordGateway => "discord_gateway",
            Self::UdpStun => "udp_stun",
            Self::TcpConnect => "tcp_connect",
            Self::Dns => "dns",
        }
    }
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Класс сбоя пробы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProbeClass {
    /// Ошибка DNS-резолва.
    Dns,
    /// Соединение сброшено (TCP RST).
    TcpReset,
    /// Таймаут.
    Timeout,
    /// Ошибка TLS-хендшейка.
    Tls,
    /// HTTP-статус ≥ 500 или неожиданный ответ.
    Http,
    /// Скорость ниже порога/деградация.
    Throttled,
    /// Нет ответа UDP/STUN.
    Udp,
    /// Движок не готов/умер.
    Engine,
}

impl ProbeClass {
    /// Строковое имя класса сбоя (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::TcpReset => "tcp_reset",
            Self::Timeout => "timeout",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Throttled => "throttled",
            Self::Udp => "udp",
            Self::Engine => "engine",
        }
    }
}

impl fmt::Display for ProbeClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Результат пробы.
///
/// JSON-форма (внутренне тегированная по `status`):
/// - `{"status":"ok","latency_ms":123,"mbps":12.5}` (поле `mbps` опускается, если `None`);
/// - `{"status":"fail","class":"timeout","latency_ms":4000}`;
/// - `{"status":"unknown"}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeResult {
    /// Успешная проба.
    Ok {
        /// Задержка в миллисекундах.
        latency_ms: u32,
        /// Измеренная скорость, Мбит/с (для `youtube_video` и подобных проб).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mbps: Option<f32>,
    },
    /// Провал пробы с классификацией.
    Fail {
        /// Класс сбоя.
        class: ProbeClass,
        /// Задержка до сбоя/таймаута, миллисекунды.
        latency_ms: u32,
    },
    /// Проба не выполнялась или результат неизвестен.
    Unknown,
}

impl ProbeResult {
    /// Успешна ли проба.
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }

    /// Задержка в миллисекундах (`None` для `Unknown`).
    pub fn latency(&self) -> Option<u32> {
        match self {
            Self::Ok { latency_ms, .. } | Self::Fail { latency_ms, .. } => Some(*latency_ms),
            Self::Unknown => None,
        }
    }

    /// Измеренная скорость в Мбит/с (только у успешной пробы с замером).
    pub fn mbps(&self) -> Option<f32> {
        match self {
            Self::Ok { mbps, .. } => *mbps,
            _ => None,
        }
    }

    /// Класс сбоя (только у `Fail`).
    pub fn class(&self) -> Option<ProbeClass> {
        match self {
            Self::Fail { class, .. } => Some(*class),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn probe_kind_serde_names() {
        let cases = [
            (ProbeKind::Http, "http"),
            (ProbeKind::YoutubeVideo, "youtube_video"),
            (ProbeKind::DiscordGateway, "discord_gateway"),
            (ProbeKind::UdpStun, "udp_stun"),
            (ProbeKind::TcpConnect, "tcp_connect"),
            (ProbeKind::Dns, "dns"),
        ];
        for (kind, name) in cases {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<ProbeKind>(json!(name)).unwrap(),
                kind
            );
            assert_eq!(kind.as_str(), name);
        }
    }

    #[test]
    fn probe_class_serde_names() {
        let cases = [
            (ProbeClass::Dns, "dns"),
            (ProbeClass::TcpReset, "tcp_reset"),
            (ProbeClass::Timeout, "timeout"),
            (ProbeClass::Tls, "tls"),
            (ProbeClass::Http, "http"),
            (ProbeClass::Throttled, "throttled"),
            (ProbeClass::Udp, "udp"),
            (ProbeClass::Engine, "engine"),
        ];
        for (class, name) in cases {
            assert_eq!(serde_json::to_value(class).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<ProbeClass>(json!(name)).unwrap(),
                class
            );
        }
    }

    #[test]
    fn probe_result_roundtrip_and_helpers() {
        let ok = ProbeResult::Ok {
            latency_ms: 120,
            mbps: Some(12.5),
        };
        let value = serde_json::to_value(&ok).unwrap();
        assert_eq!(
            value,
            json!({"status": "ok", "latency_ms": 120, "mbps": 12.5})
        );
        let parsed: ProbeResult = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, ok);
        assert!(parsed.is_ok());
        assert_eq!(parsed.latency(), Some(120));
        assert_eq!(parsed.mbps(), Some(12.5));
        assert_eq!(parsed.class(), None);

        let ok_no_speed = ProbeResult::Ok {
            latency_ms: 80,
            mbps: None,
        };
        let value = serde_json::to_value(&ok_no_speed).unwrap();
        assert_eq!(value, json!({"status": "ok", "latency_ms": 80}));
        let parsed: ProbeResult = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, ok_no_speed);

        let fail = ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 4000,
        };
        let value = serde_json::to_value(&fail).unwrap();
        assert_eq!(
            value,
            json!({"status": "fail", "class": "timeout", "latency_ms": 4000})
        );
        let parsed: ProbeResult = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, fail);
        assert!(!parsed.is_ok());
        assert_eq!(parsed.latency(), Some(4000));
        assert_eq!(parsed.class(), Some(ProbeClass::Timeout));

        let unknown = ProbeResult::Unknown;
        let value = serde_json::to_value(&unknown).unwrap();
        assert_eq!(value, json!({"status": "unknown"}));
        let parsed: ProbeResult = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, unknown);
        assert!(!parsed.is_ok());
        assert_eq!(parsed.latency(), None);
    }
}
