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

/// Тайминги HTTP-запроса из `curl -w` (мс, кумулятивные от старта запроса).
///
/// Все поля, кроме `total_ms`/`dns_ms` и т.п., опциональны: `None` означает, что
/// метрика отсутствовала в выводе `curl` или не распознана. Значения времени —
/// кумулятивные отметки `curl` (`time_namelookup`, `time_connect`,
/// `time_appconnect`, `time_starttransfer`, `time_total`), округлённые до
/// миллисекунд; длительность фазы получается разностью соседних полей.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpTimings {
    /// `time_namelookup` — завершение DNS-резолва, мс от старта запроса.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u32>,
    /// `time_connect` — завершение TCP-соединения (кумулятивно), мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u32>,
    /// `time_appconnect` — завершение TLS-хендшейка (кумулятивно), мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<u32>,
    /// `time_starttransfer` — получен первый байт ответа (TTFB, кумулятивно), мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    /// `time_total` — полное время запроса, мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<u32>,
    /// `remote_ip` — IP-адрес удалённого конца соединения.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    /// `http_version` — версия HTTP (`1.1`, `2`, `3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    /// `http_code` — HTTP-статус ответа (как сообщил `curl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_code: Option<u16>,
    /// `size_download` — число байт тела, полученных `curl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_download: Option<u64>,
}

/// Результат пробы.
///
/// JSON-форма (внутренне тегированная по `status`):
/// - `{"status":"ok","latency_ms":123,"mbps":12.5}` (поле `mbps` опускается, если `None`);
/// - `{"status":"ok","latency_ms":123,"timings":{...}}` (поле `timings` аддитивно, опускается при `None`);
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
        /// Тайминги HTTP-запроса (для HTTP-проб; аддитивное поле, старые JSON без него валидны).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timings: Option<HttpTimings>,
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

    /// Тайминги HTTP-запроса (только у `Ok` с заполненными таймингами).
    pub fn timings(&self) -> Option<&HttpTimings> {
        match self {
            Self::Ok { timings, .. } => timings.as_ref(),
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
            timings: None,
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
        assert_eq!(parsed.timings(), None);

        let ok_no_speed = ProbeResult::Ok {
            latency_ms: 80,
            mbps: None,
            timings: None,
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
        assert_eq!(parsed.timings(), None);
    }

    #[test]
    fn timings_serde_is_additive_and_old_json_parses() {
        // Старый JSON без timings парсится.
        let old: ProbeResult =
            serde_json::from_value(json!({"status": "ok", "latency_ms": 42})).unwrap();
        assert_eq!(
            old,
            ProbeResult::Ok {
                latency_ms: 42,
                mbps: None,
                timings: None
            }
        );

        let timings = HttpTimings {
            dns_ms: Some(12),
            connect_ms: Some(45),
            tls_ms: Some(90),
            ttfb_ms: Some(120),
            total_ms: Some(130),
            remote_ip: Some("192.0.2.10".to_owned()),
            http_version: Some("2".to_owned()),
            http_code: Some(200),
            size_download: Some(1024),
        };
        let ok = ProbeResult::Ok {
            latency_ms: 130,
            mbps: None,
            timings: Some(timings.clone()),
        };
        let value = serde_json::to_value(&ok).unwrap();
        assert_eq!(value["status"], "ok");
        assert_eq!(value["timings"]["dns_ms"], 12);
        assert_eq!(value["timings"]["remote_ip"], "192.0.2.10");
        assert_eq!(value["timings"]["http_version"], "2");
        let parsed: ProbeResult = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, ok);
        assert_eq!(parsed.timings(), Some(&timings));

        // Пустые тайминги сериализуются без полей и читаются обратно.
        let empty = HttpTimings::default();
        let value = serde_json::to_value(&empty).unwrap();
        assert_eq!(value, json!({}));
        let parsed: HttpTimings = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, empty);
    }
}
