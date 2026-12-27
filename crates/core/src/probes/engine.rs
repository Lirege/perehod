//! Исполнитель проб [`ProbeEngine`]: преобразует [`ProbeDef`] в проверку через
//! инъектированный [`ProbeTransport`] и классифицирует результат в [`ProbeResult`].
//!
//! Правила по видам проб (`docs/formats.md` §4, скилл `exec-probes`):
//! - `http`: GET URL; успех — статус 100..=499 (403/429 — достижимость, не Fail);
//!   статус ≥ 500 → `Fail(Http)`; транспортные ошибки классифицируются
//!   ([`classify_transport_error`]); тело читается с лимитом [`HTTP_PROBE_MAX_BYTES`].
//! - `youtube_video`: GET watch-страницы тестового ролика (`Accept-Language: en-US`),
//!   извлечение первого `videoplayback`-URL, затем Range-запрос первых 2 МиБ
//!   (`Range: bytes=0-2097151`). Скорость `= bytes_received * 8 / elapsed_s / 1e6`
//!   (Мбит/с). При `mbps >= min_mbps` (по умолчанию 2.0) — `Ok { latency_ms, mbps }`;
//!   иначе — `Fail(Throttled)`. Деградация 0.5–min_mbps и провал < 0.5 Мбит/с
//!   оба отображаются в `Throttled`: в `ProbeClass`/`ProbeResult` нет отдельного
//!   класса «очень медленно», а `Timeout` означает отсутствие ответа. Ошибка/статус
//!   watch-страницы или отсутствие `videoplayback`-URL → `Fail(Http|...)`, не `Unknown`.
//! - `discord_gateway`: GET `/api/v9/gateway` (URL из пробы или дефолт); успех —
//!   HTTP 200 и валидный JSON-объект с непустой строкой `url`. WSS-апгрейд в M1 не
//!   выполняется: GET уже проверяет TLS/HTTP до Discord, а полный WebSocket-клиент
//!   (TLS-апгрейд, фрейминг, heartbeat) не нужен до этапа голосового/WS-профиля.
//! - `udp_stun`: STUN Binding Request/Response (RFC 5389) на `host:port` (дефолт
//!   `stun.l.google.com:19302`), таймаут по умолчанию 3 с; валидный Binding Success
//!   с совпавшим transaction id → `Ok`; таймаут → `Fail(Timeout)`; невалидный
//!   ответ/чужой id → `Fail(Udp)`.
//! - `tcp_connect`: TCP-connect с таймаутом (по умолчанию 3 с); ошибки → `Dns`/
//!   `Timeout`/`TcpReset`.
//! - `dns`: резолв хоста; пустой ответ/ошибка → `Fail(Dns)`, таймаут → `Fail(Timeout)`.
//!
//! Таймаут пробы: `probe.timeout_ms`, иначе дефолт (HTTP-пробы — 8 с, UDP/TCP/DNS —
//! 3 с); таймаут подключения — `min(3 с, total)`. Для транспортных ошибок
//! `latency_ms = timeout_ms` у `Timeout` (ждали до дедлайна) и `0` у мгновенных
//! ошибок (DNS/TLS/RST и т.п.), т.к. `TransportError` не несёт времени.
//! Для `youtube_video` таймаут применяется к каждому из двух HTTP-запросов
//! (watch-страница и Range-фрагмент).

use std::time::Duration;

use perehod_common::{ProbeClass, ProbeDef, ProbeKind, ProbeResult};

use crate::orchestrator::ProbeExecutor;
use crate::probes::stun::{build_stun_binding_request_random, parse_stun_binding_success};
use crate::probes::transport::{
    classify_transport_error, HttpRequest, ProbeTransport, TransportError, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_TOTAL_TIMEOUT,
};
use crate::probes::youtube::{
    extract_videoplayback_url, DEFAULT_MIN_MBPS, VIDEO_RANGE_BYTES, WATCH_PAGE_MAX_BYTES,
    WATCH_USER_AGENT, YOUTUBE_WATCH_URL,
};

/// Максимальный объём тела для `http`/`discord_gateway`, байт (256 КиБ).
pub const HTTP_PROBE_MAX_BYTES: u64 = 256 * 1024;
/// STUN-сервер по умолчанию для `udp_stun`.
pub const DEFAULT_STUN_HOST: &str = "stun.l.google.com";
/// UDP-порт STUN по умолчанию.
pub const DEFAULT_STUN_PORT: u16 = 19302;
/// URL Discord Gateway по умолчанию для `discord_gateway`.
pub const DEFAULT_DISCORD_GATEWAY_URL: &str = "https://discord.com/api/v9/gateway";
/// Порт `tcp_connect` по умолчанию (если в пробе не задан).
pub const DEFAULT_TCP_PORT: u16 = 443;

/// Движок проб: выполняет [`ProbeDef`] через инъектированный транспорт.
///
/// `ProbeEngine<T>` реализует [`ProbeExecutor`] для оркестратора; в тестах
/// используется с mock-транспортом (сеть не требуется).
pub struct ProbeEngine<T: ProbeTransport> {
    transport: T,
}

impl<T: ProbeTransport> ProbeEngine<T> {
    /// Создаёт движок проб с заданным транспортом.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Доступ к транспорту (для диагностики и проверок в тестах).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Изменяемый доступ к транспорту.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Извлекает транспорт обратно.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Выполняет одну пробу сервиса и возвращает классифицированный результат.
    ///
    /// `service_id` используется только вызывающим для событий/логов оркестратора;
    /// на выполнение пробы не влияет. Движок не делает собственных ретраев — повтор
    /// (например, немедленный ретрай health-цикла) выполняет вызывающая сторона.
    pub fn run_probe(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        let _ = service_id;
        match probe.kind {
            ProbeKind::Http => self.run_http(probe),
            ProbeKind::YoutubeVideo => self.run_youtube_video(probe),
            ProbeKind::DiscordGateway => self.run_discord_gateway(probe),
            ProbeKind::UdpStun => self.run_udp_stun(probe),
            ProbeKind::TcpConnect => self.run_tcp_connect(probe),
            ProbeKind::Dns => self.run_dns(probe),
        }
    }

    fn run_http(&mut self, probe: &ProbeDef) -> ProbeResult {
        let Some(url) = non_empty(probe.url.as_deref()) else {
            return fail(ProbeClass::Http, 0);
        };
        let total = probe_timeout(probe, DEFAULT_TOTAL_TIMEOUT);
        let request = HttpRequest {
            url: url.to_owned(),
            headers: Vec::new(),
            max_bytes: Some(HTTP_PROBE_MAX_BYTES),
            range: None,
            connect_timeout: connect_timeout(total),
            total_timeout: total,
        };
        match self.transport.http_get(&request) {
            Ok(response) => {
                let latency_ms = duration_to_ms(response.elapsed);
                if (100..=499).contains(&response.status) {
                    ProbeResult::Ok {
                        latency_ms,
                        mbps: None,
                    }
                } else {
                    fail(ProbeClass::Http, latency_ms)
                }
            }
            Err(error) => transport_failure(&error, total),
        }
    }

    fn run_youtube_video(&mut self, probe: &ProbeDef) -> ProbeResult {
        let total = probe_timeout(probe, DEFAULT_TOTAL_TIMEOUT);
        let connect = connect_timeout(total);
        let watch_url = non_empty(probe.url.as_deref()).unwrap_or(YOUTUBE_WATCH_URL);
        let watch_request = HttpRequest {
            url: watch_url.to_owned(),
            headers: vec![
                ("Accept-Language".to_owned(), "en-US".to_owned()),
                (
                    "Accept".to_owned(),
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_owned(),
                ),
                ("User-Agent".to_owned(), WATCH_USER_AGENT.to_owned()),
            ],
            max_bytes: Some(WATCH_PAGE_MAX_BYTES),
            range: None,
            connect_timeout: connect,
            total_timeout: total,
        };
        let watch_response = match self.transport.http_get(&watch_request) {
            Ok(response) => response,
            Err(error) => return transport_failure(&error, total),
        };
        let watch_latency_ms = duration_to_ms(watch_response.elapsed);
        if watch_response.status != 200 {
            return fail(ProbeClass::Http, watch_latency_ms);
        }
        let html = String::from_utf8_lossy(&watch_response.body);
        let Some(video_url) = extract_videoplayback_url(&html) else {
            // Watch-страница получена, но URL потока в ней нет (заглушка/смена разметки/
            // consent-страница) — это HTTP-уровневый сбой пробы, не Unknown.
            return fail(ProbeClass::Http, watch_latency_ms);
        };

        let range_request = HttpRequest {
            url: video_url,
            headers: Vec::new(),
            max_bytes: Some(VIDEO_RANGE_BYTES),
            range: Some((0, VIDEO_RANGE_BYTES - 1)),
            connect_timeout: connect,
            total_timeout: total,
        };
        let response = match self.transport.http_get(&range_request) {
            Ok(response) => response,
            Err(error) => return transport_failure(&error, total),
        };
        let latency_ms = duration_to_ms(response.elapsed);
        if !matches!(response.status, 200 | 206) {
            return fail(ProbeClass::Http, latency_ms);
        }
        let bytes = response.bytes_received.max(response.body.len() as u64);
        if bytes == 0 {
            return fail(ProbeClass::Http, latency_ms);
        }
        let mbps = speed_mbps(bytes, response.elapsed);
        let min_mbps = effective_min_mbps(probe.min_mbps);
        if mbps >= min_mbps {
            ProbeResult::Ok {
                latency_ms,
                mbps: Some(mbps),
            }
        } else {
            fail(ProbeClass::Throttled, latency_ms)
        }
    }

    fn run_discord_gateway(&mut self, probe: &ProbeDef) -> ProbeResult {
        let url = non_empty(probe.url.as_deref()).unwrap_or(DEFAULT_DISCORD_GATEWAY_URL);
        let total = probe_timeout(probe, DEFAULT_TOTAL_TIMEOUT);
        let request = HttpRequest {
            url: url.to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            max_bytes: Some(HTTP_PROBE_MAX_BYTES),
            range: None,
            connect_timeout: connect_timeout(total),
            total_timeout: total,
        };
        match self.transport.http_get(&request) {
            Ok(response) => {
                let latency_ms = duration_to_ms(response.elapsed);
                if response.status == 200 && discord_gateway_payload_valid(&response.body) {
                    ProbeResult::Ok {
                        latency_ms,
                        mbps: None,
                    }
                } else {
                    fail(ProbeClass::Http, latency_ms)
                }
            }
            Err(error) => transport_failure(&error, total),
        }
    }

    fn run_udp_stun(&mut self, probe: &ProbeDef) -> ProbeResult {
        let host = non_empty(probe.host.as_deref()).unwrap_or(DEFAULT_STUN_HOST);
        let port = probe.port.unwrap_or(DEFAULT_STUN_PORT);
        let timeout = probe_timeout(probe, DEFAULT_CONNECT_TIMEOUT);
        let (request, txid) = build_stun_binding_request_random();
        match self.transport.udp_stun(host, port, &request, timeout) {
            Ok((packet, rtt)) => {
                let latency_ms = duration_to_ms(rtt);
                match parse_stun_binding_success(&packet, &txid) {
                    Ok(()) => ProbeResult::Ok {
                        latency_ms,
                        mbps: None,
                    },
                    Err(_) => fail(ProbeClass::Udp, latency_ms),
                }
            }
            Err(error) => transport_failure(&error, timeout),
        }
    }

    fn run_tcp_connect(&mut self, probe: &ProbeDef) -> ProbeResult {
        let Some(host) = non_empty(probe.host.as_deref()) else {
            return fail(ProbeClass::Dns, 0);
        };
        let port = probe.port.unwrap_or(DEFAULT_TCP_PORT);
        let timeout = probe_timeout(probe, DEFAULT_CONNECT_TIMEOUT);
        match self.transport.tcp_connect(host, port, timeout) {
            Ok(latency) => ProbeResult::Ok {
                latency_ms: duration_to_ms(latency),
                mbps: None,
            },
            Err(error) => transport_failure(&error, timeout),
        }
    }

    fn run_dns(&mut self, probe: &ProbeDef) -> ProbeResult {
        let Some(host) = non_empty(probe.host.as_deref()) else {
            return fail(ProbeClass::Dns, 0);
        };
        let timeout = probe_timeout(probe, DEFAULT_CONNECT_TIMEOUT);
        match self.transport.resolve(host, timeout) {
            Ok((addresses, elapsed)) => {
                let latency_ms = duration_to_ms(elapsed);
                if addresses.is_empty() {
                    fail(ProbeClass::Dns, latency_ms)
                } else {
                    ProbeResult::Ok {
                        latency_ms,
                        mbps: None,
                    }
                }
            }
            Err(error) => transport_failure(&error, timeout),
        }
    }
}

impl<T: ProbeTransport> ProbeExecutor for ProbeEngine<T> {
    fn run(&mut self, service_id: &str, probe: &ProbeDef) -> ProbeResult {
        self.run_probe(service_id, probe)
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.trim().is_empty())
}

fn probe_timeout(probe: &ProbeDef, default: Duration) -> Duration {
    match probe.timeout_ms {
        Some(ms) if ms > 0 => Duration::from_millis(u64::from(ms)),
        _ => default,
    }
}

fn connect_timeout(total: Duration) -> Duration {
    DEFAULT_CONNECT_TIMEOUT.min(total)
}

fn duration_to_ms(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

fn fail(class: ProbeClass, latency_ms: u32) -> ProbeResult {
    ProbeResult::Fail { class, latency_ms }
}

/// Транспортная ошибка → `Fail` с классом из классификатора; для `Timeout`
/// задержка равна ожидаемому таймауту, для остальных мгновенных ошибок — 0.
fn transport_failure(error: &TransportError, timeout: Duration) -> ProbeResult {
    let class = classify_transport_error(error);
    let latency_ms = match error {
        TransportError::Timeout(_) => duration_to_ms(timeout),
        _ => 0,
    };
    fail(class, latency_ms)
}

/// Скорость в Мбит/с: `bytes * 8 / seconds / 1_000_000`; при нулевом/невалидном
/// времени — 0.0.
fn speed_mbps(bytes: u64, elapsed: Duration) -> f32 {
    let seconds = elapsed.as_secs_f64();
    if !seconds.is_finite() || seconds <= 0.0 {
        return 0.0;
    }
    let mbps = bytes as f64 * 8.0 / seconds / 1_000_000.0;
    if mbps.is_finite() && mbps >= 0.0 {
        mbps as f32
    } else {
        0.0
    }
}

fn effective_min_mbps(min_mbps: Option<f32>) -> f32 {
    match min_mbps {
        Some(value) if value.is_finite() && value > 0.0 => value,
        _ => DEFAULT_MIN_MBPS,
    }
}

fn discord_gateway_payload_valid(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("url")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|url| !url.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speed_formula_matches_docs() {
        let two_mib_over_two_seconds = speed_mbps(VIDEO_RANGE_BYTES, Duration::from_secs(2));
        assert!((two_mib_over_two_seconds - 8.388_608).abs() < 1e-4);
        assert!((speed_mbps(250_000, Duration::from_secs(1)) - 2.0).abs() < 1e-6);
        assert_eq!(speed_mbps(1024, Duration::ZERO), 0.0);
    }

    #[test]
    fn min_mbps_defaults_and_overrides() {
        assert_eq!(effective_min_mbps(None), DEFAULT_MIN_MBPS);
        assert_eq!(effective_min_mbps(Some(5.0)), 5.0);
        assert_eq!(effective_min_mbps(Some(0.0)), DEFAULT_MIN_MBPS);
        assert_eq!(effective_min_mbps(Some(f32::NAN)), DEFAULT_MIN_MBPS);
        assert_eq!(effective_min_mbps(Some(f32::INFINITY)), DEFAULT_MIN_MBPS);
    }

    #[test]
    fn discord_payload_validation() {
        assert!(discord_gateway_payload_valid(
            br#"{"url":"wss://gateway.discord.gg"}"#
        ));
        assert!(!discord_gateway_payload_valid(br#"{"url":""}"#));
        assert!(!discord_gateway_payload_valid(br#"{"url":123}"#));
        assert!(!discord_gateway_payload_valid(br#"{}"#));
        assert!(!discord_gateway_payload_valid(b"not json"));
        assert!(!discord_gateway_payload_valid(b""));
    }

    #[test]
    fn timeout_selection_uses_probe_or_default() {
        let mut probe = ProbeDef {
            kind: ProbeKind::Http,
            name: "web".to_owned(),
            url: Some("https://example.com/".to_owned()),
            timeout_ms: None,
            min_mbps: None,
            host: None,
            port: None,
        };
        assert_eq!(
            probe_timeout(&probe, DEFAULT_TOTAL_TIMEOUT),
            Duration::from_secs(8)
        );
        probe.timeout_ms = Some(4000);
        assert_eq!(
            probe_timeout(&probe, DEFAULT_TOTAL_TIMEOUT),
            Duration::from_millis(4000)
        );
        assert_eq!(
            connect_timeout(Duration::from_millis(1000)),
            Duration::from_millis(1000)
        );
        assert_eq!(
            connect_timeout(Duration::from_secs(10)),
            DEFAULT_CONNECT_TIMEOUT
        );
        probe.timeout_ms = Some(0);
        assert_eq!(
            probe_timeout(&probe, DEFAULT_TOTAL_TIMEOUT),
            DEFAULT_TOTAL_TIMEOUT
        );
    }

    #[test]
    fn transport_failure_latency_rules() {
        let timeout = transport_failure(
            &TransportError::Timeout("x".to_owned()),
            Duration::from_millis(4000),
        );
        assert_eq!(
            timeout,
            ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000
            }
        );
        let tls = transport_failure(
            &TransportError::Tls("x".to_owned()),
            Duration::from_millis(4000),
        );
        assert_eq!(
            tls,
            ProbeResult::Fail {
                class: ProbeClass::Tls,
                latency_ms: 0
            }
        );
    }
}
