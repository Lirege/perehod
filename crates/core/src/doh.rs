//! DoH-клиент на `rustls` + `webpki-roots` (T6.1.5, спайк S3): HTTP/1.1 POST
//! `application/dns-message` поверх TLS с SNI и проверкой сертификата по
//! корневым сертификатам webpki-roots, подключение по bootstrap IP из seed
//! (без системного DNS), keep-alive и переподключение при обрыве.
//!
//! # Безопасность и таймауты
//!
//! - SNI = `provider.host`; сертификат проверяется `rustls`/webpki-roots
//!   (никаких `danger_accept_invalid_certs` и т.п.);
//! - TCP-подключение — `TcpStream::connect_timeout` к bootstrap IP (порт из
//!   URL, по умолчанию 443), рукопожатие/чтение/запись ограничены общим
//!   дедлайном запроса (`set_read_timeout`/`set_write_timeout`);
//! - ответ ограничен [`DOH_MAX_RESPONSE_BYTES`], заголовки —
//!   [`DOH_MAX_HEADER_BYTES`]; поддерживается только `Content-Length`
//!   (chunked → ошибка и сброс соединения — для DoH-эндпоинтов не нужен);
//! - ошибки — безопасные русские строки без URL/query и сырых данных;
//! - ID DNS-запроса проверяется на эхо в ответе; при обрыве соединения
//!   запрос повторяется один раз на новом соединении.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use perehod_common::dns::{DnsProvider, DnsQueryType};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::dns_wire::{encode_query_with_id, parse_response, DnsResponse};

/// Таймаут DoH-запроса по умолчанию, мс.
pub const DOH_DEFAULT_TIMEOUT_MS: u32 = 2500;
/// Минимальный таймаут DoH-запроса, мс.
pub const DOH_MIN_TIMEOUT_MS: u32 = 200;
/// Максимальный таймаут DoH-запроса, мс.
pub const DOH_MAX_TIMEOUT_MS: u32 = 10_000;
/// Максимальный размер HTTP-заголовков ответа DoH, байт.
pub const DOH_MAX_HEADER_BYTES: usize = 16 * 1024;
/// Максимальный размер DNS-ответа DoH, байт.
pub const DOH_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Ограничение на одно TCP-подключение к bootstrap IP (не больше остатка
/// дедлайна запроса), мс.
const DOH_CONNECT_TIMEOUT_MS: u64 = 2000;

/// Разобранные параметры DoH-эндпоинта из [`DnsProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct DohEndpoint {
    port: u16,
    path: String,
}

/// Разбирает HTTPS URL провайдера и проверяет совпадение хоста.
fn parse_provider_url(provider: &DnsProvider) -> Result<DohEndpoint, String> {
    let host = provider.host.trim();
    if host.is_empty()
        || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || host.contains("://")
        || host.contains('/')
    {
        return Err("некорректный хост DoH-провайдера".to_owned());
    }
    let rest = provider
        .url
        .strip_prefix("https://")
        .ok_or_else(|| "DoH URL должен начинаться с https://".to_owned())?;
    if rest.is_empty() || rest.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("некорректный DoH URL".to_owned());
    }
    if rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err("некорректный DoH URL".to_owned());
    }
    let (authority, path) = match rest.find('/') {
        Some(position) => (&rest[..position], &rest[position..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("некорректный DoH URL".to_owned());
    }
    let (url_host, port) = match authority.rsplit_once(':') {
        Some((host_part, port_text)) if !host_part.contains(':') => {
            let port: u16 = port_text
                .parse()
                .map_err(|_| "некорректный порт DoH URL".to_owned())?;
            if port == 0 {
                return Err("некорректный порт DoH URL".to_owned());
            }
            (host_part, port)
        }
        Some(_) => return Err("некорректный DoH URL".to_owned()),
        None => (authority, 443),
    };
    if !url_host.eq_ignore_ascii_case(host) {
        return Err("хост DoH URL не совпадает с хостом провайдера".to_owned());
    }
    if path.len() > 128 {
        return Err("слишком длинный путь DoH URL".to_owned());
    }
    Ok(DohEndpoint {
        port,
        path: path.to_owned(),
    })
}

/// Создаёт TLS-конфигурацию rustls с кольцевым провайдером `ring` и
/// корневыми сертификатами `webpki-roots` (без глобального default-provider).
fn build_tls_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // ring-провайдер помечен deprecated в rustls 0.23.49 только из-за
    // отсутствия post-quantum алгоритмов; по S3 используем именно ring.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS-конфигурация DoH недоступна".to_owned())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

struct DohConnection {
    stream: StreamOwned<ClientConnection, TcpStream>,
    leftover: Vec<u8>,
}

enum ExchangeError {
    /// Non-200 HTTP-статус (соединение закрывается).
    Http(u16),
    /// Некорректный/неподдерживаемый ответ (соединение закрывается).
    Wire(String),
    /// Ошибка ввода-вывода/таймаут (можно переподключиться и повторить).
    Io(String),
}

/// DoH-клиент одного провайдера с keep-alive TLS-соединением.
///
/// Создаётся через [`DohClient::new`] (провайдер из seed + таймаут);
/// [`DohClient::query`] выполняет POST `application/dns-message` и возвращает
/// разобранный [`DnsResponse`]. Клиент не потокобезопасен (используйте по
/// одному на поток).
pub struct DohClient {
    provider_id: String,
    host: String,
    port: u16,
    path: String,
    bootstrap_ips: Vec<IpAddr>,
    timeout: Duration,
    config: Arc<ClientConfig>,
    conn: Option<DohConnection>,
    next_id: u16,
}

impl DohClient {
    /// Создаёт клиент для `provider` с таймаутом запроса `timeout`
    /// (ноль → 2500 мс, кламп 200..=10000 мс). Сеть не используется до
    /// первого [`DohClient::query`].
    pub fn new(provider: &DnsProvider, timeout: Duration) -> Result<Self, String> {
        if provider.id.trim().is_empty() {
            return Err("некорректный идентификатор DoH-провайдера".to_owned());
        }
        let endpoint = parse_provider_url(provider)?;
        if provider.bootstrap_ips.is_empty() {
            return Err("не заданы bootstrap IP DoH-провайдера".to_owned());
        }
        let mut bootstrap_ips = Vec::with_capacity(provider.bootstrap_ips.len());
        for text in &provider.bootstrap_ips {
            let ip: IpAddr = text
                .parse()
                .map_err(|_| "некорректный bootstrap IP DoH-провайдера".to_owned())?;
            bootstrap_ips.push(ip);
        }
        let timeout = clamp_timeout(timeout);
        let config = build_tls_config()?;
        Ok(Self {
            provider_id: provider.id.clone(),
            host: provider.host.clone(),
            port: endpoint.port,
            path: endpoint.path,
            bootstrap_ips,
            timeout,
            config,
            conn: None,
            next_id: 0x0FFF,
        })
    }

    /// Идентификатор провайдера (из seed).
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Таймаут запроса (с учётом клампа).
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Выполняет DoH-запрос `host`/`qtype` с таймаутом клиента.
    pub fn query(&mut self, host: &str, qtype: DnsQueryType) -> Result<DnsResponse, String> {
        self.query_with_timeout(host, qtype, self.timeout)
    }

    /// Выполняет DoH-запрос с переопределённым таймаутом (кламп
    /// 200..=10000 мс); keep-alive соединение переиспользуется.
    pub fn query_with_timeout(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout: Duration,
    ) -> Result<DnsResponse, String> {
        let timeout = clamp_timeout(timeout);
        let (request, request_id) = self.build_request(host, qtype)?;
        let deadline = Instant::now() + timeout;
        for attempt in 0..2 {
            if self.conn.is_none() {
                let conn = self.connect(deadline)?;
                self.conn = Some(conn);
            }
            let exchange_result = match self.conn.as_mut() {
                Some(conn) => exchange(conn, &request, request_id, deadline),
                None => return Err("нет соединения DoH".to_owned()),
            };
            match exchange_result {
                Ok(response) => return Ok(response),
                Err(ExchangeError::Http(status)) => {
                    self.conn = None;
                    return Err(format!("DoH HTTP {status}"));
                }
                Err(ExchangeError::Wire(message)) => {
                    self.conn = None;
                    return Err(message);
                }
                Err(ExchangeError::Io(message)) => {
                    self.conn = None;
                    if attempt == 1 || Instant::now() >= deadline {
                        return Err(message);
                    }
                }
            }
        }
        Err("ошибка DoH-запроса".to_owned())
    }

    /// Сбрасывает текущее соединение (следующий запрос переподключится).
    pub fn disconnect(&mut self) {
        self.conn = None;
    }

    fn build_request(&mut self, host: &str, qtype: DnsQueryType) -> Result<(Vec<u8>, u16), String> {
        let id = self.next_id.wrapping_add(1);
        self.next_id = if id == 0 { 0x1000 } else { id };
        let body = encode_query_with_id(id, host, qtype)
            .map_err(|_| "некорректный домен для DoH-запроса".to_owned())?;
        let host_header = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let mut request = Vec::with_capacity(256 + body.len());
        request.extend_from_slice(
            format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\nUser-Agent: Perehod/0.4\r\n\r\n",
                self.path,
                host_header,
                body.len()
            )
            .as_bytes(),
        );
        request.extend_from_slice(&body);
        Ok((request, id))
    }

    fn connect(&self, deadline: Instant) -> Result<DohConnection, String> {
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| "некорректное имя DoH-сервера".to_owned())?;
        let mut last_error = String::from("не удалось подключиться к DoH-серверу");
        for ip in &self.bootstrap_ips {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_error = "таймаут подключения DoH".to_owned();
                break;
            }
            let connect_timeout = remaining.min(Duration::from_millis(DOH_CONNECT_TIMEOUT_MS));
            let addr = SocketAddr::new(*ip, self.port);
            let tcp = match TcpStream::connect_timeout(&addr, connect_timeout) {
                Ok(tcp) => tcp,
                Err(error) => {
                    last_error = match error.kind() {
                        std::io::ErrorKind::TimedOut => "таймаут подключения DoH".to_owned(),
                        std::io::ErrorKind::ConnectionRefused => {
                            "подключение к DoH отклонено".to_owned()
                        }
                        _ => "не удалось подключиться к DoH-серверу".to_owned(),
                    };
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            let conn = ClientConnection::new(self.config.clone(), server_name.clone())
                .map_err(|_| "ошибка инициализации TLS-соединения DoH".to_owned())?;
            let mut stream = StreamOwned::new(conn, tcp);
            let mut connected = false;
            while stream.conn.is_handshaking() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_error = "таймаут TLS-рукопожатия DoH".to_owned();
                    break;
                }
                let timeout = Some(remaining.max(Duration::from_millis(1)));
                let _ = stream.sock.set_read_timeout(timeout);
                let _ = stream.sock.set_write_timeout(timeout);
                match stream.conn.complete_io(&mut stream.sock) {
                    Ok(_) => {
                        if !stream.conn.is_handshaking() {
                            connected = true;
                        }
                    }
                    Err(error) => {
                        last_error = match error.kind() {
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                                "таймаут TLS-рукопожатия DoH".to_owned()
                            }
                            _ => "ошибка TLS-рукопожатия DoH".to_owned(),
                        };
                        break;
                    }
                }
            }
            if connected {
                return Ok(DohConnection {
                    stream,
                    leftover: Vec::new(),
                });
            }
        }
        Err(last_error)
    }
}

fn clamp_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        return Duration::from_millis(u64::from(DOH_DEFAULT_TIMEOUT_MS));
    }
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    Duration::from_millis(u64::from(
        millis.clamp(DOH_MIN_TIMEOUT_MS, DOH_MAX_TIMEOUT_MS),
    ))
}

/// Разобранная «шапка» HTTP/1.1 ответа.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpHead {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    body_start: usize,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Разбирает заголовок HTTP/1.1; `Ok(None)` — заголовок ещё не полный.
fn parse_http_head(buf: &[u8]) -> Result<Option<HttpHead>, String> {
    let Some(head_end) = find_subslice(buf, b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| "некорректный HTTP-ответ DoH".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "некорректный HTTP-ответ DoH".to_owned())?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err("некорректный HTTP-ответ DoH".to_owned());
    }
    let status: u16 = parts
        .next()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| "некорректный HTTP-ответ DoH".to_owned())?;
    if !(100..=599).contains(&status) {
        return Err("некорректный HTTP-ответ DoH".to_owned());
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed: usize = value
                    .parse()
                    .map_err(|_| "некорректный Content-Length DoH".to_owned())?;
                if parsed > DOH_MAX_RESPONSE_BYTES {
                    return Err("ответ DoH слишком большой".to_owned());
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    Ok(Some(HttpHead {
        status,
        content_length,
        chunked,
        body_start: head_end + 4,
    }))
}

fn exchange(
    conn: &mut DohConnection,
    request: &[u8],
    request_id: u16,
    deadline: Instant,
) -> Result<DnsResponse, ExchangeError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ExchangeError::Io("таймаут DoH".to_owned()));
    }
    let timeout = Some(remaining.max(Duration::from_millis(1)));
    let _ = conn.stream.sock.set_read_timeout(timeout);
    let _ = conn.stream.sock.set_write_timeout(timeout);
    conn.stream
        .write_all(request)
        .map_err(|err| classify_io_error(&err))?;
    conn.stream.flush().map_err(|err| classify_io_error(&err))?;

    let mut buf = std::mem::take(&mut conn.leftover);
    let mut chunk = [0u8; 4096];
    loop {
        let head = parse_http_head(&buf).map_err(ExchangeError::Wire)?;
        if let Some(head) = head {
            if head.status != 200 {
                return Err(ExchangeError::Http(head.status));
            }
            if head.chunked {
                return Err(ExchangeError::Wire(
                    "неподдерживаемый ответ DoH (chunked)".to_owned(),
                ));
            }
            let content_length = head
                .content_length
                .ok_or_else(|| ExchangeError::Wire("ответ DoH без Content-Length".to_owned()))?;
            let body_end = head
                .body_start
                .checked_add(content_length)
                .ok_or_else(|| ExchangeError::Wire("ответ DoH слишком большой".to_owned()))?;
            if body_end > DOH_MAX_HEADER_BYTES + DOH_MAX_RESPONSE_BYTES {
                return Err(ExchangeError::Wire("ответ DoH слишком большой".to_owned()));
            }
            if buf.len() >= body_end {
                let body = buf[head.body_start..body_end].to_vec();
                conn.leftover = buf[body_end..].to_vec();
                return validate_doh_body(&body, request_id).map_err(ExchangeError::Wire);
            }
        }
        if buf.len() > DOH_MAX_HEADER_BYTES + DOH_MAX_RESPONSE_BYTES {
            return Err(ExchangeError::Wire("ответ DoH слишком большой".to_owned()));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ExchangeError::Io("таймаут DoH".to_owned()));
        }
        let timeout = Some(remaining.max(Duration::from_millis(1)));
        let _ = conn.stream.sock.set_read_timeout(timeout);
        let _ = conn.stream.sock.set_write_timeout(timeout);
        match conn.stream.read(&mut chunk) {
            Ok(0) => {
                return Err(ExchangeError::Io("соединение DoH закрыто".to_owned()));
            }
            Ok(read) => buf.extend_from_slice(&chunk[..read]),
            Err(err) => return Err(classify_io_error(&err)),
        }
    }
}

fn classify_io_error(error: &std::io::Error) -> ExchangeError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            ExchangeError::Io("таймаут DoH".to_owned())
        }
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::BrokenPipe => ExchangeError::Io("соединение DoH прервано".to_owned()),
        _ => ExchangeError::Io("ошибка ввода-вывода DoH".to_owned()),
    }
}

fn validate_doh_body(body: &[u8], request_id: u16) -> Result<DnsResponse, String> {
    let response = parse_response(body).map_err(|_| "некорректный DNS-ответ DoH".to_owned())?;
    if response.id != request_id {
        return Err("несовпадение ID DNS-ответа DoH".to_owned());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::dns::seed_dns_providers;

    fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn a_response(id: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&name_bytes("example.com"));
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
        pkt
    }

    #[test]
    fn tls_config_builds_with_ring_and_webpki_roots() {
        let config = build_tls_config().expect("TLS-конфигурация");
        assert!(Arc::strong_count(&config) >= 1);
    }

    #[test]
    fn provider_url_and_client_creation() {
        let seed = seed_dns_providers().unwrap();
        let google = seed.provider("google").unwrap();
        let endpoint = parse_provider_url(google).unwrap();
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.path, "/dns-query");

        let mut explicit = google.clone();
        explicit.url = "https://dns.google:8443/dns-query".into();
        assert_eq!(parse_provider_url(&explicit).unwrap().port, 8443);
        let mut no_path = google.clone();
        no_path.url = "https://dns.google".into();
        assert_eq!(parse_provider_url(&no_path).unwrap().path, "/");

        let mut bad = google.clone();
        bad.url = "http://dns.google/dns-query".into();
        assert!(parse_provider_url(&bad).is_err());
        let mut bad = google.clone();
        bad.url = "https://other.example/dns-query".into();
        assert!(parse_provider_url(&bad).is_err());
        let mut bad = google.clone();
        bad.url = "https://dns.google/dns-query?x=1".into();
        assert!(parse_provider_url(&bad).is_err());
        let mut bad = google.clone();
        bad.url = "https://dns.google:0/dns-query".into();
        assert!(parse_provider_url(&bad).is_err());
        let mut bad = google.clone();
        bad.bootstrap_ips = vec!["not-an-ip".into()];
        assert!(DohClient::new(&bad, Duration::from_millis(2500)).is_err());
        let mut bad = google.clone();
        bad.bootstrap_ips = Vec::new();
        assert!(DohClient::new(&bad, Duration::from_millis(2500)).is_err());

        let client = DohClient::new(google, Duration::ZERO).unwrap();
        assert_eq!(client.provider_id(), "google");
        assert_eq!(client.timeout(), Duration::from_millis(2500));
        let short = DohClient::new(google, Duration::from_millis(1)).unwrap();
        assert_eq!(short.timeout(), Duration::from_millis(200));
        let long = DohClient::new(google, Duration::from_secs(60)).unwrap();
        assert_eq!(long.timeout(), Duration::from_millis(10_000));
    }

    #[test]
    fn query_rejects_invalid_host_before_network() {
        let seed = seed_dns_providers().unwrap();
        let provider = seed.provider("google").unwrap();
        let mut client = DohClient::new(provider, Duration::from_millis(500)).unwrap();
        let err = client.query("bad host", DnsQueryType::A).unwrap_err();
        assert!(err.contains("некорректный домен"), "err={err}");
        let err = client.query("", DnsQueryType::Aaaa).unwrap_err();
        assert!(err.contains("некорректный домен"));
    }

    #[test]
    fn parse_http_head_variants() {
        assert_eq!(parse_http_head(b"HTTP/1.1 200 OK\r\n").unwrap(), None);
        let buf = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\ncontent-length: 161\r\n\r\nBODY";
        let head = parse_http_head(buf).unwrap().unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.content_length, Some(161));
        assert!(!head.chunked);
        assert_eq!(head.body_start, buf.len() - 4);

        let buf505 = b"HTTP/1.1 505 HTTP Version Not Supported\r\nServer: x\r\n\r\nbody";
        let head = parse_http_head(buf505).unwrap().unwrap();
        assert_eq!(head.status, 505);
        assert_eq!(head.content_length, None);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let head = parse_http_head(chunked).unwrap().unwrap();
        assert!(head.chunked);

        assert!(parse_http_head(b"ICMP/1.1 200 OK\r\n\r\n").is_err());
        assert!(parse_http_head(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
        assert!(parse_http_head(b"HTTP/1.1 999 X\r\n\r\n").is_err());
        assert!(parse_http_head(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n").is_err());
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            DOH_MAX_RESPONSE_BYTES + 1
        );
        assert!(parse_http_head(huge.as_bytes()).is_err());
        assert!(parse_http_head(&[0xFF, 0xFE, b'\r', b'\n', b'\r', b'\n']).is_err());
    }

    #[test]
    fn validate_doh_body_checks_id_and_wire() {
        let body = a_response(0x1000, [93, 184, 216, 34]);
        let resp = validate_doh_body(&body, 0x1000).unwrap();
        assert_eq!(resp.id, 0x1000);
        assert_eq!(
            resp.a_records(),
            vec![std::net::Ipv4Addr::new(93, 184, 216, 34)]
        );
        let err = validate_doh_body(&body, 0x1001).unwrap_err();
        assert!(err.contains("ID"), "err={err}");
        assert!(validate_doh_body(&[1, 2, 3], 0x1000).is_err());
        assert!(validate_doh_body(b"", 0x1000).is_err());
    }

    #[test]
    fn io_error_classification_is_safe_and_generic() {
        let timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "secret host 1.1.1.1");
        match classify_io_error(&timeout) {
            ExchangeError::Io(message) => {
                assert_eq!(message, "таймаут DoH");
                assert!(!message.contains("secret"));
            }
            _ => panic!("ожидалась Io"),
        }
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        match classify_io_error(&reset) {
            ExchangeError::Io(message) => assert_eq!(message, "соединение DoH прервано"),
            _ => panic!("ожидалась Io"),
        }
    }
}
