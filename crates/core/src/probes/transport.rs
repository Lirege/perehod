//! Транспорт проб: абстракция [`ProbeTransport`] и реальная реализация
//! [`SystemTransport`] на стандартной библиотеке и системном `curl.exe`.
//!
//! Все операции блокирующие, с явными таймаутами; в daemon они выполняются в рабочих
//! потоках. Реальный транспорт не используется в `cargo test` — тесты передают
//! mock-реализацию [`ProbeTransport`]. `curl.exe` входит в Windows 10/11, поэтому
//! новых зависимостей нет (креп `reqwest`/TLS-стек не подключается).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use perehod_common::{HttpTimings, ProbeClass, ProbeFamily};
use thiserror::Error;

#[cfg(windows)]
use super::curl::CREATE_NO_WINDOW;
use super::curl::{
    build_curl_args, build_curl_post_args, classify_curl_exit, parse_curl_response_headers,
    parse_curl_response_location, read_curl_stdout, split_curl_stderr,
};

/// Таймаут установления соединения по умолчанию (3 с).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Таймаут HTTP-пробы по умолчанию (8 с).
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);

/// Запас к `--max-time`/таймауту на завершение процесса `curl.exe` и чтение пайпов.
const CURL_SAFETY_GRACE: Duration = Duration::from_secs(2);
/// Лимит читаемого stderr `curl.exe`, байт (только для классификации).
const CURL_STDERR_LIMIT: usize = 8 * 1024;

/// HTTP(S) GET-запрос пробы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Абсолютный URL (`http://` или `https://`).
    pub url: String,
    /// Дополнительные заголовки в порядке отправки (`(имя, значение)`).
    pub headers: Vec<(String, String)>,
    /// Максимум читаемых байт тела; чтение сверх лимита прекращается
    /// (`HttpResponse::truncated = true`). `None` — без ограничения.
    pub max_bytes: Option<u64>,
    /// Диапазон байт `Range: bytes=start-end` (включительно).
    pub range: Option<(u64, u64)>,
    /// Таймаут подключения.
    pub connect_timeout: Duration,
    /// Общий таймаут запроса (включая чтение тела).
    pub total_timeout: Duration,
    /// Семейство IP-адресов (`any`/`v4`/`v6`).
    pub family: ProbeFamily,
}

impl HttpRequest {
    /// GET-запрос с таймаутами по умолчанию (connect 3 с, total 8 с) без лимита тела.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            headers: Vec::new(),
            max_bytes: None,
            range: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            family: ProbeFamily::Any,
        }
    }
}

/// HTTP-ответ пробы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP-статус ответа (100..=599).
    pub status: u16,
    /// Прочитанное тело (не больше `HttpRequest::max_bytes`).
    pub body: Vec<u8>,
    /// Время выполнения запроса (от запуска до получения тела/обрыва по лимиту).
    pub elapsed: Duration,
    /// Фактически получено байт тела (`== body.len()`).
    pub bytes_received: u64,
    /// Тело было обрезано лимитом `max_bytes` (получены лишние байты).
    pub truncated: bool,
    /// Тайминги `curl -w` (`None` для mock-транспорта/при обрезке лимитом).
    pub timings: Option<HttpTimings>,
    /// Заголовок `Location` ответа (для диагностики captive portal), если был.
    pub location: Option<String>,
}

/// Типизированная ошибка транспорта (без URL с query и секретов в деталях).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Ошибка DNS-резолва.
    #[error("DNS: {0}")]
    Dns(String),
    /// TCP-соединение сброшено/отклонено (RST/refused) или закрыто без ответа.
    #[error("TCP-соединение сброшено: {0}")]
    TcpReset(String),
    /// Таймаут подключения/чтения/резолва.
    #[error("таймаут: {0}")]
    Timeout(String),
    /// Ошибка TLS-хендшейка/сертификата.
    #[error("TLS: {0}")]
    Tls(String),
    /// HTTP-ошибка/некорректный URL/ответ.
    #[error("HTTP: {0}")]
    Http(String),
    /// Ошибка UDP/STUN (невалидный ответ или ошибка сокета).
    #[error("UDP: {0}")]
    Udp(String),
    /// Прочая ошибка ввода-вывода/запуска транспорта.
    #[error("I/O: {0}")]
    Io(String),
}

/// Классификатор ошибки транспорта в [`ProbeClass`] (`docs/formats.md` §4).
///
/// Порядок соответствует классификатору проекта: DNS → TCP (RST/refused) →
/// TLS → HTTP → UDP; таймаут без ответа — `Timeout`. Прочие I/O-ошибки
/// (например, недоступность `curl.exe`) относятся к `Http` как общий сетевой сбой.
pub fn classify_transport_error(error: &TransportError) -> ProbeClass {
    match error {
        TransportError::Dns(_) => ProbeClass::Dns,
        TransportError::TcpReset(_) => ProbeClass::TcpReset,
        TransportError::Timeout(_) => ProbeClass::Timeout,
        TransportError::Tls(_) => ProbeClass::Tls,
        TransportError::Http(_) => ProbeClass::Http,
        TransportError::Udp(_) => ProbeClass::Udp,
        TransportError::Io(_) => ProbeClass::Http,
    }
}

/// Абстракция транспорта для проб (в тестах — mock без сети).
pub trait ProbeTransport {
    /// Выполняет HTTP(S) GET; возвращает статус, тело (с учётом `max_bytes`), время
    /// и число полученных байт.
    fn http_get(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;

    /// Выполняет HTTP(S) POST с телом запроса (InnerTube player API и т.п.);
    /// по умолчанию не поддерживается — вызывающий код должен иметь фолбэк.
    ///
    /// `request.headers` должен содержать нужный `Content-Type`; тело передаётся
    /// отдельным аргументом, чтобы не менять существующий [`HttpRequest`].
    fn http_post(
        &mut self,
        request: &HttpRequest,
        body: &[u8],
    ) -> Result<HttpResponse, TransportError> {
        let _ = (request, body);
        Err(TransportError::Http(
            "POST не поддерживается транспортом".to_owned(),
        ))
    }

    /// Устанавливает TCP-соединение с таймаутом; возвращает задержку установления.
    fn tcp_connect(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Duration, TransportError>;

    /// TCP-connect с учётом семейства IP; по умолчанию делегирует в [`Self::tcp_connect`].
    fn tcp_connect_family(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<Duration, TransportError> {
        let _ = family;
        self.tcp_connect(host, port, timeout)
    }

    /// Отправляет готовые байты STUN Binding Request по UDP на `host:port` и ждёт
    /// ответ (до `timeout`); возвращает (сырые байты ответа, RTT). Валидацию
    /// STUN-ответа (тип, cookie, transaction id) выполняет вызывающий.
    fn udp_stun(
        &mut self,
        host: &str,
        port: u16,
        request: &[u8],
        timeout: Duration,
    ) -> Result<(Vec<u8>, Duration), TransportError>;

    /// Резолвит имя хоста в IP-адреса с таймаутом; возвращает (адреса, время резолва).
    fn resolve(
        &mut self,
        host: &str,
        timeout: Duration,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError>;

    /// Резолв с фильтром семейства IP; по умолчанию делегирует в [`Self::resolve`].
    fn resolve_family(
        &mut self,
        host: &str,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError> {
        let _ = family;
        self.resolve(host, timeout)
    }
}

/// Реальный транспорт проб: `curl.exe` для HTTP(S), `std::net` для TCP/UDP/DNS.
///
/// HTTP-запросы выполняются отдельным процессом `curl.exe` (входит в Windows 10/11)
/// без окна (`CREATE_NO_WINDOW`), без системного прокси (`--noproxy *`), без
/// переиспользования соединений, с ограничением протоколов `http,https`, таймаутами
/// `--connect-timeout`/`--max-time` и лимитом чтения тела `max_bytes` (при превышении
/// процесс завершается, ответ помечается `truncated`). DNS-резолв выполняется в
/// отдельном потоке с ожиданием по каналу (`recv_timeout`); при таймауте поток
/// остаётся detached и завершается сам (системный `getaddrinfo` не отменяем).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTransport;

impl SystemTransport {
    /// Создаёт системный транспорт.
    pub fn new() -> Self {
        Self
    }
}

impl SystemTransport {
    fn curl_request(
        request: &HttpRequest,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, TransportError> {
        let args = match body {
            Some(_) => build_curl_post_args(request)?,
            None => build_curl_args(request)?,
        };
        let started = Instant::now();
        let mut command = Command::new("curl.exe");
        command
            .args(&args)
            .stdin(if body.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|error| {
            TransportError::Io(format!("не удалось запустить curl.exe: {error}"))
        })?;
        if let Some(payload) = body {
            let Some(mut stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TransportError::Io("у curl.exe нет stdin".to_owned()));
            };
            if let Err(error) = stdin.write_all(payload) {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(TransportError::Io(format!(
                    "не удалось передать тело запроса curl.exe: {error}"
                )));
            }
            drop(stdin);
        }
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportError::Io("у curl.exe нет stdout".to_owned()));
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportError::Io("у curl.exe нет stderr".to_owned()));
        };

        let max_bytes = request.max_bytes;
        let (tx, rx) = mpsc::channel();
        // Поток чтения stdout с лимитом: при переполнении тела завершается сам,
        // после чего основной поток убивает `curl.exe`.
        let _stdout_handle = thread::spawn(move || {
            let mut reader = stdout;
            let result = read_curl_stdout(&mut reader, max_bytes);
            let _ = tx.send(result);
        });
        let stderr_handle = thread::spawn(move || read_bounded_lossy(stderr, CURL_STDERR_LIMIT));

        let deadline = started + request.total_timeout + CURL_SAFETY_GRACE;
        let wait = deadline.saturating_duration_since(Instant::now());
        let capture = match rx.recv_timeout(wait) {
            Ok(Ok(capture)) => capture,
            Ok(Err(error)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TransportError::Io(format!(
                    "ошибка чтения ответа curl.exe: {error}"
                )));
            }
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TransportError::Timeout("таймаут curl.exe".to_owned()));
            }
        };

        if capture.header_overflow {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportError::Http(
                "заголовки ответа curl.exe превысили лимит".to_owned(),
            ));
        }

        let exit_status = if capture.truncated {
            // Лимит тела достигнут: дальше не читаем, процесс завершаем.
            let _ = child.kill();
            child.wait().ok()
        } else {
            match wait_child(&mut child, deadline) {
                Some(status) => Some(status),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TransportError::Timeout(
                        "таймаут ожидания завершения curl.exe".to_owned(),
                    ));
                }
            }
        };
        let elapsed = started.elapsed();
        let stderr_text = stderr_handle.join().unwrap_or_default();
        let (stderr_clean, mut timings) = split_curl_stderr(&stderr_text);

        if !capture.truncated {
            let exit_code = exit_status.and_then(|status| status.code());
            if exit_code != Some(0) {
                return Err(classify_curl_exit(exit_code, &stderr_clean));
            }
        }
        let Some(status) = parse_curl_response_headers(&capture.headers) else {
            return Err(TransportError::Http(
                "в ответе curl.exe нет HTTP-статуса".to_owned(),
            ));
        };
        // Для http:// TLS-этапа нет: curl отдаёт time_appconnect=0.000 — не
        // выдаём это за измеренный TLS-хендшейк.
        if !request.url.starts_with("https://") {
            if let Some(timings) = timings.as_mut() {
                timings.tls_ms = None;
            }
        }
        // При обрезке тела процесс завершается до вывода `-w` — таймингов нет.
        if capture.truncated {
            timings = None;
        }
        let location = parse_curl_response_location(&capture.headers);
        let bytes_received = capture.body.len() as u64;
        Ok(HttpResponse {
            status,
            body: capture.body,
            elapsed,
            bytes_received,
            truncated: capture.truncated,
            timings,
            location,
        })
    }
}

impl ProbeTransport for SystemTransport {
    fn http_get(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        Self::curl_request(request, None)
    }

    fn http_post(
        &mut self,
        request: &HttpRequest,
        body: &[u8],
    ) -> Result<HttpResponse, TransportError> {
        Self::curl_request(request, Some(body))
    }

    fn tcp_connect(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Duration, TransportError> {
        self.tcp_connect_family(host, port, timeout, ProbeFamily::Any)
    }

    fn tcp_connect_family(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<Duration, TransportError> {
        let started = Instant::now();
        let deadline = started + timeout;
        let initial = deadline.saturating_duration_since(Instant::now());
        if initial.is_zero() {
            return Err(TransportError::Timeout("таймаут TCP-connect".to_owned()));
        }
        let (ips, _) = self.resolve_family(host, initial, family)?;
        let mut last_error: Option<std::io::Error> = None;
        for ip in ips {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(TransportError::Timeout("таймаут TCP-connect".to_owned()));
            }
            let address = SocketAddr::new(ip, port);
            match TcpStream::connect_timeout(&address, remaining) {
                Ok(_stream) => return Ok(started.elapsed()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(match last_error {
            Some(error) => classify_connect_io(&error),
            None => TransportError::Dns("нет адресов для подключения".to_owned()),
        })
    }

    fn udp_stun(
        &mut self,
        host: &str,
        port: u16,
        request: &[u8],
        timeout: Duration,
    ) -> Result<(Vec<u8>, Duration), TransportError> {
        if request.is_empty() {
            return Err(TransportError::Udp("пустой STUN-запрос".to_owned()));
        }
        let started = Instant::now();
        let deadline = started + timeout;
        let initial = deadline.saturating_duration_since(Instant::now());
        if initial.is_zero() {
            return Err(TransportError::Timeout("таймаут STUN".to_owned()));
        }
        let (ips, _) = self.resolve(host, initial)?;
        let Some(ip) = ips
            .iter()
            .find(|ip| ip.is_ipv4())
            .copied()
            .or_else(|| ips.first().copied())
        else {
            return Err(TransportError::Dns("нет адресов для STUN".to_owned()));
        };
        let target = SocketAddr::new(ip, port);
        let bind_address = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_address)
            .map_err(|error| TransportError::Io(format!("UDP bind: {error}")))?;
        socket
            .connect(target)
            .map_err(|error| classify_udp_io(&error))?;

        let mut buffer = [0u8; 1500];
        // До двух попыток: первая ждёт не больше половины оставшегося времени,
        // вторая — остаток (потери UDP-пакетов на пути).
        for attempt in 0..2u8 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let send_time = Instant::now();
            socket
                .send(request)
                .map_err(|error| classify_udp_io(&error))?;
            let attempt_deadline = if attempt == 0 {
                send_time + deadline.saturating_duration_since(send_time) / 2
            } else {
                deadline
            };
            let wait = attempt_deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            let _ = socket.set_read_timeout(Some(wait));
            match socket.recv(&mut buffer) {
                Ok(received) if received > 0 => {
                    let rtt = send_time.elapsed();
                    return Ok((buffer[..received].to_vec(), rtt));
                }
                Ok(_) => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(classify_udp_io(&error)),
            }
        }
        Err(TransportError::Timeout("таймаут STUN-ответа".to_owned()))
    }

    fn resolve(
        &mut self,
        host: &str,
        timeout: Duration,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError> {
        resolve_with_timeout(host, timeout, ProbeFamily::Any)
    }

    fn resolve_family(
        &mut self,
        host: &str,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError> {
        resolve_with_timeout(host, timeout, family)
    }
}

/// Резолв хоста в отдельном потоке с таймаутом на ожидание (`ToSocketAddrs`
/// в std не принимает таймаут). Поток detached: при таймауте он завершится сам.
/// При заданном семействе (`V4`/`V6`) возвращаются только адреса этого семейства.
pub(crate) fn resolve_with_timeout(
    host: &str,
    timeout: Duration,
    family: ProbeFamily,
) -> Result<(Vec<IpAddr>, Duration), TransportError> {
    if host.trim().is_empty() {
        return Err(TransportError::Dns("пустой host".to_owned()));
    }
    let started = Instant::now();
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (host_owned.as_str(), 80u16)
            .to_socket_addrs()
            .map(|addresses| {
                let mut ips: Vec<IpAddr> = Vec::new();
                for address in addresses {
                    let ip = address.ip();
                    if family_matches(family, ip) && !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                ips
            })
            .map_err(|error| error.kind());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(ips)) => {
            let elapsed = started.elapsed();
            if ips.is_empty() {
                Err(TransportError::Dns(match family {
                    ProbeFamily::Any => "DNS вернул пустой список адресов".to_owned(),
                    ProbeFamily::V4 => "DNS вернул пустой список адресов IPv4".to_owned(),
                    ProbeFamily::V6 => "DNS вернул пустой список адресов IPv6".to_owned(),
                }))
            } else {
                Ok((ips, elapsed))
            }
        }
        Ok(Err(kind)) => Err(TransportError::Dns(format!("ошибка DNS-резолва: {kind}"))),
        Err(RecvTimeoutError::Timeout) => {
            Err(TransportError::Timeout("таймаут DNS-резолва".to_owned()))
        }
        Err(RecvTimeoutError::Disconnected) => Err(TransportError::Io(
            "поток DNS-резолва завершился без результата".to_owned(),
        )),
    }
}

/// Подходит ли IP-адрес выбранному семейству пробы.
fn family_matches(family: ProbeFamily, ip: IpAddr) -> bool {
    match family {
        ProbeFamily::Any => true,
        ProbeFamily::V4 => ip.is_ipv4(),
        ProbeFamily::V6 => ip.is_ipv6(),
    }
}

fn wait_child(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

fn read_bounded_lossy<R: Read>(mut reader: R, limit: usize) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 1024];
    while bytes.len() < limit {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let take = (limit - bytes.len()).min(read);
                bytes.extend_from_slice(&chunk[..take]);
                if take < read {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn classify_connect_io(error: &std::io::Error) -> TransportError {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            TransportError::Timeout(format!("таймаут TCP-connect: {:?}", error.kind()))
        }
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => {
            TransportError::TcpReset(format!("TCP-connect: {:?}", error.kind()))
        }
        kind => TransportError::Io(format!("ошибка TCP-connect: {kind:?}")),
    }
}

fn classify_udp_io(error: &std::io::Error) -> TransportError {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            TransportError::Timeout(format!("таймаут UDP: {:?}", error.kind()))
        }
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
            TransportError::Udp(format!("UDP: {:?}", error.kind()))
        }
        kind => TransportError::Udp(format!("ошибка UDP: {kind:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_transport_error_maps_all_variants() {
        let cases = [
            (TransportError::Dns(String::new()), ProbeClass::Dns),
            (
                TransportError::TcpReset(String::new()),
                ProbeClass::TcpReset,
            ),
            (TransportError::Timeout(String::new()), ProbeClass::Timeout),
            (TransportError::Tls(String::new()), ProbeClass::Tls),
            (TransportError::Http(String::new()), ProbeClass::Http),
            (TransportError::Udp(String::new()), ProbeClass::Udp),
            (TransportError::Io(String::new()), ProbeClass::Http),
        ];
        for (error, expected) in cases {
            assert_eq!(classify_transport_error(&error), expected);
        }
    }

    #[test]
    fn classify_connect_io_maps_kinds() {
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert!(matches!(
            classify_connect_io(&timeout),
            TransportError::Timeout(_)
        ));
        for kind in [
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
        ] {
            let error = std::io::Error::from(kind);
            assert!(matches!(
                classify_connect_io(&error),
                TransportError::TcpReset(_)
            ));
        }
        let other = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        assert!(matches!(classify_connect_io(&other), TransportError::Io(_)));
    }

    #[test]
    fn classify_udp_io_maps_kinds() {
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert!(matches!(
            classify_udp_io(&timeout),
            TransportError::Timeout(_)
        ));
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(matches!(classify_udp_io(&reset), TransportError::Udp(_)));
        let other = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        assert!(matches!(classify_udp_io(&other), TransportError::Udp(_)));
    }

    #[test]
    fn http_request_get_uses_default_timeouts() {
        let request = HttpRequest::get("https://example.com/");
        assert_eq!(request.connect_timeout, Duration::from_secs(3));
        assert_eq!(request.total_timeout, Duration::from_secs(8));
        assert!(request.max_bytes.is_none());
        assert!(request.range.is_none());
        assert!(request.headers.is_empty());
        assert_eq!(request.family, ProbeFamily::Any);
    }

    #[test]
    fn family_matches_filters_addresses() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(family_matches(ProbeFamily::Any, v4));
        assert!(family_matches(ProbeFamily::Any, v6));
        assert!(family_matches(ProbeFamily::V4, v4));
        assert!(!family_matches(ProbeFamily::V4, v6));
        assert!(family_matches(ProbeFamily::V6, v6));
        assert!(!family_matches(ProbeFamily::V6, v4));
    }

    #[test]
    fn read_bounded_lossy_stops_at_limit() {
        let data = vec![b'x'; 200];
        let mut input: &[u8] = &data;
        let text = read_bounded_lossy(&mut input, 50);
        assert_eq!(text.len(), 50);
    }
}
