//! Интеграционные тесты проб на mock-транспорте (без сети).
//!
//! Проверяются: классификация HTTP-статусов и транспортных ошибок, сценарий
//! `youtube_video` (watch-страница → videoplayback → Range 2 МиБ → порог mbps),
//! `discord_gateway`, `udp_stun` (валидный ответ/чужой transaction id/таймаут),
//! `tcp_connect`, `dns`, реализация `ProbeExecutor` и совместная работа
//! `Orchestrator` + `ProbeEngine<MockTransport>` на seed-сервисах.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, UNIX_EPOCH};

use perehod_common::{
    seed_services, Config, HttpTimings, Mode, ProbeClass, ProbeDef, ProbeFamily, ProbeKind,
    ProbeResult, ServiceRuntime, State, StrategyProfile,
};
use perehod_core::orchestrator::{
    CoreEvent, DpiEngine, EngineError, Orchestrator, PickOutcome, ProbeExecutor, ProxyStub,
};
use perehod_core::probes::{
    HttpRequest, HttpResponse, ProbeEngine, ProbeTransport, TransportError,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_DISCORD_GATEWAY_URL, DEFAULT_STUN_HOST, DEFAULT_STUN_PORT,
    DEFAULT_TCP_PORT, DEFAULT_TOTAL_TIMEOUT, HTTP_PROBE_MAX_BYTES, STUN_BINDING_REQUEST,
    STUN_HEADER_LEN, STUN_MAGIC_COOKIE, VIDEO_RANGE_BYTES, WATCH_PAGE_MAX_BYTES,
    YOUTUBE_PLAYER_CLIENT_ID, YOUTUBE_PLAYER_CLIENT_NAME, YOUTUBE_PLAYER_MAX_BYTES,
    YOUTUBE_PLAYER_URL, YOUTUBE_WATCH_URL,
};
use perehod_core::scoring::SCORING_RUNS;

const WATCH_HTML: &str = r#"<html><script>var ytInitialPlayerResponse = {"streamingData":{"formats":[{"url":"https:\/\/rr1---sn-test.googlevideo.com\/videoplayback?expire=1700000000\u0026ei=test\u0026itag=18\u0026sig=FAKE"}]}};</script></html>"#;
const VIDEO_URL: &str =
    "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1700000000&ei=test&itag=18&sig=FAKE";
const PLAYER_JSON_DIRECT: &str = r#"{"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"itag":18,"url":"https://rr1---sn-test.googlevideo.com/videoplayback?expire=1700000000&ei=test&itag=18&sig=FAKE"}]}}"#;

#[derive(Debug, Clone)]
enum UdpBehavior {
    ValidSuccess { rtt: Duration },
    WrongTransactionId { rtt: Duration },
    InvalidPacket { rtt: Duration },
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpCall {
    host: String,
    port: u16,
    timeout: Duration,
    request: Vec<u8>,
}

struct MockTransport {
    http: VecDeque<Result<HttpResponse, TransportError>>,
    post: VecDeque<Result<HttpResponse, TransportError>>,
    smart_http: bool,
    http_requests: Vec<HttpRequest>,
    post_requests: Vec<(HttpRequest, Vec<u8>)>,
    tcp: VecDeque<Result<Duration, TransportError>>,
    tcp_calls: Vec<(String, u16, Duration)>,
    udp: UdpBehavior,
    udp_calls: Vec<UdpCall>,
    resolve: VecDeque<Result<(Vec<IpAddr>, Duration), TransportError>>,
    resolve_calls: Vec<(String, Duration)>,
    tcp_families: Vec<ProbeFamily>,
    resolve_families: Vec<ProbeFamily>,
}

impl MockTransport {
    fn new() -> Self {
        Self {
            http: VecDeque::new(),
            post: VecDeque::new(),
            smart_http: false,
            http_requests: Vec::new(),
            post_requests: Vec::new(),
            tcp: VecDeque::new(),
            tcp_calls: Vec::new(),
            udp: UdpBehavior::Timeout,
            udp_calls: Vec::new(),
            resolve: VecDeque::new(),
            resolve_calls: Vec::new(),
            tcp_families: Vec::new(),
            resolve_families: Vec::new(),
        }
    }

    /// Транспорт для сценария оркестратора: отвечает по URL (watch/videoplayback/gateway/прочее).
    fn smart() -> Self {
        let mut transport = Self::new();
        transport.smart_http = true;
        transport.udp = UdpBehavior::ValidSuccess {
            rtt: Duration::from_millis(30),
        };
        transport
    }

    fn with_http(
        mut self,
        results: impl IntoIterator<Item = Result<HttpResponse, TransportError>>,
    ) -> Self {
        self.http.extend(results);
        self
    }

    fn with_post(
        mut self,
        results: impl IntoIterator<Item = Result<HttpResponse, TransportError>>,
    ) -> Self {
        self.post.extend(results);
        self
    }

    fn with_tcp(
        mut self,
        results: impl IntoIterator<Item = Result<Duration, TransportError>>,
    ) -> Self {
        self.tcp.extend(results);
        self
    }

    fn with_udp(mut self, behavior: UdpBehavior) -> Self {
        self.udp = behavior;
        self
    }

    fn with_resolve(
        mut self,
        results: impl IntoIterator<Item = Result<(Vec<IpAddr>, Duration), TransportError>>,
    ) -> Self {
        self.resolve.extend(results);
        self
    }
}

impl ProbeTransport for MockTransport {
    fn http_get(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.http_requests.push(request.clone());
        if self.smart_http {
            return Ok(smart_http_response(request));
        }
        self.http
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Io("mock: нет сценария http".to_owned())))
    }

    fn http_post(
        &mut self,
        request: &HttpRequest,
        body: &[u8],
    ) -> Result<HttpResponse, TransportError> {
        self.post_requests.push((request.clone(), body.to_vec()));
        self.post
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Http("mock: нет сценария post".to_owned())))
    }

    fn tcp_connect(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Duration, TransportError> {
        self.tcp_calls.push((host.to_owned(), port, timeout));
        self.tcp
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Io("mock: нет сценария tcp".to_owned())))
    }

    fn tcp_connect_family(
        &mut self,
        host: &str,
        port: u16,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<Duration, TransportError> {
        self.tcp_families.push(family);
        self.tcp_connect(host, port, timeout)
    }

    fn udp_stun(
        &mut self,
        host: &str,
        port: u16,
        request: &[u8],
        timeout: Duration,
    ) -> Result<(Vec<u8>, Duration), TransportError> {
        self.udp_calls.push(UdpCall {
            host: host.to_owned(),
            port,
            timeout,
            request: request.to_vec(),
        });
        let txid: [u8; 12] = match request.get(8..20).and_then(|slice| slice.try_into().ok()) {
            Some(txid) => txid,
            None => return Err(TransportError::Udp("mock: короткий STUN-запрос".to_owned())),
        };
        match &self.udp {
            UdpBehavior::ValidSuccess { rtt } => Ok((
                perehod_core::probes::build_stun_binding_success_response(&txid).to_vec(),
                *rtt,
            )),
            UdpBehavior::WrongTransactionId { rtt } => {
                let mut wrong = txid;
                wrong[0] ^= 0xFF;
                Ok((
                    perehod_core::probes::build_stun_binding_success_response(&wrong).to_vec(),
                    *rtt,
                ))
            }
            UdpBehavior::InvalidPacket { rtt } => Ok((vec![0u8; 10], *rtt)),
            UdpBehavior::Timeout => Err(TransportError::Timeout("mock timeout".to_owned())),
        }
    }

    fn resolve(
        &mut self,
        host: &str,
        timeout: Duration,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError> {
        self.resolve_calls.push((host.to_owned(), timeout));
        self.resolve
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Io("mock: нет сценария resolve".to_owned())))
    }

    fn resolve_family(
        &mut self,
        host: &str,
        timeout: Duration,
        family: ProbeFamily,
    ) -> Result<(Vec<IpAddr>, Duration), TransportError> {
        self.resolve_families.push(family);
        self.resolve(host, timeout)
    }
}

fn smart_http_response(request: &HttpRequest) -> HttpResponse {
    if request.url == YOUTUBE_WATCH_URL {
        let body = WATCH_HTML.as_bytes().to_vec();
        return HttpResponse {
            status: 200,
            bytes_received: body.len() as u64,
            body,
            elapsed: Duration::from_millis(100),
            truncated: false,
            timings: None,
            location: None,
        };
    }
    if request.url.contains("videoplayback") {
        let body = vec![0u8; VIDEO_RANGE_BYTES as usize];
        return HttpResponse {
            status: 206,
            bytes_received: body.len() as u64,
            body,
            elapsed: Duration::from_secs(2),
            truncated: false,
            timings: None,
            location: None,
        };
    }
    if request.url == DEFAULT_DISCORD_GATEWAY_URL {
        let body = br#"{"url":"wss://gateway.discord.gg"}"#.to_vec();
        return HttpResponse {
            status: 200,
            bytes_received: body.len() as u64,
            body,
            elapsed: Duration::from_millis(80),
            truncated: false,
            timings: None,
            location: None,
        };
    }
    let body = b"ok".to_vec();
    HttpResponse {
        status: 200,
        bytes_received: body.len() as u64,
        body,
        elapsed: Duration::from_millis(30),
        truncated: false,
        timings: None,
        location: None,
    }
}

fn http_response(
    status: u16,
    body: &[u8],
    elapsed_ms: u64,
) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        bytes_received: body.len() as u64,
        body: body.to_vec(),
        elapsed: Duration::from_millis(elapsed_ms),
        truncated: false,
        timings: None,
        location: None,
    })
}

fn range_response(
    status: u16,
    bytes: u64,
    elapsed: Duration,
) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        bytes_received: bytes,
        body: vec![0u8; usize::try_from(bytes).unwrap_or(0)],
        elapsed,
        truncated: false,
        timings: None,
        location: None,
    })
}

fn probe_def(kind: ProbeKind) -> ProbeDef {
    ProbeDef {
        kind,
        name: "test".to_owned(),
        url: None,
        timeout_ms: None,
        min_mbps: None,
        host: None,
        port: None,
        family: ProbeFamily::Any,
    }
}

fn http_probe(url: &str, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        url: Some(url.to_owned()),
        timeout_ms,
        ..probe_def(ProbeKind::Http)
    }
}

fn video_probe(min_mbps: Option<f32>, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        min_mbps,
        timeout_ms,
        ..probe_def(ProbeKind::YoutubeVideo)
    }
}

fn discord_probe(url: Option<&str>, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        url: url.map(str::to_owned),
        timeout_ms,
        ..probe_def(ProbeKind::DiscordGateway)
    }
}

fn stun_probe(host: Option<&str>, port: Option<u16>, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        host: host.map(str::to_owned),
        port,
        timeout_ms,
        ..probe_def(ProbeKind::UdpStun)
    }
}

fn tcp_probe(host: &str, port: Option<u16>, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        host: Some(host.to_owned()),
        port,
        timeout_ms,
        ..probe_def(ProbeKind::TcpConnect)
    }
}

fn dns_probe(host: &str, timeout_ms: Option<u32>) -> ProbeDef {
    ProbeDef {
        host: Some(host.to_owned()),
        timeout_ms,
        ..probe_def(ProbeKind::Dns)
    }
}

#[test]
fn http_probe_statuses_and_request_fields() {
    let probe = http_probe("https://example.com/", Some(4000));
    for status in [200u16, 206, 301, 403, 404, 429, 499] {
        let mut engine =
            ProbeEngine::new(MockTransport::new().with_http([http_response(status, b"body", 123)]));
        let result = engine.run_probe("svc", &probe);
        assert_eq!(
            result,
            ProbeResult::Ok {
                latency_ms: 123,
                mbps: None,
                timings: None
            },
            "статус {status} должен считатьcя успехом"
        );
        let requests = &engine.transport().http_requests;
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.url, "https://example.com/");
        assert_eq!(request.connect_timeout, Duration::from_secs(3));
        assert_eq!(request.total_timeout, Duration::from_millis(4000));
        assert_eq!(request.max_bytes, Some(HTTP_PROBE_MAX_BYTES));
        assert!(request.range.is_none());
        assert!(request.headers.is_empty());
    }

    for status in [500u16, 502, 503] {
        let mut engine =
            ProbeEngine::new(MockTransport::new().with_http([http_response(status, b"err", 456)]));
        let result = engine.run_probe("svc", &probe);
        assert_eq!(
            result,
            ProbeResult::Fail {
                class: ProbeClass::Http,
                latency_ms: 456
            }
        );
    }

    let mut engine = ProbeEngine::new(MockTransport::new().with_http([http_response(0, b"", 1)]));
    assert_eq!(
        engine.run_probe("svc", &probe).class(),
        Some(ProbeClass::Http)
    );
}

#[test]
fn http_probe_transport_errors_and_timeouts() {
    let probe = http_probe("https://example.com/", Some(4000));
    let cases = [
        (
            TransportError::Timeout("t".into()),
            ProbeClass::Timeout,
            4000,
        ),
        (TransportError::Tls("t".into()), ProbeClass::Tls, 0),
        (TransportError::Dns("d".into()), ProbeClass::Dns, 0),
        (
            TransportError::TcpReset("r".into()),
            ProbeClass::TcpReset,
            0,
        ),
        (TransportError::Http("h".into()), ProbeClass::Http, 0),
        (TransportError::Io("io".into()), ProbeClass::Http, 0),
    ];
    for (error, class, latency_ms) in cases {
        let mut engine = ProbeEngine::new(MockTransport::new().with_http([Err(error)]));
        let result = engine.run_probe("svc", &probe);
        assert_eq!(result, ProbeResult::Fail { class, latency_ms });
        assert_eq!(
            engine.transport().http_requests.len(),
            1,
            "движок не должен сам ретраить пробу"
        );
    }

    let default_probe = http_probe("https://example.com/", None);
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_http([http_response(200, b"", 10)]));
    assert!(engine.run_probe("svc", &default_probe).is_ok());
    let request = &engine.transport().http_requests[0];
    assert_eq!(request.total_timeout, DEFAULT_TOTAL_TIMEOUT);
    assert_eq!(request.total_timeout, Duration::from_secs(8));
    assert_eq!(request.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
    assert_eq!(request.connect_timeout, Duration::from_secs(3));

    let short_probe = http_probe("https://example.com/", Some(1000));
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_http([Err(TransportError::Timeout("t".into()))]),
    );
    assert_eq!(
        engine.run_probe("svc", &short_probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 1000
        }
    );
    let request = &engine.transport().http_requests[0];
    assert_eq!(request.total_timeout, Duration::from_millis(1000));
    assert_eq!(request.connect_timeout, Duration::from_millis(1000));

    let mut no_url = probe.clone();
    no_url.url = None;
    let mut engine = ProbeEngine::new(MockTransport::new());
    assert_eq!(
        engine.run_probe("svc", &no_url).class(),
        Some(ProbeClass::Http)
    );
    assert!(engine.transport().http_requests.is_empty());
}

#[test]
fn youtube_video_success_request_shape_and_speed() {
    let watch = http_response(200, WATCH_HTML.as_bytes(), 150);
    let range = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2));
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([watch, range]));
    let probe = video_probe(Some(2.0), Some(10_000));
    let result = engine.run_probe("youtube", &probe);
    match result {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => {
            assert_eq!(latency_ms, 2000);
            let mbps = mbps.expect("у youtube_video должен быть mbps");
            assert!(
                (mbps - 8.388_608).abs() < 1e-3,
                "ожидалось ≈8.39 Мбит/с, получено {mbps}"
            );
        }
        other => panic!("ожидался Ok, получено {other:?}"),
    }

    let requests = &engine.transport().http_requests;
    assert_eq!(requests.len(), 2);
    let watch_request = &requests[0];
    assert_eq!(watch_request.url, YOUTUBE_WATCH_URL);
    assert!(watch_request
        .headers
        .iter()
        .any(|(name, value)| name == "Accept-Language" && value == "en-US"));
    assert_eq!(watch_request.max_bytes, Some(WATCH_PAGE_MAX_BYTES));
    assert!(watch_request.range.is_none());
    assert_eq!(watch_request.total_timeout, Duration::from_millis(10_000));
    assert_eq!(watch_request.connect_timeout, Duration::from_secs(3));

    let range_request = &requests[1];
    assert_eq!(range_request.url, VIDEO_URL);
    assert_eq!(range_request.range, Some((0, VIDEO_RANGE_BYTES - 1)));
    assert_eq!(range_request.max_bytes, Some(VIDEO_RANGE_BYTES));
    assert_eq!(range_request.total_timeout, Duration::from_millis(10_000));
    assert_eq!(range_request.connect_timeout, Duration::from_secs(3));
}

#[test]
fn youtube_video_speed_thresholds() {
    let watch = || http_response(200, WATCH_HTML.as_bytes(), 100);

    // 2 МиБ за 30 с ≈ 0.559 Мбит/с (0.5..2.0) → Throttled.
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([
        watch(),
        range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(30)),
    ]));
    let result = engine.run_probe("youtube", &video_probe(None, Some(10_000)));
    assert_eq!(
        result,
        ProbeResult::Fail {
            class: ProbeClass::Throttled,
            latency_ms: 30_000
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 2, "без ретраев");

    // 2 МиБ за 60 с ≈ 0.279 Мбит/с (< 0.5) → тот же класс Throttled: отдельного
    // класса «очень медленно» в ProbeClass нет, Timeout означает отсутствие ответа.
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([
        watch(),
        range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(60)),
    ]));
    let result = engine.run_probe("youtube", &video_probe(None, None));
    assert_eq!(
        result,
        ProbeResult::Fail {
            class: ProbeClass::Throttled,
            latency_ms: 60_000
        }
    );

    // Ровно порог по умолчанию: 250 000 байт за 1 с = 2.0 Мбит/с → Ok.
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([
        watch(),
        range_response(206, 250_000, Duration::from_secs(1)),
    ]));
    let result = engine.run_probe("youtube", &video_probe(None, None));
    match result {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => {
            assert_eq!(latency_ms, 1000);
            assert!((mbps.unwrap() - 2.0).abs() < 1e-6);
        }
        other => panic!("ожидался Ok на границе порога, получено {other:?}"),
    }

    // min_mbps из ProbeDef уважается: 8.39 Мбит/с < min_mbps 10.0 → Throttled.
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([
        watch(),
        range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2)),
    ]));
    let result = engine.run_probe("youtube", &video_probe(Some(10.0), Some(10_000)));
    assert_eq!(
        result,
        ProbeResult::Fail {
            class: ProbeClass::Throttled,
            latency_ms: 2000
        }
    );
}

#[test]
fn youtube_video_failure_paths() {
    let probe = video_probe(Some(2.0), Some(10_000));
    let watch = || http_response(200, WATCH_HTML.as_bytes(), 80);

    // Ошибка watch-страницы классифицируется транспортом.
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_http([Err(TransportError::Dns("x".into()))]));
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Dns,
            latency_ms: 0
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 1);

    // Watch-страница вернула 503 → Fail(Http) с временем watch-запроса.
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_http([http_response(503, b"busy", 210)]));
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Http,
            latency_ms: 210
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 1);

    // Watch-страница 200 без videoplayback → Fail(Http), не Unknown.
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([http_response(
        200,
        b"<html>no video</html>",
        95,
    )]));
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Http,
            latency_ms: 95
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 1);

    // Ошибка Range-запроса → класс транспортной ошибки.
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_http([watch(), Err(TransportError::Tls("tls".into()))]),
    );
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Tls,
            latency_ms: 0
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 2);

    // Не-2xx статус Range-ответа → Fail(Http) с временем Range-запроса.
    for status in [403u16, 410, 500] {
        let range = http_response(status, b"err", 333);
        let mut engine = ProbeEngine::new(MockTransport::new().with_http([watch(), range]));
        assert_eq!(
            engine.run_probe("youtube", &probe),
            ProbeResult::Fail {
                class: ProbeClass::Http,
                latency_ms: 333
            }
        );
    }

    // Таймаут Range-запроса → Fail(Timeout) с latency = таймаут пробы.
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_http([watch(), Err(TransportError::Timeout("t".into()))]),
    );
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 10_000
        }
    );

    // Пустое тело Range-ответа → Fail(Http).
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_http([watch(), http_response(200, b"", 50)]));
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Http,
            latency_ms: 50
        }
    );

    // Сервер проигнорировал Range и вернул 200 с 2 МиБ (обрезано лимитом) → Ok.
    let ignored_range = Ok(HttpResponse {
        status: 200,
        bytes_received: VIDEO_RANGE_BYTES,
        body: vec![0u8; VIDEO_RANGE_BYTES as usize],
        elapsed: Duration::from_secs(2),
        truncated: true,
        timings: None,
        location: None,
    });
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([watch(), ignored_range]));
    let result = engine.run_probe("youtube", &probe);
    assert!(result.is_ok(), "ожидался Ok, получено {result:?}");
}

#[test]
fn youtube_video_uses_innertube_player_and_direct_url() {
    let player = http_response(200, PLAYER_JSON_DIRECT.as_bytes(), 120);
    let range = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2));
    let mut engine = ProbeEngine::new(MockTransport::new().with_post([player]).with_http([range]));
    let probe = video_probe(Some(2.0), Some(10_000));
    let result = engine.run_probe("youtube", &probe);
    match result {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => {
            assert_eq!(latency_ms, 2000);
            let mbps = mbps.expect("у youtube_video должен быть mbps");
            assert!((mbps - 8.388_608).abs() < 1e-3);
        }
        other => panic!("ожидался Ok, получено {other:?}"),
    }

    let posts = &engine.transport().post_requests;
    assert_eq!(posts.len(), 1, "InnerTube-запрос должен быть один");
    let (request, body) = &posts[0];
    assert_eq!(request.url, YOUTUBE_PLAYER_URL);
    assert_eq!(request.range, None);
    assert_eq!(request.max_bytes, Some(YOUTUBE_PLAYER_MAX_BYTES));
    assert_eq!(request.total_timeout, Duration::from_secs(5));
    assert_eq!(request.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
    assert!(request
        .headers
        .iter()
        .any(|(name, value)| name == "Content-Type" && value == "application/json"));
    assert!(request
        .headers
        .iter()
        .any(|(name, value)| name == "X-YouTube-Client-Name" && value == YOUTUBE_PLAYER_CLIENT_ID));
    let body_json: serde_json::Value = serde_json::from_slice(body).expect("JSON тела запроса");
    assert_eq!(body_json["videoId"], "dQw4w9WgXcQ");
    assert_eq!(
        body_json["context"]["client"]["clientName"],
        YOUTUBE_PLAYER_CLIENT_NAME
    );

    // При прямом URL из InnerTube watch-страница не запрашивается: один GET — Range.
    let gets = &engine.transport().http_requests;
    assert_eq!(gets.len(), 1);
    assert_eq!(gets[0].url, VIDEO_URL);
    assert_eq!(gets[0].range, Some((0, VIDEO_RANGE_BYTES - 1)));
    assert_eq!(gets[0].max_bytes, Some(VIDEO_RANGE_BYTES));
    assert_eq!(gets[0].total_timeout, Duration::from_millis(10_000));
}

#[test]
fn youtube_video_falls_back_to_watch_page_when_player_has_no_direct_url() {
    let cipher_only = br#"{"streamingData":{"formats":[{"itag":18,"signatureCipher":"s=ABC&sp=sig&url=https%3A%2F%2Frr1---sn-test.googlevideo.com%2Fvideoplayback%3Fexpire%3D1"}]}}"#;
    let player = http_response(200, cipher_only, 90);
    let watch = http_response(200, WATCH_HTML.as_bytes(), 150);
    let range = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2));
    let mut engine = ProbeEngine::new(
        MockTransport::new()
            .with_post([player])
            .with_http([watch, range]),
    );
    let probe = video_probe(Some(2.0), Some(10_000));
    assert!(engine.run_probe("youtube", &probe).is_ok());
    assert_eq!(engine.transport().post_requests.len(), 1);
    let gets = &engine.transport().http_requests;
    assert_eq!(gets.len(), 2);
    assert_eq!(gets[0].url, YOUTUBE_WATCH_URL);
    assert_eq!(gets[1].url, VIDEO_URL);
}

#[test]
fn youtube_video_falls_back_to_watch_page_when_player_post_fails() {
    let watch = http_response(200, WATCH_HTML.as_bytes(), 150);
    let range = range_response(206, 250_000, Duration::from_secs(1));
    let mut engine = ProbeEngine::new(
        MockTransport::new()
            .with_post([Err(TransportError::Timeout("t".into()))])
            .with_http([watch, range]),
    );
    let probe = video_probe(None, None);
    match engine.run_probe("youtube", &probe) {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => {
            assert_eq!(latency_ms, 1000);
            assert!((mbps.unwrap() - 2.0).abs() < 1e-6);
        }
        other => panic!("ожидался Ok через фолбэк, получено {other:?}"),
    }
    assert_eq!(engine.transport().post_requests.len(), 1);
    assert_eq!(engine.transport().http_requests.len(), 2);
    // Таймаут плеера 3 с из probe.timeout_ms=None ограничен дефолтом 8 с → 5 с.
    assert_eq!(
        engine.transport().post_requests[0].0.total_timeout,
        Duration::from_secs(5)
    );
}

#[test]
fn youtube_video_unknown_when_player_api_degraded_and_fallback_has_no_url() {
    let player = http_response(
        200,
        br#"{"playabilityStatus":{"status":"ERROR","reason":"API changed"},"streamingData":{}}"#,
        90,
    );
    let watch = http_response(200, b"<html>consent page without video</html>", 120);
    let mut engine = ProbeEngine::new(MockTransport::new().with_post([player]).with_http([watch]));
    let probe = video_probe(Some(2.0), Some(10_000));
    assert_eq!(engine.run_probe("youtube", &probe), ProbeResult::Unknown);
    assert_eq!(engine.transport().post_requests.len(), 1);
    assert_eq!(engine.transport().http_requests.len(), 1);

    // Если игрок недоступен (POST не поддержан/ошибка), а watch-страница 200 без URL —
    // это по-прежнему Fail(Http), а не Unknown.
    let watch_only = http_response(200, b"<html>no video</html>", 95);
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([watch_only]));
    assert_eq!(
        engine.run_probe("youtube", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Http,
            latency_ms: 95
        }
    );
}

#[test]
fn youtube_video_player_timeout_is_capped_by_probe_timeout() {
    let player = http_response(200, PLAYER_JSON_DIRECT.as_bytes(), 50);
    let range = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2));
    let mut engine = ProbeEngine::new(MockTransport::new().with_post([player]).with_http([range]));
    let probe = video_probe(Some(2.0), Some(1500));
    assert!(engine.run_probe("youtube", &probe).is_ok());
    let request = &engine.transport().post_requests[0].0;
    assert_eq!(request.total_timeout, Duration::from_millis(1500));
    assert_eq!(request.connect_timeout, Duration::from_millis(1500));
}

#[test]
fn discord_gateway_probe_scenarios() {
    let probe = discord_probe(None, Some(4000));
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([http_response(
        200,
        br#"{"url":"wss://gateway.discord.gg"}"#,
        150,
    )]));
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Ok {
            latency_ms: 150,
            mbps: None,
            timings: None
        }
    );
    let request = &engine.transport().http_requests[0];
    assert_eq!(request.url, DEFAULT_DISCORD_GATEWAY_URL);
    assert_eq!(request.total_timeout, Duration::from_millis(4000));
    assert_eq!(request.max_bytes, Some(HTTP_PROBE_MAX_BYTES));
    assert!(request.range.is_none());

    let invalid_cases: [(u16, &[u8]); 5] = [
        (200, br#"{"url":""}"#),
        (200, b"{}"),
        (200, b"not json"),
        (500, br#"{"url":"wss://gateway.discord.gg"}"#),
        (404, b"{}"),
    ];
    for (status, body) in invalid_cases {
        let mut engine =
            ProbeEngine::new(MockTransport::new().with_http([http_response(status, body, 222)]));
        assert_eq!(
            engine.run_probe("discord", &probe),
            ProbeResult::Fail {
                class: ProbeClass::Http,
                latency_ms: 222
            },
            "status={status}"
        );
    }

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_http([Err(TransportError::Timeout("t".into()))]),
    );
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 4000
        }
    );

    let custom = discord_probe(Some("https://discord.example/api/v9/gateway"), None);
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([http_response(
        200,
        br#"{"url":"wss://gateway.example"}"#,
        10,
    )]));
    assert!(engine.run_probe("discord", &custom).is_ok());
    let request = &engine.transport().http_requests[0];
    assert_eq!(request.url, "https://discord.example/api/v9/gateway");
    assert_eq!(request.total_timeout, DEFAULT_TOTAL_TIMEOUT);
}

#[test]
fn udp_stun_probe_scenarios() {
    let probe = stun_probe(Some("stun.l.google.com"), Some(19302), Some(3000));
    let mut engine = ProbeEngine::new(MockTransport::new().with_udp(UdpBehavior::ValidSuccess {
        rtt: Duration::from_millis(42),
    }));
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Ok {
            latency_ms: 42,
            mbps: None,
            timings: None
        }
    );
    let calls = &engine.transport().udp_calls;
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.host, "stun.l.google.com");
    assert_eq!(call.port, 19302);
    assert_eq!(call.timeout, Duration::from_millis(3000));
    assert_eq!(call.request.len(), STUN_HEADER_LEN);
    assert_eq!(
        u16::from_be_bytes([call.request[0], call.request[1]]),
        STUN_BINDING_REQUEST
    );
    assert_eq!(
        u32::from_be_bytes([
            call.request[4],
            call.request[5],
            call.request[6],
            call.request[7]
        ]),
        STUN_MAGIC_COOKIE
    );
    assert_eq!(&call.request[2..4], &[0u8, 0u8]);

    let mut engine = ProbeEngine::new(MockTransport::new().with_udp(
        UdpBehavior::WrongTransactionId {
            rtt: Duration::from_millis(7),
        },
    ));
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Udp,
            latency_ms: 7
        }
    );

    let mut engine = ProbeEngine::new(MockTransport::new().with_udp(UdpBehavior::InvalidPacket {
        rtt: Duration::from_millis(5),
    }));
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Udp,
            latency_ms: 5
        }
    );

    let mut engine = ProbeEngine::new(MockTransport::new().with_udp(UdpBehavior::Timeout));
    assert_eq!(
        engine.run_probe("discord", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 3000
        }
    );

    let default_probe = stun_probe(None, None, None);
    let mut engine = ProbeEngine::new(MockTransport::new().with_udp(UdpBehavior::ValidSuccess {
        rtt: Duration::from_millis(15),
    }));
    assert!(engine.run_probe("discord", &default_probe).is_ok());
    let call = &engine.transport().udp_calls[0];
    assert_eq!(call.host, DEFAULT_STUN_HOST);
    assert_eq!(call.port, DEFAULT_STUN_PORT);
    assert_eq!(call.timeout, Duration::from_millis(3000));
}

#[test]
fn tcp_connect_probe_scenarios() {
    let probe = tcp_probe("example.com", Some(8443), Some(1500));
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_tcp([Ok(Duration::from_millis(37))]));
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Ok {
            latency_ms: 37,
            mbps: None,
            timings: None
        }
    );
    assert_eq!(
        engine.transport().tcp_calls[0],
        ("example.com".to_owned(), 8443, Duration::from_millis(1500))
    );

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_tcp([Err(TransportError::TcpReset("refused".into()))]),
    );
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::TcpReset,
            latency_ms: 0
        }
    );

    let mut engine =
        ProbeEngine::new(MockTransport::new().with_tcp([Err(TransportError::Timeout("t".into()))]));
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 1500
        }
    );

    let mut engine =
        ProbeEngine::new(MockTransport::new().with_tcp([Err(TransportError::Dns("d".into()))]));
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Dns,
            latency_ms: 0
        }
    );

    let default_probe = tcp_probe("example.com", None, None);
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_tcp([Ok(Duration::from_millis(5))]));
    assert!(engine.run_probe("svc", &default_probe).is_ok());
    assert_eq!(
        engine.transport().tcp_calls[0],
        (
            "example.com".to_owned(),
            DEFAULT_TCP_PORT,
            Duration::from_secs(3)
        )
    );
}

#[test]
fn dns_probe_scenarios() {
    let probe = dns_probe("example.com", Some(1200));
    let addrs = vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Ok((addrs.clone(), Duration::from_millis(25)))]),
    );
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Ok {
            latency_ms: 25,
            mbps: None,
            timings: None
        }
    );
    assert_eq!(
        engine.transport().resolve_calls[0],
        ("example.com".to_owned(), Duration::from_millis(1200))
    );

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Ok((Vec::new(), Duration::from_millis(11)))]),
    );
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Dns,
            latency_ms: 11
        }
    );

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Err(TransportError::Dns("nxdomain".into()))]),
    );
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Dns,
            latency_ms: 0
        }
    );

    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Err(TransportError::Timeout("t".into()))]),
    );
    assert_eq!(
        engine.run_probe("svc", &probe),
        ProbeResult::Fail {
            class: ProbeClass::Timeout,
            latency_ms: 1200
        }
    );

    let default_probe = dns_probe("example.com", None);
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Ok((addrs, Duration::from_millis(8)))]),
    );
    assert!(engine.run_probe("svc", &default_probe).is_ok());
    assert_eq!(
        engine.transport().resolve_calls[0].1,
        Duration::from_secs(3)
    );
}

#[test]
fn probe_executor_trait_delegates_to_run_probe() {
    let probe = http_probe("https://example.com/", Some(4000));
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_http([http_response(200, b"ok", 77)]));
    let result = ProbeExecutor::run(&mut engine, "youtube", &probe);
    assert_eq!(
        result,
        ProbeResult::Ok {
            latency_ms: 77,
            mbps: None,
            timings: None
        }
    );
    assert_eq!(engine.transport().http_requests.len(), 1);
}

#[test]
fn http_probe_carries_family_and_timings() {
    let timings = HttpTimings {
        dns_ms: Some(5),
        connect_ms: Some(20),
        tls_ms: Some(60),
        ttfb_ms: Some(90),
        total_ms: Some(95),
        remote_ip: Some("192.0.2.10".to_owned()),
        http_version: Some("2".to_owned()),
        http_code: Some(200),
        size_download: Some(4),
    };
    let mut response = http_response(200, b"body", 95).unwrap();
    response.timings = Some(timings.clone());
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([Ok(response)]));
    let mut probe = http_probe("https://example.com/", Some(4000));
    probe.family = ProbeFamily::V6;
    let result = engine.run_probe("svc", &probe);
    assert_eq!(
        result,
        ProbeResult::Ok {
            latency_ms: 95,
            mbps: None,
            timings: Some(timings.clone()),
        }
    );
    assert_eq!(result.timings(), Some(&timings));
    assert_eq!(engine.transport().http_requests[0].family, ProbeFamily::V6);

    // Транспортные ошибки (Fail) несут latency и не паникуют.
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_http([Err(TransportError::Tls("reset".to_owned()))]),
    );
    let result = engine.run_probe("svc", &probe);
    assert_eq!(
        result,
        ProbeResult::Fail {
            class: ProbeClass::Tls,
            latency_ms: 0,
        }
    );
    assert_eq!(result.timings(), None);
}

#[test]
fn tcp_and_dns_probes_pass_family_to_transport() {
    let mut tcp = tcp_probe("example.com", Some(443), Some(1500));
    tcp.family = ProbeFamily::V4;
    let mut engine =
        ProbeEngine::new(MockTransport::new().with_tcp([Ok(Duration::from_millis(12))]));
    assert!(engine.run_probe("svc", &tcp).is_ok());
    assert_eq!(engine.transport().tcp_families, vec![ProbeFamily::V4]);

    let mut dns = dns_probe("example.com", Some(1200));
    dns.family = ProbeFamily::V6;
    let addrs = vec![IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)];
    let mut engine = ProbeEngine::new(
        MockTransport::new().with_resolve([Ok((addrs, Duration::from_millis(7)))]),
    );
    assert!(engine.run_probe("svc", &dns).is_ok());
    assert_eq!(engine.transport().resolve_families, vec![ProbeFamily::V6]);
}

#[test]
fn youtube_video_carries_range_request_timings() {
    let range_timings = HttpTimings {
        dns_ms: Some(3),
        connect_ms: Some(12),
        tls_ms: Some(30),
        ttfb_ms: Some(50),
        total_ms: Some(2000),
        remote_ip: Some("203.0.113.5".to_owned()),
        http_version: Some("2".to_owned()),
        http_code: Some(206),
        size_download: Some(VIDEO_RANGE_BYTES),
    };
    let mut range = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2)).unwrap();
    range.timings = Some(range_timings.clone());
    let watch = http_response(200, WATCH_HTML.as_bytes(), 100);
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([watch, Ok(range)]));
    let result = engine.run_probe("youtube", &video_probe(Some(2.0), Some(10_000)));
    assert!(result.is_ok());
    assert_eq!(result.timings(), Some(&range_timings));
    // Запрос Range несёт семейство пробы.
    let mut probe = video_probe(Some(2.0), Some(10_000));
    probe.family = ProbeFamily::V4;
    let mut range2 = range_response(206, VIDEO_RANGE_BYTES, Duration::from_secs(2)).unwrap();
    range2.timings = None;
    let mut engine = ProbeEngine::new(
        MockTransport::new()
            .with_http([http_response(200, WATCH_HTML.as_bytes(), 100), Ok(range2)]),
    );
    assert!(engine.run_probe("youtube", &probe).is_ok());
    assert!(engine
        .transport()
        .http_requests
        .iter()
        .all(|request| request.family == ProbeFamily::V4));
}

#[test]
fn discord_gateway_carries_timings_and_family() {
    let timings = HttpTimings {
        total_ms: Some(80),
        http_code: Some(200),
        ..HttpTimings::default()
    };
    let mut response = http_response(200, br#"{"url":"wss://gateway.discord.gg"}"#, 80).unwrap();
    response.timings = Some(timings.clone());
    let mut engine = ProbeEngine::new(MockTransport::new().with_http([Ok(response)]));
    let mut probe = discord_probe(None, Some(4000));
    probe.family = ProbeFamily::V4;
    let result = engine.run_probe("discord", &probe);
    assert_eq!(result.timings(), Some(&timings));
    assert_eq!(engine.transport().http_requests[0].family, ProbeFamily::V4);
}

struct SimpleDpiEngine {
    running: Option<String>,
}

impl DpiEngine for SimpleDpiEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        self.running = Some(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.running = None;
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        self.running.as_deref()
    }
}

struct NoProxy;

impl ProxyStub for NoProxy {
    fn available(&self) -> bool {
        false
    }

    fn group(&self) -> Option<String> {
        None
    }
}

fn test_profile(id: &str) -> StrategyProfile {
    StrategyProfile {
        id: id.to_owned(),
        engine: "winws2".to_owned(),
        title: format!("Профиль {id}"),
        for_services: vec![
            "youtube".to_owned(),
            "discord".to_owned(),
            "general".to_owned(),
        ],
        isp_hints: Vec::new(),
        capture: Default::default(),
        filters: Vec::new(),
        raw_args: None,
        schema_version: 1,
        app_filter: None,
    }
}

#[test]
fn orchestrator_with_probe_engine_on_seed_services() {
    let config = Config {
        mode: Mode::Auto,
        ..Config::default()
    };
    let engine = SimpleDpiEngine { running: None };
    let probes = ProbeEngine::new(MockTransport::smart());
    let mut orchestrator = Orchestrator::new(
        config,
        seed_services(),
        vec![test_profile("general")],
        State::default(),
        engine,
        probes,
        NoProxy,
    );
    let now = UNIX_EPOCH + Duration::from_secs(1_798_365_600);
    let outcome = orchestrator.pick_and_enable_strategy(&[], None, now);
    match outcome {
        PickOutcome::Dpi {
            strategy_id, score, ..
        } => {
            assert_eq!(strategy_id, "general");
            assert!(score > 0.8 && score <= 1.0, "score={score}");
        }
        other => panic!("ожидался PickOutcome::Dpi, получено {other:?}"),
    }

    let events = orchestrator.drain_events();
    let probe_results: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            CoreEvent::ProbeResult(event) => Some(event),
            _ => None,
        })
        .collect();
    // SCORING_RUNS прогонов × (5 целевых проб youtube/discord + 5 контрольных protected-сервисов).
    assert_eq!(probe_results.len(), SCORING_RUNS * (5 + 5));
    assert!(
        probe_results.iter().all(|event| event.result.is_ok()),
        "все пробы сценария должны быть зелёными"
    );

    let transport = orchestrator.probe_executor().transport();
    // SCORING_RUNS прогонов × (youtube web + video watch + video range + discord gateway + discord cdn + 5 контролей).
    assert_eq!(transport.http_requests.len(), SCORING_RUNS * 10);
    assert_eq!(transport.udp_calls.len(), SCORING_RUNS);
    assert!(transport
        .udp_calls
        .iter()
        .all(|call| call.host == DEFAULT_STUN_HOST && call.port == DEFAULT_STUN_PORT));
    assert!(transport.http_requests.iter().any(|request| {
        request.url == VIDEO_URL
            && request.range == Some((0, VIDEO_RANGE_BYTES - 1))
            && request.max_bytes == Some(VIDEO_RANGE_BYTES)
    }));
    assert_eq!(
        orchestrator.service_runtime("youtube"),
        Some(&ServiceRuntime::Dpi {
            strategy_id: "general".to_owned()
        })
    );
}
