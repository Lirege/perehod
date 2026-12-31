//! Фикстуры диагностики L0–L8: mock-провайдер сети и mock-транспорт, без сети.
//!
//! Проверяются 8+ классов блокировок, приоритет вердикта, тайминги в отчёте и
//! отсутствие секретов/URL с query в результате.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use perehod_common::{
    BlockerClass, HttpTimings, InterfaceKind, NetInterface, RouteSnapshot, StepStatus,
    SystemNetworkInfo,
};
use perehod_core::diagnose::{
    run_diagnosis, DiagnoseLimits, DiagnoseTarget, DiagnoseTransport, HttpProbeOutcome,
    NetDiagProvider, UdpProbeOutcome, CONTROL_URL,
};
use perehod_core::probes::TransportError;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("валидный IP в фикстуре")
}

fn sample_net() -> SystemNetworkInfo {
    SystemNetworkInfo {
        interfaces: vec![NetInterface {
            name: "Wi-Fi".to_owned(),
            description: "Test Wi-Fi Adapter".to_owned(),
            kind: InterfaceKind::Wifi,
            up: true,
            ipv4: vec!["192.168.1.5".to_owned()],
            ipv6: Vec::new(),
            mtu: Some(1500),
            ssid: Some("HomeNet".to_owned()),
            bssid_hash: Some("sha256:test".to_owned()),
            luid: None,
            ipv4_prefix_lengths: Vec::new(),
        }],
        default_gateways_v4: vec!["192.168.1.1".to_owned()],
        default_gateways_v6: Vec::new(),
        dns_servers_v4: vec!["192.168.1.1".to_owned()],
        dns_servers_v6: Vec::new(),
        gateway_oui_v4: None,
        default_route_luid_v4: None,
    }
}

fn http_ok(status: u16) -> HttpProbeOutcome {
    HttpProbeOutcome {
        status,
        body: b"<html>ok</html>".to_vec(),
        location: None,
        timings: Some(HttpTimings {
            dns_ms: Some(4),
            connect_ms: Some(18),
            tls_ms: Some(42),
            ttfb_ms: Some(75),
            total_ms: Some(80),
            remote_ip: Some("192.0.2.10".to_owned()),
            http_version: Some("2".to_owned()),
            http_code: Some(status),
            size_download: Some(16),
        }),
        elapsed: Duration::from_millis(80),
    }
}

struct MockNet {
    info: SystemNetworkInfo,
    ping_ms: Option<u32>,
}

impl NetDiagProvider for MockNet {
    fn system_network(&mut self) -> SystemNetworkInfo {
        self.info.clone()
    }

    fn ping(&mut self, _host: &str, _timeout: Duration) -> Option<u32> {
        self.ping_ms
    }
}

#[derive(Clone)]
struct MockTransport {
    resolve_system: Result<Vec<IpAddr>, TransportError>,
    resolve_reference: Option<Vec<IpAddr>>,
    tcp: HashMap<IpAddr, Result<Duration, TransportError>>,
    control_http: Result<HttpProbeOutcome, TransportError>,
    target_http: Result<HttpProbeOutcome, TransportError>,
    udp: UdpProbeOutcome,
}

impl MockTransport {
    fn healthy() -> Self {
        let mut tcp = HashMap::new();
        tcp.insert(ip("192.0.2.10"), Ok(Duration::from_millis(25)));
        Self {
            resolve_system: Ok(vec![ip("192.0.2.10")]),
            resolve_reference: Some(vec![ip("192.0.2.10")]),
            tcp,
            control_http: Ok(http_ok(200)),
            target_http: Ok(http_ok(200)),
            udp: UdpProbeOutcome::NotChecked,
        }
    }
}

impl DiagnoseTransport for MockTransport {
    fn resolve_system(
        &mut self,
        _host: &str,
        _timeout: Duration,
    ) -> Result<Vec<IpAddr>, TransportError> {
        self.resolve_system.clone()
    }

    fn resolve_reference(&mut self, _host: &str, _timeout: Duration) -> Option<Vec<IpAddr>> {
        self.resolve_reference.clone()
    }

    fn tcp_connect_ip(
        &mut self,
        ip: IpAddr,
        _port: u16,
        _timeout: Duration,
    ) -> Result<Duration, TransportError> {
        self.tcp
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| Err(TransportError::Timeout("mock: нет TCP-сценария".to_owned())))
    }

    fn http_get(
        &mut self,
        url: &str,
        _family: perehod_common::ProbeFamily,
        _timeout: Duration,
    ) -> Result<HttpProbeOutcome, TransportError> {
        if url == CONTROL_URL {
            self.control_http.clone()
        } else {
            self.target_http.clone()
        }
    }

    fn udp_probe(&mut self, _host: &str, _port: u16, _timeout: Duration) -> UdpProbeOutcome {
        self.udp
    }
}

fn run_fixture(
    url: &str,
    route: RouteSnapshot,
    net_info: SystemNetworkInfo,
    ping_ms: Option<u32>,
    transport: MockTransport,
) -> perehod_common::DiagnosisReport {
    let target = DiagnoseTarget::url(url).expect("цель");
    let mut net = MockNet {
        info: net_info,
        ping_ms,
    };
    let mut transport = transport;
    // Юнит-тесты на mock не должны ждать реальных таймаутов.
    let limits = DiagnoseLimits {
        total_budget: Duration::from_secs(5),
        ..DiagnoseLimits::default()
    };
    run_diagnosis(&target, &route, &mut net, &mut transport, &limits)
}

fn step<'a>(
    report: &'a perehod_common::DiagnosisReport,
    id: &str,
) -> &'a perehod_common::DiagnosisStep {
    report
        .steps
        .iter()
        .find(|step| step.id == id)
        .unwrap_or_else(|| panic!("нет шага {id}"))
}

#[test]
fn ok_direct_with_active_dpi_strategy_and_secret_free_report() {
    let transport = MockTransport::healthy();
    let route = RouteSnapshot {
        core_state: Some("active".to_owned()),
        mode: Some("auto".to_owned()),
        active_strategy: Some("general".to_owned()),
        quic_policy: Some("fake".to_owned()),
        ..RouteSnapshot::default()
    };
    let url = "https://example.com/path?token=supersecret#frag";
    let report = run_fixture(url, route, sample_net(), Some(2), transport);

    assert_eq!(report.verdict, BlockerClass::OkDirect);
    assert!(!report.verdict_text_ru.is_empty());
    assert!(!report.actions.is_empty());
    assert_eq!(report.target, "https://example.com/••••");
    assert_eq!(report.target_kind, "url");
    assert!(report.started_at.is_some());
    assert!(report.checked_at.ends_with('Z'));
    assert!(report.id.starts_with("diag-"));

    for id in [
        "l0_link",
        "l1_internet",
        "l2_dns_system",
        "l2_dns_doh",
        "l3_tcp4",
        "l3_tcp6",
        "l4_tls",
        "l5_http",
        "l6_quic",
        "l7_ipv6",
        "l8_route",
    ] {
        let _ = step(&report, id);
    }
    assert_eq!(step(&report, "l0_link").status, StepStatus::Pass);
    assert_eq!(step(&report, "l3_tcp4").status, StepStatus::Pass);
    assert_eq!(step(&report, "l4_tls").status, StepStatus::Pass);
    assert_eq!(step(&report, "l5_http").status, StepStatus::Pass);
    assert_eq!(step(&report, "l7_ipv6").status, StepStatus::Skip);
    assert_eq!(step(&report, "l6_quic").status, StepStatus::Skip);
    assert_eq!(step(&report, "l8_route").status, StepStatus::Pass);
    assert!(step(&report, "l8_route").detail.contains("general"));
    assert_eq!(step(&report, "l0_link").latency_ms, Some(2));

    let timings = report.timings.as_ref().expect("тайминги основного запроса");
    assert_eq!(timings.ttfb_ms, Some(75));
    assert_eq!(timings.total_ms, Some(80));
    assert_eq!(timings.remote_ip.as_deref(), Some("192.0.2.10"));

    // Секрет/query не утекают в сериализованный отчёт.
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("supersecret"), "секрет в отчёте: {json}");
    assert!(!json.contains("token="), "query в отчёте: {json}");
    let back: perehod_common::DiagnosisReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
}

#[test]
fn dns_spoofed_when_system_ip_fails_and_reference_ip_works() {
    let mut transport = MockTransport::healthy();
    transport.resolve_system = Ok(vec![ip("10.66.0.1")]);
    transport.resolve_reference = Some(vec![ip("203.0.113.10")]);
    transport.tcp.clear();
    transport.tcp.insert(
        ip("10.66.0.1"),
        Err(TransportError::Timeout("timeout".to_owned())),
    );
    transport
        .tcp
        .insert(ip("203.0.113.10"), Ok(Duration::from_millis(20)));

    let report = run_fixture(
        "https://blocked.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::DnsSpoofed);
    assert_eq!(
        step(&report, "l3_tcp4").class,
        Some(BlockerClass::DnsSpoofed)
    );
    assert!(report
        .evidence
        .iter()
        .any(|item| item.label == "TCP (DoH) 203.0.113.10:443"));
    assert!(report
        .actions
        .iter()
        .any(|action| action.kind == "enable_dns_guard"));
}

#[test]
fn dns_spoof_mismatch_alone_without_working_reference_is_ip_blocked() {
    let mut transport = MockTransport::healthy();
    transport.resolve_system = Ok(vec![ip("10.66.0.1")]);
    transport.resolve_reference = Some(vec![ip("203.0.113.10")]);
    transport.tcp.clear();
    transport.tcp.insert(
        ip("10.66.0.1"),
        Err(TransportError::Timeout("timeout".to_owned())),
    );
    transport.tcp.insert(
        ip("203.0.113.10"),
        Err(TransportError::Timeout("timeout".to_owned())),
    );
    let report = run_fixture(
        "https://blocked.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    // Одного расхождения DNS недостаточно: эталонный IP тоже не работает.
    assert_eq!(report.verdict, BlockerClass::IpBlocked);
}

#[test]
fn dns_failure_when_system_resolve_fails() {
    let mut transport = MockTransport::healthy();
    transport.resolve_system = Err(TransportError::Dns("nxdomain".to_owned()));
    transport.resolve_reference = None;
    transport.tcp.clear();
    let report = run_fixture(
        "https://missing.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::DnsFailure);
    assert_eq!(step(&report, "l2_dns_system").status, StepStatus::Fail);
    assert_eq!(
        step(&report, "l2_dns_system").class,
        Some(BlockerClass::DnsFailure)
    );
}

#[test]
fn ip_blocked_when_dns_ok_but_all_tcp_fail() {
    let mut transport = MockTransport::healthy();
    transport.tcp.clear();
    transport.tcp.insert(
        ip("192.0.2.10"),
        Err(TransportError::Timeout("timeout".to_owned())),
    );
    let report = run_fixture(
        "https://blocked-ip.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::IpBlocked);
    assert_eq!(step(&report, "l3_tcp4").status, StepStatus::Fail);
    assert_eq!(
        step(&report, "l3_tcp4").class,
        Some(BlockerClass::IpBlocked)
    );
    assert!(report
        .actions
        .iter()
        .any(|action| action.title.to_lowercase().contains("резервн")));
}

#[test]
fn sni_reset_when_tcp_ok_but_tls_reset() {
    let mut transport = MockTransport::healthy();
    transport.target_http = Err(TransportError::Tls("curl exit 35".to_owned()));
    let report = run_fixture(
        "https://youtube.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::SniReset);
    assert_eq!(step(&report, "l4_tls").status, StepStatus::Fail);
    assert_eq!(step(&report, "l4_tls").class, Some(BlockerClass::SniReset));
    assert_eq!(step(&report, "l5_http").status, StepStatus::Skip);
    assert!(report.timings.is_none());
}

#[test]
fn sni_timeout_when_tcp_ok_but_tls_times_out() {
    let mut transport = MockTransport::healthy();
    transport.target_http = Err(TransportError::Timeout("curl exit 28".to_owned()));
    let report = run_fixture(
        "https://youtube.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::SniTimeout);
    assert_eq!(
        step(&report, "l4_tls").class,
        Some(BlockerClass::SniTimeout)
    );
}

#[test]
fn tls_blocked_for_certificate_error() {
    let mut transport = MockTransport::healthy();
    transport.target_http = Err(TransportError::Tls("curl exit 60".to_owned()));
    let report = run_fixture(
        "https://mitm.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::TlsBlocked);
    assert_eq!(
        step(&report, "l4_tls").class,
        Some(BlockerClass::TlsBlocked)
    );
}

#[test]
fn ipv6_broken_when_v4_works_and_aaaa_v6_fails() {
    let mut transport = MockTransport::healthy();
    let v4 = ip("192.0.2.10");
    let v6 = ip("2001:db8::10");
    transport.resolve_system = Ok(vec![v4, v6]);
    transport.resolve_reference = Some(vec![v4, v6]);
    transport.tcp.clear();
    transport.tcp.insert(v4, Ok(Duration::from_millis(25)));
    transport
        .tcp
        .insert(v6, Err(TransportError::Timeout("timeout".to_owned())));
    let report = run_fixture(
        "https://dual.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::Ipv6Broken);
    assert_eq!(step(&report, "l3_tcp4").status, StepStatus::Pass);
    assert_eq!(step(&report, "l3_tcp6").status, StepStatus::Fail);
    assert_eq!(
        step(&report, "l7_ipv6").class,
        Some(BlockerClass::Ipv6Broken)
    );
    assert!(report
        .actions
        .iter()
        .any(|action| action.kind == "enable_prefer_ipv4"));
}

#[test]
fn captive_portal_redirect_has_priority() {
    let mut transport = MockTransport::healthy();
    transport.control_http = Ok(HttpProbeOutcome {
        status: 302,
        body: Vec::new(),
        location: Some("http://portal.example/login".to_owned()),
        timings: None,
        elapsed: Duration::from_millis(10),
    });
    transport.target_http = Ok(HttpProbeOutcome {
        status: 302,
        body: b"Captive Portal login".to_vec(),
        location: Some("http://portal.example/login".to_owned()),
        timings: None,
        elapsed: Duration::from_millis(10),
    });
    let report = run_fixture(
        "https://example.com/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::CaptivePortal);
    assert_eq!(
        step(&report, "l5_http").class,
        Some(BlockerClass::CaptivePortal)
    );
    assert!(report
        .actions
        .iter()
        .any(|action| action.kind == "open_captive_portal"));
}

#[test]
fn geo_or_auth_for_403_and_captcha() {
    for outcome in [
        HttpProbeOutcome {
            status: 403,
            body: b"forbidden".to_vec(),
            location: None,
            timings: Some(HttpTimings {
                total_ms: Some(50),
                ..HttpTimings::default()
            }),
            elapsed: Duration::from_millis(50),
        },
        HttpProbeOutcome {
            status: 200,
            body: b"<html>Please solve the CAPTCHA</html>".to_vec(),
            location: None,
            timings: None,
            elapsed: Duration::from_millis(60),
        },
    ] {
        let mut transport = MockTransport::healthy();
        transport.target_http = Ok(outcome);
        let report = run_fixture(
            "https://geo.example/",
            RouteSnapshot::default(),
            sample_net(),
            Some(2),
            transport,
        );
        assert_eq!(report.verdict, BlockerClass::GeoOrAuth);
        assert_eq!(
            step(&report, "l5_http").class,
            Some(BlockerClass::GeoOrAuth)
        );
    }
}

#[test]
fn quic_blocked_when_tcp_http_work_and_udp_probe_fails() {
    let mut transport = MockTransport::healthy();
    transport.udp = UdpProbeOutcome::Blocked;
    let report = run_fixture(
        "https://video.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::QuicBlocked);
    assert_eq!(step(&report, "l5_http").status, StepStatus::Pass);
    assert_eq!(
        step(&report, "l6_quic").class,
        Some(BlockerClass::QuicBlocked)
    );
    assert!(report
        .actions
        .iter()
        .any(|action| action.kind == "set_quic_policy"));
}

#[test]
fn engine_failed_when_target_unreachable_and_engine_broken() {
    let mut transport = MockTransport::healthy();
    transport.target_http = Err(TransportError::Tls("curl exit 35".to_owned()));
    let route = RouteSnapshot {
        core_state: Some("active".to_owned()),
        mode: Some("auto".to_owned()),
        engine_failed: true,
        ..RouteSnapshot::default()
    };
    let report = run_fixture(
        "https://youtube.example/",
        route,
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::EngineFailed);
    assert_eq!(step(&report, "l8_route").status, StepStatus::Fail);
    assert!(report
        .actions
        .iter()
        .any(|action| action.title.to_lowercase().contains("перезапуст")));
}

#[test]
fn engine_failed_does_not_override_successful_probe() {
    let route = RouteSnapshot {
        core_state: Some("active".to_owned()),
        engine_failed: true,
        ..RouteSnapshot::default()
    };
    let report = run_fixture(
        "https://opencode.ai/",
        route,
        sample_net(),
        Some(2),
        MockTransport::healthy(),
    );
    // Проба проходит (например, protected-сервис напрямую) — вердикт OkDirect.
    assert_eq!(report.verdict, BlockerClass::OkDirect);
}

#[test]
fn no_internet_when_no_up_interface() {
    let net_info = SystemNetworkInfo::default();
    let report = run_fixture(
        "https://example.com/",
        RouteSnapshot::default(),
        net_info,
        None,
        MockTransport::healthy(),
    );
    assert_eq!(report.verdict, BlockerClass::NoInternet);
    assert_eq!(step(&report, "l0_link").status, StepStatus::Fail);
    assert_eq!(
        step(&report, "l0_link").class,
        Some(BlockerClass::NoInternet)
    );
}

#[test]
fn http_5xx_is_unknown_not_dpi_block() {
    let mut transport = MockTransport::healthy();
    transport.target_http = Ok(http_ok(503));
    let report = run_fixture(
        "https://broken-server.example/",
        RouteSnapshot::default(),
        sample_net(),
        Some(2),
        transport,
    );
    assert_eq!(report.verdict, BlockerClass::Unknown);
    assert_eq!(report.verdict_text_ru, BlockerClass::Unknown.verdict_ru());
}

#[test]
fn service_target_label_and_http_ip_literal() {
    let target = DiagnoseTarget::service("youtube", "https://www.youtube.com/").unwrap();
    let mut net = MockNet {
        info: sample_net(),
        ping_ms: Some(1),
    };
    let mut transport = MockTransport::healthy();
    let mut tcp = HashMap::new();
    tcp.insert(ip("192.0.2.10"), Ok(Duration::from_millis(10)));
    transport.tcp = tcp;
    let report = run_diagnosis(
        &target,
        &RouteSnapshot::default(),
        &mut net,
        &mut transport,
        &DiagnoseLimits::default(),
    );
    assert_eq!(report.target, "service:youtube");
    assert_eq!(report.target_kind, "service");
    assert_eq!(report.verdict, BlockerClass::OkDirect);
}
