//! Диагностика «Почему не работает»: шаги L0–L8 (L9 — Telegram), классификация
//! и вердикт [`BlockerClass`].
//!
//! Ядро не зависит от WinAPI и сети: сетевая информация приходит через
//! [`NetDiagProvider`] (в daemon — обёртка над `perehod-win::netdiag`), а
//! резолв/TCP/HTTP/UDP-проверки — через [`DiagnoseTransport`] (реальная
//! реализация [`SystemDiagnoseTransport`] использует `std::net`, системный
//! `curl.exe` и DoH JSON; в тестах — mock). Все шаги ограничены общим бюджетом
//! времени (по умолчанию 15 с), секреты и URL с query в отчёт не попадают.

use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::redact::redact_text;
use perehod_common::{
    format_rfc3339_utc, BlockerClass, DiagnosisReport, DiagnosisStep, Evidence, HttpTimings,
    ProbeFamily, RouteSnapshot, StepStatus, SystemNetworkInfo,
};
use thiserror::Error;

use crate::probes::transport::{
    classify_transport_error, HttpRequest, ProbeTransport, SystemTransport, TransportError,
};

/// Максимальный объём тела, читаемый диагностическим HTTP-запросом (64 КиБ).
pub const DIAG_HTTP_MAX_BYTES: u64 = 64 * 1024;
/// Контрольный URL L1 (protected-сервис, должен работать напрямую).
pub const CONTROL_URL: &str = "https://ya.ru/";
/// DoH-эндпоинты (JSON API) для эталонного резолва; используются по очереди.
pub const DOH_JSON_ENDPOINTS: [&str; 2] = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
];

/// Ошибка разбора цели диагностики.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiagnoseError {
    /// Некорректный URL/цель (схема, хост, порт).
    #[error("некорректная цель диагностики: {0}")]
    InvalidTarget(String),
}

/// Разобранная цель диагностики.
///
/// `label` безопасен для отчёта/логов (для URL — `mask_url`, без пути/query),
/// полный `url` используется только для HTTP-запроса и наружу не выводится.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseTarget {
    /// Безопасная метка (`service:<id>` или `scheme://host/••••`).
    pub label: String,
    /// Вид цели: `service` или `url`.
    pub target_kind: String,
    /// Полный URL для запроса (не выводить в отчёт/логи).
    pub url: String,
    /// Схема (`http` или `https`).
    pub scheme: String,
    /// Хост (без скобок IPv6).
    pub host: String,
    /// Порт (по умолчанию 443/80).
    pub port: u16,
    /// Хост является IP-литералом (DNS не требуется).
    pub is_ip_literal: bool,
}

impl DiagnoseTarget {
    /// Цель — сервис из seed с известным HTTP URL.
    pub fn service(id: &str, url: &str) -> Result<Self, DiagnoseError> {
        let mut target = Self::parse(url, "service")?;
        target.label = format!("service:{id}");
        Ok(target)
    }

    /// Цель — произвольный URL (`http://`/`https://`).
    pub fn url(url: &str) -> Result<Self, DiagnoseError> {
        Self::parse(url, "url")
    }

    fn parse(url: &str, target_kind: &str) -> Result<Self, DiagnoseError> {
        let trimmed = url.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(DiagnoseError::InvalidTarget(
                "URL пуст или содержит недопустимые символы".to_owned(),
            ));
        }
        let (scheme, default_port, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            ("https", 443u16, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            ("http", 80u16, rest)
        } else {
            return Err(DiagnoseError::InvalidTarget(
                "URL должен начинаться с http:// или https://".to_owned(),
            ));
        };
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(DiagnoseError::InvalidTarget("в URL нет хоста".to_owned()));
        }
        // Учётные данные (user:pass@host) отбрасываем из разбора; в label они не попадут.
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host_port)| host_port);
        let (host, port) = split_host_port(host_port, default_port)?;
        let is_ip_literal = host.parse::<IpAddr>().is_ok();
        let label = if target_kind == "url" {
            perehod_common::mask_url(trimmed)
        } else {
            String::new()
        };
        Ok(Self {
            label,
            target_kind: target_kind.to_owned(),
            url: trimmed.to_owned(),
            scheme: scheme.to_owned(),
            host,
            port,
            is_ip_literal,
        })
    }

    /// Используется ли HTTPS (TLS-этап применим).
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }
}

fn split_host_port(host_port: &str, default_port: u16) -> Result<(String, u16), DiagnoseError> {
    let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(DiagnoseError::InvalidTarget(
                "незакрытая скобка IPv6-адреса".to_owned(),
            ));
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            (host, None)
        } else if let Some(port) = after.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err(DiagnoseError::InvalidTarget(
                "некорректный IPv6-адрес/порт".to_owned(),
            ));
        }
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        // Голый IPv6 без скобок в URL недопустим; если двоеточий несколько — ошибка.
        if host.contains(':') {
            return Err(DiagnoseError::InvalidTarget(
                "IPv6-адрес в URL должен быть в квадратных скобках".to_owned(),
            ));
        }
        (host, Some(port))
    } else {
        (host_port, None)
    };
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#'))
    {
        return Err(DiagnoseError::InvalidTarget("некорректный хост".to_owned()));
    }
    let port = match port_text {
        None => default_port,
        Some(text) => {
            let port: u16 = text
                .parse()
                .map_err(|_| DiagnoseError::InvalidTarget("некорректный порт".to_owned()))?;
            if port == 0 {
                return Err(DiagnoseError::InvalidTarget(
                    "порт должен быть в диапазоне 1..=65535".to_owned(),
                ));
            }
            port
        }
    };
    Ok((host.to_owned(), port))
}

/// Результат UDP/QUIC-пробы (L6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpProbeOutcome {
    /// Проверка не выполнялась/недоступна.
    #[default]
    NotChecked,
    /// UDP/QUIC проходит.
    Ok,
    /// UDP/QUIC блокируется при работающем TCP.
    Blocked,
}

/// Успешный HTTP-ответ диагностического запроса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProbeOutcome {
    /// HTTP-статус.
    pub status: u16,
    /// Тело (ограничено [`DIAG_HTTP_MAX_BYTES`]).
    pub body: Vec<u8>,
    /// Заголовок `Location` (для распознавания captive portal).
    pub location: Option<String>,
    /// Тайминги `curl -w`.
    pub timings: Option<HttpTimings>,
    /// Полное время запроса.
    pub elapsed: Duration,
}

/// Источник сетевой информации (реализация — `perehod-win::netdiag` или mock).
pub trait NetDiagProvider {
    /// Снимок интерфейсов/шлюзов/DNS/Wi-Fi (read-only).
    fn system_network(&mut self) -> SystemNetworkInfo;

    /// ICMP ping до хоста/IP; `None` — недоступно/таймаут.
    fn ping(&mut self, host: &str, timeout: Duration) -> Option<u32> {
        let _ = (host, timeout);
        None
    }
}

/// Транспорт диагностики (резолв системы/эталон DoH, TCP к IP, HTTP, UDP).
pub trait DiagnoseTransport {
    /// Системный DNS-резолв (A/AAAA).
    fn resolve_system(
        &mut self,
        host: &str,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, TransportError>;

    /// Эталонный резолв через DoH; `None` — DoH недоступен.
    fn resolve_reference(&mut self, host: &str, timeout: Duration) -> Option<Vec<IpAddr>> {
        let _ = (host, timeout);
        None
    }

    /// TCP-connect к конкретному IP с таймаутом.
    fn tcp_connect_ip(
        &mut self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> Result<Duration, TransportError>;

    /// HTTP(S) GET с лимитом тела и таймингами; редиректы не следуются.
    fn http_get(
        &mut self,
        url: &str,
        family: ProbeFamily,
        timeout: Duration,
    ) -> Result<HttpProbeOutcome, TransportError>;

    /// UDP/QUIC-проба (по умолчанию не проверяется).
    fn udp_probe(&mut self, host: &str, port: u16, timeout: Duration) -> UdpProbeOutcome {
        let _ = (host, port, timeout);
        UdpProbeOutcome::NotChecked
    }
}

/// Таймауты и общий бюджет диагностики.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseLimits {
    /// Таймаут системного DNS-резолва.
    pub resolve_timeout: Duration,
    /// Таймаут эталонного DoH-резолва.
    pub reference_timeout: Duration,
    /// Таймаут одного TCP-connect.
    pub tcp_timeout: Duration,
    /// Таймаут HTTP/TLS-запроса.
    pub http_timeout: Duration,
    /// Таймаут ICMP ping шлюза.
    pub ping_timeout: Duration,
    /// Таймаут контрольного HTTP-запроса L1.
    pub control_timeout: Duration,
    /// Общий бюджет диагностики (≤ 15 с по требованиям).
    pub total_budget: Duration,
}

impl Default for DiagnoseLimits {
    fn default() -> Self {
        Self {
            resolve_timeout: Duration::from_secs(3),
            reference_timeout: Duration::from_secs(3),
            tcp_timeout: Duration::from_secs(2),
            http_timeout: Duration::from_secs(8),
            ping_timeout: Duration::from_secs(2),
            control_timeout: Duration::from_secs(4),
            // Небольшой запас до жёсткого потолка 15 с на запуск/завершение процессов.
            total_budget: Duration::from_secs(14),
        }
    }
}

/// Запускает диагностику цели и возвращает отчёт.
///
/// Никакие поля отчёта не содержат query/userinfo URL, заголовков и секретов.
pub fn run_diagnosis(
    target: &DiagnoseTarget,
    route: &RouteSnapshot,
    net: &mut dyn NetDiagProvider,
    transport: &mut dyn DiagnoseTransport,
    limits: &DiagnoseLimits,
) -> DiagnosisReport {
    let started_at = SystemTime::now();
    let started_mono = Instant::now();
    let deadline = started_mono + limits.total_budget;
    let mut steps: Vec<DiagnosisStep> = Vec::with_capacity(10);
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut timings: Option<HttpTimings> = None;

    // --- L0: локальная сеть/интерфейс/шлюз ---
    let net_info = net.system_network();
    let up_names = net_info.up_interface_names();
    evidence.push(Evidence {
        label: "Интерфейсы".to_owned(),
        value: if up_names.is_empty() {
            "нет активных интерфейсов".to_owned()
        } else {
            up_names.join(", ")
        },
    });
    let gateway = net_info
        .primary_gateway_v4()
        .or_else(|| net_info.primary_gateway_v6())
        .map(str::to_owned);
    if let Some(gateway) = &gateway {
        evidence.push(Evidence {
            label: "Шлюз".to_owned(),
            value: gateway.clone(),
        });
    } else {
        evidence.push(Evidence {
            label: "Шлюз".to_owned(),
            value: "не найден".to_owned(),
        });
    }
    if !net_info.dns_servers_v4.is_empty() || !net_info.dns_servers_v6.is_empty() {
        let mut dns = net_info.dns_servers_v4.clone();
        dns.extend(net_info.dns_servers_v6.iter().cloned());
        evidence.push(Evidence {
            label: "DNS-серверы системы".to_owned(),
            value: dns.join(", "),
        });
    }

    let mut l0 = step("l0_link", "Локальная сеть и шлюз");
    let link_ok = net_info.has_up_interface();
    if !link_ok {
        l0.status = StepStatus::Fail;
        l0.class = Some(BlockerClass::NoInternet);
        l0.detail = "нет поднятого интерфейса с IP-адресом".to_owned();
    } else {
        l0.status = StepStatus::Pass;
        l0.detail = format!("активные интерфейсы: {}", up_names.join(", "));
        if let Some(gateway) = &gateway {
            if let Some(remaining) = remaining(deadline) {
                let timeout = limits.ping_timeout.min(remaining);
                match net.ping(gateway, timeout) {
                    Some(ms) => {
                        l0.latency_ms = Some(ms);
                        l0.detail.push_str(&format!("; шлюз {gateway}: {ms} мс"));
                    }
                    None => {
                        l0.status = StepStatus::Warn;
                        l0.detail.push_str(&format!(
                            "; шлюз {gateway} не ответил на ICMP (возможно, ICMP закрыт)"
                        ));
                    }
                }
            }
        } else {
            l0.status = StepStatus::Warn;
            l0.detail.push_str("; шлюз по умолчанию не найден");
        }
    }
    steps.push(l0);

    // --- L1: доступ в интернет (контрольный protected-домен) ---
    let mut l1 = step("l1_internet", "Доступ в интернет (контроль)");
    if !link_ok {
        l1.detail = "пропущено: нет активного интерфейса".to_owned();
    } else if let Some(remaining) = remaining(deadline) {
        let timeout = limits.control_timeout.min(remaining);
        match transport.http_get(CONTROL_URL, ProbeFamily::Any, timeout) {
            Ok(response) => {
                l1.latency_ms = Some(duration_to_ms(response.elapsed));
                if is_captive_portal(CONTROL_URL, &response) {
                    l1.status = StepStatus::Fail;
                    l1.class = Some(BlockerClass::CaptivePortal);
                    l1.detail = format!(
                        "контрольный запрос перенаправлен на портал (HTTP {})",
                        response.status
                    );
                } else if (100..=499).contains(&response.status) {
                    l1.status = StepStatus::Pass;
                    l1.detail = format!("контрольный запрос: HTTP {}", response.status);
                } else {
                    l1.status = StepStatus::Fail;
                    l1.detail = format!("контрольный запрос вернул HTTP {}", response.status);
                }
            }
            Err(error) => {
                l1.status = StepStatus::Fail;
                l1.detail = format!(
                    "контрольный запрос не прошёл: {}",
                    describe_transport_error(&error)
                );
            }
        }
    } else {
        l1.detail = "пропущено: бюджет времени исчерпан".to_owned();
    }
    steps.push(l1);

    // --- L2: системный DNS и эталонный DoH ---
    let mut sys_v4: Vec<IpAddr> = Vec::new();
    let mut sys_v6: Vec<IpAddr> = Vec::new();
    let mut ref_v4: Vec<IpAddr> = Vec::new();
    let mut ref_v6: Vec<IpAddr> = Vec::new();
    let mut sys_dns_failed = false;
    let mut sys_dns_ok = false;
    let mut ref_dns_available = false;

    let mut l2_sys = step("l2_dns_system", "Системный DNS");
    if target.is_ip_literal {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            if ip.is_ipv4() {
                sys_v4.push(ip);
            } else {
                sys_v6.push(ip);
            }
            sys_dns_ok = true;
            l2_sys.status = StepStatus::Pass;
            l2_sys.detail = "цель — IP-адрес, DNS не требуется".to_owned();
        }
    } else if let Some(remaining) = remaining(deadline) {
        let timeout = limits.resolve_timeout.min(remaining);
        match transport.resolve_system(&target.host, timeout) {
            Ok(ips) => {
                if ips.is_empty() {
                    sys_dns_failed = true;
                    l2_sys.status = StepStatus::Fail;
                    l2_sys.class = Some(BlockerClass::DnsFailure);
                    l2_sys.detail = "DNS вернул пустой список адресов".to_owned();
                } else {
                    sys_dns_ok = true;
                    sys_v4 = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
                    sys_v6 = ips.iter().copied().filter(IpAddr::is_ipv6).collect();
                    l2_sys.status = StepStatus::Pass;
                    l2_sys.detail = join_ips(&sys_v4, &sys_v6);
                }
            }
            Err(error) => {
                sys_dns_failed = true;
                l2_sys.status = StepStatus::Fail;
                l2_sys.class = Some(BlockerClass::DnsFailure);
                l2_sys.detail = format!("ошибка DNS: {}", describe_transport_error(&error));
            }
        }
    } else {
        l2_sys.detail = "пропущено: бюджет времени исчерпан".to_owned();
    }
    evidence.push(Evidence {
        label: "DNS (система)".to_owned(),
        value: if target.is_ip_literal {
            "IP-адрес".to_owned()
        } else if sys_dns_ok {
            join_ips(&sys_v4, &sys_v6)
        } else {
            format!("ошибка: {}", l2_sys.detail)
        },
    });
    steps.push(l2_sys);

    let mut l2_doh = step("l2_dns_doh", "Эталонный DoH");
    if target.is_ip_literal {
        l2_doh.detail = "пропущено: цель — IP-адрес".to_owned();
    } else if sys_dns_ok && remaining(deadline).is_some() {
        // DoH проверяем и при успешном системном DNS — для детекта подмены.
        let timeout = limits
            .reference_timeout
            .min(remaining(deadline).unwrap_or_default());
        match transport.resolve_reference(&target.host, timeout) {
            Some(ips) if !ips.is_empty() => {
                ref_dns_available = true;
                ref_v4 = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
                ref_v6 = ips.iter().copied().filter(IpAddr::is_ipv6).collect();
                let mismatch = dns_answers_disjoint(&sys_v4, &sys_v6, &ref_v4, &ref_v6);
                l2_doh.status = if mismatch {
                    StepStatus::Warn
                } else {
                    StepStatus::Pass
                };
                l2_doh.detail = if mismatch {
                    format!(
                        "отличается от системного DNS: {}",
                        join_ips(&ref_v4, &ref_v6)
                    )
                } else {
                    format!("совпадает: {}", join_ips(&ref_v4, &ref_v6))
                };
            }
            Some(_) => {
                l2_doh.status = StepStatus::Warn;
                l2_doh.detail = "DoH вернул пустой ответ".to_owned();
            }
            None => {
                l2_doh.status = StepStatus::Skip;
                l2_doh.detail = "эталонный DoH недоступен".to_owned();
            }
        }
    } else if sys_dns_failed {
        // При ошибке системного DNS эталон помогает понять, существует ли домен.
        if let Some(remaining) = remaining(deadline) {
            let timeout = limits.reference_timeout.min(remaining);
            match transport.resolve_reference(&target.host, timeout) {
                Some(ips) if !ips.is_empty() => {
                    ref_dns_available = true;
                    ref_v4 = ips.iter().copied().filter(IpAddr::is_ipv4).collect();
                    ref_v6 = ips.iter().copied().filter(IpAddr::is_ipv6).collect();
                    l2_doh.status = StepStatus::Warn;
                    l2_doh.detail = format!(
                        "системный DNS не ответил, DoH вернул: {}",
                        join_ips(&ref_v4, &ref_v6)
                    );
                }
                _ => {
                    l2_doh.status = StepStatus::Skip;
                    l2_doh.detail = "эталонный DoH недоступен".to_owned();
                }
            }
        }
    } else {
        l2_doh.detail = "пропущено".to_owned();
    }
    if ref_dns_available {
        evidence.push(Evidence {
            label: "DNS (DoH)".to_owned(),
            value: join_ips(&ref_v4, &ref_v6),
        });
    }
    steps.push(l2_doh);

    let dns_mismatch =
        ref_dns_available && sys_dns_ok && dns_answers_disjoint(&sys_v4, &sys_v6, &ref_v4, &ref_v6);

    // --- L3: TCP-connect IPv4 (системные IP, при подмене — эталонные) ---
    let mut l3_tcp4 = step("l3_tcp4", "TCP-соединение (IPv4)");
    let mut tcp4_ok = false;
    let mut sys_tcp_ok = false;
    let mut ref_tcp_ok = false;

    if target.is_ip_literal && sys_v4.is_empty() && sys_v6.is_empty() {
        l3_tcp4.detail = "не удалось разобрать IP-адрес".to_owned();
    } else if sys_v4.is_empty() && ref_v4.is_empty() {
        if sys_dns_failed {
            l3_tcp4.status = StepStatus::Fail;
            l3_tcp4.class = Some(BlockerClass::DnsFailure);
            l3_tcp4.detail = "нет IPv4-адресов: DNS не резолвит домен".to_owned();
        } else {
            l3_tcp4.status = StepStatus::Skip;
            l3_tcp4.detail = "IPv4-адресов нет".to_owned();
        }
    } else {
        let mut details: Vec<String> = Vec::new();
        let mut best_ms: Option<u32> = None;
        // Проверяем до 2 системных IPv4.
        for ip in sys_v4.iter().take(2) {
            let Some(remaining) = remaining(deadline) else {
                details.push(format!("{ip}: пропущено (бюджет)"));
                break;
            };
            let timeout = limits.tcp_timeout.min(remaining);
            match transport.tcp_connect_ip(*ip, target.port, timeout) {
                Ok(rtt) => {
                    let ms = duration_to_ms(rtt);
                    sys_tcp_ok = true;
                    tcp4_ok = true;
                    best_ms = Some(best_ms.map_or(ms, |current| current.min(ms)));
                    details.push(format!("{ip}:{} {ms} мс", target.port));
                    evidence.push(Evidence {
                        label: format!("TCP {ip}:{}", target.port),
                        value: format!("{ms} мс"),
                    });
                }
                Err(error) => {
                    let text = describe_transport_error(&error);
                    details.push(format!("{ip}: {text}"));
                    evidence.push(Evidence {
                        label: format!("TCP {ip}:{}", target.port),
                        value: text,
                    });
                }
            }
        }
        // При расхождении DNS или ошибке системного резолва проверяем эталонные IP
        // (до 2), чтобы подтвердить подмену/доступность.
        let need_ref = (dns_mismatch || sys_v4.is_empty()) && !ref_v4.is_empty();
        if need_ref {
            for ip in ref_v4.iter().take(2) {
                let Some(remaining) = remaining(deadline) else {
                    details.push(format!("эталон {ip}: пропущено (бюджет)"));
                    break;
                };
                let timeout = limits.tcp_timeout.min(remaining);
                match transport.tcp_connect_ip(*ip, target.port, timeout) {
                    Ok(rtt) => {
                        let ms = duration_to_ms(rtt);
                        ref_tcp_ok = true;
                        details.push(format!("эталон {ip}: {ms} мс"));
                        evidence.push(Evidence {
                            label: format!("TCP (DoH) {ip}:{}", target.port),
                            value: format!("{ms} мс"),
                        });
                    }
                    Err(error) => {
                        let text = describe_transport_error(&error);
                        details.push(format!("эталон {ip}: {text}"));
                        evidence.push(Evidence {
                            label: format!("TCP (DoH) {ip}:{}", target.port),
                            value: text,
                        });
                    }
                }
            }
        }
        l3_tcp4.detail = details.join("; ");
        if sys_tcp_ok {
            l3_tcp4.status = StepStatus::Pass;
            l3_tcp4.latency_ms = best_ms;
        } else if dns_mismatch && ref_tcp_ok {
            l3_tcp4.status = StepStatus::Fail;
            l3_tcp4.class = Some(BlockerClass::DnsSpoofed);
            l3_tcp4
                .detail
                .push_str("; системный IP не работает, эталонный (DoH) работает");
        } else if (sys_dns_failed && ref_tcp_ok) || sys_v4.is_empty() {
            l3_tcp4.status = StepStatus::Fail;
            l3_tcp4.class = Some(BlockerClass::DnsFailure);
        } else {
            // Все системные IPv4 недоступны. Если DNS расходится, но эталонный
            // IP тоже не отвечает — не делаем вывод о подмене по одному симптому.
            l3_tcp4.status = StepStatus::Fail;
            l3_tcp4.class = Some(BlockerClass::IpBlocked);
        }
    }
    steps.push(l3_tcp4);

    // --- L3/L7: IPv6 (AAAA) ---
    let mut l3_tcp6 = step("l3_tcp6", "TCP-соединение (IPv6)");
    let have_aaaa = !sys_v6.is_empty() || !ref_v6.is_empty();
    let mut tcp6_ok = false;
    if !have_aaaa {
        l3_tcp6.status = StepStatus::Skip;
        l3_tcp6.detail = "AAAA-записи нет".to_owned();
    } else {
        let mut candidates: Vec<IpAddr> = sys_v6.clone();
        if candidates.is_empty() {
            candidates.extend(ref_v6.iter().copied());
        }
        let mut details = Vec::new();
        let mut best_ms = None;
        for ip in candidates.iter().take(2) {
            let Some(remaining) = remaining(deadline) else {
                details.push(format!("{ip}: пропущено (бюджет)"));
                break;
            };
            let timeout = limits.tcp_timeout.min(remaining);
            match transport.tcp_connect_ip(*ip, target.port, timeout) {
                Ok(rtt) => {
                    let ms = duration_to_ms(rtt);
                    tcp6_ok = true;
                    best_ms = Some(best_ms.map_or(ms, |current: u32| current.min(ms)));
                    details.push(format!("{ip}: {ms} мс"));
                    evidence.push(Evidence {
                        label: format!("TCP [{}]:{}", ip, target.port),
                        value: format!("{ms} мс"),
                    });
                }
                Err(error) => {
                    let text = describe_transport_error(&error);
                    details.push(format!("{ip}: {text}"));
                    evidence.push(Evidence {
                        label: format!("TCP [{}]:{}", ip, target.port),
                        value: text,
                    });
                }
            }
        }
        l3_tcp6.detail = details.join("; ");
        if tcp6_ok {
            l3_tcp6.status = StepStatus::Pass;
            l3_tcp6.latency_ms = best_ms;
        } else {
            l3_tcp6.status = StepStatus::Fail;
            if tcp4_ok {
                l3_tcp6.class = Some(BlockerClass::Ipv6Broken);
            }
        }
    }
    steps.push(l3_tcp6);

    // --- L4/L5: TLS/SNI и HTTP ---
    let tcp_any_ok = tcp4_ok || tcp6_ok;
    let mut l4_tls = step("l4_tls", "TLS/SNI-рукопожатие");
    let mut l5_http = step("l5_http", "HTTP-ответ и TTFB");
    let mut http_reachable = false;
    let mut http_error_text: Option<String> = None;

    if !tcp_any_ok {
        l4_tls.detail = if target.is_https() {
            "пропущено: TCP-соединение не установлено".to_owned()
        } else {
            "HTTP без TLS".to_owned()
        };
        l5_http.detail = "пропущено: TCP-соединение не установлено".to_owned();
    } else if let Some(remaining) = remaining(deadline) {
        let family = if tcp4_ok {
            ProbeFamily::V4
        } else {
            ProbeFamily::V6
        };
        let timeout = limits.http_timeout.min(remaining);
        let response = transport.http_get(&target.url, family, timeout);
        match &response {
            Ok(resp) => {
                timings = resp.timings.clone();
                if let Some(t) = &resp.timings {
                    evidence.push(Evidence {
                        label: "HTTP тайминги".to_owned(),
                        value: describe_timings(t),
                    });
                    l4_tls.latency_ms = t.tls_ms.or(t.connect_ms).or(t.total_ms);
                }
                if target.is_https() {
                    l4_tls.status = StepStatus::Pass;
                    l4_tls.detail = match resp.timings.as_ref().and_then(|t| t.tls_ms) {
                        Some(ms) => format!("TLS установлен ({ms} мс)"),
                        None => "TLS установлен".to_owned(),
                    };
                } else {
                    l4_tls.detail = "HTTP без TLS".to_owned();
                }
            }
            Err(error) => {
                let detail = describe_transport_error(error);
                http_error_text = Some(detail.clone());
                if target.is_https() {
                    let (class, text) = classify_tls_error(error);
                    l4_tls.status = if class == BlockerClass::Unknown {
                        StepStatus::Warn
                    } else {
                        StepStatus::Fail
                    };
                    l4_tls.class = Some(class);
                    l4_tls.detail = format!("{text}: {detail}");
                }
            }
        }
        match response {
            Ok(resp) => {
                l5_http.latency_ms = Some(duration_to_ms(resp.elapsed));
                if is_captive_portal(&target.url, &resp) {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::CaptivePortal);
                    l5_http.detail =
                        format!("HTTP {} перенаправляет на портал авторизации", resp.status);
                } else if resp.status == 403 || resp.status == 451 {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::GeoOrAuth);
                    l5_http.detail = format!(
                        "HTTP {} — сайт ограничивает доступ (гео/авторизация)",
                        resp.status
                    );
                } else if looks_like_captcha(&resp.body) {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::GeoOrAuth);
                    l5_http.detail = format!("HTTP {} — страница проверки/капчи", resp.status);
                } else if resp.status >= 500 {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::Unknown);
                    l5_http.detail = format!("HTTP {} — ошибка сервера", resp.status);
                } else if (100..=499).contains(&resp.status) {
                    http_reachable = true;
                    l5_http.status = StepStatus::Pass;
                    l5_http.detail = match resp.timings.as_ref().and_then(|t| t.ttfb_ms) {
                        Some(ttfb) => format!("HTTP {}, TTFB {ttfb} мс", resp.status),
                        None => format!("HTTP {}", resp.status),
                    };
                } else {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::Unknown);
                    l5_http.detail = format!("неожиданный HTTP {}", resp.status);
                }
            }
            Err(_) => {
                if target.is_https() {
                    l5_http.status = StepStatus::Skip;
                    l5_http.detail = "HTTP не выполнялся: TLS-соединение не установлено".to_owned();
                } else {
                    l5_http.status = StepStatus::Fail;
                    l5_http.class = Some(BlockerClass::Unknown);
                    l5_http.detail = format!(
                        "HTTP-запрос не прошёл: {}",
                        http_error_text.as_deref().unwrap_or("ошибка")
                    );
                }
            }
        }
    } else {
        l4_tls.detail = "пропущено: бюджет времени исчерпан".to_owned();
        l5_http.detail = "пропущено: бюджет времени исчерпан".to_owned();
    }
    steps.push(l4_tls);
    steps.push(l5_http);

    // --- L6: QUIC/UDP ---
    let mut l6_quic = step("l6_quic", "QUIC / UDP");
    if !target.is_https() || !tcp4_ok || !http_reachable {
        l6_quic.status = StepStatus::Skip;
        l6_quic.detail = "не проверялось".to_owned();
    } else if let Some(remaining) = remaining(deadline) {
        let timeout = Duration::from_secs(3).min(remaining);
        match transport.udp_probe(&target.host, target.port, timeout) {
            UdpProbeOutcome::NotChecked => {
                l6_quic.status = StepStatus::Skip;
                l6_quic.detail = "UDP/QUIC-проба не выполнялась".to_owned();
            }
            UdpProbeOutcome::Ok => {
                l6_quic.status = StepStatus::Pass;
                l6_quic.detail = "UDP/QUIC доступен".to_owned();
            }
            UdpProbeOutcome::Blocked => {
                l6_quic.status = StepStatus::Fail;
                l6_quic.class = Some(BlockerClass::QuicBlocked);
                l6_quic.detail = "UDP/QUIC не проходит при работающем TCP".to_owned();
            }
        }
    } else {
        l6_quic.status = StepStatus::Skip;
        l6_quic.detail = "пропущено: бюджет времени исчерпан".to_owned();
    }
    steps.push(l6_quic);

    // --- L7: итог по IPv6/AAAA ---
    let mut l7_ipv6 = step("l7_ipv6", "IPv6 (AAAA)");
    if !have_aaaa {
        l7_ipv6.status = StepStatus::Skip;
        l7_ipv6.detail = "AAAA-записи нет — IPv6 не используется".to_owned();
    } else if tcp6_ok {
        l7_ipv6.status = StepStatus::Pass;
        l7_ipv6.detail = "AAAA есть, IPv6-путь работает".to_owned();
    } else if tcp4_ok {
        l7_ipv6.status = StepStatus::Fail;
        l7_ipv6.class = Some(BlockerClass::Ipv6Broken);
        l7_ipv6.detail = "AAAA есть, IPv6 не работает, IPv4 работает".to_owned();
    } else {
        l7_ipv6.status = StepStatus::Warn;
        l7_ipv6.detail = "AAAA есть, IPv6 не проходит (IPv4 тоже недоступен)".to_owned();
    }
    steps.push(l7_ipv6);

    // --- L8: маршрут/обход ---
    let mut l8_route = step("l8_route", "Маршрут и обход");
    let route_summary = summarize_route(route);
    if route.engine_failed {
        l8_route.status = StepStatus::Fail;
        l8_route.class = Some(BlockerClass::EngineFailed);
        l8_route.detail = format!("движок обхода не работает; {route_summary}");
    } else {
        l8_route.status = StepStatus::Pass;
        l8_route.detail = route_summary;
    }
    evidence.push(Evidence {
        label: "Маршрут".to_owned(),
        value: l8_route.detail.clone(),
    });
    steps.push(l8_route);

    let verdict = classify_steps(&steps);
    let finished_at = SystemTime::now();
    let started_ms = started_at
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let id = format!("diag-{started_ms}");
    DiagnosisReport::from_verdict(
        id,
        target.label.clone(),
        target.target_kind.clone(),
        Some(format_rfc3339_utc(started_at)),
        format_rfc3339_utc(finished_at),
        route.clone(),
        steps,
        verdict,
        evidence,
        timings,
    )
}

/// Определяет итоговый класс по шагам диагностики (без вывода по одному симптому).
///
/// Приоритет: NoInternet / CaptivePortal → DnsSpoofed → DnsFailure → IpBlocked →
/// Ipv6Broken / QuicBlocked / GeoOrAuth → EngineFailed → SniReset / SniTimeout /
/// TlsBlocked → Throttled → OkDirect / Unknown.
pub fn classify_steps(steps: &[DiagnosisStep]) -> BlockerClass {
    let find = |id: &str| steps.iter().find(|step| step.id == id);
    let failed_with = |id: &str, class: BlockerClass| {
        find(id).is_some_and(|step| step.status == StepStatus::Fail && step.class == Some(class))
    };
    let any_failed_class = |class: BlockerClass| {
        steps
            .iter()
            .any(|step| step.status == StepStatus::Fail && step.class == Some(class))
    };
    let tcp_ok = find("l3_tcp4").is_some_and(|step| step.status == StepStatus::Pass)
        || find("l3_tcp6").is_some_and(|step| step.status == StepStatus::Pass);
    let http_ok = find("l5_http").is_some_and(|step| step.status == StepStatus::Pass);
    let l1_failed = find("l1_internet").is_some_and(|step| step.status == StepStatus::Fail);

    if failed_with("l0_link", BlockerClass::NoInternet) {
        return BlockerClass::NoInternet;
    }
    if any_failed_class(BlockerClass::CaptivePortal) {
        return BlockerClass::CaptivePortal;
    }
    if l1_failed && !tcp_ok {
        return BlockerClass::NoInternet;
    }
    if any_failed_class(BlockerClass::DnsSpoofed) {
        return BlockerClass::DnsSpoofed;
    }
    if failed_with("l2_dns_system", BlockerClass::DnsFailure)
        || failed_with("l3_tcp4", BlockerClass::DnsFailure)
    {
        return BlockerClass::DnsFailure;
    }
    if any_failed_class(BlockerClass::IpBlocked) {
        return BlockerClass::IpBlocked;
    }
    if failed_with("l7_ipv6", BlockerClass::Ipv6Broken)
        || failed_with("l3_tcp6", BlockerClass::Ipv6Broken)
    {
        return BlockerClass::Ipv6Broken;
    }
    if failed_with("l6_quic", BlockerClass::QuicBlocked) {
        return BlockerClass::QuicBlocked;
    }
    if failed_with("l5_http", BlockerClass::GeoOrAuth)
        || failed_with("l4_tls", BlockerClass::GeoOrAuth)
    {
        return BlockerClass::GeoOrAuth;
    }
    if failed_with("l8_route", BlockerClass::EngineFailed) && !http_ok {
        return BlockerClass::EngineFailed;
    }
    if failed_with("l4_tls", BlockerClass::SniReset) {
        return BlockerClass::SniReset;
    }
    if failed_with("l4_tls", BlockerClass::SniTimeout) {
        return BlockerClass::SniTimeout;
    }
    if failed_with("l4_tls", BlockerClass::TlsBlocked) {
        return BlockerClass::TlsBlocked;
    }
    if any_failed_class(BlockerClass::Throttled) {
        return BlockerClass::Throttled;
    }
    if http_ok {
        return BlockerClass::OkDirect;
    }
    BlockerClass::Unknown
}

fn step(id: &str, title: &str) -> DiagnosisStep {
    DiagnosisStep {
        id: id.to_owned(),
        title: title.to_owned(),
        status: StepStatus::Skip,
        class: None,
        detail: String::new(),
        latency_ms: None,
    }
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

fn duration_to_ms(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

fn join_ips(v4: &[IpAddr], v6: &[IpAddr]) -> String {
    let mut all: Vec<String> = v4.iter().map(ToString::to_string).collect();
    all.extend(v6.iter().map(ToString::to_string));
    if all.is_empty() {
        "нет адресов".to_owned()
    } else {
        all.join(", ")
    }
}

fn dns_answers_disjoint(
    sys_v4: &[IpAddr],
    sys_v6: &[IpAddr],
    ref_v4: &[IpAddr],
    ref_v6: &[IpAddr],
) -> bool {
    let sys: Vec<IpAddr> = sys_v4.iter().chain(sys_v6.iter()).copied().collect();
    let reference: Vec<IpAddr> = ref_v4.iter().chain(ref_v6.iter()).copied().collect();
    !sys.is_empty() && !reference.is_empty() && !sys.iter().any(|ip| reference.contains(ip))
}

fn describe_transport_error(error: &TransportError) -> String {
    let class = classify_transport_error(error);
    let text = match error {
        TransportError::Dns(_) => "ошибка DNS",
        TransportError::TcpReset(_) => "соединение сброшено/отказано",
        TransportError::Timeout(_) => "таймаут",
        TransportError::Tls(_) => "ошибка TLS",
        TransportError::Http(_) => "ошибка HTTP/транспорта",
        TransportError::Udp(_) => "ошибка UDP",
        TransportError::Io(_) => "ошибка ввода-вывода",
    };
    format!("{text} ({class})")
}

fn classify_tls_error(error: &TransportError) -> (BlockerClass, &'static str) {
    match error {
        TransportError::Timeout(_) => (BlockerClass::SniTimeout, "TLS/HTTP таймаут после TCP"),
        TransportError::TcpReset(_) => (BlockerClass::SniReset, "сброс соединения при TLS"),
        TransportError::Tls(message) => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("exit 60")
                || lower.contains("certificate")
                || lower.contains("сертификат")
                || lower.contains("exit 51")
                || lower.contains("exit 77")
                || lower.contains("exit 90")
            {
                (BlockerClass::TlsBlocked, "ошибка сертификата/перехват TLS")
            } else {
                (BlockerClass::SniReset, "сброс/ошибка TLS-рукопожатия")
            }
        }
        TransportError::Dns(_) => (BlockerClass::DnsFailure, "ошибка DNS"),
        TransportError::Http(_) | TransportError::Udp(_) | TransportError::Io(_) => {
            (BlockerClass::Unknown, "ошибка TLS/HTTP")
        }
    }
}

fn describe_timings(timings: &HttpTimings) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(dns) = timings.dns_ms {
        parts.push(format!("DNS {dns} мс"));
    }
    if let Some(connect) = timings.connect_ms {
        parts.push(format!("TCP {connect} мс"));
    }
    if let Some(tls) = timings.tls_ms {
        parts.push(format!("TLS {tls} мс"));
    }
    if let Some(ttfb) = timings.ttfb_ms {
        parts.push(format!("TTFB {ttfb} мс"));
    }
    if let Some(total) = timings.total_ms {
        parts.push(format!("всего {total} мс"));
    }
    if let Some(version) = &timings.http_version {
        parts.push(format!("HTTP {version}"));
    }
    if let Some(ip) = &timings.remote_ip {
        parts.push(format!("IP {ip}"));
    }
    if parts.is_empty() {
        "нет данных".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Признаки captive portal: межхостовый редирект, даунгрейд https→http или
/// характерная страница портала в теле (проверяется только начало тела).
fn is_captive_portal(url: &str, response: &HttpProbeOutcome) -> bool {
    if (300..=399).contains(&response.status) {
        if let Some(location) = &response.location {
            let target_host = host_and_scheme(url);
            let location_host = host_and_scheme(location);
            if let (Some((target_scheme, target_host)), Some((location_scheme, location_host))) =
                (target_host, location_host)
            {
                if !location_host.eq_ignore_ascii_case(&target_host) {
                    return true;
                }
                if target_scheme == "https" && location_scheme == "http" {
                    return true;
                }
            } else if location.starts_with("http://") && url.starts_with("https://") {
                return true;
            }
        }
    }
    let sample = String::from_utf8_lossy(&response.body[..response.body.len().min(4096)])
        .to_ascii_lowercase();
    const MARKERS: [&str; 6] = [
        "captive portal",
        "captive.apple.com",
        "login to the network",
        "авторизация в сети",
        "подключиться к сети",
        "wi-fi network login",
    ];
    MARKERS.iter().any(|marker| sample.contains(marker))
}

/// Признаки капчи/антибот-страницы в теле ответа (первые 16 КиБ).
fn looks_like_captcha(body: &[u8]) -> bool {
    let sample = String::from_utf8_lossy(&body[..body.len().min(16 * 1024)]).to_ascii_lowercase();
    const MARKERS: [&str; 7] = [
        "captcha",
        "showcaptcha",
        "cf-challenge",
        "checking your browser",
        "attention required",
        "я не робот",
        "are you a robot",
    ];
    MARKERS.iter().any(|marker| sample.contains(marker))
}

fn host_and_scheme(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host_only = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host_only.is_empty() {
        None
    } else {
        Some((scheme, host_only.to_owned()))
    }
}

fn summarize_route(route: &RouteSnapshot) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(state) = &route.core_state {
        parts.push(format!("ядро: {state}"));
    }
    if let Some(mode) = &route.mode {
        parts.push(format!("режим: {mode}"));
    }
    match &route.active_strategy {
        Some(strategy) => parts.push(format!("DPI-стратегия: {strategy}")),
        None => parts.push("DPI-стратегия: нет".to_owned()),
    }
    parts.push(format!(
        "VPN: {}",
        if route.proxy_configured {
            "настроен"
        } else {
            "не настроен"
        }
    ));
    if let Some(telegram) = &route.telegram_state {
        parts.push(format!("Telegram: {telegram}"));
    }
    if let Some(quic) = &route.quic_policy {
        parts.push(format!("QUIC: {quic}"));
    }
    parts.join("; ")
}

/// Реальная реализация [`DiagnoseTransport`]: `SystemTransport` для
/// TCP/HTTP/системного DNS и `curl.exe` DoH JSON для эталонного резолва.
#[derive(Debug, Default)]
pub struct SystemDiagnoseTransport {
    transport: SystemTransport,
}

impl SystemDiagnoseTransport {
    /// Создаёт системный транспорт диагностики.
    pub fn new() -> Self {
        Self {
            transport: SystemTransport::new(),
        }
    }
}

impl DiagnoseTransport for SystemDiagnoseTransport {
    fn resolve_system(
        &mut self,
        host: &str,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, TransportError> {
        self.transport
            .resolve_family(host, timeout, ProbeFamily::Any)
            .map(|(ips, _)| ips)
    }

    fn resolve_reference(&mut self, host: &str, timeout: Duration) -> Option<Vec<IpAddr>> {
        resolve_reference_doh(host, timeout)
    }

    fn tcp_connect_ip(
        &mut self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> Result<Duration, TransportError> {
        let host = ip.to_string();
        self.transport
            .tcp_connect_family(&host, port, timeout, ProbeFamily::Any)
    }

    fn http_get(
        &mut self,
        url: &str,
        family: ProbeFamily,
        timeout: Duration,
    ) -> Result<HttpProbeOutcome, TransportError> {
        let request = HttpRequest {
            url: url.to_owned(),
            headers: vec![("Accept".to_owned(), "*/*".to_owned())],
            max_bytes: Some(DIAG_HTTP_MAX_BYTES),
            range: None,
            connect_timeout: Duration::from_secs(3).min(timeout),
            total_timeout: timeout,
            family,
        };
        let response = self.transport.http_get(&request)?;
        Ok(HttpProbeOutcome {
            status: response.status,
            body: response.body,
            location: response.location,
            timings: response.timings,
            elapsed: response.elapsed,
        })
    }
}

/// Эталонный DoH JSON резолв через системный `curl.exe`.
///
/// Запрашивает A (и при отсутствии — AAAA) у `dns.google`, затем у
/// `cloudflare-dns.com`. Возвращает `None`, если DoH недоступен/не разобрался.
pub fn resolve_reference_doh(host: &str, timeout: Duration) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '&' | '?' | '#' | '/'))
    {
        return None;
    }
    let started = Instant::now();
    let deadline = started + timeout;
    for endpoint in DOH_JSON_ENDPOINTS {
        for record_type in ["A", "AAAA"] {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let attempt_timeout = deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(200));
            let url = format!("{endpoint}?name={host}&type={record_type}");
            let args: Vec<String> = vec![
                "-sS".to_owned(),
                "--globoff".to_owned(),
                "--noproxy".to_owned(),
                "*".to_owned(),
                "--proto".to_owned(),
                "=https".to_owned(),
                "--connect-timeout".to_owned(),
                format!("{:.3}", attempt_timeout.as_secs_f64().min(2.0)),
                "--max-time".to_owned(),
                format!("{:.3}", attempt_timeout.as_secs_f64()),
                "-H".to_owned(),
                "accept: application/dns-json".to_owned(),
                "--url".to_owned(),
                url,
            ];
            let Some(body) = run_curl_capture(&args, attempt_timeout) else {
                continue;
            };
            let ips = parse_doh_json_response(&body);
            if !ips.is_empty() {
                return Some(ips);
            }
        }
    }
    None
}

/// Разбирает JSON-ответ DoH (`dns.google/resolve` / `cloudflare-dns.com/dns-query`).
pub fn parse_doh_json_response(body: &[u8]) -> Vec<IpAddr> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut ips: Vec<IpAddr> = Vec::new();
    let Some(answers) = value.get("Answer").and_then(serde_json::Value::as_array) else {
        return ips;
    };
    for answer in answers {
        let kind = answer.get("type").and_then(serde_json::Value::as_u64);
        let data = answer
            .get("data")
            .and_then(serde_json::Value::as_str)
            .map(str::trim);
        if !matches!(kind, Some(1) | Some(28)) {
            continue;
        }
        if let Some(ip) = data.and_then(|text| text.parse::<IpAddr>().ok()) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

fn run_curl_capture(args: &[String], timeout: Duration) -> Option<Vec<u8>> {
    let mut command = Command::new("curl.exe");
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(crate::probes::curl::CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        use std::io::Read;
        let mut reader = stdout;
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    bytes.extend_from_slice(&buffer[..read]);
                    if bytes.len() > DIAG_HTTP_MAX_BYTES as usize {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(bytes);
    });
    let wait = timeout + Duration::from_millis(150);
    match rx.recv_timeout(wait) {
        Ok(bytes) => {
            let _ = child.wait();
            Some(bytes)
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

/// Редактирует текст ошибки перед записью в отчёт/лог (вырезает секреты).
pub fn safe_error_text(error: &TransportError) -> String {
    redact_text(&error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_url_and_service() {
        let target = DiagnoseTarget::url("https://example.com/path?token=secret#x").unwrap();
        assert_eq!(target.scheme, "https");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        assert!(!target.is_ip_literal);
        assert_eq!(target.target_kind, "url");
        // Метка не содержит путь/query/секрет.
        assert!(!target.label.contains("secret"));
        assert!(!target.label.contains("path"));
        assert_eq!(target.label, "https://example.com/••••");

        let target = DiagnoseTarget::service("youtube", "https://www.youtube.com/").unwrap();
        assert_eq!(target.label, "service:youtube");
        assert_eq!(target.target_kind, "service");
        assert_eq!(target.host, "www.youtube.com");

        let target = DiagnoseTarget::url("http://192.0.2.1:8080/x").unwrap();
        assert_eq!(target.port, 8080);
        assert!(target.is_ip_literal);
        let target = DiagnoseTarget::url("https://[2001:db8::1]:8443/").unwrap();
        assert_eq!(target.host, "2001:db8::1");
        assert_eq!(target.port, 8443);
        assert!(target.is_ip_literal);

        for bad in [
            "",
            "example.com",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://2001:db8::1/",
            "https://[2001:db8::1/",
            "https://exa mple.com/",
        ] {
            assert!(
                DiagnoseTarget::url(bad).is_err(),
                "должен быть отклонён: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_doh_json_answer() {
        let body = br#"{"Status":0,"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.10"},{"name":"example.com.","type":28,"TTL":60,"data":"2001:db8::10"},{"name":"x.","type":5,"data":"cname.example."}]}"#;
        let ips = parse_doh_json_response(body);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"192.0.2.10".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::10".parse().unwrap()));
        assert!(parse_doh_json_response(b"not json").is_empty());
        assert!(parse_doh_json_response(br#"{"Status":3}"#).is_empty());
    }

    #[test]
    fn captive_portal_and_captcha_detection() {
        let cross_host = HttpProbeOutcome {
            status: 302,
            body: Vec::new(),
            location: Some("http://portal.example/login".to_owned()),
            timings: None,
            elapsed: Duration::from_millis(5),
        };
        assert!(is_captive_portal("https://example.com/", &cross_host));
        let same_host = HttpProbeOutcome {
            location: Some("https://example.com/login".to_owned()),
            ..cross_host.clone()
        };
        assert!(!is_captive_portal("https://example.com/", &same_host));
        let downgrade = HttpProbeOutcome {
            location: Some("http://example.com/login".to_owned()),
            ..cross_host.clone()
        };
        assert!(is_captive_portal("https://example.com/", &downgrade));
        let portal_body = HttpProbeOutcome {
            status: 200,
            body: b"<html>Captive Portal: please login</html>".to_vec(),
            location: None,
            timings: None,
            elapsed: Duration::from_millis(5),
        };
        assert!(is_captive_portal("https://example.com/", &portal_body));
        assert!(looks_like_captcha(
            b"<html>Please complete the CAPTCHA</html>"
        ));
        assert!(!looks_like_captcha(b"<html>hello</html>"));
    }

    #[test]
    fn classify_steps_respects_priority() {
        let mk = |id: &str, status: StepStatus, class: Option<BlockerClass>| DiagnosisStep {
            id: id.to_owned(),
            title: String::new(),
            status,
            class,
            detail: String::new(),
            latency_ms: None,
        };
        let ok_http = vec![
            mk("l0_link", StepStatus::Pass, None),
            mk("l1_internet", StepStatus::Pass, None),
            mk("l3_tcp4", StepStatus::Pass, None),
            mk("l5_http", StepStatus::Pass, None),
        ];
        assert_eq!(classify_steps(&ok_http), BlockerClass::OkDirect);

        let no_internet = vec![
            mk("l0_link", StepStatus::Fail, Some(BlockerClass::NoInternet)),
            mk("l1_internet", StepStatus::Skip, None),
        ];
        assert_eq!(classify_steps(&no_internet), BlockerClass::NoInternet);

        let captive = vec![
            mk("l0_link", StepStatus::Pass, None),
            mk(
                "l5_http",
                StepStatus::Fail,
                Some(BlockerClass::CaptivePortal),
            ),
        ];
        assert_eq!(classify_steps(&captive), BlockerClass::CaptivePortal);

        let failed_control = vec![
            mk("l0_link", StepStatus::Pass, None),
            mk("l1_internet", StepStatus::Fail, None),
            mk("l3_tcp4", StepStatus::Fail, Some(BlockerClass::IpBlocked)),
        ];
        assert_eq!(classify_steps(&failed_control), BlockerClass::NoInternet);

        let sni = vec![
            mk("l0_link", StepStatus::Pass, None),
            mk("l1_internet", StepStatus::Pass, None),
            mk("l3_tcp4", StepStatus::Pass, None),
            mk("l4_tls", StepStatus::Fail, Some(BlockerClass::SniReset)),
        ];
        assert_eq!(classify_steps(&sni), BlockerClass::SniReset);
    }
}
