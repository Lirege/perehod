//! DNS-бенчмарк M6.1 (T6.1.5): сравнение системного резолвера и DoH-провайдеров
//! по доменам из seed, p50/p95, успех, расхождение ответов (mismatch) и
//! подозрение на подмену DNS (spoof_suspect).
//!
//! Чистый модуль без I/O: системный резолв и DoH-вызовы приходят через
//! [`DnsBenchBackend`] (в тестах — mock с fake-clock; в проде —
//! [`LiveDnsBenchBackend`] поверх `common::dns::SystemResolver` и
//! [`crate::doh::DohClient`]). Время измеряется ядром вокруг вызова бэкенда
//! через [`DnsBenchBackend::now_us`] (монотонные микросекунды; mock двигает
//! fake-clock), бюджет — от того же источника.
//!
//! # Правила
//!
//! - **Запросы**: для каждого провайдера (сначала системный `system`, затем
//!   DoH в порядке seed) по каждому домену выполняются `A` и `AAAA`
//!   (1 проход, без повторов). Домены нормализуются (trim, lower-case,
//!   дедуп, только валидные ASCII-имена, ≤ 16).
//! - **Успех запроса**: системный — `Ok(addrs)`; DoH — ответ с `rcode = 0`
//!   (`NOERROR`, включая NODATA) и без `TC`; `SERVFAIL`/`NXDOMAIN`/усечение/
//!   ошибка — неуспех с безопасным `error` (≤ 120 символов, последняя ошибка).
//! - **p50/p95** — R-7 (`core::metrics::ping_stats`) только по успешным
//!   запросам; при 0 успехов — `None`.
//! - **ok** = выполнены все запросы (`completed == total_domains × 2`), есть
//!   хотя бы один успех и доля успеха `success / total_queries ≥
//!   min_success_ratio` (по умолчанию 0.8); частичный прогон из-за бюджета
//!   никогда не `ok` и получает `error` «превышен бюджет времени».
//! - **Бюджет** (`budget_ms`, по умолчанию 12 с): перед каждым запросом
//!   проверяется прошедшее время; при превышении новые запросы не
//!   выполняются, возвращаются частичные записи для всех провайдеров.
//! - **mismatch**: для каждого DoH-провайдера — есть домен, где и системный
//!   (`system`), и этот DoH успешно ответили на `A`, а множества IPv4
//!   (отсортированные уникальные) различаются. У системной записи `mismatch`
//!   = системные `A` отличаются от согласованного ответа ≥ 2 DoH-провайдеров
//!   хотя бы по одному домену.
//! - **spoof_suspect** (только у системной записи): системный `A` содержит
//!   заведомо подменные адреса (`0.0.0.0/8`, `127/8`, `10/8`, `172.16/12`,
//!   `192.168/16`, `100.64/10`, `169.254/16`, multicast/`240/4`) при том, что
//!   хотя бы один DoH дал непустой набор публичных адресов для этого домена.
//!   Обычное расхождение с DoH (`mismatch`) само по себе не считается подменой
//!   (CDN/ECS могут легитимно отдавать разные IP). У DoH-записей `spoof_suspect`
//!   всегда `false`.
//! - `resolver`: `system` для системного, `host` DoH-провайдера
//!   (`dns.google`, `cloudflare-dns.com`, …); `kind`: `system`/`doh`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use perehod_common::dns::{
    DnsProvider, DnsProvidersFile, DnsQueryType, SystemResolver, MAX_TEST_DOMAINS,
};
use perehod_common::metrics::{DnsBenchEntry, DnsResolverKind};

use crate::dns_wire::{rcode_name, DnsResponse};
use crate::doh::DohClient;
use crate::metrics::ping_stats;

/// Таймаут одного DNS-запроса по умолчанию, мс.
pub const DEFAULT_DNS_BENCH_TIMEOUT_MS: u32 = 2500;
/// Минимальный таймаут запроса, мс.
pub const MIN_DNS_BENCH_TIMEOUT_MS: u32 = 200;
/// Максимальный таймаут запроса, мс.
pub const MAX_DNS_BENCH_TIMEOUT_MS: u32 = 10_000;
/// Общий бюджет бенчмарка по умолчанию, мс (≤ 12–15 с по §5.3).
pub const DEFAULT_DNS_BENCH_BUDGET_MS: u32 = 12_000;
/// Минимальный общий бюджет, мс.
pub const MIN_DNS_BENCH_BUDGET_MS: u32 = 1000;
/// Максимальный общий бюджет, мс.
pub const MAX_DNS_BENCH_BUDGET_MS: u32 = 30_000;
/// Минимальная доля успешных запросов для `ok` по умолчанию.
pub const DEFAULT_DNS_MIN_SUCCESS_RATIO: f64 = 0.8;
/// Максимальная длина текста ошибки в [`DnsBenchEntry::error`], символов.
pub const MAX_DNS_ERROR_CHARS: usize = 120;

/// Опции DNS-бенчмарка.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DnsBenchOptions {
    /// Таймаут одного запроса, мс (кламп 200..=10000).
    pub timeout_ms: u32,
    /// Общий бюджет прогона, мс (кламп 1000..=30000).
    pub budget_ms: u32,
    /// Минимальная доля успешных запросов для `ok` (0..=1).
    pub min_success_ratio: f64,
}

impl Default for DnsBenchOptions {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_DNS_BENCH_TIMEOUT_MS,
            budget_ms: DEFAULT_DNS_BENCH_BUDGET_MS,
            min_success_ratio: DEFAULT_DNS_MIN_SUCCESS_RATIO,
        }
    }
}

impl DnsBenchOptions {
    /// Приводит значения к допустимым лимитам (`NaN` в доле успеха → 0.8).
    pub fn normalized(mut self) -> Self {
        self.timeout_ms = self
            .timeout_ms
            .clamp(MIN_DNS_BENCH_TIMEOUT_MS, MAX_DNS_BENCH_TIMEOUT_MS);
        self.budget_ms = self
            .budget_ms
            .clamp(MIN_DNS_BENCH_BUDGET_MS, MAX_DNS_BENCH_BUDGET_MS);
        self.min_success_ratio = if self.min_success_ratio.is_finite() {
            self.min_success_ratio.clamp(0.0, 1.0)
        } else {
            DEFAULT_DNS_MIN_SUCCESS_RATIO
        };
        self
    }
}

/// Контракт бэкенда DNS-бенчмарка (в тестах — mock без сети).
pub trait DnsBenchBackend {
    /// Системный резолв `host` (семейство по `qtype`): `Ok(vec![])` — NODATA.
    fn system(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String>;

    /// DoH-запрос через провайдера `provider_id` из seed.
    fn doh(
        &mut self,
        provider_id: &str,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<DnsResponse, String>;

    /// Монотонное время в микросекундах (в тестах — fake-clock).
    fn now_us(&mut self) -> u64 {
        monotonic_us()
    }
}

fn monotonic_us() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let started = START.get_or_init(Instant::now);
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Заведомо подменный/непубличный IPv4-адрес для DNS-ответа: `0.0.0.0/8`,
/// `127/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`,
/// multicast и `240/4` (включая broadcast).
pub fn is_bogus_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || ip.is_multicast()
        || octets[0] >= 240
}

fn sanitize_error_text(message: &str) -> String {
    let cleaned: String = message.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    let text = if trimmed.is_empty() {
        "ошибка запроса"
    } else {
        trimmed
    };
    if text.chars().count() <= MAX_DNS_ERROR_CHARS {
        text.to_owned()
    } else {
        text.chars().take(MAX_DNS_ERROR_CHARS).collect()
    }
}

fn valid_domain_name(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        {
            return false;
        }
    }
    true
}

fn normalize_domains(domains: &[String]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for raw in domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_domain_name(&domain) {
            continue;
        }
        if seen.insert(domain.clone()) {
            out.push(domain);
            if out.len() >= MAX_TEST_DOMAINS {
                break;
            }
        }
    }
    out
}

struct ProviderRun {
    resolver: String,
    kind: DnsResolverKind,
    provider_id: Option<String>,
    planned: usize,
    completed: usize,
    success: usize,
    rtts: Vec<f64>,
    error: Option<String>,
    a_sets: BTreeMap<String, BTreeSet<Ipv4Addr>>,
}

impl ProviderRun {
    fn new(
        resolver: String,
        kind: DnsResolverKind,
        provider_id: Option<String>,
        planned: usize,
    ) -> Self {
        Self {
            resolver,
            kind,
            provider_id,
            planned,
            completed: 0,
            success: 0,
            rtts: Vec::new(),
            error: None,
            a_sets: BTreeMap::new(),
        }
    }

    fn record_error(&mut self, message: &str) {
        self.error = Some(sanitize_error_text(message));
    }
}

fn round2(value: f64) -> f64 {
    if value.is_finite() {
        (value * 100.0).round() / 100.0
    } else {
        0.0
    }
}

/// Выполняет DNS-бенчмарк и возвращает записи [`DnsBenchEntry`]: первая —
/// системный резолвер (`resolver = "system"`, `kind = system`), далее DoH
/// в порядке seed (`resolver = provider.host`, `kind = doh`).
///
/// См. правила mismatch/spoof/budget/ok в описании модуля. Паники исключены:
/// ошибки бэкендов превращаются в `error` (≤ 120 символов), таймауты/бюджет —
/// в частичные записи.
pub fn run_dns_benchmark(
    backend: &mut dyn DnsBenchBackend,
    providers: &DnsProvidersFile,
    domains: &[String],
    options: &DnsBenchOptions,
) -> Vec<DnsBenchEntry> {
    let options = options.normalized();
    let domains = normalize_domains(domains);
    let planned = domains.len() * 2;
    let start_us = backend.now_us();
    let budget_us = u64::from(options.budget_ms).saturating_mul(1000);

    let mut runs: Vec<ProviderRun> = Vec::with_capacity(1 + providers.providers.len());
    runs.push(ProviderRun::new(
        "system".to_owned(),
        DnsResolverKind::System,
        None,
        planned,
    ));
    for provider in &providers.providers {
        runs.push(ProviderRun::new(
            provider.host.clone(),
            DnsResolverKind::Doh,
            Some(provider.id.clone()),
            planned,
        ));
    }

    let mut budget_exhausted = false;
    if planned > 0 {
        'outer: for run in &mut runs {
            for domain in &domains {
                for qtype in [DnsQueryType::A, DnsQueryType::Aaaa] {
                    let elapsed = backend.now_us().saturating_sub(start_us);
                    if elapsed >= budget_us {
                        budget_exhausted = true;
                        break 'outer;
                    }
                    let provider_id = run.provider_id.clone();
                    let started = backend.now_us();
                    let result: Result<(Option<Vec<IpAddr>>, Option<DnsResponse>), String> =
                        match &provider_id {
                            None => backend
                                .system(domain, qtype, options.timeout_ms)
                                .map(|ips| (Some(ips), None)),
                            Some(id) => backend
                                .doh(id, domain, qtype, options.timeout_ms)
                                .map(|resp| (None, Some(resp))),
                        };
                    let finished = backend.now_us();
                    run.completed += 1;
                    let rtt_ms = round2(finished.saturating_sub(started) as f64 / 1000.0);
                    match result {
                        Ok((Some(ips), _)) => {
                            if qtype == DnsQueryType::A {
                                let set: BTreeSet<Ipv4Addr> = ips
                                    .iter()
                                    .filter_map(|ip| match ip {
                                        IpAddr::V4(v4) => Some(*v4),
                                        IpAddr::V6(_) => None,
                                    })
                                    .collect();
                                run.a_sets.insert(domain.clone(), set);
                            }
                            run.success += 1;
                            run.rtts.push(rtt_ms);
                        }
                        Ok((None, Some(response))) => {
                            if response.truncated {
                                run.record_error("ответ усечён (TC)");
                            } else if response.rcode != 0 {
                                run.record_error(&format!("DNS {}", rcode_name(response.rcode)));
                            } else {
                                if qtype == DnsQueryType::A {
                                    let set: BTreeSet<Ipv4Addr> =
                                        response.a_records().into_iter().collect();
                                    run.a_sets.insert(domain.clone(), set);
                                }
                                run.success += 1;
                                run.rtts.push(rtt_ms);
                            }
                        }
                        Ok((None, None)) => run.record_error("пустой ответ бэкенда"),
                        Err(message) => run.record_error(&message),
                    }
                }
            }
        }
    }

    // Сравнение A-множеств: mismatch DoH vs system, консенсус ≥ 2 DoH, bogus IP.
    let mut system_consensus_mismatch = false;
    let mut system_bogus = false;
    let mut doh_mismatch = vec![false; runs.len()];
    for domain in &domains {
        let Some(system_set) = runs[0].a_sets.get(domain) else {
            continue;
        };
        for (index, run) in runs.iter().enumerate().skip(1) {
            if let Some(doh_set) = run.a_sets.get(domain) {
                if doh_set != system_set {
                    doh_mismatch[index] = true;
                }
            }
        }
        let mut groups: Vec<(&BTreeSet<Ipv4Addr>, usize)> = Vec::new();
        for run in runs.iter().skip(1) {
            if let Some(set) = run.a_sets.get(domain) {
                if let Some(group) = groups.iter_mut().find(|(existing, _)| *existing == set) {
                    group.1 += 1;
                } else {
                    groups.push((set, 1));
                }
            }
        }
        if groups
            .iter()
            .any(|(set, count)| *count >= 2 && *set != system_set)
        {
            system_consensus_mismatch = true;
        }
        if system_set.iter().any(|ip| is_bogus_ipv4(*ip)) {
            let doh_public = runs.iter().skip(1).any(|run| {
                run.a_sets
                    .get(domain)
                    .is_some_and(|set| !set.is_empty() && set.iter().all(|ip| !is_bogus_ipv4(*ip)))
            });
            if doh_public {
                system_bogus = true;
            }
        }
    }

    let mut entries: Vec<DnsBenchEntry> = Vec::with_capacity(runs.len());
    for (index, run) in runs.iter().enumerate() {
        let mut error = run.error.clone();
        if planned == 0 {
            error = Some("нет тестовых доменов".to_owned());
        } else if run.completed < run.planned && budget_exhausted {
            let budget_message = "превышен бюджет времени";
            error = Some(match error {
                Some(existing) => sanitize_error_text(&format!("{existing}; {budget_message}")),
                None => budget_message.to_owned(),
            });
        }
        if error.is_none() && run.planned > 0 && run.success == 0 {
            error = Some("нет успешных ответов".to_owned());
        }
        let (p50_ms, p95_ms) = if run.rtts.is_empty() {
            (None, None)
        } else {
            let stats = ping_stats(&run.rtts);
            (Some(stats.rtt_ms.p50), Some(stats.rtt_ms.p95))
        };
        let ratio = if run.planned == 0 {
            0.0
        } else {
            run.success as f64 / run.planned as f64
        };
        let ok = run.planned > 0
            && run.completed == run.planned
            && run.success > 0
            && ratio >= options.min_success_ratio;
        let (mismatch, spoof_suspect) = if run.provider_id.is_none() {
            // Подмена — только заведомо подменные адреса; расхождение с DoH
            // может быть легитимным (CDN/ECS) и остаётся лишь mismatch.
            (system_consensus_mismatch, system_bogus)
        } else {
            (doh_mismatch.get(index).copied().unwrap_or(false), false)
        };
        entries.push(DnsBenchEntry {
            resolver: run.resolver.clone(),
            kind: run.kind,
            p50_ms,
            p95_ms,
            ok,
            mismatch,
            spoof_suspect,
            error,
        });
    }
    entries
}

/// Готовая связка «системный резолвер + DoH-клиенты по seed» для продакшена:
/// реализует [`DnsBenchBackend`] поверх `SystemResolver` (в `win` —
/// `SystemDnsBackend`) и [`DohClient`] (keep-alive соединение на провайдера).
pub struct LiveDnsBenchBackend {
    resolver: Box<dyn SystemResolver>,
    providers: Vec<DnsProvider>,
    clients: BTreeMap<String, DohClient>,
}

impl LiveDnsBenchBackend {
    /// Создаёт бэкенд с системным резолвером и списком DoH-провайдеров из seed
    /// (клиенты создаются лениво при первом запросе к провайдеру).
    pub fn new(resolver: Box<dyn SystemResolver>, providers: &DnsProvidersFile) -> Self {
        Self {
            resolver,
            providers: providers.providers.clone(),
            clients: BTreeMap::new(),
        }
    }
}

impl DnsBenchBackend for LiveDnsBenchBackend {
    fn system(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String> {
        self.resolver.resolve(host, qtype, timeout_ms)
    }

    fn doh(
        &mut self,
        provider_id: &str,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<DnsResponse, String> {
        if !self.clients.contains_key(provider_id) {
            let Some(provider) = self.providers.iter().find(|p| p.id == provider_id) else {
                return Err("неизвестный DoH-провайдер".to_owned());
            };
            let client = DohClient::new(
                provider,
                Duration::from_millis(u64::from(timeout_ms.max(1))),
            )?;
            self.clients.insert(provider_id.to_owned(), client);
        }
        let Some(client) = self.clients.get_mut(provider_id) else {
            return Err("DoH-клиент недоступен".to_owned());
        };
        client.query_with_timeout(
            host,
            qtype,
            Duration::from_millis(u64::from(timeout_ms.max(1))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    use perehod_common::dns::seed_dns_providers;

    use crate::dns_wire::{DnsAnswer, DnsRdata};

    fn a_response(ips: &[Ipv4Addr]) -> DnsResponse {
        let answers: Vec<DnsAnswer> = ips
            .iter()
            .map(|ip| DnsAnswer {
                name: "example.com".to_owned(),
                rtype: 1,
                class: 1,
                ttl: 300,
                rdata: DnsRdata::A(*ip),
            })
            .collect();
        DnsResponse {
            id: 0x1000,
            flags: 0x8180,
            rcode: 0,
            truncated: false,
            question_count: 1,
            answer_count: u16::try_from(answers.len()).unwrap_or(u16::MAX),
            answers,
        }
    }

    fn aaaa_response() -> DnsResponse {
        DnsResponse {
            id: 0x1001,
            flags: 0x8180,
            rcode: 0,
            truncated: false,
            question_count: 1,
            answer_count: 1,
            answers: vec![DnsAnswer {
                name: "example.com".to_owned(),
                rtype: 28,
                class: 1,
                ttl: 300,
                rdata: DnsRdata::Aaaa("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            }],
        }
    }

    fn rcode_response(rcode: u8) -> DnsResponse {
        DnsResponse {
            id: 0x1002,
            flags: 0x8180 | u16::from(rcode & 0x0F),
            rcode,
            truncated: false,
            question_count: 1,
            answer_count: 0,
            answers: Vec::new(),
        }
    }

    struct MockDnsBackend {
        now_us: u64,
        step_us: u64,
        provider_steps: BTreeMap<String, u64>,
        system_a: BTreeMap<String, Vec<Ipv4Addr>>,
        system_fail_qtype: BTreeMap<(String, DnsQueryType), String>,
        doh_a: BTreeMap<(String, String), Vec<Ipv4Addr>>,
        doh_fail: BTreeMap<(String, String, DnsQueryType), String>,
        doh_rcode: BTreeMap<(String, String, DnsQueryType), u8>,
        doh_calls: Vec<(String, String, DnsQueryType)>,
        system_calls: usize,
    }

    impl MockDnsBackend {
        fn new() -> Self {
            Self {
                now_us: 0,
                step_us: 40_000,
                provider_steps: BTreeMap::new(),
                system_a: BTreeMap::new(),
                system_fail_qtype: BTreeMap::new(),
                doh_a: BTreeMap::new(),
                doh_fail: BTreeMap::new(),
                doh_rcode: BTreeMap::new(),
                doh_calls: Vec::new(),
                system_calls: 0,
            }
        }

        fn set_all_a(&mut self, domain: &str, ips: &[Ipv4Addr]) {
            self.system_a.insert(domain.to_owned(), ips.to_vec());
            for provider in ["google", "cloudflare", "quad9"] {
                self.doh_a
                    .insert((provider.to_owned(), domain.to_owned()), ips.to_vec());
            }
        }
    }

    impl DnsBenchBackend for MockDnsBackend {
        fn system(
            &mut self,
            host: &str,
            qtype: DnsQueryType,
            _timeout_ms: u32,
        ) -> Result<Vec<IpAddr>, String> {
            self.system_calls += 1;
            self.now_us = self.now_us.saturating_add(self.step_us);
            if let Some(error) = self.system_fail_qtype.get(&(host.to_owned(), qtype)) {
                return Err(error.clone());
            }
            match qtype {
                DnsQueryType::A => Ok(self
                    .system_a
                    .get(host)
                    .map(|ips| ips.iter().map(|ip| IpAddr::V4(*ip)).collect())
                    .unwrap_or_default()),
                DnsQueryType::Aaaa => Ok(Vec::new()),
            }
        }

        fn doh(
            &mut self,
            provider_id: &str,
            host: &str,
            qtype: DnsQueryType,
            _timeout_ms: u32,
        ) -> Result<DnsResponse, String> {
            self.doh_calls
                .push((provider_id.to_owned(), host.to_owned(), qtype));
            let step = self
                .provider_steps
                .get(provider_id)
                .copied()
                .unwrap_or(self.step_us);
            self.now_us = self.now_us.saturating_add(step);
            if let Some(error) =
                self.doh_fail
                    .get(&(provider_id.to_owned(), host.to_owned(), qtype))
            {
                return Err(error.clone());
            }
            if let Some(rcode) =
                self.doh_rcode
                    .get(&(provider_id.to_owned(), host.to_owned(), qtype))
            {
                return Ok(rcode_response(*rcode));
            }
            match qtype {
                DnsQueryType::A => Ok(a_response(
                    self.doh_a
                        .get(&(provider_id.to_owned(), host.to_owned()))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                )),
                DnsQueryType::Aaaa => Ok(aaaa_response()),
            }
        }

        fn now_us(&mut self) -> u64 {
            self.now_us
        }
    }

    fn two_domains() -> Vec<String> {
        vec!["youtube.com".to_owned(), "discord.com".to_owned()]
    }

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn normal_run_all_match_with_p50_p95() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34), ip4(93, 184, 216, 35)];
        let mut mock = MockDnsBackend::new();
        mock.step_us = 50_000; // system 50 мс
        mock.provider_steps.insert("google".into(), 40_000);
        mock.provider_steps.insert("cloudflare".into(), 35_000);
        mock.provider_steps.insert("quad9".into(), 45_000);
        mock.set_all_a("youtube.com", &public);
        mock.set_all_a("discord.com", &public);
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].resolver, "system");
        assert_eq!(entries[0].kind, DnsResolverKind::System);
        assert_eq!(entries[1].resolver, "dns.google");
        assert_eq!(entries[1].kind, DnsResolverKind::Doh);
        assert_eq!(entries[2].resolver, "cloudflare-dns.com");
        assert_eq!(entries[3].resolver, "dns.quad9.net");
        for entry in &entries {
            assert!(entry.ok, "entry={entry:?}");
            assert!(!entry.mismatch);
            assert!(!entry.spoof_suspect);
            assert!(entry.error.is_none(), "error={:?}", entry.error);
        }
        assert_eq!(entries[0].p50_ms, Some(50.0));
        assert_eq!(entries[0].p95_ms, Some(50.0));
        assert_eq!(entries[1].p50_ms, Some(40.0));
        assert_eq!(entries[2].p50_ms, Some(35.0));
        assert_eq!(entries[3].p50_ms, Some(45.0));
        // 2 домена × 2 типа = 4 запроса на провайдера.
        assert_eq!(mock.system_calls, 4);
        assert_eq!(mock.doh_calls.len(), 12);
        assert_eq!(
            mock.doh_calls[0],
            ("google".into(), "youtube.com".into(), DnsQueryType::A)
        );
        assert_eq!(
            mock.doh_calls[1],
            ("google".into(), "youtube.com".into(), DnsQueryType::Aaaa)
        );
    }

    #[test]
    fn system_poisoned_against_two_agreeing_doh_is_mismatch_and_spoof() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34)];
        let poisoned = [ip4(10, 0, 0, 1)];
        let mut mock = MockDnsBackend::new();
        for domain in ["youtube.com", "discord.com"] {
            mock.system_a.insert(domain.into(), poisoned.to_vec());
            mock.doh_a
                .insert(("google".into(), domain.into()), public.to_vec());
            mock.doh_a
                .insert(("cloudflare".into(), domain.into()), public.to_vec());
            mock.doh_a
                .insert(("quad9".into(), domain.into()), public.to_vec());
        }
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        let system = &entries[0];
        assert!(system.ok);
        assert!(system.mismatch);
        assert!(system.spoof_suspect);
        for entry in &entries[1..] {
            assert!(entry.ok);
            assert!(entry.mismatch, "DoH отличается от system: {entry:?}");
            assert!(!entry.spoof_suspect);
        }
    }

    #[test]
    fn one_lying_doh_is_mismatch_but_not_spoof() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34)];
        let liar = [ip4(93, 184, 216, 99)];
        let mut mock = MockDnsBackend::new();
        for domain in ["youtube.com", "discord.com"] {
            mock.system_a.insert(domain.into(), public.to_vec());
            mock.doh_a
                .insert(("google".into(), domain.into()), public.to_vec());
            mock.doh_a
                .insert(("cloudflare".into(), domain.into()), public.to_vec());
            mock.doh_a
                .insert(("quad9".into(), domain.into()), liar.to_vec());
        }
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        let system = &entries[0];
        assert_eq!(system.resolver, "system");
        assert!(!system.mismatch, "консенсус 2 DoH совпадает с system");
        assert!(!system.spoof_suspect);
        let google = &entries[1];
        let cloudflare = &entries[2];
        let quad9 = &entries[3];
        assert!(!google.mismatch);
        assert!(!cloudflare.mismatch);
        assert!(quad9.mismatch);
        for entry in &entries[1..] {
            assert!(!entry.spoof_suspect);
            assert!(entry.ok);
        }
    }

    #[test]
    fn system_bogus_private_address_flags_spoof_even_with_single_doh() {
        let providers = DnsProvidersFile::new(
            vec![seed_dns_providers()
                .unwrap()
                .provider("google")
                .unwrap()
                .clone()],
            two_domains(),
        );
        let mut mock = MockDnsBackend::new();
        mock.system_a
            .insert("youtube.com".into(), vec![ip4(127, 0, 0, 1)]);
        mock.system_a
            .insert("discord.com".into(), vec![ip4(10, 0, 0, 5)]);
        for domain in ["youtube.com", "discord.com"] {
            mock.doh_a.insert(
                ("google".into(), domain.into()),
                vec![ip4(93, 184, 216, 34)],
            );
        }
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        let system = &entries[0];
        assert!(!system.mismatch, "одного DoH недостаточно для консенсуса");
        assert!(system.spoof_suspect);
        assert!(entries[1].mismatch);
        assert!(!entries[1].spoof_suspect);
    }

    #[test]
    fn provider_errors_rcode_and_servfail_mark_not_ok() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34)];
        let mut mock = MockDnsBackend::new();
        for domain in ["youtube.com", "discord.com"] {
            mock.set_all_a(domain, &public);
        }
        // google — таймаут на всех запросах.
        for domain in ["youtube.com", "discord.com"] {
            for qtype in [DnsQueryType::A, DnsQueryType::Aaaa] {
                mock.doh_fail.insert(
                    ("google".into(), domain.into(), qtype),
                    "таймаут DoH".into(),
                );
            }
        }
        // cloudflare — NXDOMAIN на A youtube.com.
        mock.doh_rcode.insert(
            ("cloudflare".into(), "youtube.com".into(), DnsQueryType::A),
            3,
        );
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        let system = &entries[0];
        assert!(system.ok);
        let google = &entries[1];
        assert!(!google.ok);
        assert_eq!(google.p50_ms, None);
        assert_eq!(google.p95_ms, None);
        assert_eq!(google.error.as_deref(), Some("таймаут DoH"));

        let cloudflare = &entries[2];
        assert!(!cloudflare.ok, "3/4 = 0.75 < 0.8");
        assert_eq!(cloudflare.error.as_deref(), Some("DNS NXDOMAIN"));
        // 3 успешных запроса → p50/p95 посчитаны по успешным.
        assert_eq!(cloudflare.p50_ms, Some(40.0));
        assert_eq!(cloudflare.p95_ms, Some(40.0));

        let quad9 = &entries[3];
        assert!(quad9.ok);
        assert!(quad9.error.is_none());
    }

    #[test]
    fn success_ratio_threshold_and_partial_answers() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34)];
        let mut mock = MockDnsBackend::new();
        for domain in ["youtube.com", "discord.com"] {
            mock.set_all_a(domain, &public);
        }
        // google: 1 ошибка из 4 (AAAА для discord.com) → 3/4 = 0.75.
        mock.doh_fail.insert(
            ("google".into(), "discord.com".into(), DnsQueryType::Aaaa),
            "таймаут DoH".into(),
        );
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &two_domains(),
            &DnsBenchOptions::default(),
        );
        let google = &entries[1];
        assert!(!google.ok);
        assert!(!google.mismatch);
        assert_eq!(google.p50_ms, Some(40.0));
        assert_eq!(google.error.as_deref(), Some("таймаут DoH"));

        // С порогом 0.75 — ok (все 4 запроса выполнены, 3 успешны).
        let mut mock2 = MockDnsBackend::new();
        for domain in ["youtube.com", "discord.com"] {
            mock2.set_all_a(domain, &public);
        }
        mock2.doh_fail.insert(
            ("google".into(), "discord.com".into(), DnsQueryType::Aaaa),
            "таймаут DoH".into(),
        );
        let options = DnsBenchOptions {
            min_success_ratio: 0.75,
            ..DnsBenchOptions::default()
        };
        let entries2 = run_dns_benchmark(&mut mock2, &providers, &two_domains(), &options);
        assert!(entries2[1].ok);
        assert_eq!(entries2[1].error.as_deref(), Some("таймаут DoH"));
    }

    #[test]
    fn budget_exhausted_returns_partial_entries_with_error() {
        let providers = seed_dns_providers().unwrap();
        let public = [ip4(93, 184, 216, 34)];
        let mut mock = MockDnsBackend::new();
        mock.step_us = 400_000; // 400 мс на запрос
        for domain in ["youtube.com", "discord.com"] {
            mock.set_all_a(domain, &public);
        }
        let options = DnsBenchOptions {
            budget_ms: 1000,
            ..DnsBenchOptions::default()
        };
        let entries = run_dns_benchmark(&mut mock, &providers, &two_domains(), &options);
        assert_eq!(entries.len(), 4);
        let system = &entries[0];
        assert!(!system.ok, "частичный прогон не ok");
        assert_eq!(system.p50_ms, Some(400.0));
        let error = system.error.as_deref().unwrap_or("");
        assert!(error.contains("превышен бюджет времени"), "error={error}");
        // Системный успел 3 запроса, дальше бюджет исчерпан.
        assert_eq!(mock.system_calls, 3);
        assert!(mock.doh_calls.is_empty());
        for entry in &entries[1..] {
            assert!(!entry.ok);
            assert_eq!(entry.p50_ms, None);
            assert_eq!(entry.p95_ms, None);
            assert_eq!(entry.error.as_deref(), Some("превышен бюджет времени"));
        }
    }

    #[test]
    fn empty_domains_give_not_ok_entries_without_calls() {
        let providers = seed_dns_providers().unwrap();
        let mut mock = MockDnsBackend::new();
        let entries = run_dns_benchmark(&mut mock, &providers, &[], &DnsBenchOptions::default());
        assert_eq!(entries.len(), 4);
        for entry in &entries {
            assert!(!entry.ok);
            assert!(entry.p50_ms.is_none());
            assert!(entry.p95_ms.is_none());
            assert_eq!(entry.error.as_deref(), Some("нет тестовых доменов"));
        }
        assert_eq!(mock.system_calls, 0);
        assert!(mock.doh_calls.is_empty());
        assert_eq!(entries[0].kind, DnsResolverKind::System);
        assert_eq!(entries[1].kind, DnsResolverKind::Doh);
    }

    #[test]
    fn domains_are_normalized_deduped_and_filtered() {
        let providers = DnsProvidersFile::new(
            vec![seed_dns_providers()
                .unwrap()
                .provider("google")
                .unwrap()
                .clone()],
            vec!["example.com".into()],
        );
        let public = [ip4(93, 184, 216, 34)];
        let mut mock = MockDnsBackend::new();
        mock.system_a.insert("example.com".into(), public.to_vec());
        mock.doh_a
            .insert(("google".into(), "example.com".into()), public.to_vec());
        let domains = vec![
            "  Example.COM. ".to_owned(),
            "example.com".to_owned(),
            "bad domain".to_owned(),
            "1.1.1.1".to_owned(),
            String::new(),
        ];
        let entries =
            run_dns_benchmark(&mut mock, &providers, &domains, &DnsBenchOptions::default());
        assert_eq!(entries.len(), 2);
        assert!(entries[0].ok);
        assert!(entries[1].ok);
        assert_eq!(mock.system_calls, 2);
        assert_eq!(mock.doh_calls.len(), 2);
        assert_eq!(mock.doh_calls[0].1, "example.com");
    }

    #[test]
    fn bogus_ipv4_rule_covers_special_ranges_only() {
        for bogus in [
            ip4(0, 0, 0, 0),
            ip4(0, 1, 2, 3),
            ip4(10, 1, 2, 3),
            ip4(100, 64, 0, 1),
            ip4(100, 127, 255, 255),
            ip4(127, 0, 0, 1),
            ip4(169, 254, 1, 1),
            ip4(172, 16, 0, 1),
            ip4(172, 31, 255, 255),
            ip4(192, 168, 1, 1),
            ip4(224, 0, 0, 1),
            ip4(240, 0, 0, 1),
            ip4(255, 255, 255, 255),
        ] {
            assert!(is_bogus_ipv4(bogus), "{bogus} должен быть bogus");
        }
        for public in [
            ip4(1, 1, 1, 1),
            ip4(8, 8, 8, 8),
            ip4(93, 184, 216, 34),
            ip4(100, 63, 255, 255),
            ip4(100, 128, 0, 1),
            ip4(142, 250, 1, 1),
            ip4(172, 15, 255, 255),
            ip4(172, 32, 0, 1),
            ip4(192, 167, 1, 1),
            ip4(203, 0, 113, 10),
        ] {
            assert!(!is_bogus_ipv4(public), "{public} не должен быть bogus");
        }
    }

    #[test]
    fn truncate_flag_and_error_truncation() {
        let providers = DnsProvidersFile::new(
            vec![seed_dns_providers()
                .unwrap()
                .provider("google")
                .unwrap()
                .clone()],
            vec!["example.com".into()],
        );
        struct TruncMock;
        impl DnsBenchBackend for TruncMock {
            fn system(
                &mut self,
                _host: &str,
                _qtype: DnsQueryType,
                _timeout_ms: u32,
            ) -> Result<Vec<IpAddr>, String> {
                Err(format!("  ошибка\n{}", "я".repeat(300)))
            }
            fn doh(
                &mut self,
                _provider_id: &str,
                _host: &str,
                _qtype: DnsQueryType,
                _timeout_ms: u32,
            ) -> Result<DnsResponse, String> {
                Ok(DnsResponse {
                    id: 1,
                    flags: 0x8380,
                    rcode: 0,
                    truncated: true,
                    question_count: 1,
                    answer_count: 0,
                    answers: Vec::new(),
                })
            }
        }
        let mut mock = TruncMock;
        let entries = run_dns_benchmark(
            &mut mock,
            &providers,
            &["example.com".to_owned()],
            &DnsBenchOptions::default(),
        );
        for entry in &entries {
            assert!(!entry.ok);
            let error = entry.error.as_deref().unwrap();
            assert!(error.chars().count() <= MAX_DNS_ERROR_CHARS);
            assert!(!error.contains('\n'));
        }
        assert!(entries[0].error.as_deref().unwrap().contains("ошибка"));
        assert_eq!(entries[1].error.as_deref(), Some("ответ усечён (TC)"));
    }

    #[test]
    fn options_default_and_clamps() {
        let default = DnsBenchOptions::default();
        assert_eq!(default.timeout_ms, 2500);
        assert_eq!(default.budget_ms, 12_000);
        assert_eq!(default.min_success_ratio, 0.8);
        let low = DnsBenchOptions {
            timeout_ms: 1,
            budget_ms: 1,
            min_success_ratio: -5.0,
        }
        .normalized();
        assert_eq!(low.timeout_ms, MIN_DNS_BENCH_TIMEOUT_MS);
        assert_eq!(low.budget_ms, MIN_DNS_BENCH_BUDGET_MS);
        assert_eq!(low.min_success_ratio, 0.0);
        let high = DnsBenchOptions {
            timeout_ms: u32::MAX,
            budget_ms: u32::MAX,
            min_success_ratio: 5.0,
        }
        .normalized();
        assert_eq!(high.timeout_ms, MAX_DNS_BENCH_TIMEOUT_MS);
        assert_eq!(high.budget_ms, MAX_DNS_BENCH_BUDGET_MS);
        assert_eq!(high.min_success_ratio, 1.0);
        let nan = DnsBenchOptions {
            min_success_ratio: f64::NAN,
            ..DnsBenchOptions::default()
        }
        .normalized();
        assert_eq!(nan.min_success_ratio, DEFAULT_DNS_MIN_SUCCESS_RATIO);
    }

    #[test]
    fn live_backend_delegates_system_and_rejects_unknown_provider() {
        struct MockResolver;
        impl SystemResolver for MockResolver {
            fn resolve(
                &mut self,
                _host: &str,
                qtype: DnsQueryType,
                _timeout_ms: u32,
            ) -> Result<Vec<IpAddr>, String> {
                match qtype {
                    DnsQueryType::A => Ok(vec![IpAddr::V4(ip4(93, 184, 216, 34))]),
                    DnsQueryType::Aaaa => Ok(Vec::new()),
                }
            }
        }
        let providers = seed_dns_providers().unwrap();
        let mut backend = LiveDnsBenchBackend::new(Box::new(MockResolver), &providers);
        let ips = backend
            .system("example.com", DnsQueryType::A, 1000)
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(ip4(93, 184, 216, 34))]);
        let err = backend
            .doh("unknown", "example.com", DnsQueryType::A, 1000)
            .unwrap_err();
        assert!(err.contains("неизвестный DoH-провайдер"));
        // Таймаут в мс передаётся как Duration без паники; сеть не используется,
        // так как провайдер неизвестен.
        assert!(backend.clients.is_empty());
    }
}
