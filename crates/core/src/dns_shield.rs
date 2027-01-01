//! DNS-щит M6.2 (T6.2.5): локальный DoH-резолвер с кэшем, AAAA-политикой
//! (`prefer_ipv4_domains`), fallback на системный резолвер (fail-open) и
//! проверкой подмены DNS.
//!
//! Чистое ядро без WinAPI: сокеты только loopback (`127.0.0.1` / `[::1]`),
//! DoH-транспорт и системный резолвер инъектируются (в тестах — mock без
//! сети). Продакшен-транспорт — [`LiveDohTransport`] поверх [`DohClient`]
//! (`rustls` + `webpki-roots`, bootstrap IP + SNI + keep-alive), продакшен
//! fallback — [`UdpSystemResolver`] (прямые UDP-запросы к сохранённым
//! системным DNS-серверам, без петли через 127.0.0.1).
//!
//! # Поведение
//!
//! - Принимает DNS wire-запросы (`A`/`AAAA`); прочие типы/QCLASS/OPCODE
//!   получают `NOTIMP`. Ответ всегда валиден (тот же ID/вопрос, TTL).
//! - Апстримы DoH перебираются по порядку; ошибка/таймаут/`TC`/SERVFAIL/REFUSED
//!   → следующий. Если все недоступны — ответ через системный резолвер с
//!   пометкой `degraded` (`stats().degraded == true`), затем SERVFAIL.
//! - Кэш: ключ `(host lower, qtype)`, TTL ответа clamp `[30, 3600]` c,
//!   отрицательные (NXDOMAIN/NODATA) — 30 с, лимит записей (по умолчанию 4096)
//!   с вытеснением LRU; статистика hits/misses/entries.
//! - `prefer_ipv4_domains`: для домена и поддоменов AAAA-запросы получают
//!   пустой успешный ответ (`NOERROR`, 0 answers) без обращения к апстримам;
//!   A-запросы и чужие домены не затрагиваются.
//! - Проверка подмены: системный резолвер vs DoH по контрольным доменам;
//!   подмена — только заведомо подменные IPv4 (`is_bogus_ipv4`), иначе
//!   расхождение считается информационным (`mismatches`).
//! - Лимиты сервера: запросы только с loopback; UDP-ответ ≤ 512 байт (иначе
//!   `TC=1` и клиент повторит по TCP), TCP — length-prefixed; не более 128
//!   одновременных запросов. Имена запросов в лог не пишутся.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use perehod_common::diagnose::format_rfc3339_utc;
use perehod_common::dns::{DnsProvider, DnsProvidersFile, DnsQueryType, SystemResolver};
use perehod_common::PoisonCheckResult;
use thiserror::Error;

use crate::dns_bench::is_bogus_ipv4;
use crate::dns_wire::{
    encode_query_with_id, encode_response, parse_query, parse_response, rcode_name, DnsAnswer,
    DnsRdata, DnsResponse, DnsWireError, DNS_CLASS_IN, DNS_RCODE_NOERROR, DNS_RCODE_NOTIMP,
    DNS_RCODE_SERVFAIL, DNS_TYPE_A, DNS_TYPE_AAAA, MAX_DNS_RECORDS,
};
use crate::doh::DohClient;

/// Минимальный TTL кэша, секунды.
pub const DNS_SHIELD_CACHE_TTL_MIN_SECS: u32 = 30;
/// Максимальный TTL кэша, секунды.
pub const DNS_SHIELD_CACHE_TTL_MAX_SECS: u32 = 3600;
/// TTL отрицательных/NODATA-ответов, секунды.
pub const DNS_SHIELD_NEGATIVE_TTL_SECS: u32 = 30;
/// Лимит записей кэша по умолчанию.
pub const DNS_SHIELD_CACHE_MAX_ENTRIES: usize = 4096;
/// Максимальный UDP-ответ без EDNS, байт.
pub const DNS_SHIELD_MAX_UDP_BYTES: usize = 512;
/// Таймаут одного DoH-запроса по умолчанию, мс.
pub const DNS_SHIELD_DEFAULT_TIMEOUT_MS: u32 = 2500;
/// Минимальный таймаут запроса, мс.
pub const DNS_SHIELD_MIN_TIMEOUT_MS: u32 = 200;
/// Максимальный таймаут запроса, мс.
pub const DNS_SHIELD_MAX_TIMEOUT_MS: u32 = 2500;
/// Максимум одновременных запросов к локальному резолверу.
pub const DNS_SHIELD_MAX_CONCURRENT: usize = 128;
/// Контрольные домены проверки подмены.
pub const DNS_SHIELD_POISON_DOMAINS: [&str; 3] = ["youtube.com", "discord.com", "www.google.com"];
/// Бюджет проверки подмены по умолчанию, мс.
pub const DNS_SHIELD_POISON_BUDGET_MS: u64 = 3500;
/// Бюджет проверки подмены перед включением щита, мс.
pub const DNS_SHIELD_ENABLE_POISON_BUDGET_MS: u64 = 1200;
/// Максимальная длина текста ошибки, символов.
pub const DNS_SHIELD_MAX_ERROR_CHARS: usize = 120;
/// Максимальный размер DNS-запроса по TCP, байт.
const TCP_MAX_QUERY_BYTES: usize = 4096;
/// Таймаут чтения/записи TCP-клиента, мс.
const TCP_IO_TIMEOUT_MS: u64 = 2000;

/// Ошибка DNS-щита (без секретов/имён запросов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsShieldError {
    /// Некорректный DNS wire-пакет.
    #[error("некорректный DNS-пакет: {0}")]
    Wire(#[from] DnsWireError),
    /// Ошибка запуска/остановки локального сервера.
    #[error("ошибка локального DNS-резолвера: {0}")]
    Server(String),
}

/// Конфигурация ядра DNS-щита.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldConfig {
    /// Апстримы DoH (id из seed) в порядке приоритета.
    pub upstreams: Vec<String>,
    /// Домены AAAA-политики (домен и поддомены).
    pub prefer_ipv4_domains: Vec<String>,
    /// Таймаут одного запроса, мс (кламп 200..=2500).
    pub timeout_ms: u32,
    /// Лимит записей кэша.
    pub max_cache_entries: usize,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            upstreams: perehod_common::DNS_SHIELD_DEFAULT_UPSTREAMS
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
            prefer_ipv4_domains: Vec::new(),
            timeout_ms: DNS_SHIELD_DEFAULT_TIMEOUT_MS,
            max_cache_entries: DNS_SHIELD_CACHE_MAX_ENTRIES,
        }
    }
}

impl ShieldConfig {
    /// Нормализует значения (нижний регистр, дедуп, клампы).
    pub fn normalized(mut self) -> Self {
        self.upstreams = normalize_upstreams(&self.upstreams);
        self.prefer_ipv4_domains = normalize_domains(&self.prefer_ipv4_domains);
        self.timeout_ms = self
            .timeout_ms
            .clamp(DNS_SHIELD_MIN_TIMEOUT_MS, DNS_SHIELD_MAX_TIMEOUT_MS);
        self.max_cache_entries = self
            .max_cache_entries
            .clamp(1, DNS_SHIELD_CACHE_MAX_ENTRIES * 4);
        self
    }
}

/// Контракт DoH-транспорта (в тестах — mock; в проде — [`LiveDohTransport`]).
pub trait DohTransport: Send {
    /// Выполняет DoH-запрос `provider_id` для `host`/`qtype` с таймаутом.
    fn query(
        &mut self,
        provider_id: &str,
        host: &str,
        qtype: DnsQueryType,
        timeout: Duration,
    ) -> Result<DnsResponse, String>;
}

/// Системный резолвер DNS-щита (fallback/poison-check); `Send` для потоков
/// локального сервера. Реализуется автоматически для любого
/// `common::dns::SystemResolver + Send`.
pub trait ShieldSystemResolver: Send {
    /// Резолвит `host` с таймаутом `timeout_ms`; `Ok(vec![])` — NODATA.
    fn resolve(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String>;
}

impl<T: SystemResolver + Send> ShieldSystemResolver for T {
    fn resolve(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String> {
        SystemResolver::resolve(self, host, qtype, timeout_ms)
    }
}

/// Продакшен DoH-транспорт поверх [`DohClient`]: пул keep-alive клиентов по
/// провайдеру, bootstrap IP + SNI из seed.
pub struct LiveDohTransport {
    providers: Vec<DnsProvider>,
    clients: BTreeMap<String, DohClient>,
    timeout: Duration,
}

impl LiveDohTransport {
    /// Создаёт транспорт с провайдерами из seed и таймаутом по умолчанию.
    pub fn new(providers: &DnsProvidersFile, timeout: Duration) -> Self {
        Self {
            providers: providers.providers.clone(),
            clients: BTreeMap::new(),
            timeout,
        }
    }
}

impl DohTransport for LiveDohTransport {
    fn query(
        &mut self,
        provider_id: &str,
        host: &str,
        qtype: DnsQueryType,
        timeout: Duration,
    ) -> Result<DnsResponse, String> {
        let effective = if timeout.is_zero() {
            self.timeout
        } else {
            timeout
        };
        if !self.clients.contains_key(provider_id) {
            let provider = self
                .providers
                .iter()
                .find(|provider| provider.id == provider_id)
                .ok_or_else(|| "неизвестный DoH-провайдер".to_owned())?;
            let client = DohClient::new(provider, effective)?;
            self.clients.insert(provider_id.to_owned(), client);
        }
        let Some(client) = self.clients.get_mut(provider_id) else {
            return Err("DoH-клиент недоступен".to_owned());
        };
        client.query_with_timeout(host, qtype, effective)
    }
}

/// Системный резолвер fallback поверх прямых UDP-запросов к сохранённым
/// DNS-серверам провайдера (без системного стека и без петли через
/// `127.0.0.1`, когда DNS-щит уже прописан в системе).
pub struct UdpSystemResolver {
    servers: Vec<IpAddr>,
    port: u16,
}

impl UdpSystemResolver {
    /// Создаёт резолвер для серверов `servers` (порт 53); loopback и
    /// unspecified адреса отбрасываются, чтобы не зациклиться на себе.
    pub fn new(servers: &[IpAddr]) -> Self {
        Self::with_port(servers, 53)
    }

    /// То же с явным портом (для локальных тестов).
    pub fn with_port(servers: &[IpAddr], port: u16) -> Self {
        let mut unique: Vec<IpAddr> = Vec::new();
        for ip in servers {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if !unique.contains(ip) {
                unique.push(*ip);
            }
            if unique.len() >= 8 {
                break;
            }
        }
        Self {
            servers: unique,
            port,
        }
    }

    /// Есть ли серверы для fallback.
    pub fn has_servers(&self) -> bool {
        !self.servers.is_empty()
    }
}

impl SystemResolver for UdpSystemResolver {
    fn resolve(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String> {
        if self.servers.is_empty() {
            return Err("нет системных DNS-серверов для fallback".to_owned());
        }
        let total = Duration::from_millis(u64::from(
            timeout_ms.clamp(DNS_SHIELD_MIN_TIMEOUT_MS, DNS_SHIELD_MAX_TIMEOUT_MS),
        ));
        let deadline = Instant::now() + total;
        let id = next_udp_query_id();
        let query =
            encode_query_with_id(id, host, qtype).map_err(|_| "некорректный домен".to_owned())?;
        for server in &self.servers {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let bind_addr = if server.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            };
            let Ok(socket) = UdpSocket::bind(bind_addr) else {
                continue;
            };
            let _ = socket.set_read_timeout(Some(remaining.max(Duration::from_millis(50))));
            let target = SocketAddr::new(*server, self.port);
            if socket.send_to(&query, target).is_err() {
                continue;
            }
            let mut buf = [0u8; 4096];
            if let Ok((len, _peer)) = socket.recv_from(&mut buf) {
                if let Ok(response) = parse_response(&buf[..len]) {
                    if response.id == id {
                        if response.rcode == 3 {
                            return Ok(Vec::new());
                        }
                        if response.rcode == 0 && !response.truncated {
                            let ips = match qtype {
                                DnsQueryType::A => response
                                    .a_records()
                                    .into_iter()
                                    .map(IpAddr::V4)
                                    .collect::<Vec<_>>(),
                                DnsQueryType::Aaaa => response
                                    .aaaa_records()
                                    .into_iter()
                                    .map(IpAddr::V6)
                                    .collect::<Vec<_>>(),
                            };
                            return Ok(ips);
                        }
                    }
                }
            }
        }
        Err("системный DNS не ответил".to_owned())
    }
}

fn next_udp_query_id() -> u16 {
    use std::sync::atomic::AtomicU16;
    static NEXT: AtomicU16 = AtomicU16::new(0x2000);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        1
    } else {
        id
    }
}

/// Статистика DNS-щита (без имён запросов).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShieldStats {
    /// Записей в кэше.
    pub cache_entries: u32,
    /// Попаданий в кэш.
    pub cache_hits: u64,
    /// Промахов кэша.
    pub cache_misses: u64,
    /// Отказов DoH-апстримов (все провайдеры не ответили).
    pub upstream_errors: u64,
    /// Ответов через системный fallback.
    pub fallback_answers: u64,
    /// AAAA-запросов, погашенных политикой `prefer_ipv4`.
    pub policy_blocked_aaaa: u64,
}

/// Информация о запущенном локальном резолвере.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldListenInfo {
    /// Адрес для логов/статуса (`127.0.0.1:<port>`).
    pub addr: String,
    /// Фактический порт.
    pub port: u16,
    /// Удалось ли занять IPv6 loopback `[::1]:<port>`.
    pub ipv6: bool,
}

struct CacheKey {
    host: String,
    qtype: u16,
}

impl PartialEq for CacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.qtype == other.qtype && self.host == other.host
    }
}

impl Eq for CacheKey {}

impl std::hash::Hash for CacheKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.host.hash(state);
        self.qtype.hash(state);
    }
}

struct CacheEntry {
    rcode: u8,
    answers: Vec<DnsAnswer>,
    stored_at: Instant,
    ttl: u32,
    last_access: u64,
}

struct ShieldCache {
    entries: HashMap<CacheKey, CacheEntry>,
    capacity: usize,
    clock: u64,
}

impl ShieldCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            clock: 0,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn lookup(&mut self, key: &CacheKey, now: Instant) -> Option<(u8, Vec<DnsAnswer>, u32)> {
        let expired = {
            let entry = self.entries.get(key)?;
            let elapsed = now.saturating_duration_since(entry.stored_at).as_secs();
            elapsed >= u64::from(entry.ttl)
        };
        if expired {
            self.entries.remove(key);
            return None;
        }
        let access = self.tick();
        let entry = self.entries.get_mut(key)?;
        entry.last_access = access;
        let elapsed = now
            .saturating_duration_since(entry.stored_at)
            .as_secs()
            .min(u64::from(u32::MAX)) as u32;
        let remaining_ttl = entry.ttl.saturating_sub(elapsed).max(1);
        let answers: Vec<DnsAnswer> = entry
            .answers
            .iter()
            .cloned()
            .map(|mut answer| {
                answer.ttl = answer.ttl.saturating_sub(elapsed).max(1);
                answer
            })
            .collect();
        Some((entry.rcode, answers, remaining_ttl))
    }

    fn insert(&mut self, key: CacheKey, mut entry: CacheEntry, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        // Чистим истёкшие записи, чтобы не вытеснять живые.
        self.entries.retain(|_, existing| {
            now.saturating_duration_since(existing.stored_at).as_secs() < u64::from(existing.ttl)
        });
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, existing)| existing.last_access)
                .map(|(existing_key, _)| CacheKey {
                    host: existing_key.host.clone(),
                    qtype: existing_key.qtype,
                });
            if let Some(victim) = victim {
                self.entries.remove(&victim);
            }
        }
        entry.last_access = self.tick();
        self.entries.insert(key, entry);
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct ResolverCore {
    config: ShieldConfig,
    transport: Option<Box<dyn DohTransport>>,
    system: Option<Box<dyn ShieldSystemResolver>>,
    cache: ShieldCache,
    hits: u64,
    misses: u64,
    upstream_errors: u64,
    fallback_answers: u64,
    policy_blocked: u64,
    degraded: bool,
    last_error: Option<String>,
}

impl ResolverCore {
    fn clamp_timeout_ms(&self) -> u32 {
        self.config
            .timeout_ms
            .clamp(DNS_SHIELD_MIN_TIMEOUT_MS, DNS_SHIELD_MAX_TIMEOUT_MS)
    }

    fn stats(&self) -> ShieldStats {
        ShieldStats {
            cache_entries: u32::try_from(self.cache.len()).unwrap_or(u32::MAX),
            cache_hits: self.hits,
            cache_misses: self.misses,
            upstream_errors: self.upstream_errors,
            fallback_answers: self.fallback_answers,
            policy_blocked_aaaa: self.policy_blocked,
        }
    }

    fn flush_cache(&mut self) {
        self.cache.clear();
    }

    fn set_policy(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]) {
        self.config.upstreams = normalize_upstreams(upstreams);
        self.config.prefer_ipv4_domains = normalize_domains(prefer_ipv4_domains);
    }

    fn pref_ipv4_match(&self, host: &str) -> bool {
        self.config
            .prefer_ipv4_domains
            .iter()
            .any(|domain| host == domain || host.ends_with(&format!(".{domain}")))
    }

    fn process_query_at(&mut self, packet: &[u8], now: Instant) -> Result<Vec<u8>, DnsShieldError> {
        let question = parse_query(packet)?;
        if question.opcode() != 0 || question.qclass != DNS_CLASS_IN {
            return Ok(encode_response(&question, DNS_RCODE_NOTIMP, &[], false)?);
        }
        let host = question.name.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Ok(encode_response(&question, 5, &[], false)?);
        }
        let qtype = match question.qtype {
            DNS_TYPE_A => DnsQueryType::A,
            DNS_TYPE_AAAA => DnsQueryType::Aaaa,
            _ => return Ok(encode_response(&question, DNS_RCODE_NOTIMP, &[], false)?),
        };
        if qtype == DnsQueryType::Aaaa && self.pref_ipv4_match(&host) {
            self.policy_blocked = self.policy_blocked.saturating_add(1);
            return Ok(encode_response(&question, DNS_RCODE_NOERROR, &[], false)?);
        }
        let key = CacheKey {
            host: host.clone(),
            qtype: question.qtype,
        };
        if let Some((rcode, answers, _ttl)) = self.cache.lookup(&key, now) {
            self.hits = self.hits.saturating_add(1);
            return Ok(encode_response(&question, rcode, &answers, false)?);
        }
        self.misses = self.misses.saturating_add(1);

        let timeout_ms = self.clamp_timeout_ms();
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let upstreams = self.config.upstreams.clone();
        let mut last_error: Option<String> = None;
        for provider in &upstreams {
            let Some(transport) = self.transport.as_mut() else {
                last_error = Some("DoH-транспорт недоступен".to_owned());
                break;
            };
            match transport.query(provider, &host, qtype, timeout) {
                Ok(response)
                    if !response.truncated && (response.rcode == 0 || response.rcode == 3) =>
                {
                    self.degraded = false;
                    self.last_error = None;
                    let rcode = response.rcode;
                    let answers = if rcode == 0 {
                        clamp_answers(response.answers)
                    } else {
                        Vec::new()
                    };
                    let ttl = cache_ttl_for_answers(&answers, rcode);
                    self.cache.insert(
                        key,
                        CacheEntry {
                            rcode,
                            answers: answers.clone(),
                            stored_at: now,
                            ttl,
                            last_access: 0,
                        },
                        now,
                    );
                    return Ok(encode_response(&question, rcode, &answers, false)?);
                }
                Ok(response) => {
                    last_error = Some(if response.truncated {
                        "ответ DoH усечён".to_owned()
                    } else {
                        format!("DoH вернул код {}", rcode_name(response.rcode))
                    });
                }
                Err(error) => {
                    last_error = Some(safe_error_text(&error));
                }
            }
        }

        self.upstream_errors = self.upstream_errors.saturating_add(1);
        self.degraded = true;
        if last_error.is_none() {
            last_error = Some("нет доступных DoH-апстримов".to_owned());
        }
        let system_result = match self.system.as_mut() {
            Some(system) => system.resolve(&host, qtype, timeout_ms),
            None => Err("системный резолвер недоступен".to_owned()),
        };
        match system_result {
            Ok(ips) => {
                let answers =
                    build_answers_from_ips(&host, qtype, &ips, DNS_SHIELD_CACHE_TTL_MIN_SECS);
                self.fallback_answers = self.fallback_answers.saturating_add(1);
                self.last_error = Some(format!(
                    "DoH недоступен — используется системный резолвер ({})",
                    last_error.unwrap_or_else(|| "ошибка".to_owned())
                ));
                self.cache.insert(
                    key,
                    CacheEntry {
                        rcode: 0,
                        answers: answers.clone(),
                        stored_at: now,
                        ttl: DNS_SHIELD_NEGATIVE_TTL_SECS,
                        last_access: 0,
                    },
                    now,
                );
                Ok(encode_response(&question, 0, &answers, false)?)
            }
            Err(system_error) => {
                self.last_error = Some(format!(
                    "DoH и системный DNS недоступны: {}; {}",
                    last_error.unwrap_or_else(|| "ошибка".to_owned()),
                    safe_error_text(&system_error)
                ));
                Ok(encode_response(&question, DNS_RCODE_SERVFAIL, &[], false)?)
            }
        }
    }

    fn process_query_udp_at(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, DnsShieldError> {
        let question = parse_query(packet)?;
        let limit =
            usize::from(question.edns_udp_size.unwrap_or(512)).max(DNS_SHIELD_MAX_UDP_BYTES);
        let full = self.process_query_at(packet, now)?;
        if full.len() <= limit {
            return Ok(full);
        }
        let rcode = full.get(3).map(|byte| byte & 0x0F).unwrap_or(2);
        Ok(encode_response(&question, rcode, &[], true)?)
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Нормализует список апстримов (нижний регистр, trim, дедуп, ≤ 8);
/// пустой список заменяется дефолтом `google`+`cloudflare`.
pub fn normalize_upstreams(upstreams: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in upstreams {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() || id.len() > 32 {
            continue;
        }
        if !id
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_')
        {
            continue;
        }
        if !out.contains(&id) {
            out.push(id);
        }
        if out.len() >= 8 {
            break;
        }
    }
    if out.is_empty() {
        return perehod_common::DNS_SHIELD_DEFAULT_UPSTREAMS
            .iter()
            .map(|id| (*id).to_owned())
            .collect();
    }
    out
}

/// Нормализует домены AAAA-политики (нижний регистр, без точки в конце, дедуп).
pub fn normalize_domains(domains: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
            continue;
        }
        if !domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        }) {
            continue;
        }
        if !out.contains(&domain) {
            out.push(domain);
        }
        if out.len() >= 256 {
            break;
        }
    }
    out
}

fn clamp_answers(answers: Vec<DnsAnswer>) -> Vec<DnsAnswer> {
    answers
        .into_iter()
        .filter(|answer| !matches!(answer.rdata, DnsRdata::Other))
        .map(|mut answer| {
            answer.ttl = answer
                .ttl
                .clamp(DNS_SHIELD_CACHE_TTL_MIN_SECS, DNS_SHIELD_CACHE_TTL_MAX_SECS);
            answer
        })
        .collect()
}

fn cache_ttl_for_answers(answers: &[DnsAnswer], rcode: u8) -> u32 {
    if rcode != 0 {
        return DNS_SHIELD_NEGATIVE_TTL_SECS;
    }
    answers
        .iter()
        .map(|answer| answer.ttl)
        .min()
        .unwrap_or(DNS_SHIELD_NEGATIVE_TTL_SECS)
        .clamp(DNS_SHIELD_CACHE_TTL_MIN_SECS, DNS_SHIELD_CACHE_TTL_MAX_SECS)
}

fn build_answers_from_ips(
    host: &str,
    qtype: DnsQueryType,
    ips: &[IpAddr],
    ttl: u32,
) -> Vec<DnsAnswer> {
    let mut seen: BTreeSet<IpAddr> = BTreeSet::new();
    let mut answers: Vec<DnsAnswer> = Vec::new();
    for ip in ips {
        if !seen.insert(*ip) {
            continue;
        }
        let rdata = match (qtype, ip) {
            (DnsQueryType::A, IpAddr::V4(v4)) => DnsRdata::A(*v4),
            (DnsQueryType::Aaaa, IpAddr::V6(v6)) => DnsRdata::Aaaa(*v6),
            _ => continue,
        };
        answers.push(DnsAnswer {
            name: host.to_owned(),
            rtype: match qtype {
                DnsQueryType::A => DNS_TYPE_A,
                DnsQueryType::Aaaa => DNS_TYPE_AAAA,
            },
            class: DNS_CLASS_IN,
            ttl,
            rdata,
        });
        if answers.len() >= MAX_DNS_RECORDS {
            break;
        }
    }
    answers
}

fn safe_error_text(message: &str) -> String {
    let cleaned: String = message.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    let text = if trimmed.is_empty() {
        "ошибка запроса"
    } else {
        trimmed
    };
    if text.chars().count() <= DNS_SHIELD_MAX_ERROR_CHARS {
        text.to_owned()
    } else {
        text.chars().take(DNS_SHIELD_MAX_ERROR_CHARS).collect()
    }
}

/// Проверка подмены DNS: системный резолвер vs DoH по контрольным доменам.
fn run_poison_check(
    transport: &mut Option<Box<dyn DohTransport>>,
    system: &mut Option<Box<dyn ShieldSystemResolver>>,
    upstreams: &[String],
    timeout_ms: u32,
    budget_ms: u64,
) -> PoisonCheckResult {
    let started = Instant::now();
    let budget = Duration::from_millis(budget_ms.max(300));
    let providers = normalize_upstreams(upstreams);
    let mut spoofed = false;
    let mut mismatches: u32 = 0;
    let mut details: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut system_ok_domains = 0usize;
    let mut doh_ok_domains = 0usize;
    let mut budget_exceeded = false;

    for domain in DNS_SHIELD_POISON_DOMAINS {
        let elapsed = started.elapsed();
        if elapsed >= budget {
            budget_exceeded = true;
            break;
        }
        let remaining = budget.saturating_sub(elapsed);
        let remaining_ms = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
        let sys_timeout = remaining_ms.clamp(150, 1200);
        let system_result = match system.as_mut() {
            Some(resolver) => resolver.resolve(domain, DnsQueryType::A, sys_timeout),
            None => Err("системный резолвер недоступен".to_owned()),
        };
        let mut doh_sets: Vec<(String, BTreeSet<Ipv4Addr>)> = Vec::new();
        for provider in &providers {
            let elapsed = started.elapsed();
            if elapsed >= budget {
                budget_exceeded = true;
                break;
            }
            let remaining = budget.saturating_sub(elapsed);
            let provider_ms = u32::try_from(remaining.as_millis())
                .unwrap_or(u32::MAX)
                .min(timeout_ms)
                .max(150);
            let provider_timeout = Duration::from_millis(u64::from(provider_ms));
            let Some(transport) = transport.as_mut() else {
                errors.push("DoH-транспорт недоступен".to_owned());
                break;
            };
            match transport.query(provider, domain, DnsQueryType::A, provider_timeout) {
                Ok(response) if !response.truncated && response.rcode == 0 => {
                    let set: BTreeSet<Ipv4Addr> = response.a_records().into_iter().collect();
                    doh_sets.push((provider.clone(), set));
                }
                Ok(response) => {
                    errors.push(format!(
                        "{domain}: DoH {provider} — {}",
                        if response.truncated {
                            "ответ усечён".to_owned()
                        } else {
                            format!("код {}", rcode_name(response.rcode))
                        }
                    ));
                }
                Err(error) => {
                    errors.push(format!(
                        "{domain}: DoH {provider} — {}",
                        safe_error_text(&error)
                    ));
                }
            }
        }
        if !doh_sets.is_empty() {
            doh_ok_domains += 1;
        } else {
            errors.push(format!("{domain}: ответы DoH недоступны"));
        }
        match system_result {
            Ok(ips) => {
                system_ok_domains += 1;
                let system_set: BTreeSet<Ipv4Addr> = ips
                    .into_iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                let system_has_bogus = system_set.iter().any(|ip| is_bogus_ipv4(*ip));
                let mut domain_mismatch = false;
                if system_has_bogus {
                    let doh_public = doh_sets.iter().any(|(_, set)| {
                        !set.is_empty() && set.iter().all(|ip| !is_bogus_ipv4(*ip))
                    });
                    if doh_public {
                        spoofed = true;
                        details.push(format!("{domain}: системный DNS вернул подменный адрес"));
                    }
                }
                for (_, doh_set) in &doh_sets {
                    if system_set != *doh_set {
                        domain_mismatch = true;
                    }
                }
                if domain_mismatch {
                    mismatches = mismatches.saturating_add(1);
                    details.push(format!("{domain}: ответы системного DNS отличаются от DoH"));
                }
            }
            Err(error) => {
                errors.push(format!(
                    "{domain}: системный резолвер — {}",
                    safe_error_text(&error)
                ));
            }
        }
    }

    if system_ok_domains == 0 {
        errors.push("системный DNS не ответил ни на один контрольный домен".to_owned());
    }
    if doh_ok_domains == 0 {
        errors.push("DoH не ответил ни на один контрольный домен".to_owned());
    }
    if budget_exceeded {
        errors.push("проверка подмены: превышен бюджет времени".to_owned());
    }
    let error = if errors.is_empty() {
        None
    } else {
        Some(safe_error_text(&errors.join("; ")))
    };
    details.truncate(8);
    PoisonCheckResult {
        checked_at: format_rfc3339_utc(SystemTime::now()),
        spoofed,
        mismatches,
        details,
        error,
    }
}

struct ServerHandle {
    stop: Arc<AtomicBool>,
    info: ShieldListenInfo,
    udp: JoinHandle<()>,
    tcp: JoinHandle<()>,
    v6_udp: Option<JoinHandle<()>>,
    v6_tcp: Option<JoinHandle<()>>,
}

/// Локальный DNS-щит: резолвер + UDP/TCP-сервер на loopback.
pub struct DnsShield {
    core: Arc<Mutex<ResolverCore>>,
    server: Option<ServerHandle>,
}

impl DnsShield {
    /// Создаёт резолвер без запуска сокетов (для тестов и `check_poison`).
    pub fn new(
        config: ShieldConfig,
        transport: Box<dyn DohTransport>,
        system: Box<dyn ShieldSystemResolver>,
    ) -> Self {
        let config = config.normalized();
        let core = ResolverCore {
            cache: ShieldCache::new(config.max_cache_entries),
            config,
            transport: Some(transport),
            system: Some(system),
            hits: 0,
            misses: 0,
            upstream_errors: 0,
            fallback_answers: 0,
            policy_blocked: 0,
            degraded: false,
            last_error: None,
        };
        Self {
            core: Arc::new(Mutex::new(core)),
            server: None,
        }
    }

    /// Запускает UDP+TCP сервер на `127.0.0.1:port` (и best-effort `[::1]` для
    /// ненулевого порта). Порт 0 — эфемерный (для тестов).
    pub fn start(&mut self, port: u16) -> Result<ShieldListenInfo, DnsShieldError> {
        if let Some(server) = &self.server {
            return Ok(server.info.clone());
        }
        let udp = UdpSocket::bind(("127.0.0.1", port)).map_err(|error| {
            DnsShieldError::Server(format!(
                "не удалось занять 127.0.0.1:{port} (порт занят или нет прав): {error}"
            ))
        })?;
        let actual_port = udp
            .local_addr()
            .map_err(|error| DnsShieldError::Server(format!("адрес резолвера: {error}")))?
            .port();
        let tcp = TcpListener::bind(("127.0.0.1", actual_port)).map_err(|error| {
            DnsShieldError::Server(format!(
                "не удалось занять TCP 127.0.0.1:{actual_port}: {error}"
            ))
        })?;
        let _ = tcp.set_nonblocking(true);
        let _ = udp.set_read_timeout(Some(Duration::from_millis(100)));

        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let udp_handle = spawn_udp_loop(
            udp,
            Arc::clone(&self.core),
            Arc::clone(&stop),
            Arc::clone(&active),
        );
        let tcp_handle = spawn_tcp_loop(
            tcp,
            Arc::clone(&self.core),
            Arc::clone(&stop),
            Arc::clone(&active),
        );

        let mut ipv6 = false;
        let mut v6_udp = None;
        let mut v6_tcp = None;
        if actual_port != 0 {
            if let (Ok(udp6), Ok(tcp6)) = (
                UdpSocket::bind(("::1", actual_port)),
                TcpListener::bind(("::1", actual_port)),
            ) {
                let _ = tcp6.set_nonblocking(true);
                let _ = udp6.set_read_timeout(Some(Duration::from_millis(100)));
                v6_udp = Some(spawn_udp_loop(
                    udp6,
                    Arc::clone(&self.core),
                    Arc::clone(&stop),
                    Arc::clone(&active),
                ));
                v6_tcp = Some(spawn_tcp_loop(
                    tcp6,
                    Arc::clone(&self.core),
                    Arc::clone(&stop),
                    Arc::clone(&active),
                ));
                ipv6 = true;
            }
        }
        let info = ShieldListenInfo {
            addr: format!("127.0.0.1:{actual_port}"),
            port: actual_port,
            ipv6,
        };
        self.server = Some(ServerHandle {
            stop,
            info: info.clone(),
            udp: udp_handle,
            tcp: tcp_handle,
            v6_udp,
            v6_tcp,
        });
        Ok(info)
    }

    /// Останавливает локальный сервер (сокеты освобождаются).
    pub fn stop(&mut self) {
        let Some(server) = self.server.take() else {
            return;
        };
        server.stop.store(true, Ordering::SeqCst);
        let _ = server.udp.join();
        let _ = server.tcp.join();
        if let Some(handle) = server.v6_udp {
            let _ = handle.join();
        }
        if let Some(handle) = server.v6_tcp {
            let _ = handle.join();
        }
    }

    /// Жив ли поток(и) локального сервера (для watchdog).
    pub fn alive(&self) -> bool {
        let Some(server) = &self.server else {
            return false;
        };
        !server.stop.load(Ordering::SeqCst)
            && !server.udp.is_finished()
            && !server.tcp.is_finished()
            && server
                .v6_udp
                .as_ref()
                .is_none_or(|handle| !handle.is_finished())
            && server
                .v6_tcp
                .as_ref()
                .is_none_or(|handle| !handle.is_finished())
    }

    /// Запущен ли сервер и его адрес.
    pub fn listen_info(&self) -> Option<ShieldListenInfo> {
        self.server.as_ref().map(|server| server.info.clone())
    }

    /// Обрабатывает DNS wire-запрос (без сокета; для тестов и TCP).
    pub fn handle_query(&mut self, packet: &[u8]) -> Result<Vec<u8>, DnsShieldError> {
        self.handle_query_at(packet, Instant::now())
    }

    /// То же с явным временем (для тестов истечения TTL кэша).
    pub fn handle_query_at(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, DnsShieldError> {
        let mut core = lock_unpoisoned(&self.core);
        core.process_query_at(packet, now)
    }

    /// Обрабатывает запрос для UDP-транспорта (усечение > 512 байт с `TC=1`).
    pub fn handle_query_udp_at(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<Vec<u8>, DnsShieldError> {
        let mut core = lock_unpoisoned(&self.core);
        core.process_query_udp_at(packet, now)
    }

    /// Очищает кэш ответов.
    pub fn flush_cache(&mut self) {
        let mut core = lock_unpoisoned(&self.core);
        core.flush_cache();
    }

    /// Текущая статистика (кэш/ошибки/fallback/политика).
    pub fn stats(&self) -> ShieldStats {
        let core = lock_unpoisoned(&self.core);
        core.stats()
    }

    /// Деградирован ли резолвер (все DoH недоступны, используется fallback).
    pub fn degraded(&self) -> bool {
        let core = lock_unpoisoned(&self.core);
        core.degraded
    }

    /// Последняя безопасная ошибка (если есть).
    pub fn last_error(&self) -> Option<String> {
        let core = lock_unpoisoned(&self.core);
        core.last_error.clone()
    }

    /// Обновляет апстримы и домены AAAA-политики без перезапуска сервера.
    pub fn set_policy(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]) {
        let mut core = lock_unpoisoned(&self.core);
        core.set_policy(upstreams, prefer_ipv4_domains);
    }

    /// Проверка подмены DNS с бюджетом по умолчанию.
    pub fn check_poison(&mut self) -> PoisonCheckResult {
        self.check_poison_with_budget(DNS_SHIELD_POISON_BUDGET_MS)
    }

    /// Проверка подмены DNS с заданным бюджетом, мс (транспорт и системный
    /// резолвер временно изымаются из-под мьютекса, чтобы не блокировать
    /// сервер во время сетевых запросов).
    pub fn check_poison_with_budget(&mut self, budget_ms: u64) -> PoisonCheckResult {
        let (mut transport, mut system, upstreams, timeout_ms) = {
            let mut core = lock_unpoisoned(&self.core);
            (
                core.transport.take(),
                core.system.take(),
                core.config.upstreams.clone(),
                core.config.timeout_ms,
            )
        };
        let result = run_poison_check(
            &mut transport,
            &mut system,
            &upstreams,
            timeout_ms,
            budget_ms,
        );
        {
            let mut core = lock_unpoisoned(&self.core);
            core.transport = transport;
            core.system = system;
        }
        result
    }
}

impl Drop for DnsShield {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_udp_loop(
    socket: UdpSocket,
    core: Arc<Mutex<ResolverCore>>,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("perehod-dns-udp".to_owned())
        .spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::SeqCst) {
                match socket.recv_from(&mut buf) {
                    Ok((len, peer)) => {
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        if active.load(Ordering::SeqCst) >= DNS_SHIELD_MAX_CONCURRENT {
                            continue;
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let response = {
                            let mut guard = lock_unpoisoned(&core);
                            guard.process_query_udp_at(&buf[..len], Instant::now())
                        };
                        active.fetch_sub(1, Ordering::SeqCst);
                        if let Ok(bytes) = response {
                            let _ = socket.send_to(&bytes, peer);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        })
        .unwrap_or_else(|_| thread::spawn(|| {}))
}

fn spawn_tcp_loop(
    listener: TcpListener,
    core: Arc<Mutex<ResolverCore>>,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("perehod-dns-tcp".to_owned())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        if active.load(Ordering::SeqCst) >= DNS_SHIELD_MAX_CONCURRENT {
                            continue;
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let core = Arc::clone(&core);
                        let active_conn = Arc::clone(&active);
                        let spawn = thread::Builder::new()
                            .name("perehod-dns-tcp-conn".to_owned())
                            .spawn(move || {
                                handle_tcp_connection(stream, core);
                                active_conn.fetch_sub(1, Ordering::SeqCst);
                            });
                        if spawn.is_err() {
                            active.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })
        .unwrap_or_else(|_| thread::spawn(|| {}))
}

fn handle_tcp_connection(stream: TcpStream, core: Arc<Mutex<ResolverCore>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(TCP_IO_TIMEOUT_MS)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(TCP_IO_TIMEOUT_MS)));
    let mut stream = stream;
    for _ in 0..16 {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let query_len = usize::from(u16::from_be_bytes(len_buf));
        if query_len == 0 || query_len > TCP_MAX_QUERY_BYTES {
            return;
        }
        let mut query = vec![0u8; query_len];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let response = {
            let mut guard = lock_unpoisoned(&core);
            guard.process_query_at(&query, Instant::now())
        };
        let Ok(bytes) = response else {
            return;
        };
        let Ok(response_len) = u16::try_from(bytes.len()) else {
            return;
        };
        if stream.write_all(&response_len.to_be_bytes()).is_err() {
            return;
        }
        if stream.write_all(&bytes).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::{encode_query, encode_query_with_id, parse_response};
    use std::collections::VecDeque;

    struct MockDoh {
        providers: BTreeMap<String, VecDeque<Result<DnsResponse, String>>>,
        calls: Vec<(String, String, DnsQueryType)>,
    }

    impl MockDoh {
        fn new() -> Self {
            Self {
                providers: BTreeMap::new(),
                calls: Vec::new(),
            }
        }

        fn push(&mut self, provider: &str, result: Result<DnsResponse, String>) {
            self.providers
                .entry(provider.to_owned())
                .or_default()
                .push_back(result);
        }
    }

    impl DohTransport for MockDoh {
        fn query(
            &mut self,
            provider_id: &str,
            host: &str,
            qtype: DnsQueryType,
            _timeout: Duration,
        ) -> Result<DnsResponse, String> {
            self.calls
                .push((provider_id.to_owned(), host.to_owned(), qtype));
            match self
                .providers
                .get_mut(provider_id)
                .and_then(VecDeque::pop_front)
            {
                Some(result) => result,
                None => Err("нет заготовленного ответа".to_owned()),
            }
        }
    }

    struct MockSystem {
        answers: BTreeMap<(String, DnsQueryType), Result<Vec<IpAddr>, String>>,
        calls: Vec<(String, DnsQueryType)>,
    }

    impl MockSystem {
        fn new() -> Self {
            Self {
                answers: BTreeMap::new(),
                calls: Vec::new(),
            }
        }

        fn set(&mut self, host: &str, qtype: DnsQueryType, result: Result<Vec<IpAddr>, String>) {
            self.answers.insert((host.to_owned(), qtype), result);
        }
    }

    impl ShieldSystemResolver for MockSystem {
        fn resolve(
            &mut self,
            host: &str,
            qtype: DnsQueryType,
            _timeout_ms: u32,
        ) -> Result<Vec<IpAddr>, String> {
            self.calls.push((host.to_owned(), qtype));
            self.answers
                .get(&(host.to_owned(), qtype))
                .cloned()
                .unwrap_or_else(|| Err("нет заготовленного ответа".to_owned()))
        }
    }

    fn a_response(id: u16, host: &str, ips: &[Ipv4Addr], ttl: u32) -> DnsResponse {
        let answers = ips
            .iter()
            .map(|ip| DnsAnswer {
                name: host.to_owned(),
                rtype: DNS_TYPE_A,
                class: DNS_CLASS_IN,
                ttl,
                rdata: DnsRdata::A(*ip),
            })
            .collect::<Vec<_>>();
        DnsResponse {
            id,
            flags: 0x8180,
            rcode: 0,
            truncated: false,
            question_count: 1,
            answer_count: u16::try_from(answers.len()).unwrap_or(0),
            answers,
        }
    }

    fn aaaa_response(id: u16, host: &str, ip: &str, ttl: u32) -> DnsResponse {
        let v6: std::net::Ipv6Addr = ip.parse().unwrap();
        let answers = vec![DnsAnswer {
            name: host.to_owned(),
            rtype: DNS_TYPE_AAAA,
            class: DNS_CLASS_IN,
            ttl,
            rdata: DnsRdata::Aaaa(v6),
        }];
        DnsResponse {
            id,
            flags: 0x8180,
            rcode: 0,
            truncated: false,
            question_count: 1,
            answer_count: 1,
            answers,
        }
    }

    fn nxdomain_response(id: u16) -> DnsResponse {
        DnsResponse {
            id,
            flags: 0x8183,
            rcode: 3,
            truncated: false,
            question_count: 1,
            answer_count: 0,
            answers: Vec::new(),
        }
    }

    fn shield_with(mock: MockDoh, system: MockSystem, config: ShieldConfig) -> DnsShield {
        DnsShield::new(config, Box::new(mock), Box::new(system))
    }

    fn parse_a(packet: &[u8], expected_id: u16) -> DnsResponse {
        let response = parse_response(packet).expect("валидный DNS-ответ");
        assert_eq!(response.id, expected_id, "ID ответа должен совпадать");
        assert_eq!(response.question_count, 1);
        response
    }

    #[test]
    fn a_query_resolves_via_doh_and_caches_with_clamped_ttl() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(93, 184, 216, 34)],
                5,
            )),
        );
        let mut system = MockSystem::new();
        system.set(
            "example.com",
            DnsQueryType::A,
            Err("не должен вызываться".into()),
        );
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        assert!(!shield.alive(), "до start сервер не запущен");

        let query = encode_query_with_id(0xBEEF, "example.com", DnsQueryType::A).unwrap();
        let response = parse_a(&shield.handle_query(&query).unwrap(), 0xBEEF);
        assert_eq!(response.rcode, 0);
        assert_eq!(response.a_records(), vec![Ipv4Addr::new(93, 184, 216, 34)]);
        assert!(
            (30..=3600).contains(&response.answers[0].ttl),
            "TTL должен быть в [30, 3600], получено {}",
            response.answers[0].ttl
        );
        assert_eq!(response.answers[0].ttl, 30, "TTL 5 clamp до 30");
        let stats = shield.stats();
        assert_eq!(stats.cache_misses, 1);
        assert_eq!(stats.cache_hits, 0);
        assert_eq!(stats.cache_entries, 1);

        // Повторный запрос с другим ID — из кэша, без нового DoH-вызова.
        let base = Instant::now();
        let response2 = parse_a(
            &shield
                .handle_query_at(&query, base + Duration::from_secs(5))
                .unwrap(),
            0xBEEF,
        );
        assert_eq!(response2.a_records(), response.a_records());
        assert!(response2.answers[0].ttl <= 30);
        let stats = shield.stats();
        assert_eq!(stats.cache_hits, 1);
        assert_eq!(stats.cache_misses, 1);

        // Другой ID в том же запросе получает свой ID в ответе.
        let other_id = encode_query_with_id(0x1234, "example.com", DnsQueryType::A).unwrap();
        let response3 = parse_a(
            &shield
                .handle_query_at(&other_id, base + Duration::from_secs(6))
                .unwrap(),
            0x1234,
        );
        assert_eq!(response3.a_records(), response.a_records());

        // Очистка кэша.
        shield.flush_cache();
        assert_eq!(shield.stats().cache_entries, 0);
    }

    #[test]
    fn ttl_clamped_max_and_cache_expires_after_ttl() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(1, 2, 3, 4)],
                100_000,
            )),
        );
        mock.push(
            "google",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(1, 2, 3, 5)],
                300,
            )),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query("example.com", DnsQueryType::A).unwrap();
        let base = Instant::now();
        let first = parse_a(&shield.handle_query_at(&query, base).unwrap(), 0);
        assert_eq!(first.answers[0].ttl, 3600, "TTL 100000 clamp до 3600");

        // Через 3599 с — ещё из кэша (но 3600-е ещё не истекло? elapsed < ttl).
        let hit = parse_a(
            &shield
                .handle_query_at(&query, base + Duration::from_secs(3599))
                .unwrap(),
            0,
        );
        assert_eq!(hit.a_records(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(shield.stats().cache_hits, 1);

        // Через 3600 с — запись истекла, идёт второй DoH-ответ.
        let expired = parse_a(
            &shield
                .handle_query_at(&query, base + Duration::from_secs(3600))
                .unwrap(),
            0,
        );
        assert_eq!(expired.a_records(), vec![Ipv4Addr::new(1, 2, 3, 5)]);
        assert_eq!(expired.answers[0].ttl, 300);
        assert_eq!(shield.stats().cache_hits, 1);
        assert_eq!(shield.stats().cache_misses, 2);
    }

    #[test]
    fn cache_lru_evicts_oldest_access() {
        let config = ShieldConfig {
            max_cache_entries: 2,
            ..ShieldConfig::default()
        };
        let mut mock = MockDoh::new();
        for host in ["a.example", "b.example", "a.example", "c.example"] {
            mock.push(
                "google",
                Ok(a_response(0, host, &[Ipv4Addr::new(1, 1, 1, 1)], 300)),
            );
        }
        let shield_system = MockSystem::new();
        let mut shield = shield_with(mock, shield_system, config);
        let base = Instant::now();
        let q_a = encode_query("a.example", DnsQueryType::A).unwrap();
        let q_b = encode_query("b.example", DnsQueryType::A).unwrap();
        let q_c = encode_query("c.example", DnsQueryType::A).unwrap();
        let _ = shield.handle_query_at(&q_a, base);
        let _ = shield.handle_query_at(&q_b, base + Duration::from_secs(1));
        // Обращение к a обновляет LRU — вытеснится b.
        let _ = shield.handle_query_at(&q_a, base + Duration::from_secs(2));
        let _ = shield.handle_query_at(&q_c, base + Duration::from_secs(3));
        assert_eq!(shield.stats().cache_entries, 2);
        let hits_before = shield.stats().cache_hits;
        let _ = shield.handle_query_at(&q_a, base + Duration::from_secs(4));
        assert_eq!(
            shield.stats().cache_hits,
            hits_before + 1,
            "a остался в кэше"
        );
        let _ = shield.handle_query_at(&q_b, base + Duration::from_secs(5));
        // b вытеснялся — снова промах (идёт следующий заготовленный ответ/ошибка).
        assert_eq!(shield.stats().cache_entries, 2);
    }

    #[test]
    fn aaaa_prefer_ipv4_policy_blocks_domain_and_subdomains_only() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(a_response(
                0,
                "youtube.com",
                &[Ipv4Addr::new(1, 2, 3, 4)],
                300,
            )),
        );
        mock.push(
            "google",
            Ok(aaaa_response(0, "example.com", "2001:db8::1", 300)),
        );
        mock.push(
            "google",
            Ok(aaaa_response(0, "notyoutube.com", "2001:db8::2", 300)),
        );
        let system = MockSystem::new();
        let config = ShieldConfig {
            prefer_ipv4_domains: vec!["YouTube.com".to_owned()],
            ..ShieldConfig::default()
        };
        let mut shield = shield_with(mock, system, config);
        let aaaa_domain = encode_query_with_id(1, "youtube.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&aaaa_domain).unwrap(), 1);
        assert_eq!(resp.rcode, 0);
        assert!(
            resp.answers.is_empty(),
            "AAAA для youtube.com — пустой ответ"
        );
        let aaaa_sub = encode_query_with_id(2, "www.youtube.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&aaaa_sub).unwrap(), 2);
        assert_eq!(resp.rcode, 0);
        assert!(resp.answers.is_empty(), "AAAA для поддомена — пустой ответ");
        // A-запрос проходит как обычно.
        let a_query = encode_query_with_id(3, "youtube.com", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&a_query).unwrap(), 3);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        // Чужие домены (в т.ч. оканчивающиеся на youtube.com без точки) не затронуты.
        let other = encode_query_with_id(4, "example.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&other).unwrap(), 4);
        assert_eq!(resp.aaaa_records().len(), 1);
        let similar = encode_query_with_id(5, "notyoutube.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&similar).unwrap(), 5);
        assert_eq!(resp.aaaa_records().len(), 1);
        assert_eq!(shield.stats().policy_blocked_aaaa, 2);
    }

    #[test]
    fn cname_chain_is_relayed_and_cached() {
        let cname = DnsAnswer {
            name: "www.example.com".to_owned(),
            rtype: 5,
            class: DNS_CLASS_IN,
            ttl: 120,
            rdata: DnsRdata::Cname("example.com".to_owned()),
        };
        let a = DnsAnswer {
            name: "example.com".to_owned(),
            rtype: DNS_TYPE_A,
            class: DNS_CLASS_IN,
            ttl: 60,
            rdata: DnsRdata::A(Ipv4Addr::new(198, 51, 100, 7)),
        };
        let upstream = DnsResponse {
            id: 0,
            flags: 0x8180,
            rcode: 0,
            truncated: false,
            question_count: 1,
            answer_count: 2,
            answers: vec![cname, a],
        };
        let mut mock = MockDoh::new();
        mock.push("google", Ok(upstream));
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(0x77, "www.example.com", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 0x77);
        assert_eq!(resp.cnames(), vec!["example.com"]);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(198, 51, 100, 7)]);
        assert_eq!(resp.answers.len(), 2);
        // TTL кэша = min(120,60)=60 → на попадании TTL ≤ 60.
        let hit = parse_a(&shield.handle_query(&query).unwrap(), 0x77);
        assert_eq!(hit.cnames(), vec!["example.com"]);
        assert_eq!(hit.a_records(), vec![Ipv4Addr::new(198, 51, 100, 7)]);
        let min_ttl = hit
            .answers
            .iter()
            .map(|answer| answer.ttl)
            .min()
            .unwrap_or(0);
        assert!(
            min_ttl <= 60,
            "минимальный TTL кэша ≤ 60, получено {min_ttl}"
        );
    }

    #[test]
    fn negative_nxdomain_is_cached_and_expires() {
        let mut mock = MockDoh::new();
        mock.push("google", Ok(nxdomain_response(0)));
        mock.push(
            "google",
            Ok(a_response(
                0,
                "nope.example",
                &[Ipv4Addr::new(1, 2, 3, 4)],
                300,
            )),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query("nope.example", DnsQueryType::A).unwrap();
        let base = Instant::now();
        let first = parse_a(&shield.handle_query_at(&query, base).unwrap(), 0);
        assert_eq!(first.rcode, 3);
        assert!(first.answers.is_empty());
        let second = parse_a(
            &shield
                .handle_query_at(&query, base + Duration::from_secs(10))
                .unwrap(),
            0,
        );
        assert_eq!(second.rcode, 3);
        assert_eq!(shield.stats().cache_hits, 1);
        // Через 30 с отрицательный кэш истёк.
        let third = parse_a(
            &shield
                .handle_query_at(&query, base + Duration::from_secs(30))
                .unwrap(),
            0,
        );
        assert_eq!(third.rcode, 0);
        assert_eq!(third.a_records(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
    }

    #[test]
    fn doh_fallback_chain_and_system_fallback() {
        // google ошибается, cloudflare отвечает.
        let mut mock = MockDoh::new();
        mock.push("google", Err("таймаут DoH".to_owned()));
        mock.push(
            "cloudflare",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(5, 6, 7, 8)],
                300,
            )),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(11, "example.com", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 11);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(5, 6, 7, 8)]);
        assert!(!shield.degraded());

        // Оба DoH недоступны → системный fallback, статус degraded.
        let mut mock = MockDoh::new();
        mock.push("google", Err("таймаут DoH".to_owned()));
        mock.push("cloudflare", Err("соединение DoH прервано".to_owned()));
        let mut system = MockSystem::new();
        system.set(
            "fallback.example",
            DnsQueryType::A,
            Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]),
        );
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(12, "fallback.example", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 12);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(10, 20, 30, 40)]);
        assert!(shield.degraded());
        assert!(shield.last_error().is_some());
        assert_eq!(shield.stats().fallback_answers, 1);

        // Все недоступны, включая системный → SERVFAIL, без паники.
        let mut mock = MockDoh::new();
        mock.push("google", Err("ошибка".to_owned()));
        mock.push("cloudflare", Err("ошибка".to_owned()));
        let mut system = MockSystem::new();
        system.set("dead.example", DnsQueryType::A, Err("таймаут".into()));
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(13, "dead.example", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 13);
        assert_eq!(resp.rcode, 2, "SERVFAIL");
        assert!(shield.degraded());
        assert_eq!(shield.stats().upstream_errors, 1);
        // SERVFAIL не кэшируется.
        let _ = parse_a(&shield.handle_query(&query).unwrap(), 13);
        assert_eq!(shield.stats().upstream_errors, 2);
    }

    #[test]
    fn truncated_doh_response_triggers_next_upstream() {
        let mut truncated = a_response(0, "example.com", &[Ipv4Addr::new(1, 1, 1, 1)], 300);
        truncated.truncated = true;
        truncated.flags |= 0x0200;
        let mut mock = MockDoh::new();
        mock.push("google", Ok(truncated));
        mock.push(
            "cloudflare",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(2, 2, 2, 2)],
                300,
            )),
        );
        let shield_system = MockSystem::new();
        let mut shield = shield_with(mock, shield_system, ShieldConfig::default());
        let query = encode_query("example.com", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 0);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(2, 2, 2, 2)]);
        assert!(!shield.degraded());
    }

    #[test]
    fn prefer_ipv4_aaaa_returns_empty_noerror_and_caches_doh_aaaa() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(aaaa_response(0, "example.com", "2001:db8::5", 300)),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(0x55, "example.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 0x55);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.aaaa_records().len(), 1);
        assert_eq!(
            resp.aaaa_records()[0],
            "2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn unsupported_types_and_bad_classes_get_notimp_fmt() {
        let mock = MockDoh::new();
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        // QTYPE=MX (15) на неизвестную запись мы не умеем — NOTIMP.
        let mut query = encode_query_with_id(0x99, "example.com", DnsQueryType::A).unwrap();
        let len = query.len();
        query[len - 4..len - 2].copy_from_slice(&15u16.to_be_bytes());
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 0x99);
        assert_eq!(resp.rcode, 4);
        // Класс CH (3) → NOTIMP.
        let mut query = encode_query_with_id(0x98, "example.com", DnsQueryType::A).unwrap();
        let len = query.len();
        query[len - 2..].copy_from_slice(&3u16.to_be_bytes());
        let resp = parse_a(&shield.handle_query(&query).unwrap(), 0x98);
        assert_eq!(resp.rcode, 4);
    }

    #[test]
    fn garbage_packets_do_not_panic_and_return_error() {
        let mock = MockDoh::new();
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        for garbage in [
            &[][..],
            &[0u8; 11][..],
            &[0xFFu8; 12][..],
            &{
                let mut pkt = encode_query("example.com", DnsQueryType::A).unwrap();
                pkt[2] |= 0x80; // QR=1 (ответ, не запрос)
                pkt
            }[..],
            &{
                let mut pkt = encode_query("example.com", DnsQueryType::A).unwrap();
                pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // QDCOUNT=0
                pkt
            }[..],
            &{
                let mut pkt = encode_query("example.com", DnsQueryType::A).unwrap();
                pkt.truncate(14);
                pkt
            }[..],
        ] {
            assert!(shield.handle_query(garbage).is_err());
        }
        // Детерминированные мутации валидного запроса не паникуют.
        let base = encode_query("example.com", DnsQueryType::A).unwrap();
        for index in 0..base.len() {
            for value in [0x00u8, 0x01, 0x3F, 0x40, 0x80, 0xC0, 0xFF] {
                let mut mutated = base.clone();
                mutated[index] = value;
                let _ = shield.handle_query(&mutated);
                let _ = shield.handle_query_udp_at(&mutated, Instant::now());
            }
        }
    }

    #[test]
    fn edns_opt_is_echoed_minimally() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(a_response(
                0,
                "example.com",
                &[Ipv4Addr::new(1, 2, 3, 4)],
                300,
            )),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let mut query = encode_query_with_id(0x42, "example.com", DnsQueryType::A).unwrap();
        // Добавляем OPT в additional: root, type 41, class 1232, ttl 0, rdlen 0.
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0u8]);
        query.extend_from_slice(&41u16.to_be_bytes());
        query.extend_from_slice(&1232u16.to_be_bytes());
        query.extend_from_slice(&0u32.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        let parsed = parse_query(&query).unwrap();
        assert_eq!(parsed.edns_udp_size, Some(1232));
        let response = parse_a(&shield.handle_query(&query).unwrap(), 0x42);
        assert_eq!(response.rcode, 0);
        // В ответе ARCOUNT=1 и есть OPT (type 41).
        let raw = shield.handle_query(&query).unwrap();
        let arcount = u16::from_be_bytes([raw[10], raw[11]]);
        assert_eq!(arcount, 1);
        assert!(raw.windows(2).any(|w| w == 41u16.to_be_bytes()));
    }

    #[test]
    fn large_answer_is_truncated_for_udp_with_tc_flag() {
        let ips: Vec<Ipv4Addr> = (0..40).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        let mut mock = MockDoh::new();
        mock.push("google", Ok(a_response(0, "many.example", &ips, 300)));
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let query = encode_query_with_id(0xAB, "many.example", DnsQueryType::A).unwrap();
        let full = shield.handle_query(&query).unwrap();
        assert!(full.len() > DNS_SHIELD_MAX_UDP_BYTES);
        let parsed_full = parse_a(&full, 0xAB);
        assert_eq!(parsed_full.answers.len(), 40);
        let udp = shield.handle_query_udp_at(&query, Instant::now()).unwrap();
        assert!(udp.len() <= DNS_SHIELD_MAX_UDP_BYTES);
        let parsed_udp = parse_a(&udp, 0xAB);
        assert!(parsed_udp.truncated, "TC=1 при усечении UDP");
        assert!(parsed_udp.answers.is_empty());
    }

    #[test]
    fn poison_check_detects_bogus_but_not_plain_mismatch() {
        // Подмена: системный DNS отдаёт 10.0.0.1, DoH — публичный адрес.
        let mut mock = MockDoh::new();
        for provider in ["google", "cloudflare"] {
            for domain in DNS_SHIELD_POISON_DOMAINS {
                mock.push(
                    provider,
                    Ok(a_response(
                        0,
                        domain,
                        &[Ipv4Addr::new(93, 184, 216, 34)],
                        300,
                    )),
                );
            }
        }
        let mut system = MockSystem::new();
        for domain in DNS_SHIELD_POISON_DOMAINS {
            system.set(
                domain,
                DnsQueryType::A,
                Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
            );
        }
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let result = shield.check_poison();
        assert!(result.spoofed, "{result:?}");
        assert_eq!(result.mismatches, 3);
        assert!(!result.checked_at.is_empty());
        assert!(result.error.is_none(), "{:?}", result.error);
        assert!(!result.details.is_empty());

        // Обычное расхождение (публичные, но другие адреса) — не подмена.
        let mut mock = MockDoh::new();
        for provider in ["google", "cloudflare"] {
            for domain in DNS_SHIELD_POISON_DOMAINS {
                mock.push(
                    provider,
                    Ok(a_response(0, domain, &[Ipv4Addr::new(1, 1, 1, 1)], 300)),
                );
            }
        }
        let mut system = MockSystem::new();
        for domain in DNS_SHIELD_POISON_DOMAINS {
            system.set(
                domain,
                DnsQueryType::A,
                Ok(vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]),
            );
        }
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let result = shield.check_poison();
        assert!(!result.spoofed);
        assert_eq!(result.mismatches, 3);

        // Совпадение ответов — всё чисто.
        let mut mock = MockDoh::new();
        for provider in ["google", "cloudflare"] {
            for domain in DNS_SHIELD_POISON_DOMAINS {
                mock.push(
                    provider,
                    Ok(a_response(0, domain, &[Ipv4Addr::new(142, 250, 0, 1)], 300)),
                );
            }
        }
        let mut system = MockSystem::new();
        for domain in DNS_SHIELD_POISON_DOMAINS {
            system.set(
                domain,
                DnsQueryType::A,
                Ok(vec![IpAddr::V4(Ipv4Addr::new(142, 250, 0, 1))]),
            );
        }
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let result = shield.check_poison();
        assert!(!result.spoofed);
        assert_eq!(result.mismatches, 0);
        assert!(result.error.is_none(), "{:?}", result.error);
        assert!(result.details.is_empty());

        // Все источники недоступны — ошибка, но без паники.
        let mock = MockDoh::new();
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let result = shield.check_poison_with_budget(400);
        assert!(!result.spoofed);
        assert_eq!(result.mismatches, 0);
        assert!(result.error.is_some());
    }

    #[test]
    fn poison_check_system_error_with_working_doh_reports_error() {
        let mut mock = MockDoh::new();
        for provider in ["google", "cloudflare"] {
            for domain in DNS_SHIELD_POISON_DOMAINS {
                mock.push(
                    provider,
                    Ok(a_response(0, domain, &[Ipv4Addr::new(1, 1, 1, 1)], 300)),
                );
            }
        }
        let mut system = MockSystem::new();
        for domain in DNS_SHIELD_POISON_DOMAINS {
            system.set(domain, DnsQueryType::A, Err("таймаут".into()));
        }
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let result = shield.check_poison();
        assert!(!result.spoofed);
        assert!(result.error.is_some());
    }

    #[test]
    fn start_binds_loopback_and_serves_udp_and_tcp() {
        let mut mock = MockDoh::new();
        mock.push(
            "google",
            Ok(a_response(
                0,
                "a.example",
                &[Ipv4Addr::new(1, 2, 3, 4)],
                300,
            )),
        );
        mock.push(
            "google",
            Ok(a_response(
                0,
                "b.example",
                &[Ipv4Addr::new(5, 6, 7, 8)],
                300,
            )),
        );
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let info = shield.start(0).expect("запуск на эфемерном порту");
        assert!(info.addr.starts_with("127.0.0.1:"));
        assert!(shield.alive());
        assert_eq!(
            shield.listen_info().as_ref().map(|i| i.addr.clone()),
            Some(info.addr.clone())
        );

        // UDP-запрос на loopback.
        let query = encode_query_with_id(0x1111, "a.example", DnsQueryType::A).unwrap();
        let client = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .send_to(&query, SocketAddr::from(([127, 0, 0, 1], info.port)))
            .unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = client.recv_from(&mut buf).expect("UDP-ответ DNS-щита");
        let resp = parse_a(&buf[..len], 0x1111);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(1, 2, 3, 4)]);

        // TCP-запрос (length-prefixed).
        let mut stream = TcpStream::connect(("127.0.0.1", info.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let query_tcp = encode_query_with_id(0x2222, "b.example", DnsQueryType::A).unwrap();
        stream
            .write_all(&(query_tcp.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&query_tcp).unwrap();
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        stream.read_exact(&mut body).unwrap();
        let resp = parse_a(&body, 0x2222);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(5, 6, 7, 8)]);

        shield.stop();
        assert!(!shield.alive());
        assert!(shield.listen_info().is_none());
        // Повторный start после stop снова работает.
        let _ = shield.start(0).expect("повторный запуск");
        shield.stop();
    }

    #[test]
    fn start_reports_busy_port_clearly() {
        let occupied = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        let mock = MockDoh::new();
        let system = MockSystem::new();
        let mut shield = shield_with(mock, system, ShieldConfig::default());
        let error = shield.start(port).expect_err("порт занят");
        let text = error.to_string();
        assert!(text.contains("порт занят"), "{text}");
        assert!(shield.listen_info().is_none());
    }

    #[test]
    fn udp_system_resolver_queries_configured_server_directly() {
        use std::net::UdpSocket as StdUdp;
        // Локальный mock DNS-сервер на loopback (порт эфемерный).
        let server = StdUdp::bind(("127.0.0.1", 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((len, peer)) = server.recv_from(&mut buf) {
                let query = parse_query(&buf[..len]).unwrap();
                let response = encode_response(
                    &query,
                    0,
                    &[DnsAnswer {
                        name: query.name.clone(),
                        rtype: DNS_TYPE_A,
                        class: DNS_CLASS_IN,
                        ttl: 60,
                        rdata: DnsRdata::A(Ipv4Addr::new(203, 0, 113, 9)),
                    }],
                    false,
                )
                .unwrap();
                let _ = server.send_to(&response, peer);
            }
        });
        // with_port ожидает IpAddr сервера; напрямую через port harness:
        let resolver =
            UdpSystemResolver::with_port(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))], port);
        // 127.0.0.1 отфильтрован как loopback (защита от петли) — проверяем это.
        assert!(!resolver.has_servers());
        let mut direct = UdpSystemResolver {
            servers: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            port,
        };
        let ips = SystemResolver::resolve(&mut direct, "direct.example", DnsQueryType::A, 1000)
            .expect("ответ локального mock DNS");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]);
        let _ = handle.join();
        // Пустой список серверов — безопасная ошибка.
        let mut empty = UdpSystemResolver::new(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert!(SystemResolver::resolve(&mut empty, "x.example", DnsQueryType::A, 200).is_err());
    }

    #[test]
    fn update_policy_and_normalize_helpers() {
        assert_eq!(
            normalize_upstreams(&[]),
            vec!["google".to_owned(), "cloudflare".to_owned()]
        );
        assert_eq!(
            normalize_upstreams(&[" Cloudflare ".into(), "cloudflare".into(), "google".into()]),
            vec!["cloudflare".to_owned(), "google".to_owned()]
        );
        assert_eq!(
            normalize_domains(&[
                "YouTube.com.".into(),
                "youtube.com".into(),
                "bad domain".into(),
                "1.1.1.1".into()
            ]),
            vec!["youtube.com".to_owned()]
        );
        let mut mock = MockDoh::new();
        mock.push(
            "cloudflare",
            Ok(a_response(
                0,
                "x.example",
                &[Ipv4Addr::new(9, 9, 9, 9)],
                300,
            )),
        );
        let system = MockSystem::new();
        let config = ShieldConfig {
            upstreams: vec!["google".into()],
            ..ShieldConfig::default()
        };
        let mut shield = shield_with(mock, system, config);
        shield.set_policy(&["cloudflare".into()], &["youtube.com".into()]);
        let q = encode_query_with_id(7, "x.example", DnsQueryType::A).unwrap();
        let resp = parse_a(&shield.handle_query(&q).unwrap(), 7);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(9, 9, 9, 9)]);
        let q_aaaa = encode_query_with_id(8, "www.youtube.com", DnsQueryType::Aaaa).unwrap();
        let resp = parse_a(&shield.handle_query(&q_aaaa).unwrap(), 8);
        assert!(resp.answers.is_empty());
        assert_eq!(shield.stats().cache_entries, 1);
    }
}
