//! Системный резолвер для DNS-бенчмарка M6.1 (T6.1.5): запросы через
//! системный стек Windows (`GetAddrInfoW` / `ToSocketAddrs`) в отдельном
//! потоке с таймаутом, read-only, без изменения настроек DNS.
//!
//! [`SystemDnsBackend`] реализует контракт `perehod_common::dns::SystemResolver`
//! и используется в `core::dns_bench::LiveDnsBenchBackend` вместе с DoH-клиентом
//! на `rustls`. При таймауте поток резолва не блокирует вызывающего (остаётся
//! фоновым до завершения системного вызова); ошибки — безопасные русские
//! строки без имён/сырых кодов.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use perehod_common::dns::{DnsQueryType, SystemResolver};

use crate::netdiag;

/// Таймаут системного резолва по умолчанию, мс.
pub const DEFAULT_DNS_RESOLVE_TIMEOUT_MS: u32 = 2500;
/// Минимальный таймаут системного резолва, мс.
pub const MIN_DNS_RESOLVE_TIMEOUT_MS: u32 = 100;
/// Максимальный таймаут системного резолва, мс.
pub const MAX_DNS_RESOLVE_TIMEOUT_MS: u32 = 30_000;
/// Максимальная длина имени хоста, символов.
const MAX_HOST_CHARS: usize = 253;

/// Системный резолвер для `core::dns_bench` (read-only).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsBackend;

impl SystemDnsBackend {
    /// Создаёт системный резолвер.
    pub fn new() -> Self {
        Self
    }
}

impl SystemResolver for SystemDnsBackend {
    fn resolve(
        &mut self,
        host: &str,
        qtype: DnsQueryType,
        timeout_ms: u32,
    ) -> Result<Vec<IpAddr>, String> {
        let timeout_ms = timeout_ms.clamp(MIN_DNS_RESOLVE_TIMEOUT_MS, MAX_DNS_RESOLVE_TIMEOUT_MS);
        resolve_system(host, qtype, Duration::from_millis(u64::from(timeout_ms)))
    }
}

/// Резолвит `host` через системный DNS (`ToSocketAddrs` → `GetAddrInfoW`) с
/// таймаутом и фильтром семейства (`A` → IPv4, `AAAA` → IPv6).
///
/// - IP-литерал возвращается сразу (если семейство совпадает) либо пустым
///   списком (NODATA для другого семейства) — без сетевого вызова;
/// - успешный ответ без адресов нужного семейства — `Ok(vec![])`;
/// - таймаут — `Err("таймаут системного DNS")`, ошибка резолва —
///   `Err("системный DNS не разрешил имя")`.
pub fn resolve_system(
    host: &str,
    qtype: DnsQueryType,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let host = host.trim();
    if host.is_empty()
        || host.chars().count() > MAX_HOST_CHARS
        || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || host.contains("://")
        || host.contains('/')
        || host.contains('?')
        || host.contains('#')
    {
        return Err("некорректный домен".to_owned());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let matches = match qtype {
            DnsQueryType::A => ip.is_ipv4(),
            DnsQueryType::Aaaa => ip.is_ipv6(),
        };
        return Ok(if matches { vec![ip] } else { Vec::new() });
    }
    let wait = if timeout.is_zero() {
        Duration::from_millis(u64::from(DEFAULT_DNS_RESOLVE_TIMEOUT_MS))
    } else {
        timeout.min(Duration::from_millis(u64::from(MAX_DNS_RESOLVE_TIMEOUT_MS)))
    };
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (host_owned.as_str(), 0u16)
            .to_socket_addrs()
            .map(|iter| iter.map(|address| address.ip()).collect::<Vec<IpAddr>>())
            .map_err(|_| "системный DNS не разрешил имя".to_owned());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(wait) {
        Ok(Ok(addrs)) => {
            let mut filtered: Vec<IpAddr> = addrs
                .into_iter()
                .filter(|ip| match qtype {
                    DnsQueryType::A => ip.is_ipv4(),
                    DnsQueryType::Aaaa => ip.is_ipv6(),
                })
                .collect();
            filtered.sort();
            filtered.dedup();
            Ok(filtered)
        }
        Ok(Err(message)) => Err(message),
        Err(_) => Err("таймаут системного DNS".to_owned()),
    }
}

/// Текущие системные DNS-серверы активных адаптеров (IPv4 и IPv6, read-only).
pub fn system_dns_servers() -> Vec<String> {
    let info = netdiag::system_network_info();
    let mut servers: Vec<String> = info.dns_servers_v4;
    servers.extend(info.dns_servers_v6);
    servers
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ip_literals_are_filtered_by_family_without_network() {
        assert_eq!(
            resolve_system("1.1.1.1", DnsQueryType::A, Duration::from_millis(100)).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
        assert!(
            resolve_system("1.1.1.1", DnsQueryType::Aaaa, Duration::from_millis(100))
                .unwrap()
                .is_empty()
        );
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            resolve_system(
                "2001:db8::1",
                DnsQueryType::Aaaa,
                Duration::from_millis(100)
            )
            .unwrap(),
            vec![IpAddr::V6(v6)]
        );
        assert!(
            resolve_system("2001:db8::1", DnsQueryType::A, Duration::from_millis(100))
                .unwrap()
                .is_empty()
        );
        // Нулевой таймаут для литерала не мешает.
        assert_eq!(
            resolve_system(" 8.8.8.8 ", DnsQueryType::A, Duration::ZERO)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        for bad in [
            "",
            "   ",
            "bad host",
            "https://example.com",
            "example.com/path",
            "example.com?x=1",
            "a\nb",
            &"a".repeat(254),
        ] {
            assert!(
                resolve_system(bad, DnsQueryType::A, Duration::from_millis(100)).is_err(),
                "host={bad:?}"
            );
        }
    }

    #[test]
    fn backend_implements_system_resolver_trait() {
        let mut backend = SystemDnsBackend::new();
        let ips = backend.resolve("1.1.1.1", DnsQueryType::A, 500).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        assert!(backend
            .resolve("1.1.1.1", DnsQueryType::Aaaa, 1)
            .unwrap()
            .is_empty());
        assert!(backend.resolve("bad host", DnsQueryType::A, 500).is_err());
    }
}
