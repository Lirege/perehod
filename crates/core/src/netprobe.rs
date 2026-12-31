//! Сетевые зонды M6.1 (T6.1.4): PMTU (бинарный поиск по DF-пингам),
//! рекомендация MTU и разбор/запуск трассировки маршрута (`tracert -d`).
//!
//! Чистый модуль без I/O и WinAPI: системные вызовы приходят через
//! [`PmtuBackend`] и [`TracerouteBackend`] из `perehod_common::netprobe`
//! (в `perehod_win::netdiag` — `SystemPmtuBackend` / `SystemTracerouteBackend`,
//! в тестах — mock). Результаты — [`MtuResult`] и [`RouteResult`] из
//! `perehod_common::metrics`.
//!
//! # PMTU
//!
//! PMTU пересчитывается из payload `ping -f -l` как `payload + 28` (20 байт
//! IPv4 + 8 байт ICMP). Поиск идёт в диапазоне `[max(1280, min), iface_mtu]`:
//! сначала проверяется максимум (`iface_mtu`), затем минимум (1280); если
//! максимум проходит — PMTU равен MTU интерфейса без лишних проб, если минимум
//! не проходит — PMTU неизвестен (`None`). Иначе бинарный поиск наибольшего
//! проходящего payload. `MtuResult.recommended = Some(min_pmtu)` только если
//! подтверждённый минимум по целям `≥ 1280` и строго меньше MTU интерфейса
//! (S5: повод для MTU-действия только при подтверждённом PMTU < MTU).
//!
//! # Трассировка
//!
//! [`parse_tracert_output`] разбирает вывод `tracert -d` (русский/английский):
//! строка хопа `TTL  <1 ms  2 ms  *  адрес`; для каждого хопа считается среднее
//! RTT по ответившим пробам (`<N ms` → `N/2`, для `<1 ms` → `0.5`), адрес — IP
//! из строки (иначе `None`), потери — доля неответивших проб из трёх
//! (`None` при 0%, иначе `33.33`/`66.67`/`100.0`). Строки заголовков и
//! «Trace complete» игнорируются; дубликаты TTL отбрасываются, хопы
//! сортируются по TTL и ограничены [`MAX_TRACE_HOPS`].
//!
//! [`MtuResult`]: perehod_common::metrics::MtuResult
//! [`RouteResult`]: perehod_common::metrics::RouteResult

use std::net::IpAddr;
use std::time::Duration;

use perehod_common::metrics::{
    MtuResult, RouteResult, TraceHop, MAX_MTU_TARGETS, MAX_TEXT_CHARS, MAX_TRACE_HOPS,
};
use perehod_common::netprobe::{
    PmtuBackend, TracerouteBackend, IPV4_PMTU_OVERHEAD, MAX_PMTU_BYTES, MIN_PMTU_BYTES,
};

/// Таймаут одной DF-пробы PMTU по умолчанию, мс.
pub const DEFAULT_PMTU_TIMEOUT_MS: u32 = 600;
/// Минимальный таймаут одной DF-пробы, мс.
pub const MIN_PROBE_TIMEOUT_MS: u32 = 100;
/// Максимальный таймаут одной DF-пробы, мс.
pub const MAX_PROBE_TIMEOUT_MS: u32 = 5000;
/// Максимум хопов трассировки по умолчанию (бюджет §5.3: traceroute ≤ 15 с).
pub const DEFAULT_TRACERT_MAX_HOPS: u8 = 12;
/// Таймаут одного хопа `tracert -w` по умолчанию, мс.
pub const DEFAULT_TRACERT_HOP_TIMEOUT_MS: u32 = 700;
/// Максимальное число хопов, запрашиваемое у `tracert`.
pub const MAX_TRACERT_HOPS: u8 = 30;
/// Максимальная длина цели трассировки, символов.
const MAX_TARGET_CHARS: usize = 255;

fn round2(value: f64) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    (value * 100.0).round() / 100.0
}

fn duration_ms_or(timeout: Duration, default_ms: u32, min: u32, max: u32) -> u32 {
    if timeout.is_zero() {
        return default_ms;
    }
    let millis = timeout.as_millis();
    u32::try_from(millis).unwrap_or(u32::MAX).clamp(min, max)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.chars().count() <= MAX_TARGET_CHARS
        && !host.starts_with('-')
        && !host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Определяет PMTU до `host` бинарным поиском в диапазоне
/// `[max(1280, min_pmtu), max_pmtu]` (байт, включая 28 байт IPv4+ICMP).
///
/// Возвращает `Ok(Some(pmtu))`, `Ok(None)` если даже минимальный размер
/// (1280) не проходит, либо `Err`, если проба невозможна (например, `ping.exe`
/// недоступен). `max_pmtu` ограничивается [`MAX_PMTU_BYTES`].
pub fn probe_pmtu(
    backend: &mut dyn PmtuBackend,
    host: &str,
    max_pmtu: u32,
    min_pmtu: u32,
    timeout_ms: u32,
) -> Result<Option<u32>, String> {
    let host = host.trim();
    if host.is_empty() {
        return Ok(None);
    }
    if !valid_host(host) {
        return Err("некорректный хост для PMTU".to_owned());
    }
    let max_pmtu = max_pmtu.min(MAX_PMTU_BYTES);
    if max_pmtu < MIN_PMTU_BYTES {
        return Ok(None);
    }
    let min_pmtu = min_pmtu.max(MIN_PMTU_BYTES).min(max_pmtu);
    let max_payload = max_pmtu - IPV4_PMTU_OVERHEAD;
    let min_payload = min_pmtu - IPV4_PMTU_OVERHEAD;
    let timeout_ms = timeout_ms.clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);

    if backend.probe_icmp_df(host, max_payload, timeout_ms)? {
        return Ok(Some(max_pmtu));
    }
    if max_payload == min_payload {
        return Ok(None);
    }
    if !backend.probe_icmp_df(host, min_payload, timeout_ms)? {
        return Ok(None);
    }
    let mut low = min_payload;
    let mut high = max_payload;
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if backend.probe_icmp_df(host, middle, timeout_ms)? {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(Some(low + IPV4_PMTU_OVERHEAD))
}

/// Измеряет PMTU по целям и формирует [`MtuResult`].
///
/// `iface_mtu` — MTU активного интерфейса (если `None` или `< 1280`, пробы не
/// выполняются). `timeout` — таймаут одной DF-пробы (ноль → 600 мс, кламп
/// 100..=5000 мс). Неудачные/ошибочные цели пропускаются (не падение).
/// `recommended` = минимум подтверждённых PMTU, только если он `≥ 1280` и
/// строго меньше `iface_mtu`.
pub fn run_mtu_probe(
    backend: &mut dyn PmtuBackend,
    iface_mtu: Option<u32>,
    targets: &[String],
    timeout: Duration,
) -> MtuResult {
    let mut result = MtuResult {
        iface_mtu,
        ..MtuResult::default()
    };
    let Some(mtu) = iface_mtu else {
        return result;
    };
    if mtu < MIN_PMTU_BYTES {
        return result;
    }
    let timeout_ms = duration_ms_or(
        timeout,
        DEFAULT_PMTU_TIMEOUT_MS,
        MIN_PROBE_TIMEOUT_MS,
        MAX_PROBE_TIMEOUT_MS,
    );
    for raw in targets {
        if result.pmtu_by_target.len() >= MAX_MTU_TARGETS {
            break;
        }
        let host = raw.trim();
        if host.is_empty() || result.pmtu_by_target.contains_key(host) {
            continue;
        }
        if let Ok(Some(pmtu)) = probe_pmtu(backend, host, mtu, MIN_PMTU_BYTES, timeout_ms) {
            if pmtu >= MIN_PMTU_BYTES && pmtu <= mtu {
                result.pmtu_by_target.insert(host.to_owned(), pmtu);
            }
        }
    }
    if let Some(min_pmtu) = result.pmtu_by_target.values().copied().min() {
        if min_pmtu >= MIN_PMTU_BYTES && min_pmtu < mtu {
            result.recommended = Some(min_pmtu);
        }
    }
    result
}

/// Разбирает вывод `tracert -d` (русский или английский) в список хопов.
///
/// См. правила в описании модуля. Мусорные строки и заголовки игнорируются,
/// паники невозможны.
pub fn parse_tracert_output(output: &str) -> Vec<TraceHop> {
    let mut hops: Vec<TraceHop> = Vec::new();
    for line in output.lines() {
        let Some(hop) = parse_tracert_line(line) else {
            continue;
        };
        if hop.ttl == 0 || hops.iter().any(|existing| existing.ttl == hop.ttl) {
            continue;
        }
        hops.push(hop);
    }
    hops.sort_by_key(|hop| hop.ttl);
    hops.truncate(MAX_TRACE_HOPS);
    hops
}

fn parse_tracert_line(line: &str) -> Option<TraceHop> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let ttl_token = tokens[0];
    if !ttl_token.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let ttl: u8 = ttl_token.parse().ok()?;
    if ttl == 0 {
        return None;
    }
    let mut index = 1usize;
    let mut probes = 0u32;
    let mut rtts: Vec<f64> = Vec::new();
    while probes < 3 {
        let token = *tokens.get(index)?;
        if token == "*" {
            index += 1;
            probes += 1;
            continue;
        }
        let (rtt, consumed) = parse_tracert_rtt(&tokens[index..])?;
        rtts.push(rtt);
        index += consumed;
        probes += 1;
    }
    if index >= tokens.len() {
        // Строка оборвана после трёх замеров (нет ни адреса, ни текста таймаута).
        return None;
    }
    let mut addr: Option<String> = None;
    for token in &tokens[index..] {
        let cleaned =
            token.trim_matches(|ch: char| matches!(ch, ',' | ';' | '[' | ']' | '(' | ')'));
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            addr = Some(ip.to_string());
            break;
        }
    }
    let answered = u32::try_from(rtts.len()).unwrap_or(3);
    let rtt_ms = if rtts.is_empty() {
        None
    } else {
        let sum: f64 = rtts.iter().sum();
        Some(round2(sum / f64::from(answered)))
    };
    let loss_pct = if answered == 3 {
        None
    } else {
        Some(round2(f64::from(3 - answered) / 3.0 * 100.0))
    };
    Some(TraceHop {
        ttl,
        addr,
        rtt_ms,
        loss_pct,
    })
}

/// Разбирает один RTT-токен `tracert` (`<1 ms`, `12 ms`, `12мс`, `12ms`).
/// Возвращает `(значение мс, сколько токенов занято)`.
fn parse_tracert_rtt(tokens: &[&str]) -> Option<(f64, usize)> {
    let first = *tokens.first()?;
    let first_lower = first.to_lowercase();
    for suffix in ["ms", "мс"] {
        if let Some(number) = first_lower.strip_suffix(suffix) {
            return Some((parse_rtt_number(number)?, 1));
        }
    }
    let value = parse_rtt_number(&first_lower)?;
    let unit = tokens.get(1)?.to_lowercase();
    let unit = unit.trim_end_matches(['.', ',']);
    if unit == "ms" || unit == "мс" {
        Some((value, 2))
    } else {
        None
    }
}

fn parse_rtt_number(token: &str) -> Option<f64> {
    let token = token.trim();
    let (less, number) = match token.strip_prefix('<') {
        Some(rest) => (true, rest.trim()),
        None => (false, token),
    };
    if number.is_empty() || !number.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return None;
    }
    let value: f64 = number.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    if less {
        Some(if value == 1.0 { 0.5 } else { value / 2.0 })
    } else {
        Some(value)
    }
}

/// Запускает трассировку через [`TracerouteBackend`] и возвращает
/// структурированный [`RouteResult`].
///
/// `timeout` — таймаут одного хопа (ноль → 700 мс, кламп 100..=2000 мс);
/// `max_hops` клампится в 1..=30. При ошибке бэкенда или некорректной цели
/// возвращается пустой список хопов с безопасной заметкой (без сырого stderr).
pub fn run_traceroute(
    backend: &mut dyn TracerouteBackend,
    target: &str,
    max_hops: u8,
    timeout: Duration,
) -> RouteResult {
    let trimmed = target.trim();
    let safe_target: String = trimmed.chars().take(MAX_TEXT_CHARS).collect();
    if !valid_host(trimmed) {
        return RouteResult {
            target: safe_target,
            hops: Vec::new(),
            note: Some("Некорректная цель трассировки".to_owned()),
        };
    }
    let hops_limit = max_hops.clamp(1, MAX_TRACERT_HOPS);
    let hop_timeout_ms = duration_ms_or(
        timeout,
        DEFAULT_TRACERT_HOP_TIMEOUT_MS,
        MIN_PROBE_TIMEOUT_MS,
        2000,
    );
    match backend.tracert(trimmed, hops_limit, hop_timeout_ms) {
        Ok(output) => {
            let mut hops = parse_tracert_output(&output);
            hops.truncate(usize::from(hops_limit));
            let note = if hops.is_empty() {
                Some("Не удалось получить хопы трассировки".to_owned())
            } else if hops.iter().all(|hop| hop.addr.is_none()) {
                Some("Хопы не отвечают: ICMP может ограничиваться сетью или провайдером".to_owned())
            } else {
                None
            };
            RouteResult {
                target: safe_target,
                hops,
                note,
            }
        }
        Err(_) => RouteResult {
            target: safe_target,
            hops: Vec::new(),
            note: Some(
                "Трассировка не выполнена: tracert недоступен или превышен таймаут".to_owned(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MockPmtu {
        max_payload: BTreeMap<String, u32>,
        error_hosts: Vec<String>,
        calls: Vec<(String, u32, u32)>,
    }

    impl MockPmtu {
        fn new() -> Self {
            Self {
                max_payload: BTreeMap::new(),
                error_hosts: Vec::new(),
                calls: Vec::new(),
            }
        }

        fn with_pmtu(mut self, host: &str, pmtu: u32) -> Self {
            self.max_payload
                .insert(host.to_owned(), pmtu.saturating_sub(IPV4_PMTU_OVERHEAD));
            self
        }
    }

    impl PmtuBackend for MockPmtu {
        fn probe_icmp_df(
            &mut self,
            host: &str,
            payload_bytes: u32,
            timeout_ms: u32,
        ) -> Result<bool, String> {
            self.calls
                .push((host.to_owned(), payload_bytes, timeout_ms));
            if self.error_hosts.iter().any(|bad| bad == host) {
                return Err("ping.exe недоступен".to_owned());
            }
            let limit = self.max_payload.get(host).copied();
            Ok(limit.is_some_and(|max| payload_bytes <= max))
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn pmtu_full_mtu_passes_in_one_probe() {
        let mut backend = MockPmtu::new().with_pmtu("1.1.1.1", 1500);
        let pmtu = probe_pmtu(&mut backend, "1.1.1.1", 1500, 1280, 600).unwrap();
        assert_eq!(pmtu, Some(1500));
        assert_eq!(backend.calls.len(), 1);
        assert_eq!(backend.calls[0], ("1.1.1.1".to_owned(), 1472, 600));
    }

    #[test]
    fn pmtu_binary_search_finds_1400() {
        let mut backend = MockPmtu::new().with_pmtu("1.1.1.1", 1400);
        let pmtu = probe_pmtu(&mut backend, "1.1.1.1", 1500, 1280, 600).unwrap();
        assert_eq!(pmtu, Some(1400));
        // 1472 (fail), 1252 (pass) + 8 шагов бинарного поиска (1372 pass).
        assert_eq!(backend.calls.len(), 10);
        assert_eq!(backend.calls[0].1, 1472);
        assert_eq!(backend.calls[1].1, 1252);
        assert!(backend.calls.iter().all(|(_, payload, _)| *payload <= 1472));
        assert!(backend
            .calls
            .iter()
            .all(|(_, payload, timeout)| *timeout == 600 && *payload >= 1252));
        // Наибольший проходящий payload = 1372 (1373 не проверялся/не прошёл).
        assert!(backend.calls.iter().any(|(_, payload, _)| *payload == 1372));
    }

    #[test]
    fn pmtu_boundary_1280() {
        let mut backend = MockPmtu::new().with_pmtu("1.1.1.1", 1280);
        let pmtu = probe_pmtu(&mut backend, "1.1.1.1", 1500, 1280, 600).unwrap();
        assert_eq!(pmtu, Some(1280));
        assert_eq!(backend.calls[0].1, 1472);
        assert_eq!(backend.calls[1].1, 1252);

        // Ниже 1280 не опускаемся: 1251 payload (1279) не проходит минимум.
        let mut below = MockPmtu::new().with_pmtu("1.1.1.1", 1279);
        let pmtu = probe_pmtu(&mut below, "1.1.1.1", 1500, 1280, 600).unwrap();
        assert_eq!(pmtu, None);
        assert_eq!(below.calls.len(), 2);
    }

    #[test]
    fn pmtu_iface_1280_probes_only_minimum() {
        let mut ok = MockPmtu::new().with_pmtu("1.1.1.1", 1280);
        assert_eq!(
            probe_pmtu(&mut ok, "1.1.1.1", 1280, 1280, 600).unwrap(),
            Some(1280)
        );
        assert_eq!(ok.calls.len(), 1);
        assert_eq!(ok.calls[0].1, 1252);

        let mut fail = MockPmtu::new().with_pmtu("1.1.1.1", 1200);
        assert_eq!(
            probe_pmtu(&mut fail, "1.1.1.1", 1280, 1280, 600).unwrap(),
            None
        );
        assert_eq!(fail.calls.len(), 1);
    }

    #[test]
    fn pmtu_handles_errors_and_bad_input() {
        let mut backend = MockPmtu::new();
        backend.error_hosts.push("bad.example".to_owned());
        assert!(probe_pmtu(&mut backend, "bad.example", 1500, 1280, 600).is_err());
        assert!(backend
            .calls
            .iter()
            .all(|(host, _, _)| host == "bad.example"));

        let mut ok = MockPmtu::new();
        assert_eq!(probe_pmtu(&mut ok, "   ", 1500, 1280, 600).unwrap(), None);
        assert!(ok.calls.is_empty());
        assert!(probe_pmtu(&mut ok, "bad host", 1500, 1280, 600).is_err());
        assert!(probe_pmtu(&mut ok, "-host", 1500, 1280, 600).is_err());
        // Слишком маленький MTU — без проб.
        assert_eq!(
            probe_pmtu(&mut ok, "1.1.1.1", 1000, 1280, 600).unwrap(),
            None
        );
        assert!(ok.calls.is_empty());
    }

    #[test]
    fn run_mtu_probe_recommends_only_confirmed_smaller_pmtu() {
        let targets = strings(&["1.1.1.1", "8.8.8.8"]);

        let mut full = MockPmtu::new()
            .with_pmtu("1.1.1.1", 1500)
            .with_pmtu("8.8.8.8", 1500);
        let result = run_mtu_probe(&mut full, Some(1500), &targets, Duration::from_millis(600));
        assert_eq!(result.iface_mtu, Some(1500));
        assert_eq!(result.pmtu_by_target.get("1.1.1.1"), Some(&1500));
        assert_eq!(result.pmtu_by_target.get("8.8.8.8"), Some(&1500));
        assert_eq!(result.recommended, None);
        assert_eq!(
            full.calls.len(),
            2,
            "полный MTU проходит за одну пробу на цель"
        );

        let mut lower = MockPmtu::new()
            .with_pmtu("1.1.1.1", 1500)
            .with_pmtu("8.8.8.8", 1400);
        let result = run_mtu_probe(&mut lower, Some(1500), &targets, Duration::from_millis(600));
        assert_eq!(result.pmtu_by_target.get("1.1.1.1"), Some(&1500));
        assert_eq!(result.pmtu_by_target.get("8.8.8.8"), Some(&1400));
        assert_eq!(result.recommended, Some(1400));
    }

    #[test]
    fn run_mtu_probe_takes_minimum_and_respects_1280_floor() {
        let targets = strings(&["a.example", "b.example", "c.example"]);
        let mut backend = MockPmtu::new()
            .with_pmtu("a.example", 1500)
            .with_pmtu("b.example", 1300)
            .with_pmtu("c.example", 1280);
        let result = run_mtu_probe(
            &mut backend,
            Some(1500),
            &targets,
            Duration::from_millis(600),
        );
        assert_eq!(result.pmtu_by_target.len(), 3);
        assert_eq!(result.pmtu_by_target.get("b.example"), Some(&1300));
        assert_eq!(result.pmtu_by_target.get("c.example"), Some(&1280));
        assert_eq!(result.recommended, Some(1280));

        // PMTU == MTU интерфейса 1280 → рекомендации нет.
        let mut same = MockPmtu::new().with_pmtu("a.example", 1280);
        let result = run_mtu_probe(
            &mut same,
            Some(1280),
            &strings(&["a.example"]),
            Duration::from_millis(600),
        );
        assert_eq!(result.pmtu_by_target.get("a.example"), Some(&1280));
        assert_eq!(result.recommended, None);
    }

    #[test]
    fn run_mtu_probe_failed_probes_yield_empty_without_error() {
        let targets = strings(&["1.1.1.1", "8.8.8.8"]);
        // ICMP не проходит (все false).
        let mut blocked = MockPmtu::new();
        let result = run_mtu_probe(
            &mut blocked,
            Some(1500),
            &targets,
            Duration::from_millis(600),
        );
        assert_eq!(result.iface_mtu, Some(1500));
        assert!(result.pmtu_by_target.is_empty());
        assert_eq!(result.recommended, None);
        // На каждую цель: max fail + min fail (быстрый выход).
        assert_eq!(blocked.calls.len(), 4);

        // ping.exe недоступен (Err) на всех целях.
        let mut errors = MockPmtu::new();
        errors.error_hosts = targets.clone();
        let result = run_mtu_probe(
            &mut errors,
            Some(1500),
            &targets,
            Duration::from_millis(600),
        );
        assert!(result.pmtu_by_target.is_empty());
        assert_eq!(result.recommended, None);

        // Одна цель с ошибкой, другая измерена — рекомендация по успешной.
        let mut mixed = MockPmtu::new().with_pmtu("8.8.8.8", 1400);
        mixed.error_hosts.push("1.1.1.1".to_owned());
        let result = run_mtu_probe(&mut mixed, Some(1500), &targets, Duration::from_millis(600));
        assert_eq!(result.pmtu_by_target.len(), 1);
        assert_eq!(result.pmtu_by_target.get("8.8.8.8"), Some(&1400));
        assert_eq!(result.recommended, Some(1400));

        // Нет MTU интерфейса или он меньше 1280 — проб нет.
        let mut none = MockPmtu::new();
        let result = run_mtu_probe(&mut none, None, &targets, Duration::from_millis(600));
        assert_eq!(result.iface_mtu, None);
        assert!(result.pmtu_by_target.is_empty());
        assert_eq!(result.recommended, None);
        let result = run_mtu_probe(&mut none, Some(1200), &targets, Duration::from_millis(600));
        assert_eq!(result.iface_mtu, Some(1200));
        assert!(result.pmtu_by_target.is_empty());
        assert!(none.calls.is_empty());
    }

    #[test]
    fn run_mtu_probe_dedupes_targets_and_limits_timeout() {
        let mut backend = MockPmtu::new().with_pmtu("1.1.1.1", 1500);
        let targets = strings(&["1.1.1.1", "  ", "1.1.1.1"]);
        let result = run_mtu_probe(
            &mut backend,
            Some(1500),
            &targets,
            Duration::from_millis(600),
        );
        assert_eq!(result.pmtu_by_target.len(), 1);
        assert_eq!(backend.calls.len(), 1);
        assert_eq!(backend.calls[0].2, 600);

        let mut clamped = MockPmtu::new().with_pmtu("1.1.1.1", 1500);
        let result = run_mtu_probe(
            &mut clamped,
            Some(1500),
            &strings(&["1.1.1.1"]),
            Duration::from_millis(100_000),
        );
        assert_eq!(result.pmtu_by_target.get("1.1.1.1"), Some(&1500));
        assert_eq!(clamped.calls[0].2, MAX_PROBE_TIMEOUT_MS);

        let mut defaulted = MockPmtu::new().with_pmtu("1.1.1.1", 1500);
        run_mtu_probe(
            &mut defaulted,
            Some(1500),
            &strings(&["1.1.1.1"]),
            Duration::ZERO,
        );
        assert_eq!(defaulted.calls[0].2, DEFAULT_PMTU_TIMEOUT_MS);
    }

    const TRACERT_EN: &str = "\
Tracing route to 1.1.1.1 over a maximum of 8 hops\r\n\
\r\n\
  1    <1 ms    <1 ms    <1 ms  192.168.0.1\r\n\
  2     *        *        *     Request timed out.\r\n\
  3    12 ms    14 ms     *     203.0.113.1\r\n\
  4    18 ms    18 ms    18 ms  1.1.1.1\r\n\
\r\n\
Trace complete.\r\n";

    const TRACERT_RU: &str = "\
Трассировка маршрута к 1.1.1.1 с максимальным числом прыжков 8\r\n\
\r\n\
  1     1 мс     1 мс     1 мс  192.168.0.1\r\n\
  2     *        *        *     Превышен интервал ожидания для запроса.\r\n\
  3    27 мс    28 мс    27 мс  1.1.1.1\r\n\
\r\n\
Трассировка завершена.\r\n";

    #[test]
    fn parse_tracert_english_fixture() {
        let hops = parse_tracert_output(TRACERT_EN);
        assert_eq!(hops.len(), 4);
        assert_eq!(
            hops[0],
            TraceHop {
                ttl: 1,
                addr: Some("192.168.0.1".into()),
                rtt_ms: Some(0.5),
                loss_pct: None,
            }
        );
        assert_eq!(
            hops[1],
            TraceHop {
                ttl: 2,
                addr: None,
                rtt_ms: None,
                loss_pct: Some(100.0),
            }
        );
        assert_eq!(
            hops[2],
            TraceHop {
                ttl: 3,
                addr: Some("203.0.113.1".into()),
                rtt_ms: Some(13.0),
                loss_pct: Some(33.33),
            }
        );
        assert_eq!(
            hops[3],
            TraceHop {
                ttl: 4,
                addr: Some("1.1.1.1".into()),
                rtt_ms: Some(18.0),
                loss_pct: None,
            }
        );
    }

    #[test]
    fn parse_tracert_russian_fixture() {
        let hops = parse_tracert_output(TRACERT_RU);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].ttl, 1);
        assert_eq!(hops[0].addr.as_deref(), Some("192.168.0.1"));
        assert_eq!(hops[0].rtt_ms, Some(1.0));
        assert_eq!(hops[0].loss_pct, None);
        assert_eq!(hops[1].ttl, 2);
        assert_eq!(hops[1].addr, None);
        assert_eq!(hops[1].rtt_ms, None);
        assert_eq!(hops[1].loss_pct, Some(100.0));
        assert_eq!(hops[2].ttl, 3);
        assert_eq!(hops[2].addr.as_deref(), Some("1.1.1.1"));
        // (27 + 28 + 27) / 3 = 27.333… → 27.33.
        assert_eq!(hops[2].rtt_ms, Some(27.33));
        assert_eq!(hops[2].loss_pct, None);
    }

    #[test]
    fn parse_tracert_edge_cases() {
        let output = "\
  1    <1 ms    <1 ms    <1 ms  192.168.0.1\r\n\
  1     9 ms     9 ms     9 ms  192.168.0.1\r\n\
  2    12ms    13 мс     *     203.0.113.7\r\n\
  3     *        *        *     Request timed out.\r\n\
  4    <1 ms    <1 ms    <1 ms  [2001:db8::1]\r\n\
  0     1 ms     1 ms     1 ms  10.0.0.1\r\n\
garbage line\r\n\
  5  only two tokens\r\n\
  6    <1 ms    <1 ms    <1 ms\r\n";
        let hops = parse_tracert_output(output);
        let ttls: Vec<u8> = hops.iter().map(|hop| hop.ttl).collect();
        assert_eq!(ttls, vec![1, 2, 3, 4]);
        assert_eq!(hops[0].rtt_ms, Some(0.5), "дубликат TTL отброшен");
        assert_eq!(hops[1].rtt_ms, Some(12.5), "(12 + 13) / 2");
        assert_eq!(hops[1].loss_pct, Some(33.33));
        assert_eq!(hops[1].addr.as_deref(), Some("203.0.113.7"));
        assert_eq!(hops[2].loss_pct, Some(100.0));
        assert_eq!(hops[3].addr.as_deref(), Some("2001:db8::1"));

        assert!(parse_tracert_output("").is_empty());
        assert!(parse_tracert_output("Trace complete.\r\n").is_empty());
        assert!(parse_tracert_output("  1    <1 ms    <1 ms   ").is_empty());
        // Хвост длинного вывода обрезается до MAX_TRACE_HOPS.
        let long: String = (1..=40)
            .map(|ttl| format!("  {ttl}    1 ms     1 ms     1 ms  10.0.0.{ttl}\r\n"))
            .collect();
        let hops = parse_tracert_output(&long);
        assert_eq!(hops.len(), MAX_TRACE_HOPS);
        assert_eq!(hops.last().map(|h| h.ttl), Some(MAX_TRACE_HOPS as u8));
    }

    struct MockTrace {
        response: Result<String, String>,
        calls: Vec<(String, u8, u32)>,
    }

    impl TracerouteBackend for MockTrace {
        fn tracert(
            &mut self,
            target: &str,
            max_hops: u8,
            hop_timeout_ms: u32,
        ) -> Result<String, String> {
            self.calls
                .push((target.to_owned(), max_hops, hop_timeout_ms));
            self.response.clone()
        }
    }

    #[test]
    fn run_traceroute_parses_and_notes() {
        let mut backend = MockTrace {
            response: Ok(TRACERT_EN.to_owned()),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut backend, "1.1.1.1", 8, Duration::from_millis(700));
        assert_eq!(result.target, "1.1.1.1");
        assert_eq!(result.hops.len(), 4);
        assert_eq!(result.note, None);
        assert_eq!(backend.calls, vec![("1.1.1.1".to_owned(), 8, 700)]);

        // max_hops ограничивает число хопов и клампится в 1..=30.
        let mut limited = MockTrace {
            response: Ok(TRACERT_EN.to_owned()),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut limited, "1.1.1.1", 2, Duration::from_millis(700));
        assert_eq!(result.hops.len(), 2);
        let result = run_traceroute(&mut limited, "1.1.1.1", 0, Duration::from_millis(10));
        assert_eq!(result.hops.len(), 1);
        assert_eq!(limited.calls[1].1, 1);
        // Таймаут хопа клампится 100..=2000, ноль → 700.
        assert_eq!(limited.calls[1].2, 100);
    }

    #[test]
    fn run_traceroute_handles_errors_and_silent_hops() {
        let mut failing = MockTrace {
            response: Err("секрет-в-stderr: tracert.exe".to_owned()),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut failing, "1.1.1.1", 8, Duration::from_millis(700));
        assert_eq!(result.target, "1.1.1.1");
        assert!(result.hops.is_empty());
        let note = result.note.unwrap();
        assert!(note.contains("Трассировка не выполнена"));
        assert!(
            !note.contains("секрет-в-stderr"),
            "сырой stderr не пробрасывается"
        );

        let mut silent = MockTrace {
            response: Ok(
                "  1  *  *  *  Request timed out.\r\n  2  *  *  *  Request timed out.\r\n"
                    .to_owned(),
            ),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut silent, "1.1.1.1", 8, Duration::from_millis(700));
        assert_eq!(result.hops.len(), 2);
        assert!(result.note.unwrap().contains("ICMP"));

        let mut empty = MockTrace {
            response: Ok(String::new()),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut empty, "1.1.1.1", 8, Duration::from_millis(700));
        assert!(result.hops.is_empty());
        assert!(result.note.unwrap().contains("Не удалось получить"));

        let mut unused = MockTrace {
            response: Ok(TRACERT_EN.to_owned()),
            calls: Vec::new(),
        };
        let result = run_traceroute(&mut unused, "bad target", 8, Duration::from_millis(700));
        assert!(result.hops.is_empty());
        assert!(result.note.unwrap().contains("Некорректная"));
        assert!(unused.calls.is_empty());
    }
}
