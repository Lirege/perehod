//! Пинг-набор M6.1 (T6.1.2): алгоритм замера целей задержки поверх
//! [`PingBackend`] из `perehod_common::ping`.
//!
//! Чистый модуль без I/O и WinAPI: транспорт, системные часы/сон и резолв
//! приходят через [`PingBackend`] (в тестах — mock с fake-clock без реальных
//! задержек). Формулы статистики не дублируются — используются
//! [`crate::metrics::build_ping_series`] (`ping_stats`, `loss_pct`, 24 бакета,
//! R-7 перцентили, джиттер).
//!
//! # Правила замера
//!
//! - **Цель-шлюз** (`PingCategory::Gateway`): хост резолвится бэкендом через
//!   [`PingBackend::resolve_gateway`] (шлюз по умолчанию); если шлюза нет —
//!   возвращается пустая серия (`sent = 0`, `recv = 0`, `loss_pct = 0`) с
//!   заметкой, без ошибки. Fallback на TCP для шлюза не выполняется.
//! - **ICMP → TCP fallback**: для не-шлюза с методом `icmp`, если первые
//!   [`ICMP_FALLBACK_PROBES`] (= 2; при `samples = 1` — один) замера вернули
//!   `Ok(None)` (ICMP недоступен/заблокирован/нет ответа), ICMP-попытки
//!   отбрасываются, и серия целиком измеряется через TCP на `port` цели
//!   (по умолчанию 443). В `PingSeries.kind` попадает фактический транспорт
//!   (`icmp`/`tcp`/`http`), в заметках — причина.
//! - **Таймауты/ошибки** TCP/ICMP/HTTP — потеря (`rtt_ms = None`), не падение.
//! - **IPv6**: перед серией с семейством `v6` проверяется
//!   [`PingBackend::resolve_host`]; если адрес v6 не резолвится — серия с
//!   `sent = samples`, `recv = 0`, `loss_pct = 100` и заметкой (цель
//!   считается недоступной по IPv6, а не пропускается).
//! - **Бюджет времени**: `PingOptions.budget_ms` ограничивает суммарное
//!   расчётное время прогона (успешный замер ≈ RTT, потеря/`Ok(None)` —
//!   таймаут, плюс паузы между замерами). Перед замером таймаут урезается до
//!   остатка бюджета; при исчерпании бюджета текущая цель обрезается, а
//!   следующие не запускаются. `PingOptions::quick()` (6 замеров × 100 мс,
//!   таймаут 1000 мс, бюджет 9000 мс) гарантирует quick-пинг ≤ 10 с.
//! - **`PingSeries.target`** = `PingTarget.id` (стабильный идентификатор для
//!   сопоставления с целью в UI); `family` = эффективное семейство
//!   (`PingOptions.family` или семейство цели).

use std::time::Duration;

use perehod_common::metrics::PingSeries;
use perehod_common::ping::{PingBackend, PingMethod, PingOptions, PingSample, PingTarget};
use perehod_common::ProbeFamily;

use crate::metrics::build_ping_series;

/// Сколько первых ICMP-замеров могут вернуть `Ok(None)` (ICMP недоступен),
/// прежде чем не-шлюзовая цель переключится на TCP-fallback.
pub const ICMP_FALLBACK_PROBES: u32 = 2;
/// Максимальная длина текста ошибки в [`PingSample::error`], символов.
pub const MAX_SAMPLE_ERROR_CHARS: usize = 120;

/// Результат замера одной цели: серия для summary, сырые замеры (только в
/// памяти) и безопасные заметки (например, «ICMP недоступен — измерено через
/// TCP:443»).
#[derive(Debug, Clone, PartialEq)]
pub struct PingTargetOutcome {
    /// Идентификатор цели (`PingTarget.id`).
    pub target_id: String,
    /// Агрегат для `MeasurementRunSummary.ping`.
    pub series: PingSeries,
    /// Сырые замеры серии (в summary не сохраняются).
    pub samples: Vec<PingSample>,
    /// Безопасные заметки по-русски (без секретов).
    pub notes: Vec<String>,
}

/// Запускает пинг-набор по целям и возвращает серии для summary (в порядке
/// целей; цели, не начатые из-за бюджета, опускаются).
pub fn run_ping_targets(
    backend: &mut dyn PingBackend,
    targets: &[PingTarget],
    options: &PingOptions,
) -> Vec<PingSeries> {
    run_ping_targets_detailed(backend, targets, options)
        .into_iter()
        .map(|outcome| outcome.series)
        .collect()
}

/// То же, что [`run_ping_targets`], но с сырыми замерами и заметками по
/// каждой цели (для прогресса/событий рантайма и тестов).
pub fn run_ping_targets_detailed(
    backend: &mut dyn PingBackend,
    targets: &[PingTarget],
    options: &PingOptions,
) -> Vec<PingTargetOutcome> {
    let options = options.normalized();
    let samples = options.samples;
    let interval_ms = u64::from(options.interval_ms);
    let timeout_ms = options.timeout_ms;
    let budget = options.budget_ms.map(u64::from);
    let mut elapsed_ms: u64 = 0;
    let mut outcomes: Vec<PingTargetOutcome> = Vec::new();

    for target in targets {
        if remaining_budget(budget, elapsed_ms).is_none() {
            break;
        }
        let family = options.family.unwrap_or(target.family);
        let mut notes: Vec<String> = Vec::new();
        let mut samples_out: Vec<PingSample> = Vec::new();
        let mut actual_method = target.method;
        let host: String;

        if target.is_gateway() {
            match backend.resolve_gateway(family) {
                Some(gateway) => {
                    host = gateway;
                    actual_method = PingMethod::Icmp;
                }
                None => {
                    notes.push("Шлюз по умолчанию не найден — цель пропущена".to_owned());
                    let series = build_ping_series(
                        target.id.clone(),
                        Some(PingMethod::Icmp.as_str().to_owned()),
                        family,
                        0,
                        &[],
                    );
                    outcomes.push(PingTargetOutcome {
                        target_id: target.id.clone(),
                        series,
                        samples: Vec::new(),
                        notes,
                    });
                    continue;
                }
            }
        } else {
            host = target.host.clone();
        }

        if family == ProbeFamily::V6 && backend.resolve_host(&host, family).is_none() {
            notes.push("IPv6-адрес недоступен — цель не отвечает".to_owned());
            let error = Some("IPv6-адрес недоступен".to_owned());
            let failed: Vec<PingSample> = (0..samples)
                .map(|_| PingSample {
                    rtt_ms: None,
                    method_used: actual_method,
                    error: error.clone(),
                })
                .collect();
            let series = build_ping_series(
                target.id.clone(),
                Some(actual_method.as_str().to_owned()),
                family,
                samples,
                &[],
            );
            outcomes.push(PingTargetOutcome {
                target_id: target.id.clone(),
                series,
                samples: failed,
                notes,
            });
            continue;
        }

        let mut fallback_to_tcp = false;
        if actual_method == PingMethod::Icmp {
            let fallback_possible = !target.is_gateway();
            let fallback_threshold = ICMP_FALLBACK_PROBES.min(samples);
            let mut leading_unavailable: u32 = 0;
            let mut index: u32 = 0;
            while index < samples {
                let Some(remaining) = remaining_budget(budget, elapsed_ms) else {
                    break;
                };
                let effective_timeout = effective_timeout_ms(timeout_ms, remaining);
                let result = backend.icmp(&host, family, effective_timeout);
                match result {
                    Ok(Some(rtt)) if valid_rtt(rtt) => {
                        elapsed_ms =
                            elapsed_ms.saturating_add(sample_duration_ms(rtt, effective_timeout));
                        samples_out.push(PingSample {
                            rtt_ms: Some(rtt),
                            method_used: PingMethod::Icmp,
                            error: None,
                        });
                        leading_unavailable = 0;
                    }
                    Ok(Some(_)) => {
                        elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                        samples_out.push(PingSample {
                            rtt_ms: None,
                            method_used: PingMethod::Icmp,
                            error: Some("некорректный RTT".to_owned()),
                        });
                        leading_unavailable = 0;
                    }
                    Ok(None) => {
                        elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                        if fallback_possible
                            && index < fallback_threshold
                            && leading_unavailable + 1 >= fallback_threshold
                        {
                            fallback_to_tcp = true;
                            break;
                        }
                        leading_unavailable += 1;
                        samples_out.push(PingSample {
                            rtt_ms: None,
                            method_used: PingMethod::Icmp,
                            error: Some("ICMP недоступен или нет ответа".to_owned()),
                        });
                    }
                    Err(message) => {
                        elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                        samples_out.push(PingSample {
                            rtt_ms: None,
                            method_used: PingMethod::Icmp,
                            error: Some(safe_error(&message)),
                        });
                        leading_unavailable = 0;
                    }
                }
                index += 1;
                if index < samples && !sleep_between(backend, interval_ms, budget, &mut elapsed_ms)
                {
                    break;
                }
            }
        }

        if fallback_to_tcp {
            samples_out.clear();
            actual_method = PingMethod::Tcp;
            let port = target.tcp_port();
            notes.push(format!("ICMP недоступен — измерено через TCP:{port}"));
            run_tcp_series(
                backend,
                &host,
                port,
                family,
                samples,
                timeout_ms,
                interval_ms,
                budget,
                &mut elapsed_ms,
                &mut samples_out,
            );
        } else if actual_method == PingMethod::Tcp {
            let port = target.tcp_port();
            run_tcp_series(
                backend,
                &host,
                port,
                family,
                samples,
                timeout_ms,
                interval_ms,
                budget,
                &mut elapsed_ms,
                &mut samples_out,
            );
        } else if actual_method == PingMethod::Http {
            let url = target.http_url();
            run_http_series(
                backend,
                &url,
                family,
                samples,
                timeout_ms,
                interval_ms,
                budget,
                &mut elapsed_ms,
                &mut samples_out,
            );
        }

        if samples_out.is_empty() {
            // Бюджет исчерпан до первого замера — цель не добавляем.
            continue;
        }
        let sent = u32::try_from(samples_out.len()).unwrap_or(u32::MAX);
        let rtts: Vec<f64> = samples_out
            .iter()
            .filter_map(|sample| sample.rtt_ms)
            .collect();
        let series = build_ping_series(
            target.id.clone(),
            Some(actual_method.as_str().to_owned()),
            family,
            sent,
            &rtts,
        );
        outcomes.push(PingTargetOutcome {
            target_id: target.id.clone(),
            series,
            samples: samples_out,
            notes,
        });
    }

    outcomes
}

#[allow(clippy::too_many_arguments)]
fn run_tcp_series(
    backend: &mut dyn PingBackend,
    host: &str,
    port: u16,
    family: ProbeFamily,
    samples: u32,
    timeout_ms: u32,
    interval_ms: u64,
    budget: Option<u64>,
    elapsed_ms: &mut u64,
    out: &mut Vec<PingSample>,
) {
    let mut index: u32 = 0;
    while index < samples {
        let Some(remaining) = remaining_budget(budget, *elapsed_ms) else {
            break;
        };
        let effective_timeout = effective_timeout_ms(timeout_ms, remaining);
        match backend.tcp(host, port, family, effective_timeout) {
            Ok(rtt) if valid_rtt(rtt) => {
                *elapsed_ms = elapsed_ms.saturating_add(sample_duration_ms(rtt, effective_timeout));
                out.push(PingSample {
                    rtt_ms: Some(rtt),
                    method_used: PingMethod::Tcp,
                    error: None,
                });
            }
            Ok(_) => {
                *elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                out.push(PingSample {
                    rtt_ms: None,
                    method_used: PingMethod::Tcp,
                    error: Some("некорректный RTT".to_owned()),
                });
            }
            Err(message) => {
                *elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                out.push(PingSample {
                    rtt_ms: None,
                    method_used: PingMethod::Tcp,
                    error: Some(safe_error(&message)),
                });
            }
        }
        index += 1;
        if index < samples && !sleep_between(backend, interval_ms, budget, elapsed_ms) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_http_series(
    backend: &mut dyn PingBackend,
    url: &str,
    family: ProbeFamily,
    samples: u32,
    timeout_ms: u32,
    interval_ms: u64,
    budget: Option<u64>,
    elapsed_ms: &mut u64,
    out: &mut Vec<PingSample>,
) {
    let mut index: u32 = 0;
    while index < samples {
        let Some(remaining) = remaining_budget(budget, *elapsed_ms) else {
            break;
        };
        let effective_timeout = effective_timeout_ms(timeout_ms, remaining);
        match backend.http(url, family, effective_timeout) {
            Ok(rtt) if valid_rtt(rtt) => {
                *elapsed_ms = elapsed_ms.saturating_add(sample_duration_ms(rtt, effective_timeout));
                out.push(PingSample {
                    rtt_ms: Some(rtt),
                    method_used: PingMethod::Http,
                    error: None,
                });
            }
            Ok(_) => {
                *elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                out.push(PingSample {
                    rtt_ms: None,
                    method_used: PingMethod::Http,
                    error: Some("некорректный RTT".to_owned()),
                });
            }
            Err(message) => {
                *elapsed_ms = elapsed_ms.saturating_add(u64::from(effective_timeout));
                out.push(PingSample {
                    rtt_ms: None,
                    method_used: PingMethod::Http,
                    error: Some(safe_error(&message)),
                });
            }
        }
        index += 1;
        if index < samples && !sleep_between(backend, interval_ms, budget, elapsed_ms) {
            break;
        }
    }
}

fn valid_rtt(rtt: f64) -> bool {
    rtt.is_finite() && rtt >= 0.0
}

fn sample_duration_ms(rtt: f64, effective_timeout_ms: u32) -> u64 {
    let capped = rtt.min(f64::from(effective_timeout_ms)).max(0.0);
    capped.round() as u64
}

/// Остаток бюджета: `None` — бюджет исчерпан; `Some(u64::MAX)` — без лимита.
fn remaining_budget(budget: Option<u64>, elapsed_ms: u64) -> Option<u64> {
    match budget {
        None => Some(u64::MAX),
        Some(limit) if elapsed_ms >= limit => None,
        Some(limit) => Some(limit - elapsed_ms),
    }
}

fn effective_timeout_ms(timeout_ms: u32, remaining_ms: u64) -> u32 {
    if remaining_ms == u64::MAX {
        return timeout_ms;
    }
    u32::try_from(remaining_ms.min(u64::from(timeout_ms)))
        .unwrap_or(timeout_ms)
        .max(1)
}

/// Пауза между замерами с учётом остатка бюджета. `false` — бюджет исчерпан
/// (следующий замер не выполнять).
fn sleep_between(
    backend: &mut dyn PingBackend,
    interval_ms: u64,
    budget: Option<u64>,
    elapsed_ms: &mut u64,
) -> bool {
    let Some(remaining) = remaining_budget(budget, *elapsed_ms) else {
        return false;
    };
    let wait = interval_ms.min(remaining);
    if wait > 0 {
        backend.sleep(Duration::from_millis(wait));
        *elapsed_ms = elapsed_ms.saturating_add(wait);
    }
    match budget {
        None => true,
        Some(_) => wait == interval_ms && remaining_budget(budget, *elapsed_ms).is_some(),
    }
}

fn safe_error(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_SAMPLE_ERROR_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "ошибка замера".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::ping::{PingCategory, QUICK_PING_BUDGET_MS};
    use std::collections::VecDeque;

    struct MockBackend {
        gateway: Option<String>,
        v6_resolvable: bool,
        default_icmp: Result<Option<f64>, String>,
        default_tcp: Result<f64, String>,
        default_http: Result<f64, String>,
        icmp_results: VecDeque<Result<Option<f64>, String>>,
        tcp_results: VecDeque<Result<f64, String>>,
        http_results: VecDeque<Result<f64, String>>,
        icmp_calls: Vec<(String, ProbeFamily, u32)>,
        tcp_calls: Vec<(String, u16, ProbeFamily, u32)>,
        http_calls: Vec<(String, ProbeFamily, u32)>,
        gateway_calls: Vec<ProbeFamily>,
        resolve_calls: Vec<(String, ProbeFamily)>,
        sleeps: Vec<Duration>,
        now_ms: u64,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                gateway: None,
                v6_resolvable: true,
                default_icmp: Ok(Some(20.0)),
                default_tcp: Ok(20.0),
                default_http: Ok(100.0),
                icmp_results: VecDeque::new(),
                tcp_results: VecDeque::new(),
                http_results: VecDeque::new(),
                icmp_calls: Vec::new(),
                tcp_calls: Vec::new(),
                http_calls: Vec::new(),
                gateway_calls: Vec::new(),
                resolve_calls: Vec::new(),
                sleeps: Vec::new(),
                now_ms: 0,
            }
        }

        fn advance_ok(&mut self, rtt: f64, timeout_ms: u32) {
            self.now_ms += sample_duration_ms(rtt, timeout_ms);
        }
    }

    impl PingBackend for MockBackend {
        fn icmp(
            &mut self,
            host: &str,
            family: ProbeFamily,
            timeout_ms: u32,
        ) -> Result<Option<f64>, String> {
            self.icmp_calls.push((host.to_owned(), family, timeout_ms));
            let result = self
                .icmp_results
                .pop_front()
                .unwrap_or_else(|| self.default_icmp.clone());
            match &result {
                Ok(Some(rtt)) if valid_rtt(*rtt) => self.advance_ok(*rtt, timeout_ms),
                _ => self.now_ms += u64::from(timeout_ms),
            }
            result
        }

        fn tcp(
            &mut self,
            host: &str,
            port: u16,
            family: ProbeFamily,
            timeout_ms: u32,
        ) -> Result<f64, String> {
            self.tcp_calls
                .push((host.to_owned(), port, family, timeout_ms));
            let result = self
                .tcp_results
                .pop_front()
                .unwrap_or_else(|| self.default_tcp.clone());
            match &result {
                Ok(rtt) if valid_rtt(*rtt) => self.advance_ok(*rtt, timeout_ms),
                _ => self.now_ms += u64::from(timeout_ms),
            }
            result
        }

        fn http(&mut self, url: &str, family: ProbeFamily, timeout_ms: u32) -> Result<f64, String> {
            self.http_calls.push((url.to_owned(), family, timeout_ms));
            let result = self
                .http_results
                .pop_front()
                .unwrap_or_else(|| self.default_http.clone());
            match &result {
                Ok(rtt) if valid_rtt(*rtt) => self.advance_ok(*rtt, timeout_ms),
                _ => self.now_ms += u64::from(timeout_ms),
            }
            result
        }

        fn resolve_gateway(&mut self, family: ProbeFamily) -> Option<String> {
            self.gateway_calls.push(family);
            self.gateway.clone()
        }

        fn resolve_host(&mut self, host: &str, family: ProbeFamily) -> Option<IpAddr> {
            self.resolve_calls.push((host.to_owned(), family));
            if self.v6_resolvable && family == ProbeFamily::V6 {
                Some("2001:db8::1".parse().expect("v6 literal"))
            } else if family != ProbeFamily::V6 {
                Some("192.0.2.1".parse().expect("v4 literal"))
            } else {
                None
            }
        }

        fn sleep(&mut self, duration: Duration) {
            self.sleeps.push(duration);
            self.now_ms += duration.as_millis() as u64;
        }
    }

    use std::net::IpAddr;

    fn target(
        id: &str,
        host: &str,
        port: Option<u16>,
        method: PingMethod,
        family: ProbeFamily,
        category: PingCategory,
    ) -> PingTarget {
        PingTarget {
            id: id.to_owned(),
            name: id.to_owned(),
            host: host.to_owned(),
            port,
            method,
            family,
            category,
            enabled: true,
            description: None,
        }
    }

    fn tcp_target(id: &str, host: &str) -> PingTarget {
        target(
            id,
            host,
            Some(443),
            PingMethod::Tcp,
            ProbeFamily::Any,
            PingCategory::Service,
        )
    }

    fn options(samples: u32) -> PingOptions {
        PingOptions {
            samples,
            interval_ms: 150,
            timeout_ms: 1000,
            family: None,
            budget_ms: None,
        }
    }

    #[test]
    fn all_transports_succeed_and_reuse_metrics_formulas() {
        let mut backend = MockBackend::new();
        backend.gateway = Some("192.168.0.1".to_owned());
        backend.icmp_results = VecDeque::from(vec![Ok(Some(1.0)); 4]);
        backend.tcp_results = VecDeque::from(vec![Ok(20.0), Ok(30.0), Ok(40.0), Ok(50.0)]);
        backend.http_results = VecDeque::from(vec![Ok(100.0), Ok(110.0), Ok(120.0), Ok(130.0)]);
        let targets = vec![
            target(
                "gateway",
                "gateway",
                None,
                PingMethod::Icmp,
                ProbeFamily::Any,
                PingCategory::Gateway,
            ),
            tcp_target("youtube", "www.youtube.com"),
            target(
                "web",
                "https://example.com/generate_204",
                None,
                PingMethod::Http,
                ProbeFamily::Any,
                PingCategory::Custom,
            ),
        ];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &options(4));
        assert_eq!(outcomes.len(), 3);

        let gateway = &outcomes[0];
        assert_eq!(gateway.target_id, "gateway");
        assert_eq!(gateway.series.target, "gateway");
        assert_eq!(gateway.series.kind.as_deref(), Some("icmp"));
        assert_eq!(gateway.series.family, ProbeFamily::Any);
        assert_eq!(gateway.series.sent, 4);
        assert_eq!(gateway.series.recv, 4);
        assert_eq!(gateway.series.loss_pct, 0.0);
        assert_eq!(gateway.series.rtt_ms.min, 1.0);
        assert_eq!(gateway.series.rtt_ms.avg, 1.0);
        assert_eq!(gateway.series.rtt_ms.p50, 1.0);
        assert_eq!(gateway.series.rtt_ms.p95, 1.0);
        assert_eq!(gateway.series.rtt_ms.max, 1.0);
        assert_eq!(gateway.series.jitter_ms, 0.0);
        assert_eq!(gateway.series.buckets_ms.len(), 24);
        assert_eq!(gateway.series.buckets_ms[1], 4);
        assert!(gateway.samples.iter().all(|s| s.rtt_ms == Some(1.0)));
        assert!(gateway.notes.is_empty());
        assert_eq!(backend.icmp_calls.len(), 4);
        assert_eq!(backend.icmp_calls[0].0, "192.168.0.1");
        assert_eq!(backend.gateway_calls, vec![ProbeFamily::Any]);

        let youtube = &outcomes[1];
        assert_eq!(youtube.series.target, "youtube");
        assert_eq!(youtube.series.kind.as_deref(), Some("tcp"));
        assert_eq!(youtube.series.sent, 4);
        assert_eq!(youtube.series.recv, 4);
        assert_eq!(youtube.series.loss_pct, 0.0);
        // [20,30,40,50]: avg 35, R-7 p50 35, p95 48.5, джиттер (10+10+10)/3=10.
        assert_eq!(youtube.series.rtt_ms.min, 20.0);
        assert_eq!(youtube.series.rtt_ms.avg, 35.0);
        assert_eq!(youtube.series.rtt_ms.p50, 35.0);
        assert_eq!(youtube.series.rtt_ms.p95, 48.5);
        assert_eq!(youtube.series.rtt_ms.max, 50.0);
        assert_eq!(youtube.series.jitter_ms, 10.0);
        let bucket_sum: u16 = youtube.series.buckets_ms.iter().sum();
        assert_eq!(bucket_sum, 4);
        assert_eq!(youtube.series.buckets_ms[6], 1); // 20 -> [20,30)
        assert_eq!(youtube.series.buckets_ms[7], 1); // 30 -> [30,40)
        assert_eq!(youtube.series.buckets_ms[8], 1); // 40 -> [40,50)
        assert_eq!(youtube.series.buckets_ms[9], 1); // 50 -> [50,60)
        assert_eq!(
            backend.tcp_calls[0],
            ("www.youtube.com".to_owned(), 443, ProbeFamily::Any, 1000)
        );

        let web = &outcomes[2];
        assert_eq!(web.series.kind.as_deref(), Some("http"));
        assert_eq!(web.series.sent, 4);
        assert_eq!(web.series.recv, 4);
        assert_eq!(web.series.rtt_ms.min, 100.0);
        assert_eq!(web.series.rtt_ms.avg, 115.0);
        assert_eq!(web.series.rtt_ms.p50, 115.0);
        assert_eq!(web.series.rtt_ms.p95, 128.5);
        assert_eq!(web.series.rtt_ms.max, 130.0);
        assert_eq!(web.series.jitter_ms, 10.0);
        assert_eq!(
            backend.http_calls[0],
            (
                "https://example.com/generate_204".to_owned(),
                ProbeFamily::Any,
                1000
            )
        );
        // 3 цели × 3 паузы по 150 мс.
        assert_eq!(backend.sleeps.len(), 9);
        assert!(backend
            .sleeps
            .iter()
            .all(|d| *d == Duration::from_millis(150)));
    }

    #[test]
    fn partial_losses_and_full_timeout() {
        let mut partial = MockBackend::new();
        partial.tcp_results = VecDeque::from(vec![
            Ok(10.0),
            Err("таймаут".to_owned()),
            Ok(30.0),
            Err("таймаут".to_owned()),
            Ok(50.0),
        ]);
        let targets = vec![tcp_target("youtube", "www.youtube.com")];
        let outcomes = run_ping_targets_detailed(&mut partial, &targets, &options(5));
        let outcome = &outcomes[0];
        assert_eq!(outcome.series.sent, 5);
        assert_eq!(outcome.series.recv, 3);
        assert_eq!(outcome.series.loss_pct, 40.0);
        assert_eq!(outcome.series.rtt_ms.min, 10.0);
        assert_eq!(outcome.series.rtt_ms.avg, 30.0);
        assert_eq!(outcome.series.rtt_ms.p50, 30.0);
        // [10,30,50]: idx = 0.95*2 = 1.9 -> 30 + 0.9*20 = 48.
        assert_eq!(outcome.series.rtt_ms.p95, 48.0);
        assert_eq!(outcome.series.rtt_ms.max, 50.0);
        assert_eq!(outcome.series.jitter_ms, 20.0);
        let bucket_sum: u16 = outcome.series.buckets_ms.iter().sum();
        assert_eq!(bucket_sum, 3);
        assert_eq!(outcome.samples.len(), 5);
        assert_eq!(outcome.samples[0].rtt_ms, Some(10.0));
        assert_eq!(outcome.samples[1].rtt_ms, None);
        assert_eq!(outcome.samples[1].error.as_deref(), Some("таймаут"));
        assert_eq!(outcome.samples[3].method_used, PingMethod::Tcp);

        let mut timeout = MockBackend::new();
        timeout.default_tcp = Err("таймаут TCP".to_owned());
        let outcomes = run_ping_targets(&mut timeout, &targets, &options(4));
        let series = &outcomes[0];
        assert_eq!(series.sent, 4);
        assert_eq!(series.recv, 0);
        assert_eq!(series.loss_pct, 100.0);
        assert_eq!(series.rtt_ms.min, 0.0);
        assert_eq!(series.rtt_ms.avg, 0.0);
        assert_eq!(series.rtt_ms.max, 0.0);
        assert_eq!(series.jitter_ms, 0.0);
        assert!(series.buckets_ms.is_empty());

        // Некорректный RTT (NaN/отрицательный) — потеря, не паника.
        let detailed = run_ping_targets_detailed(
            &mut {
                let mut bad = MockBackend::new();
                bad.default_tcp = Ok(f64::NAN);
                bad
            },
            &targets,
            &options(2),
        );
        assert_eq!(detailed[0].series.sent, 2);
        assert_eq!(detailed[0].series.recv, 0);
        assert_eq!(detailed[0].series.loss_pct, 100.0);
        assert_eq!(
            detailed[0].samples[0].error.as_deref(),
            Some("некорректный RTT")
        );
    }

    #[test]
    fn icmp_unavailable_falls_back_to_tcp() {
        let mut backend = MockBackend::new();
        backend.icmp_results = VecDeque::from(vec![Ok(None), Ok(None)]);
        backend.tcp_results = VecDeque::from(vec![Ok(25.0); 4]);
        let targets = vec![target(
            "dns",
            "1.1.1.1",
            Some(443),
            PingMethod::Icmp,
            ProbeFamily::V4,
            PingCategory::Dns,
        )];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &options(4));
        let outcome = &outcomes[0];
        assert_eq!(outcome.series.kind.as_deref(), Some("tcp"));
        assert_eq!(outcome.series.family, ProbeFamily::V4);
        assert_eq!(outcome.series.sent, 4);
        assert_eq!(outcome.series.recv, 4);
        assert_eq!(outcome.series.loss_pct, 0.0);
        assert_eq!(outcome.series.rtt_ms.avg, 25.0);
        assert_eq!(outcome.samples.len(), 4);
        assert!(outcome
            .samples
            .iter()
            .all(|s| s.method_used == PingMethod::Tcp));
        assert!(outcome
            .notes
            .iter()
            .any(|note| note.contains("ICMP недоступен") && note.contains("TCP:443")));
        assert_eq!(backend.icmp_calls.len(), 2);
        assert_eq!(backend.tcp_calls.len(), 4);
        assert_eq!(
            backend.tcp_calls[0],
            ("1.1.1.1".to_owned(), 443, ProbeFamily::V4, 1000)
        );
    }

    #[test]
    fn icmp_fallback_uses_target_port_or_default_443() {
        let mut backend = MockBackend::new();
        backend.icmp_results = VecDeque::from(vec![Ok(None), Ok(None)]);
        backend.default_tcp = Ok(30.0);
        let custom_port = vec![target(
            "custom-1",
            "203.0.113.5",
            Some(8443),
            PingMethod::Icmp,
            ProbeFamily::V4,
            PingCategory::Custom,
        )];
        run_ping_targets(&mut backend, &custom_port, &options(2));
        assert_eq!(backend.tcp_calls[0].1, 8443);

        let mut backend = MockBackend::new();
        backend.icmp_results = VecDeque::from(vec![Ok(None), Ok(None)]);
        backend.default_tcp = Ok(30.0);
        let default_port = vec![target(
            "custom-2",
            "203.0.113.5",
            None,
            PingMethod::Icmp,
            ProbeFamily::V4,
            PingCategory::Custom,
        )];
        run_ping_targets(&mut backend, &default_port, &options(2));
        assert_eq!(backend.tcp_calls[0].1, 443);
    }

    #[test]
    fn icmp_single_unavailable_then_success_does_not_fall_back() {
        let mut backend = MockBackend::new();
        backend.icmp_results = VecDeque::from(vec![Ok(None), Ok(Some(10.0)), Ok(Some(12.0))]);
        let targets = vec![target(
            "dns",
            "1.1.1.1",
            Some(443),
            PingMethod::Icmp,
            ProbeFamily::V4,
            PingCategory::Dns,
        )];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &options(3));
        let outcome = &outcomes[0];
        assert_eq!(outcome.series.kind.as_deref(), Some("icmp"));
        assert_eq!(outcome.series.sent, 3);
        assert_eq!(outcome.series.recv, 2);
        assert_eq!(outcome.series.loss_pct, 33.33);
        assert_eq!(outcome.series.rtt_ms.avg, 11.0);
        assert!(backend.tcp_calls.is_empty());
        assert_eq!(backend.icmp_calls.len(), 3);
        assert!(outcome.notes.is_empty());
        assert_eq!(outcome.samples[0].rtt_ms, None);
        assert!(outcome.samples[0].error.is_some());
    }

    #[test]
    fn icmp_fallback_with_single_sample_triggers_on_first_none() {
        let mut backend = MockBackend::new();
        backend.icmp_results = VecDeque::from(vec![Ok(None)]);
        backend.tcp_results = VecDeque::from(vec![Ok(33.0)]);
        let targets = vec![target(
            "dns",
            "1.1.1.1",
            Some(443),
            PingMethod::Icmp,
            ProbeFamily::V4,
            PingCategory::Dns,
        )];
        let outcomes = run_ping_targets(&mut backend, &targets, &options(1));
        assert_eq!(outcomes[0].kind.as_deref(), Some("tcp"));
        assert_eq!(outcomes[0].sent, 1);
        assert_eq!(outcomes[0].recv, 1);
        assert_eq!(outcomes[0].rtt_ms.avg, 33.0);
        assert_eq!(backend.icmp_calls.len(), 1);
        assert_eq!(backend.tcp_calls.len(), 1);
    }

    #[test]
    fn gateway_missing_gives_empty_series_and_no_fallback() {
        let mut backend = MockBackend::new();
        let targets = vec![target(
            "gateway",
            "gateway",
            None,
            PingMethod::Icmp,
            ProbeFamily::Any,
            PingCategory::Gateway,
        )];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &options(4));
        assert_eq!(outcomes.len(), 1);
        let outcome = &outcomes[0];
        assert_eq!(outcome.series.sent, 0);
        assert_eq!(outcome.series.recv, 0);
        assert_eq!(outcome.series.loss_pct, 0.0);
        assert_eq!(outcome.series.kind.as_deref(), Some("icmp"));
        assert!(outcome.series.buckets_ms.is_empty());
        assert!(outcome.samples.is_empty());
        assert!(outcome.notes.iter().any(|n| n.contains("Шлюз")));
        assert!(backend.icmp_calls.is_empty());
        assert!(backend.tcp_calls.is_empty());

        // Шлюз не падает и не уходит в TCP-fallback, если ICMP не отвечает.
        let mut silent = MockBackend::new();
        silent.gateway = Some("192.168.0.1".to_owned());
        silent.default_icmp = Ok(None);
        let outcomes = run_ping_targets_detailed(&mut silent, &targets, &options(2));
        assert_eq!(outcomes[0].series.kind.as_deref(), Some("icmp"));
        assert_eq!(outcomes[0].series.sent, 2);
        assert_eq!(outcomes[0].series.recv, 0);
        assert_eq!(outcomes[0].series.loss_pct, 100.0);
        assert!(silent.tcp_calls.is_empty());
        assert!(outcomes[0].notes.is_empty());
    }

    #[test]
    fn ipv6_unavailable_is_full_loss_and_available_is_measured() {
        let mut v6_target = tcp_target("youtube", "www.youtube.com");
        v6_target.family = ProbeFamily::V6;

        let mut unavailable = MockBackend::new();
        unavailable.v6_resolvable = false;
        let outcomes = run_ping_targets_detailed(
            &mut unavailable,
            std::slice::from_ref(&v6_target),
            &options(3),
        );
        let outcome = &outcomes[0];
        assert_eq!(outcome.series.family, ProbeFamily::V6);
        assert_eq!(outcome.series.kind.as_deref(), Some("tcp"));
        assert_eq!(outcome.series.sent, 3);
        assert_eq!(outcome.series.recv, 0);
        assert_eq!(outcome.series.loss_pct, 100.0);
        assert_eq!(outcome.samples.len(), 3);
        assert!(outcome
            .samples
            .iter()
            .all(|s| s.error.as_deref() == Some("IPv6-адрес недоступен")));
        assert!(outcome.notes.iter().any(|n| n.contains("IPv6")));
        assert!(unavailable.tcp_calls.is_empty());
        assert_eq!(
            unavailable.resolve_calls,
            vec![("www.youtube.com".to_owned(), ProbeFamily::V6)]
        );

        let mut available = MockBackend::new();
        available.tcp_results = VecDeque::from(vec![Ok(25.0), Ok(27.0), Ok(29.0)]);
        let outcomes = run_ping_targets(
            &mut available,
            std::slice::from_ref(&v6_target),
            &options(3),
        );
        assert_eq!(outcomes[0].family, ProbeFamily::V6);
        assert_eq!(outcomes[0].sent, 3);
        assert_eq!(outcomes[0].recv, 3);
        assert_eq!(outcomes[0].rtt_ms.avg, 27.0);
        assert_eq!(available.tcp_calls[0].2, ProbeFamily::V6);
    }

    #[test]
    fn options_family_overrides_target_family() {
        let mut backend = MockBackend::new();
        backend.default_tcp = Ok(15.0);
        let mut v6_target = tcp_target("youtube", "www.youtube.com");
        v6_target.family = ProbeFamily::V6;
        let opts = PingOptions {
            family: Some(ProbeFamily::V4),
            ..options(2)
        };
        let outcomes = run_ping_targets(&mut backend, &[v6_target], &opts);
        assert_eq!(outcomes[0].family, ProbeFamily::V4);
        assert_eq!(outcomes[0].sent, 2);
        assert_eq!(outcomes[0].recv, 2);
        assert!(backend.resolve_calls.is_empty());
        assert_eq!(backend.tcp_calls[0].2, ProbeFamily::V4);
    }

    #[test]
    fn options_are_clamped_and_timeout_is_limited() {
        let mut backend = MockBackend::new();
        backend.default_tcp = Ok(20.0);
        let opts = PingOptions {
            samples: 99,
            interval_ms: 0,
            timeout_ms: 999_999,
            family: None,
            budget_ms: None,
        };
        let outcomes = run_ping_targets(
            &mut backend,
            &[tcp_target("youtube", "www.youtube.com")],
            &opts,
        );
        assert_eq!(outcomes[0].sent, 20);
        assert_eq!(outcomes[0].recv, 20);
        assert_eq!(backend.tcp_calls.len(), 20);
        assert!(backend.tcp_calls.iter().all(|c| c.3 == 5000));
        assert_eq!(backend.sleeps.len(), 19);
        assert!(backend
            .sleeps
            .iter()
            .all(|d| *d == Duration::from_millis(50)));
    }

    #[test]
    fn quick_run_with_eight_targets_is_under_ten_seconds_fake_clock() {
        let mut backend = MockBackend::new();
        backend.gateway = Some("192.168.0.1".to_owned());
        backend.icmp_results = VecDeque::from(
            vec![Ok(Some(1.0)); 6]
                .into_iter()
                .chain(vec![Ok(Some(28.0)); 6])
                .collect::<Vec<_>>(),
        );
        // 6 TCP-целей: youtube, discord, twitch, steam, google, cloudflare.
        let rtts = [40.0, 45.0, 50.0, 55.0, 40.0, 30.0];
        for rtt in rtts {
            backend.tcp_results.extend(vec![Ok(rtt); 6]);
        }
        let targets = vec![
            target(
                "gateway",
                "gateway",
                None,
                PingMethod::Icmp,
                ProbeFamily::Any,
                PingCategory::Gateway,
            ),
            target(
                "dns",
                "1.1.1.1",
                Some(443),
                PingMethod::Icmp,
                ProbeFamily::V4,
                PingCategory::Dns,
            ),
            tcp_target("youtube", "www.youtube.com"),
            tcp_target("discord", "discord.com"),
            tcp_target("twitch", "www.twitch.tv"),
            tcp_target("steam", "store.steampowered.com"),
            tcp_target("google", "www.google.com"),
            tcp_target("cloudflare", "1.1.1.1"),
        ];
        let started = std::time::Instant::now();
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &PingOptions::quick());
        let wall = started.elapsed();
        assert_eq!(outcomes.len(), 8);
        assert!(outcomes
            .iter()
            .all(|o| o.series.sent == 6 && o.series.recv == 6 && o.series.loss_pct == 0.0));
        // Расчёт: 8 целей × 5 пауз × 100 мс = 4000 мс; RTT: 6 × 289 = 1734 мс.
        assert_eq!(backend.now_ms, 5734);
        assert!(backend.now_ms <= u64::from(QUICK_PING_BUDGET_MS));
        assert_eq!(
            backend.sleeps.len(),
            8 * 5,
            "по 5 пауз на цель, без паузы после последнего замера"
        );
        assert!(backend
            .sleeps
            .iter()
            .all(|d| *d == Duration::from_millis(100)));
        // Реального сна нет — fake-clock мгновенный.
        assert!(wall < Duration::from_millis(500), "wall={wall:?}");
    }

    #[test]
    fn budget_stops_run_before_ten_seconds_on_timeouts() {
        let mut backend = MockBackend::new();
        backend.default_tcp = Err("таймаут".to_owned());
        let targets = vec![
            tcp_target("youtube", "www.youtube.com"),
            tcp_target("discord", "discord.com"),
            tcp_target("twitch", "www.twitch.tv"),
        ];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &PingOptions::quick());
        assert_eq!(
            outcomes.len(),
            2,
            "третья цель не запускается из-за бюджета"
        );
        assert_eq!(outcomes[0].series.sent, 6);
        assert_eq!(outcomes[1].series.sent, 3);
        assert_eq!(outcomes[0].series.loss_pct, 100.0);
        assert_eq!(outcomes[1].series.loss_pct, 100.0);
        // Бюджет 9000 мс: 6500 (цель 1) + 1000 + 100 + 1000 + 100 + 300 (цель 2).
        assert_eq!(backend.now_ms, 9000);
        assert!(backend.now_ms <= u64::from(QUICK_PING_BUDGET_MS));
        // Таймаут последнего замера урезан остатком бюджета (300 мс).
        assert_eq!(backend.tcp_calls.len(), 9);
        assert_eq!(backend.tcp_calls[8].3, 300);
        assert!(backend
            .sleeps
            .iter()
            .all(|d| *d == Duration::from_millis(100)));
    }

    #[test]
    fn long_backend_error_is_truncated_and_sanitized() {
        let mut backend = MockBackend::new();
        backend.default_tcp = Err(format!("  ошибка\n{}", "я".repeat(300)));
        let targets = vec![tcp_target("youtube", "www.youtube.com")];
        let outcomes = run_ping_targets_detailed(&mut backend, &targets, &options(1));
        let error = outcomes[0].samples[0].error.as_deref().unwrap();
        assert!(error.chars().count() <= MAX_SAMPLE_ERROR_CHARS);
        assert!(!error.contains('\n'));
        assert!(error.starts_with("ошибка"));
    }
}
