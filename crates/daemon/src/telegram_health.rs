//! Health-проверка CF-фронтов Telegram-моста (`tg-ws-proxy`, M6.2 / T6.2.9):
//! периодическая (не чаще раза в 2 минуты при `Running`) и ручная проверка
//! доступности 2–3 фронтов `kws<dc>.<domain>` через TLS/HTTP (`curl.exe`, при
//! отсутствии — TCP 443) + атомарный кэш `telegram_health.json` (≤ 16 КиБ).
//!
//! Секреты и ссылки `tg://` не используются и не логируются: результат
//! содержит только имена фронтов, `ok/недоступен`, задержку и безопасную
//! причину ошибки. Сетевой probe инъектируется ([`TelegramCfProber`]) — в
//! тестах используется mock без сети.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use perehod_common::redact::redact_text;
use perehod_common::{
    validate_cf_domain, TelegramCfHealth, TelegramCfHostCheck, TelegramCfVerdict, TelegramOptions,
    TELEGRAM_CF_DEFAULT_DOMAINS, TELEGRAM_HEALTH_MAX_HOSTS,
};

/// Минимальный интервал между автоматическими проверками CF-фронтов при
/// работающем мосте, сек (не чаще 1 раза в 2 минуты).
pub const TELEGRAM_HEALTH_INTERVAL_SECS: u64 = 120;
/// Максимальный таймаут одной проверки фронта, сек.
pub const TELEGRAM_HEALTH_PROBE_TIMEOUT_SECS: u64 = 3;
/// Максимальный размер файла кэша health, байт (16 КиБ).
pub const MAX_TELEGRAM_HEALTH_BYTES: usize = 16 * 1024;
/// Максимальная длина имени фронта в выдаче/кэше.
pub const MAX_HEALTH_HOST_CHARS: usize = 253;
/// Максимальная длина безопасной ошибки в выдаче/кэше.
pub const MAX_HEALTH_ERROR_CHARS: usize = 120;

/// Сетевой зонд доступности CF-фронтов (в тестах подменяется mock без сети).
pub trait TelegramCfProber: Send + Sync {
    /// Проверяет переданные хосты и возвращает результат в том же порядке.
    fn probe(&self, hosts: &[String]) -> Vec<TelegramCfHostCheck>;
}

/// Системный зонд: параллельно проверяет фронты через `curl.exe` (TLS + HTTP),
/// при отсутствии `curl.exe` — TCP-соединением на порт 443 с таймаутом 3 с.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTelegramCfProber;

impl TelegramCfProber for SystemTelegramCfProber {
    fn probe(&self, hosts: &[String]) -> Vec<TelegramCfHostCheck> {
        std::thread::scope(|scope| {
            let handles: Vec<(String, _)> = hosts
                .iter()
                .cloned()
                .map(|host| {
                    let target = host.clone();
                    (host, scope.spawn(move || probe_host(&target)))
                })
                .collect();
            handles
                .into_iter()
                .map(|(host, handle)| {
                    handle.join().unwrap_or(TelegramCfHostCheck {
                        host,
                        ok: false,
                        latency_ms: None,
                        error: Some("ошибка проверки".to_owned()),
                    })
                })
                .collect()
        })
    }
}

/// Вычисляет список CF-фронтов для проверки (не больше
/// [`TELEGRAM_HEALTH_MAX_HOSTS`]): пользовательские домены при включённом
/// `cfproxy_user_domain_enabled`, иначе домены по умолчанию.
pub fn health_hosts(options: &TelegramOptions) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    if options.cfproxy_user_domain_enabled {
        for raw in &options.cfproxy_user_domain {
            if let Ok(domain) = validate_cf_domain(raw) {
                if !domains.contains(&domain) {
                    domains.push(domain);
                }
            }
            if domains.len() >= TELEGRAM_HEALTH_MAX_HOSTS {
                break;
            }
        }
    }
    if domains.is_empty() {
        for raw in TELEGRAM_CF_DEFAULT_DOMAINS {
            if let Ok(domain) = validate_cf_domain(raw) {
                if !domains.contains(&domain) {
                    domains.push(domain);
                }
            }
        }
    }
    let mut hosts: Vec<String> = Vec::new();
    for domain in &domains {
        let host = format!("kws2.{domain}");
        if !hosts.contains(&host) {
            hosts.push(host);
        }
        if hosts.len() >= TELEGRAM_HEALTH_MAX_HOSTS {
            break;
        }
    }
    if hosts.len() < TELEGRAM_HEALTH_MAX_HOSTS {
        if let Some(domain) = domains.first() {
            for dc in ["4", "1"] {
                if hosts.len() >= TELEGRAM_HEALTH_MAX_HOSTS {
                    break;
                }
                let host = format!("kws{dc}.{domain}");
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
    }
    hosts.truncate(TELEGRAM_HEALTH_MAX_HOSTS);
    hosts
}

/// Дополняет результаты зонда до списка хостов (недостающие — недоступны).
pub fn normalize_probe_results(
    hosts: &[String],
    results: Vec<TelegramCfHostCheck>,
) -> Vec<TelegramCfHostCheck> {
    let mut out = Vec::with_capacity(hosts.len().min(TELEGRAM_HEALTH_MAX_HOSTS));
    for (index, host) in hosts.iter().take(TELEGRAM_HEALTH_MAX_HOSTS).enumerate() {
        let result = results.get(index).cloned();
        out.push(match result {
            Some(mut check) => {
                check.host = host.clone();
                check
            }
            None => TelegramCfHostCheck {
                host: host.clone(),
                ok: false,
                latency_ms: None,
                error: Some("нет ответа".to_owned()),
            },
        });
    }
    out
}

enum CurlOutcome {
    Ok,
    Failed(String),
    Unavailable,
}

fn curl_probe(host: &str) -> CurlOutcome {
    let timeout = TELEGRAM_HEALTH_PROBE_TIMEOUT_SECS.to_string();
    let url = format!("https://{host}/apiws");
    let output = Command::new("curl.exe")
        .args([
            "-sS",
            "-o",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "-w",
            "%{http_code}",
            "--proto",
            "=https",
            "--connect-timeout",
            &timeout,
            "--max-time",
            &timeout,
            &url,
        ])
        .stdin(Stdio::null())
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return CurlOutcome::Unavailable;
        }
        Err(_) => return CurlOutcome::Unavailable,
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let digits: String = stdout.trim().chars().filter(char::is_ascii_digit).collect();
    let code = digits.parse::<u16>().ok();
    if output.status.success() {
        if code.is_some_and(|value| value > 0) {
            return CurlOutcome::Ok;
        }
        return CurlOutcome::Failed("нет ответа".to_owned());
    }
    let exit = output.status.code().unwrap_or(-1);
    let reason = match exit {
        28 => "таймаут",
        6 => "DNS не найден",
        7 => "нет соединения",
        35 | 51 | 60 => "TLS не установлен",
        52 => "пустой ответ",
        56 => "соединение сброшено",
        _ => "ошибка проверки",
    };
    CurlOutcome::Failed(reason.to_owned())
}

fn tcp_probe(host: &str) -> TelegramCfHostCheck {
    let start = Instant::now();
    let timeout = Duration::from_secs(TELEGRAM_HEALTH_PROBE_TIMEOUT_SECS);
    let addresses: Vec<SocketAddr> = match (host, 443u16).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => {
            return TelegramCfHostCheck {
                host: host.to_owned(),
                ok: false,
                latency_ms: None,
                error: Some("DNS не найден".to_owned()),
            };
        }
    };
    if addresses.is_empty() {
        return TelegramCfHostCheck {
            host: host.to_owned(),
            ok: false,
            latency_ms: None,
            error: Some("DNS не найден".to_owned()),
        };
    }
    let mut last_error = "нет соединения";
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                drop(stream);
                return TelegramCfHostCheck {
                    host: host.to_owned(),
                    ok: true,
                    latency_ms: elapsed_ms(start),
                    error: None,
                };
            }
            Err(error) => {
                last_error = if error.kind() == std::io::ErrorKind::TimedOut {
                    "таймаут"
                } else if error.kind() == std::io::ErrorKind::ConnectionRefused {
                    "соединение отклонено"
                } else {
                    "нет соединения"
                };
            }
        }
    }
    TelegramCfHostCheck {
        host: host.to_owned(),
        ok: false,
        latency_ms: elapsed_ms(start),
        error: Some(last_error.to_owned()),
    }
}

fn elapsed_ms(start: Instant) -> Option<u32> {
    u32::try_from(start.elapsed().as_millis()).ok()
}

fn probe_host(host: &str) -> TelegramCfHostCheck {
    let start = Instant::now();
    match curl_probe(host) {
        CurlOutcome::Ok => TelegramCfHostCheck {
            host: host.to_owned(),
            ok: true,
            latency_ms: elapsed_ms(start),
            error: None,
        },
        CurlOutcome::Failed(error) => TelegramCfHostCheck {
            host: host.to_owned(),
            ok: false,
            latency_ms: elapsed_ms(start),
            error: Some(error),
        },
        CurlOutcome::Unavailable => tcp_probe(host),
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Очищает сводку health от лишних/слишком длинных полей и пересчитывает
/// счётчики/вердикт.
pub fn sanitize_health(health: TelegramCfHealth) -> TelegramCfHealth {
    let checked_at = health
        .checked_at
        .map(|value| truncate_chars(value.trim(), 64))
        .filter(|value| !value.is_empty());
    let mut hosts = Vec::new();
    for check in health.hosts.into_iter().take(TELEGRAM_HEALTH_MAX_HOSTS) {
        let host = truncate_chars(check.host.trim(), MAX_HEALTH_HOST_CHARS);
        if host.is_empty() {
            continue;
        }
        let error = if check.ok {
            None
        } else {
            check
                .error
                .map(|value| truncate_chars(&redact_text(&value), MAX_HEALTH_ERROR_CHARS))
        };
        hosts.push(TelegramCfHostCheck {
            host,
            ok: check.ok,
            latency_ms: check.latency_ms.map(|value| value.min(60_000)),
            error,
        });
    }
    TelegramCfHealth::from_results(checked_at, hosts)
}

/// Сериализует health в JSON ≤ [`MAX_TELEGRAM_HEALTH_BYTES`] (с очисткой).
pub fn render_health(health: &TelegramCfHealth) -> Result<Vec<u8>, String> {
    let mut sanitized = sanitize_health(health.clone());
    loop {
        let mut bytes = serde_json::to_vec_pretty(&sanitized)
            .map_err(|error| format!("ошибка сериализации health: {error}"))?;
        bytes.push(b'\n');
        if bytes.len() <= MAX_TELEGRAM_HEALTH_BYTES {
            return Ok(bytes);
        }
        if !sanitized.hosts.is_empty() {
            sanitized.hosts.pop();
            sanitized =
                TelegramCfHealth::from_results(sanitized.checked_at.clone(), sanitized.hosts);
            continue;
        }
        return Err("health не помещается в лимит 16 КиБ".to_owned());
    }
}

/// Загружает кэш health (битый/слишком большой файл → `None`, без падения).
pub fn load_health(path: &Path) -> Option<TelegramCfHealth> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > MAX_TELEGRAM_HEALTH_BYTES as u64 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let parsed: TelegramCfHealth = serde_json::from_str(&text).ok()?;
    Some(sanitize_health(parsed))
}

/// Атомарно сохраняет кэш health (`temp + sync_all + rename`).
pub fn save_health(path: &Path, health: &TelegramCfHealth) -> Result<(), String> {
    let bytes = render_health(health)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("не удалось создать каталог health: {error}"))?;
    }
    let temp = path.with_extension("json.tmp");
    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(format!("не удалось записать health: {error}"));
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("не удалось сохранить health: {error}"));
    }
    Ok(())
}

/// Проверяет, пора ли выполнять периодическую проверку (не чаще раза в
/// [`TELEGRAM_HEALTH_INTERVAL_SECS`]).
pub fn health_check_due(
    last_attempt: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
) -> bool {
    match last_attempt {
        None => true,
        Some(last) => now
            .duration_since(last)
            .map(|elapsed| elapsed.as_secs() >= TELEGRAM_HEALTH_INTERVAL_SECS)
            .unwrap_or(true),
    }
}

/// Сводка для лога (без секретов).
pub fn health_log_line(health: &TelegramCfHealth) -> String {
    let verdict: &str = match health.verdict {
        TelegramCfVerdict::Ok => "ok",
        TelegramCfVerdict::Degraded => "degraded",
        TelegramCfVerdict::Down => "down",
        TelegramCfVerdict::Unknown => "unknown",
    };
    format!(
        "CF-фронты Telegram: {}/{} доступны ({verdict})",
        health.ok_count, health.total
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-tg-health-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn health_hosts_uses_user_domain_or_default_and_limits_three() {
        let default = health_hosts(&TelegramOptions::default());
        assert_eq!(default.len(), 3);
        assert_eq!(default[0], "kws2.pclead.co.uk");
        assert!(default.iter().all(|host| host.contains(".co.uk")));
        assert_eq!(
            default.len(),
            default
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );

        let mut user = TelegramOptions {
            cfproxy_user_domain_enabled: true,
            cfproxy_user_domain: vec!["Example.COM".to_owned()],
            ..TelegramOptions::default()
        };
        let hosts = health_hosts(&user);
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0], "kws2.example.com");
        assert!(hosts[1].ends_with(".example.com"));
        assert!(hosts[2].ends_with(".example.com"));

        user.cfproxy_user_domain = vec![
            "a.example.com".to_owned(),
            "b.example.com".to_owned(),
            "c.example.com".to_owned(),
            "d.example.com".to_owned(),
        ];
        let hosts = health_hosts(&user);
        assert_eq!(
            hosts,
            vec![
                "kws2.a.example.com",
                "kws2.b.example.com",
                "kws2.c.example.com"
            ]
        );

        // Отключённый/битый список падает на домен по умолчанию.
        user.cfproxy_user_domain_enabled = false;
        assert_eq!(health_hosts(&user)[0], "kws2.pclead.co.uk");
        user.cfproxy_user_domain_enabled = true;
        user.cfproxy_user_domain = vec!["not a domain".to_owned()];
        assert_eq!(health_hosts(&user)[0], "kws2.pclead.co.uk");
    }

    #[test]
    fn normalize_results_fills_missing_hosts_as_failed() {
        let hosts = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];
        let results = vec![TelegramCfHostCheck {
            host: "wrong".to_owned(),
            ok: true,
            latency_ms: Some(10),
            error: None,
        }];
        let normalized = normalize_probe_results(&hosts, results);
        assert_eq!(normalized.len(), 2);
        assert_eq!(normalized[0].host, "a.example.com");
        assert!(normalized[0].ok);
        assert_eq!(normalized[1].host, "b.example.com");
        assert!(!normalized[1].ok);
        assert_eq!(normalized[1].error.as_deref(), Some("нет ответа"));
    }

    #[test]
    fn sanitize_and_render_cap_size_and_redact() {
        let mut health = TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![TelegramCfHostCheck {
                host: "kws2.example.com".to_owned(),
                ok: false,
                latency_ms: Some(99),
                error: Some(format!("token=fixture-secret {}", "x".repeat(5000))),
            }],
        );
        // Ручные «грязные» счётчики не доверяем.
        health.ok_count = 99;
        health.total = 99;
        let sanitized = sanitize_health(health.clone());
        assert_eq!(sanitized.hosts[0].host, "kws2.example.com");
        let error = sanitized.hosts[0].error.clone().unwrap();
        assert!(error.chars().count() <= MAX_HEALTH_ERROR_CHARS);
        assert!(!error.contains("fixture-secret"));
        assert_eq!(sanitized.ok_count, 0);
        assert_eq!(sanitized.total, 1);
        assert_eq!(sanitized.verdict, TelegramCfVerdict::Down);

        let bytes = render_health(&health).unwrap();
        assert!(bytes.len() <= MAX_TELEGRAM_HEALTH_BYTES);
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["hosts"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["verdict"], "down");

        // Слишком длинный список обрезается до лимита.
        let many = TelegramCfHealth::from_results(
            Some("t".to_owned()),
            (0..10)
                .map(|index| TelegramCfHostCheck {
                    host: format!("kws{index}.example.com"),
                    ok: index % 2 == 0,
                    latency_ms: Some(index as u32),
                    error: None,
                })
                .collect(),
        );
        let clipped = sanitize_health(many);
        assert_eq!(clipped.hosts.len(), TELEGRAM_HEALTH_MAX_HOSTS);
        assert_eq!(clipped.total as usize, TELEGRAM_HEALTH_MAX_HOSTS);
    }

    #[test]
    fn save_load_roundtrip_and_broken_file_is_none() {
        let dir = TempDir::new("store");
        let path = dir.path.join("telegram_health.json");
        assert!(load_health(&path).is_none());

        let health = TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![
                TelegramCfHostCheck {
                    host: "kws2.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(120),
                    error: None,
                },
                TelegramCfHostCheck {
                    host: "kws4.example.com".to_owned(),
                    ok: false,
                    latency_ms: Some(3000),
                    error: Some("таймаут".to_owned()),
                },
            ],
        );
        save_health(&path, &health).unwrap();
        assert!(path.is_file());
        assert!(!dir.path.join("telegram_health.json.tmp").exists());
        let loaded = load_health(&path).expect("health загружен");
        assert_eq!(loaded, health);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("secret"));
        assert!(!text.contains("tg://"));

        fs::write(&path, b"{broken").unwrap();
        assert!(load_health(&path).is_none());
        fs::write(&path, vec![b'x'; MAX_TELEGRAM_HEALTH_BYTES + 10]).unwrap();
        assert!(load_health(&path).is_none());
    }

    #[test]
    fn due_logic_respects_two_minute_interval() {
        use std::time::{Duration, SystemTime};
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        assert!(health_check_due(None, t0));
        assert!(health_check_due(Some(t0), t0 + Duration::from_secs(120)));
        assert!(!health_check_due(Some(t0), t0 + Duration::from_secs(119)));
        // Скачок часов назад — проверка разрешена.
        assert!(health_check_due(Some(t0), t0 - Duration::from_secs(10)));
        assert_eq!(TELEGRAM_HEALTH_INTERVAL_SECS, 120);
    }
}
