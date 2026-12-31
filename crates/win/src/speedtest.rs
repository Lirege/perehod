//! Скорость и bufferbloat (T6.1.3): системный бэкенд
//! [`SystemSpeedtestBackend`] поверх `curl.exe` и [`crate::netdiag`].
//!
//! - **Скачивание**: `curl.exe -sS -4 --noproxy * -o NUL --max-time <t>
//!   [-r 0-4999999] -D <temp> -w '__PEREHOD_SPEED__|%{http_code}|%{time_total}|
//!   %{size_download}|%{size_upload}\n' --url <url>`; тело в `NUL`, заголовки —
//!   во временный файл (для `Retry-After` при 429/503), который удаляется в
//!   `Drop`. При exit 28 с частично скачанными байтами и HTTP 2xx возвращается
//!   частичный результат (S4).
//! - **Отдача**: временный файл нулей `bytes` байт в `std::env::temp_dir()`
//!   (уникальное имя, удаляется в `Drop`), `curl.exe -sS -4 --noproxy *
//!   -X POST -H 'Content-Type: application/octet-stream' --data-binary @<file>
//!   -o NUL --max-time <t> -w … --url <url>`.
//! - **Задержка**: ICMP (`netdiag::icmp_ping_rtt`) с fallback на TCP 443
//!   (`netdiag::tcp_connect_rtt`).
//! - **Задержка под нагрузкой**: дочерний `curl.exe` на скачивание и
//!   параллельные замеры задержки каждые `interval_ms` (до `max_samples`), с
//!   жёстким дедлайном `timeout_ms + 2 с` и убийством процесса при
//!   превышении.
//!
//! Все вызовы `curl.exe` — только через `-4`, `--globoff`, `--noproxy *`,
//! `--proto =http,https`; URL проверяются на схему/учётные данные. Ошибки —
//! безопасные русские строки без URL/query и сырого stderr. Модуль read-only
//! для системы (пишет только временные файлы в `%TEMP%`, удаляет их).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use perehod_common::speed::{DownloadOutcome, LoadOutcome, SpeedtestBackend, UploadOutcome};
use perehod_common::ProbeFamily;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::netdiag;
use crate::process::{CommandError, CommandOutput, CommandRunner, SystemCommandRunner};

/// Маркер строки `-w` для замеров скорости.
pub const CURL_SPEED_MARKER: &str = "__PEREHOD_SPEED__";
/// Формат `-w`: `http_code|time_total|size_download|size_upload`.
pub const CURL_SPEED_FORMAT: &str =
    "__PEREHOD_SPEED__|%{http_code}|%{time_total}|%{size_download}|%{size_upload}\n";
/// Размер Range-скачивания (S4: Cachefly `-r 0-4999999` = 5 МБ).
pub const RANGE_DOWNLOAD_BYTES: u64 = 5_000_000;
/// Максимальный размер файла отдачи, байт (20 МБ).
pub const MAX_UPLOAD_BYTES: u64 = 20_000_000;
/// Максимальный учитываемый `Retry-After`, с (сутки).
const MAX_RETRY_AFTER_SECS: u64 = 86_400;
/// Размер блока нулей при создании файла отдачи, байт.
const ZERO_CHUNK_BYTES: usize = 64 * 1024;

/// Временный файл с автоматическим удалением в `Drop`.
struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(prefix: &str, suffix: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..8 {
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.subsec_nanos())
                .unwrap_or(0);
            let path = dir.join(format!("perehod-{prefix}-{pid}-{counter}-{nanos}{suffix}"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err("не удалось создать временный файл".to_owned()),
            }
        }
        Err("не удалось создать временный файл".to_owned())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Скорость в Мбит/с по байтам и длительности (та же формула, что в
/// `core::speed::speed_mbps`; ядро пересчитывает результат само).
fn speed_mbps_local(bytes: u64, duration_ms: u64) -> f64 {
    if bytes == 0 {
        return 0.0;
    }
    let seconds = duration_ms.max(1) as f64 / 1000.0;
    let value = bytes as f64 * 8.0 / seconds / 1_000_000.0;
    if value.is_finite() {
        (value * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn is_success_code(code: u16) -> bool {
    (200..300).contains(&code)
}

fn format_curl_seconds(millis: u32) -> String {
    format!("{:.3}", f64::from(millis) / 1000.0)
}

fn validate_curl_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("некорректный URL (нужен http/https)".to_owned());
    }
    if url.len() > 2048 || url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("некорректный URL".to_owned());
    }
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("некорректный URL".to_owned());
    }
    if authority.contains('@') {
        return Err("URL с учётными данными запрещён".to_owned());
    }
    Ok(())
}

fn build_download_args(
    url: &str,
    timeout_ms: u32,
    range: bool,
    headers_path: &Path,
) -> Result<Vec<String>, String> {
    validate_curl_url(url)?;
    let timeout_ms = timeout_ms.clamp(500, 60_000);
    let connect_ms = timeout_ms.min(3000);
    let mut args: Vec<String> = vec![
        "-sS".to_owned(),
        "-4".to_owned(),
        "--globoff".to_owned(),
        "--noproxy".to_owned(),
        "*".to_owned(),
        "--proto".to_owned(),
        "=http,https".to_owned(),
        "--connect-timeout".to_owned(),
        format_curl_seconds(connect_ms),
        "--max-time".to_owned(),
        format_curl_seconds(timeout_ms),
        "-o".to_owned(),
        "NUL".to_owned(),
    ];
    if range {
        args.push("-r".to_owned());
        args.push(format!("0-{}", RANGE_DOWNLOAD_BYTES.saturating_sub(1)));
    }
    args.extend([
        "-D".to_owned(),
        headers_path.to_string_lossy().into_owned(),
        "-w".to_owned(),
        CURL_SPEED_FORMAT.to_owned(),
        "--url".to_owned(),
        url.trim().to_owned(),
    ]);
    Ok(args)
}

fn build_upload_args(url: &str, timeout_ms: u32, body_path: &Path) -> Result<Vec<String>, String> {
    validate_curl_url(url)?;
    let timeout_ms = timeout_ms.clamp(500, 60_000);
    let connect_ms = timeout_ms.min(3000);
    Ok(vec![
        "-sS".to_owned(),
        "-4".to_owned(),
        "--globoff".to_owned(),
        "--noproxy".to_owned(),
        "*".to_owned(),
        "--proto".to_owned(),
        "=http,https".to_owned(),
        "--connect-timeout".to_owned(),
        format_curl_seconds(connect_ms),
        "--max-time".to_owned(),
        format_curl_seconds(timeout_ms),
        "-X".to_owned(),
        "POST".to_owned(),
        "-H".to_owned(),
        "Content-Type: application/octet-stream".to_owned(),
        "--data-binary".to_owned(),
        format!("@{}", body_path.to_string_lossy()),
        "-o".to_owned(),
        "NUL".to_owned(),
        "-w".to_owned(),
        CURL_SPEED_FORMAT.to_owned(),
        "--url".to_owned(),
        url.trim().to_owned(),
    ])
}

fn classify_curl_exit(status: Option<i32>) -> String {
    match status {
        Some(0) => "некорректный ответ curl".to_owned(),
        Some(6) => "DNS не разрешён".to_owned(),
        Some(7) => "TCP-соединение не установлено".to_owned(),
        Some(28) => "таймаут запроса".to_owned(),
        Some(56) => "обрыв соединения".to_owned(),
        Some(code @ (35 | 51 | 53 | 54 | 58 | 59 | 60 | 64 | 66 | 77 | 80 | 82 | 83 | 90 | 91)) => {
            format!("ошибка TLS (curl {code})")
        }
        Some(code) => format!("ошибка curl (код {code})"),
        None => "curl завершился аварийно".to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CurlSpeedSample {
    http_code: u16,
    time_total_ms: u64,
    size_download: u64,
    size_upload: u64,
}

fn parse_curl_speed_output(stdout: &str, status: Option<i32>) -> Result<CurlSpeedSample, String> {
    let Some(line) = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with(CURL_SPEED_MARKER))
    else {
        return Err(classify_curl_exit(status));
    };
    let rest = line[CURL_SPEED_MARKER.len()..].trim_start_matches('|');
    let fields: Vec<&str> = rest.split('|').collect();
    let field = |index: usize| fields.get(index).map(|value| value.trim()).unwrap_or("");
    let http_code: u16 = field(0).parse().unwrap_or(0);
    if !(100..=599).contains(&http_code) {
        return if status != Some(0) {
            Err(classify_curl_exit(status))
        } else {
            Err("нет HTTP-ответа".to_owned())
        };
    }
    let time_total: f64 = field(1).parse().unwrap_or(0.0);
    if !time_total.is_finite() || time_total < 0.0 {
        return Err("некорректные тайминги curl".to_owned());
    }
    let size_download: u64 = field(2).parse().unwrap_or(0);
    let size_upload: u64 = field(3).parse().unwrap_or(0);
    let time_total_ms = (time_total * 1000.0).round().max(0.0) as u64;
    Ok(CurlSpeedSample {
        http_code,
        time_total_ms,
        size_download,
        size_upload,
    })
}

/// Разбирает `Retry-After` из дампа заголовков (`curl -D`): целые секунды;
/// при нескольких блоках/заголовках побеждает последний; HTTP-дата и мусор
/// игнорируются (`None`).
pub fn parse_retry_after_headers(text: &str) -> Option<u64> {
    let mut retry: Option<u64> = None;
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("retry-after") {
                let trimmed = value.trim();
                if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                    if let Ok(seconds) = trimmed.parse::<u64>() {
                        retry = Some(seconds.min(MAX_RETRY_AFTER_SECS));
                    }
                }
            }
        }
    }
    retry
}

fn read_retry_after(headers: &TempFileGuard) -> Option<u64> {
    let bytes = fs::read(headers.path()).ok()?;
    if bytes.len() > 64 * 1024 {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    parse_retry_after_headers(&text)
}

fn write_zero_file(path: &Path, bytes: u64) -> Result<(), String> {
    let mut file = File::create(path).map_err(|_| "не удалось создать файл отдачи".to_owned())?;
    let chunk = vec![0u8; ZERO_CHUNK_BYTES];
    let mut remaining = bytes;
    while remaining > 0 {
        let take = remaining.min(ZERO_CHUNK_BYTES as u64) as usize;
        file.write_all(&chunk[..take])
            .map_err(|_| "не удалось записать файл отдачи".to_owned())?;
        remaining -= take as u64;
    }
    file.flush()
        .map_err(|_| "не удалось записать файл отдачи".to_owned())?;
    Ok(())
}

/// Скачивание через инъектируемый `CommandRunner` (для тестов без сети):
/// тело в `NUL`, заголовки — во временный файл, `Retry-After` парсится при
/// не-2xx. `Ok` возвращается и для 429/5xx, чтобы ядро обработало cooldown.
pub fn download_with_runner(
    runner: &dyn CommandRunner,
    url: &str,
    timeout_ms: u32,
    range: bool,
) -> Result<DownloadOutcome, String> {
    let headers = TempFileGuard::new("speed-hdr", ".txt")?;
    let args = build_download_args(url, timeout_ms, range, headers.path())?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output: CommandOutput = match runner.run("curl.exe", &arg_refs) {
        Ok(output) => output,
        Err(CommandError::Timeout { .. }) => return Err("таймаут загрузки".to_owned()),
        Err(CommandError::Spawn { .. }) => {
            return Err("не удалось запустить curl.exe".to_owned());
        }
        Err(CommandError::Wait { .. }) => return Err("ошибка выполнения curl.exe".to_owned()),
    };
    let sample = parse_curl_speed_output(&output.stdout, output.status)?;
    let success_code = is_success_code(sample.http_code);
    let status_ok = output.status == Some(0)
        || (output.status == Some(28)
            && success_code
            && sample.size_download > 0
            && sample.time_total_ms > 0);
    if !status_ok {
        return Err(classify_curl_exit(output.status));
    }
    if success_code && (sample.size_download == 0 || sample.time_total_ms == 0) {
        return Err("пустой ответ сервера".to_owned());
    }
    let retry_after_secs = if success_code {
        None
    } else {
        read_retry_after(&headers)
    };
    let speed_mbps = if success_code {
        speed_mbps_local(sample.size_download, sample.time_total_ms)
    } else {
        0.0
    };
    Ok(DownloadOutcome {
        bytes: sample.size_download,
        duration_ms: sample.time_total_ms,
        http_code: sample.http_code,
        retry_after_secs,
        speed_mbps,
    })
}

/// Отдача через инъектируемый `CommandRunner`: временный файл нулей `bytes`
/// байт, POST `--data-binary`, тело ответа в `NUL`; файл удаляется в `Drop`.
pub fn upload_with_runner(
    runner: &dyn CommandRunner,
    url: &str,
    bytes: u64,
    timeout_ms: u32,
) -> Result<UploadOutcome, String> {
    if bytes == 0 || bytes > MAX_UPLOAD_BYTES {
        return Err("некорректный размер отдачи".to_owned());
    }
    let body = TempFileGuard::new("speed-up", ".bin")?;
    write_zero_file(body.path(), bytes)?;
    let args = build_upload_args(url, timeout_ms, body.path())?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = match runner.run("curl.exe", &arg_refs) {
        Ok(output) => output,
        Err(CommandError::Timeout { .. }) => return Err("таймаут отдачи".to_owned()),
        Err(CommandError::Spawn { .. }) => {
            return Err("не удалось запустить curl.exe".to_owned());
        }
        Err(CommandError::Wait { .. }) => return Err("ошибка выполнения curl.exe".to_owned()),
    };
    let sample = parse_curl_speed_output(&output.stdout, output.status)?;
    let success_code = is_success_code(sample.http_code);
    let status_ok = output.status == Some(0)
        || (output.status == Some(28)
            && success_code
            && sample.size_upload > 0
            && sample.time_total_ms > 0);
    if !status_ok {
        return Err(classify_curl_exit(output.status));
    }
    if success_code && (sample.size_upload == 0 || sample.time_total_ms == 0) {
        return Err("пустой запрос отдачи".to_owned());
    }
    let speed_mbps = if success_code {
        speed_mbps_local(sample.size_upload, sample.time_total_ms)
    } else {
        0.0
    };
    Ok(UploadOutcome {
        bytes: sample.size_upload,
        duration_ms: sample.time_total_ms,
        http_code: sample.http_code,
        speed_mbps,
    })
}

/// Один замер задержки: ICMP до цели (IP/хост), при недоступности — TCP 443.
///
/// Таймаут клампится 50..=5000 мс; общий дедлайн один на ICMP+TCP.
pub fn latency_sample_system(target: &str, timeout_ms: u32) -> Result<f64, String> {
    let target = target.trim();
    if target.is_empty()
        || target.chars().count() > 255
        || target.starts_with('-')
        || target
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || target.contains("://")
    {
        return Err("некорректная цель задержки".to_owned());
    }
    let timeout_ms = timeout_ms.clamp(50, 5000);
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    let started = Instant::now();
    let ip = if let Ok(ip) = target.parse::<IpAddr>() {
        Some(ip)
    } else {
        netdiag::resolve_host_family(target, ProbeFamily::Any, timeout)
    };
    if let Some(ip) = ip {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining >= Duration::from_millis(5) {
            if let Some(rtt) = netdiag::icmp_ping_rtt(&ip, remaining) {
                return Ok((rtt * 100.0).round() / 100.0);
            }
        }
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining < Duration::from_millis(10) {
        return Err("таймаут проверки задержки".to_owned());
    }
    let rtt = netdiag::tcp_connect_rtt(target, 443, ProbeFamily::Any, remaining)?;
    Ok((rtt * 100.0).round() / 100.0)
}

fn spawn_curl_download(
    url: &str,
    timeout_ms: u32,
    range: bool,
    headers_path: &Path,
) -> Result<Child, String> {
    let args = build_download_args(url, timeout_ms, range, headers_path)?;
    let mut command = Command::new("curl.exe");
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.creation_flags(CREATE_NO_WINDOW.0);
    command
        .spawn()
        .map_err(|_| "не удалось запустить curl.exe".to_owned())
}

/// Скачивание с параллельными замерами задержки: дочерний `curl.exe` и
/// замеры `latency_target` каждые `interval_ms` (не более `max_samples`).
///
/// Общий дедлайн — `timeout_ms + 2000 мс`; при превышении дочерний процесс
/// убивается и возвращается ошибка таймаута. Если пинг не удался, `loaded_rtts`
/// может быть пустым — это не ошибка скачивания.
pub fn latency_during_download_system(
    url: &str,
    timeout_ms: u32,
    range: bool,
    latency_target: &str,
    interval_ms: u32,
    max_samples: u32,
) -> Result<LoadOutcome, String> {
    let timeout_ms = timeout_ms.clamp(500, 60_000);
    let interval_ms = interval_ms.clamp(50, 1000);
    let max_samples = max_samples.clamp(1, 100);
    let headers = TempFileGuard::new("speed-hdr", ".txt")?;
    let started = Instant::now();
    let total_limit = Duration::from_millis(u64::from(timeout_ms) + 2000);
    let mut child = spawn_curl_download(url, timeout_ms, range, headers.path())?;
    let mut stdout_pipe = child.stdout.take();
    let interval = Duration::from_millis(u64::from(interval_ms));
    let mut next_ping = interval;
    let mut loaded_rtts: Vec<f64> = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut killed = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("ошибка ожидания curl.exe".to_owned());
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= total_limit {
            let _ = child.kill();
            let _ = child.wait();
            killed = true;
            break;
        }
        if loaded_rtts.len() < max_samples as usize && elapsed >= next_ping {
            let remaining = total_limit.saturating_sub(started.elapsed());
            if remaining >= Duration::from_millis(20) {
                let ping_timeout = remaining.min(Duration::from_millis(1000));
                let ping_ms = u32::try_from(ping_timeout.as_millis())
                    .unwrap_or(1000)
                    .clamp(20, 1000);
                if let Ok(rtt) = latency_sample_system(latency_target, ping_ms) {
                    if rtt.is_finite() && rtt >= 0.0 {
                        loaded_rtts.push((rtt * 100.0).round() / 100.0);
                    }
                }
            }
            next_ping = started.elapsed().saturating_add(interval);
        } else {
            let sleep_for = if loaded_rtts.len() >= max_samples as usize {
                Duration::from_millis(20)
            } else {
                next_ping
                    .saturating_sub(elapsed)
                    .min(Duration::from_millis(20))
                    .max(Duration::from_millis(5))
            };
            std::thread::sleep(sleep_for);
        }
    }
    let mut stdout_bytes = Vec::new();
    if let Some(mut pipe) = stdout_pipe.take() {
        let _ = pipe.read_to_end(&mut stdout_bytes);
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    if killed {
        return Err("таймаут загрузки".to_owned());
    }
    let sample = parse_curl_speed_output(&stdout, exit_code)?;
    let success_code = is_success_code(sample.http_code);
    let status_ok = exit_code == Some(0)
        || (exit_code == Some(28)
            && success_code
            && sample.size_download > 0
            && sample.time_total_ms > 0);
    if !status_ok {
        return Err(classify_curl_exit(exit_code));
    }
    if success_code && (sample.size_download == 0 || sample.time_total_ms == 0) {
        return Err("пустой ответ сервера".to_owned());
    }
    let retry_after_secs = if success_code {
        None
    } else {
        read_retry_after(&headers)
    };
    let speed_mbps = if success_code {
        speed_mbps_local(sample.size_download, sample.time_total_ms)
    } else {
        0.0
    };
    Ok(LoadOutcome {
        download: DownloadOutcome {
            bytes: sample.size_download,
            duration_ms: sample.time_total_ms,
            http_code: sample.http_code,
            retry_after_secs,
            speed_mbps,
        },
        loaded_rtts,
    })
}

/// Системный бэкенд замера скорости и bufferbloat (T6.1.3): `curl.exe` для
/// скачивания/отдачи и ICMP/TCP для задержки. Read-only для системы.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSpeedtestBackend;

impl SystemSpeedtestBackend {
    /// Создаёт системный бэкенд скорости.
    pub fn new() -> Self {
        Self
    }
}

impl SpeedtestBackend for SystemSpeedtestBackend {
    fn download(
        &mut self,
        url: &str,
        timeout_ms: u32,
        range: bool,
    ) -> Result<DownloadOutcome, String> {
        let command_timeout =
            Duration::from_millis(u64::from(timeout_ms.clamp(500, 60_000)) + 2000);
        let runner = SystemCommandRunner::new(command_timeout);
        download_with_runner(&runner, url, timeout_ms, range)
    }

    fn upload(&mut self, url: &str, bytes: u64, timeout_ms: u32) -> Result<UploadOutcome, String> {
        let command_timeout =
            Duration::from_millis(u64::from(timeout_ms.clamp(500, 60_000)) + 2000);
        let runner = SystemCommandRunner::new(command_timeout);
        upload_with_runner(&runner, url, bytes, timeout_ms)
    }

    fn latency_sample(&mut self, target: &str, timeout_ms: u32) -> Result<f64, String> {
        latency_sample_system(target, timeout_ms)
    }

    fn latency_during_download(
        &mut self,
        url: &str,
        timeout_ms: u32,
        range: bool,
        latency_target: &str,
        interval_ms: u32,
        max_samples: u32,
    ) -> Result<LoadOutcome, String> {
        latency_during_download_system(
            url,
            timeout_ms,
            range,
            latency_target,
            interval_ms,
            max_samples,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Observed {
        calls: Vec<(String, Vec<String>)>,
        header_path: Option<String>,
        body_path: Option<String>,
        body_existed: bool,
        body_len: Option<u64>,
    }

    struct FakeRunner {
        output: CommandOutput,
        error: Option<CommandError>,
        header_content: Option<String>,
        observed: Mutex<Observed>,
    }

    impl FakeRunner {
        fn ok(stdout: &str, status: Option<i32>) -> Self {
            Self {
                output: CommandOutput {
                    status,
                    stdout: stdout.to_owned(),
                    stderr: String::new(),
                },
                error: None,
                header_content: None,
                observed: Mutex::new(Observed::default()),
            }
        }

        fn with_header(mut self, content: &str) -> Self {
            self.header_content = Some(content.to_owned());
            self
        }

        fn with_error(mut self, error: CommandError) -> Self {
            self.error = Some(error);
            self
        }

        fn observed(&self) -> std::sync::MutexGuard<'_, Observed> {
            self.observed.lock().expect("мьютекс observed")
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
            let mut observed = self.observed.lock().expect("мьютекс observed");
            observed.calls.push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            if let Some(position) = args.iter().position(|arg| *arg == "-D") {
                if let Some(path) = args.get(position + 1) {
                    observed.header_path = Some((*path).to_owned());
                    if let Some(content) = &self.header_content {
                        let _ = std::fs::write(path, content);
                    }
                }
            }
            if let Some(position) = args.iter().position(|arg| *arg == "--data-binary") {
                if let Some(value) = args.get(position + 1) {
                    if let Some(path) = value.strip_prefix('@') {
                        observed.body_path = Some(path.to_owned());
                        observed.body_existed = Path::new(path).exists();
                        observed.body_len = std::fs::metadata(path).ok().map(|meta| meta.len());
                    }
                }
            }
            if let Some(error) = &self.error {
                return Err(error.clone());
            }
            Ok(self.output.clone())
        }
    }

    #[test]
    fn speed_formula_local() {
        assert_eq!(speed_mbps_local(10_000_000, 1500), 53.33);
        assert_eq!(speed_mbps_local(2_500_000, 1720), 11.63);
        assert_eq!(speed_mbps_local(0, 1000), 0.0);
        assert_eq!(speed_mbps_local(10_000_000, 0), 80000.0);
        assert_eq!(speed_mbps_local(10_000_000, 1), 80000.0);
    }

    #[test]
    fn download_success_builds_outcome_and_removes_header_temp_file() {
        let url = "https://speed.cloudflare.com/__down?bytes=10000000";
        let runner = FakeRunner::ok("__PEREHOD_SPEED__|200|1.500|10000000|0\n", Some(0));
        let outcome = download_with_runner(&runner, url, 15_000, false).unwrap();
        assert_eq!(outcome.bytes, 10_000_000);
        assert_eq!(outcome.duration_ms, 1500);
        assert_eq!(outcome.http_code, 200);
        assert_eq!(outcome.retry_after_secs, None);
        assert_eq!(outcome.speed_mbps, 53.33);

        let observed = runner.observed();
        assert_eq!(observed.calls.len(), 1);
        let (program, args) = &observed.calls[0];
        assert_eq!(program, "curl.exe");
        for required in [
            "-sS",
            "-4",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "3.000",
            "--max-time",
            "15.000",
            "-o",
            "NUL",
            "-D",
            "-w",
        ] {
            assert!(
                args.iter().any(|arg| arg == required),
                "нет аргумента {required}: {args:?}"
            );
        }
        assert!(args.contains(&CURL_SPEED_FORMAT.to_owned()));
        assert_eq!(args[args.len() - 2], "--url");
        assert_eq!(args[args.len() - 1], url);
        assert!(!args.iter().any(|arg| arg == "-r"));
        let header_path = observed.header_path.clone().unwrap();
        assert!(
            !Path::new(&header_path).exists(),
            "временный файл заголовков удалён"
        );
    }

    #[test]
    fn download_429_parses_retry_after_from_header_dump() {
        let url = "https://speed.cloudflare.com/__down?bytes=10000000";
        let headers =
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 1\r\nRetry-After: 3053\r\n\r\n";
        let runner =
            FakeRunner::ok("__PEREHOD_SPEED__|429|0.150|1|0\n", Some(0)).with_header(headers);
        let outcome = download_with_runner(&runner, url, 15_000, false).unwrap();
        assert_eq!(outcome.http_code, 429);
        assert_eq!(outcome.retry_after_secs, Some(3053));
        assert_eq!(outcome.bytes, 1);
        assert_eq!(outcome.duration_ms, 150);
        assert_eq!(outcome.speed_mbps, 0.0);
        let header_path = runner.observed().header_path.clone().unwrap();
        assert!(!Path::new(&header_path).exists());
    }

    #[test]
    fn download_range_flag_and_partial_timeout_result() {
        let url = "https://cachefly.cachefly.net/10mb.test";
        let runner = FakeRunner::ok("__PEREHOD_SPEED__|206|0.600|5000000|0\n", Some(0));
        let outcome = download_with_runner(&runner, url, 5000, true).unwrap();
        assert_eq!(outcome.http_code, 206);
        assert_eq!(outcome.bytes, 5_000_000);
        assert_eq!(outcome.speed_mbps, 66.67);
        let observed = runner.observed();
        let args = &observed.calls[0].1;
        let range_pos = args.iter().position(|arg| arg == "-r").expect("есть -r");
        assert_eq!(args[range_pos + 1], "0-4999999");

        // exit 28 с частично скачанными байтами и HTTP 200 — частичный результат.
        let partial = FakeRunner::ok("__PEREHOD_SPEED__|200|2.000|5000000|0\n", Some(28));
        let outcome = download_with_runner(&partial, url, 2000, false).unwrap();
        assert_eq!(outcome.bytes, 5_000_000);
        assert_eq!(outcome.duration_ms, 2000);
        assert_eq!(outcome.speed_mbps, 20.0);
    }

    #[test]
    fn download_errors_are_safe_strings() {
        let url = "https://speed.cloudflare.com/__down?bytes=10000000";
        let no_marker = FakeRunner::ok("", Some(28));
        assert_eq!(
            download_with_runner(&no_marker, url, 5000, false).unwrap_err(),
            "таймаут запроса"
        );
        let dns_fail = FakeRunner::ok("", Some(6));
        assert_eq!(
            download_with_runner(&dns_fail, url, 5000, false).unwrap_err(),
            "DNS не разрешён"
        );
        let tls_fail = FakeRunner::ok("", Some(35));
        assert_eq!(
            download_with_runner(&tls_fail, url, 5000, false).unwrap_err(),
            "ошибка TLS (curl 35)"
        );
        let no_code = FakeRunner::ok("__PEREHOD_SPEED__|000|1.000|0|0\n", Some(0));
        assert_eq!(
            download_with_runner(&no_code, url, 5000, false).unwrap_err(),
            "нет HTTP-ответа"
        );
        let empty_200 = FakeRunner::ok("__PEREHOD_SPEED__|200|1.000|0|0\n", Some(0));
        assert_eq!(
            download_with_runner(&empty_200, url, 5000, false).unwrap_err(),
            "пустой ответ сервера"
        );
        let timeout = FakeRunner::ok("", Some(0)).with_error(CommandError::Timeout {
            program: "curl.exe".into(),
            timeout_ms: 5000,
        });
        assert_eq!(
            download_with_runner(&timeout, url, 5000, false).unwrap_err(),
            "таймаут загрузки"
        );
        let spawn = FakeRunner::ok("", Some(0)).with_error(CommandError::Spawn {
            program: "curl.exe".into(),
            message: "секрет".into(),
        });
        let err = download_with_runner(&spawn, url, 5000, false).unwrap_err();
        assert_eq!(err, "не удалось запустить curl.exe");
        assert!(!err.contains("секрет"));
    }

    #[test]
    fn upload_creates_zero_file_of_requested_size_and_cleans_it() {
        let url = "https://speed.cloudflare.com/__up";
        let runner = FakeRunner::ok("__PEREHOD_SPEED__|200|1.720|0|2500000\n", Some(0));
        let outcome = upload_with_runner(&runner, url, 2_500_000, 15_000).unwrap();
        assert_eq!(outcome.bytes, 2_500_000);
        assert_eq!(outcome.duration_ms, 1720);
        assert_eq!(outcome.http_code, 200);
        assert_eq!(outcome.speed_mbps, 11.63);

        let observed = runner.observed();
        let args = &observed.calls[0].1;
        for required in [
            "-sS",
            "-4",
            "--noproxy",
            "*",
            "--max-time",
            "15.000",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/octet-stream",
            "--data-binary",
            "-o",
            "NUL",
        ] {
            assert!(
                args.iter().any(|arg| arg == required),
                "нет {required}: {args:?}"
            );
        }
        assert_eq!(args[args.len() - 2], "--url");
        assert_eq!(args[args.len() - 1], url);
        assert!(
            observed.body_existed,
            "файл отдачи существовал при вызове curl"
        );
        assert_eq!(observed.body_len, Some(2_500_000));
        let body_path = observed.body_path.clone().unwrap();
        assert!(body_path.ends_with(".bin"));
        assert!(
            !Path::new(&body_path).exists(),
            "файл отдачи удалён после вызова"
        );
    }

    #[test]
    fn upload_rejects_bad_size_and_passes_http_errors_through() {
        let url = "https://speed.cloudflare.com/__up";
        let runner = FakeRunner::ok("", Some(0));
        assert_eq!(
            upload_with_runner(&runner, url, 0, 5000).unwrap_err(),
            "некорректный размер отдачи"
        );
        assert_eq!(
            upload_with_runner(&runner, url, MAX_UPLOAD_BYTES + 1, 5000).unwrap_err(),
            "некорректный размер отдачи"
        );
        assert!(runner.observed().calls.is_empty());

        let limited = FakeRunner::ok("__PEREHOD_SPEED__|429|0.100|0|0\n", Some(0));
        let outcome = upload_with_runner(&limited, url, 1000, 5000).unwrap();
        assert_eq!(outcome.http_code, 429);
        assert_eq!(outcome.speed_mbps, 0.0);
        assert_eq!(outcome.bytes, 0);
    }

    #[test]
    fn retry_after_header_parser_handles_variants() {
        assert_eq!(
            parse_retry_after_headers(
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3053\r\n\r\n"
            ),
            Some(3053)
        );
        assert_eq!(
            parse_retry_after_headers("HTTP/1.1 503\r\nretry-after:  17 \r\n\r\n"),
            Some(17)
        );
        assert_eq!(
            parse_retry_after_headers(
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 429\r\nRetry-After: 5\r\nRetry-After: 9\r\n\r\n"
            ),
            Some(9)
        );
        assert_eq!(
            parse_retry_after_headers("Retry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\n"),
            None
        );
        assert_eq!(parse_retry_after_headers("Retry-After: -5\r\n"), None);
        assert_eq!(parse_retry_after_headers("Retry-After: abc\r\n"), None);
        assert_eq!(parse_retry_after_headers("Content-Length: 0\r\n"), None);
        assert_eq!(
            parse_retry_after_headers("Retry-After: 999999999999999999\r\n"),
            Some(MAX_RETRY_AFTER_SECS)
        );
    }

    #[test]
    fn build_args_validation_and_timeout_clamps() {
        let header = Path::new("C:\\temp\\h.txt");
        assert!(build_download_args("ftp://example.com/x", 5000, false, header).is_err());
        assert!(build_download_args("https://user@example.com/x", 5000, false, header).is_err());
        assert!(build_download_args("https://example.com/a b", 5000, false, header).is_err());
        assert!(build_upload_args("http://", 5000, Path::new("C:\\temp\\b.bin")).is_err());

        let low = build_download_args("https://example.com/x", 1, false, header).unwrap();
        let max_pos = low.iter().position(|arg| arg == "--max-time").unwrap();
        assert_eq!(low[max_pos + 1], "0.500");
        let high = build_download_args("https://example.com/x", 999_999, false, header).unwrap();
        let max_pos = high.iter().position(|arg| arg == "--max-time").unwrap();
        assert_eq!(high[max_pos + 1], "60.000");
        let connect_pos = high
            .iter()
            .position(|arg| arg == "--connect-timeout")
            .unwrap();
        assert_eq!(high[connect_pos + 1], "3.000");
    }

    #[test]
    fn latency_sample_rejects_bad_targets_without_network() {
        for bad in ["", "   ", "-bad", "a b", "https://1.1.1.1/"] {
            assert!(latency_sample_system(bad, 500).is_err(), "target={bad:?}");
        }
        assert!(latency_sample_system(&"a".repeat(300), 500).is_err());
        let backend = SystemSpeedtestBackend::new();
        let _ = backend;
    }
}
