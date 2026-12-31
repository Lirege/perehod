//! Вспомогательные функции HTTP-транспорта через системный `curl.exe`.
//!
//! Чистые функции (сборка argv, разбор заголовков ответа, классификация кода выхода
//! и чтение stdout с лимитом) вынесены отдельно и покрыты юнит-тестами без сети.

use std::ffi::OsString;
use std::io::{self, Read};
use std::net::IpAddr;
use std::time::Duration;

use perehod_common::{HttpTimings, ProbeFamily};

use super::transport::{HttpRequest, TransportError};

/// Флаг `CREATE_NO_WINDOW` (0x08000000) для `std::process::Command` на Windows.
#[cfg(windows)]
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Максимальный размер блока заголовков ответа `curl.exe`, байт (64 КиБ).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Маркер блока таймингов в stderr `curl.exe`.
///
/// Блок выводится через `-w '%{stderr}…'`, поэтому не попадает в stdout с
/// заголовками/телом (включая бинарное тело) и не ломает разбор ответа.
pub const CURL_TIMINGS_MARKER: &str = "__PEREHOD_CURL_TIMINGS__";

/// Формат `-w` для сбора компактных таймингов в stderr.
///
/// Используется разделитель и явный список полей (а не `%{json}`), чтобы формат
/// работал и на старых версиях системного `curl.exe` (Windows 10), где
/// `%{json}`/`%{stderr}` могут отсутствовать; поля `time_*`/`remote_ip`/
/// `http_version`/`http_code`/`size_download` доступны с curl 7.55+.
pub const CURL_TIMINGS_FORMAT: &str = "%{stderr}__PEREHOD_CURL_TIMINGS__%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}|%{remote_ip}|%{http_version}|%{http_code}|%{size_download}\n";

/// Собирает аргументы `curl.exe` для HTTP(S) GET-запроса.
///
/// Особенности:
/// - `-sS` — без прогресс-метра, но с ошибками в stderr;
/// - `--globoff` — не интерпретировать `[]`/`{}` в URL как glob;
/// - `--noproxy *` — без системного/переменного прокси;
/// - `--proto =http,https` — только http/https (редиректы не следуются: нет `-L`);
/// - `--connect-timeout`/`--max-time` — таймауты в секундах с миллисекундами;
/// - `-D -` — заголовки ответа в stdout перед телом (статус парсится из них);
/// - `-H` для пользовательских заголовков и `Range: bytes=lo-hi`;
/// - `--url` — URL передаётся отдельным аргументом (без shell и без риска `-` в начале).
///
/// Возвращает `TransportError::Http` при недопустимой схеме URL, переводе строки
/// в заголовке или некорректном Range.
pub fn build_curl_args(request: &HttpRequest) -> Result<Vec<OsString>, TransportError> {
    if !(request.url.starts_with("http://") || request.url.starts_with("https://")) {
        return Err(TransportError::Http(
            "URL должен начинаться с http:// или https://".to_owned(),
        ));
    }
    if request
        .url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(TransportError::Http(
            "URL содержит недопустимые символы".to_owned(),
        ));
    }
    if let Some((start, end)) = request.range {
        if start > end {
            return Err(TransportError::Http(
                "некорректный Range: начало больше конца".to_owned(),
            ));
        }
    }

    let mut args: Vec<OsString> = vec![OsString::from("-sS")];
    match request.family {
        ProbeFamily::Any => {}
        ProbeFamily::V4 => args.push(OsString::from("-4")),
        ProbeFamily::V6 => args.push(OsString::from("-6")),
    }
    args.extend([
        OsString::from("--globoff"),
        OsString::from("--noproxy"),
        OsString::from("*"),
        OsString::from("--proto"),
        OsString::from("=http,https"),
        OsString::from("--connect-timeout"),
        OsString::from(format_curl_seconds(request.connect_timeout)),
        OsString::from("--max-time"),
        OsString::from(format_curl_seconds(request.total_timeout)),
        OsString::from("-D"),
        OsString::from("-"),
        OsString::from("-w"),
        OsString::from(CURL_TIMINGS_FORMAT),
    ]);

    for (name, value) in &request.headers {
        validate_header(name, value)?;
        args.push(OsString::from("-H"));
        args.push(OsString::from(format!("{name}: {value}")));
    }
    if let Some((start, end)) = request.range {
        args.push(OsString::from("-H"));
        args.push(OsString::from(format!("Range: bytes={start}-{end}")));
    }

    args.push(OsString::from("--url"));
    args.push(OsString::from(request.url.as_str()));
    Ok(args)
}

/// Собирает аргументы `curl.exe` для HTTP(S) POST с телом из stdin (`--data-binary @-`).
///
/// Заголовок `Content-Type` должен быть передан в `request.headers`; `Range` для
/// POST не поддерживается. Опции `--request POST` и `--data-binary @-` вставляются
/// перед `--url`.
pub fn build_curl_post_args(request: &HttpRequest) -> Result<Vec<OsString>, TransportError> {
    if request.range.is_some() {
        return Err(TransportError::Http(
            "POST-запрос с Range не поддерживается".to_owned(),
        ));
    }
    let mut args = build_curl_args(request)?;
    let insert_at = args
        .iter()
        .position(|arg| arg == "--url")
        .unwrap_or(args.len());
    let extra: Vec<OsString> = vec![
        OsString::from("--request"),
        OsString::from("POST"),
        OsString::from("--data-binary"),
        OsString::from("@-"),
    ];
    args.splice(insert_at..insert_at, extra);
    Ok(args)
}

fn validate_header(name: &str, value: &str) -> Result<(), TransportError> {
    let name_ok = !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_control() || c == ':' || c.is_whitespace());
    let value_ok = !value.chars().any(|c| c.is_control() || c == '\0');
    if name_ok && value_ok {
        Ok(())
    } else {
        Err(TransportError::Http(
            "некорректный HTTP-заголовок запроса".to_owned(),
        ))
    }
}

fn format_curl_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs_f64().max(0.001);
    format!("{seconds:.3}")
}

/// Достаёт HTTP-статус из блока заголовков, выведенных `curl.exe -D -`.
///
/// Поддерживает `HTTP/1.1 200 OK`, `HTTP/2 206` и несколько блоков подряд
/// (берётся последняя строка статуса). Возвращает `None`, если статуса нет.
pub fn parse_curl_response_headers(raw: &[u8]) -> Option<u16> {
    let mut status = None;
    for line in raw.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.starts_with(b"HTTP/") {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let mut parts = text.split_whitespace();
        let _version = parts.next();
        let Some(code) = parts.next().and_then(|token| token.parse::<u16>().ok()) else {
            continue;
        };
        if (100..=599).contains(&code) {
            status = Some(code);
        }
    }
    status
}

/// Достаёт заголовок `Location` из блока заголовков ответа `curl.exe -D -`.
///
/// Возвращает последнее непустое значение (без `\r`/переводов строк); при
/// отсутствии заголовка — `None`.
pub fn parse_curl_response_location(raw: &[u8]) -> Option<String> {
    let mut location = None;
    for line in raw.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let name = &line[..colon];
        if !name.eq_ignore_ascii_case(b"location") {
            continue;
        }
        let value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_owned();
        if !value.is_empty() && !value.chars().any(|ch| ch.is_control()) {
            location = Some(value);
        }
    }
    location
}

/// Разбирает одну строку таймингов `curl -w` (поля через `|`).
///
/// Порядок полей: `time_namelookup`, `time_connect`, `time_appconnect`,
/// `time_starttransfer`, `time_total`, `remote_ip`, `http_version`, `http_code`,
/// `size_download`. Пустые/битые значения превращаются в `None` соответствующего
/// поля; если строка пуста — `None`.
pub fn parse_curl_timings_line(line: &str) -> Option<HttpTimings> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let fields: Vec<&str> = line.split('|').collect();
    let field = |index: usize| fields.get(index).map(|value| value.trim()).unwrap_or("");
    let seconds_to_ms = |index: usize| parse_seconds_to_ms(field(index));

    let timings = HttpTimings {
        dns_ms: seconds_to_ms(0),
        connect_ms: seconds_to_ms(1),
        tls_ms: seconds_to_ms(2),
        ttfb_ms: seconds_to_ms(3),
        total_ms: seconds_to_ms(4),
        remote_ip: parse_remote_ip(field(5)),
        http_version: parse_http_version(field(6)),
        http_code: parse_http_code(field(7)),
        size_download: parse_size_download(field(8)),
    };
    if timings == HttpTimings::default() {
        None
    } else {
        Some(timings)
    }
}

/// Разделяет stderr `curl.exe` на текст ошибок и тайминги по маркеру.
///
/// Возвращает `(stderr без блока таймингов, тайминги)`. Текст до маркера
/// используется для классификации кода выхода; блок таймингов вырезается.
pub fn split_curl_stderr(stderr: &str) -> (String, Option<HttpTimings>) {
    let Some(position) = stderr.rfind(CURL_TIMINGS_MARKER) else {
        return (stderr.to_owned(), None);
    };
    let before = stderr[..position].trim_end_matches(['\r', '\n']).to_owned();
    let after = &stderr[position + CURL_TIMINGS_MARKER.len()..];
    let line = after.lines().next().unwrap_or("");
    (before, parse_curl_timings_line(line))
}

/// Достаёт тайминги из stderr `curl.exe` (без изменения текста ошибок).
pub fn parse_curl_timings(stderr: &str) -> Option<HttpTimings> {
    split_curl_stderr(stderr).1
}

fn parse_seconds_to_ms(value: &str) -> Option<u32> {
    let seconds: f64 = value.parse().ok()?;
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let millis = (seconds * 1000.0).round();
    if millis.is_finite() && millis >= 0.0 {
        Some(millis.min(f64::from(u32::MAX)) as u32)
    } else {
        None
    }
}

fn parse_remote_ip(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let ip: IpAddr = value.parse().ok()?;
    Some(ip.to_string())
}

fn parse_http_version(value: &str) -> Option<String> {
    if value.is_empty() || value == "0" {
        return None;
    }
    Some(value.to_owned())
}

fn parse_http_code(value: &str) -> Option<u16> {
    let code: u16 = value.parse().ok()?;
    if code == 0 {
        None
    } else {
        Some(code)
    }
}

fn parse_size_download(value: &str) -> Option<u64> {
    value.parse().ok()
}

/// Классифицирует ненулевой код выхода `curl.exe` (и текст stderr) в [`TransportError`].
///
/// Коды по `curl --manual`: 5 — прокси не резолвится, 6 — хост не резолвится (DNS);
/// 7 — не удалось подключиться (отказ/RST, либо timeout по stderr); 28 — таймаут;
/// 35/51/53/54/58/59/60/64/66/77/80/82/83/90/91 — TLS/сертификаты;
/// 16/18/52/55/92 — обрыв соединения (RST/частичная передача); 56 — приём данных
/// (TLS при признаках SSL/TLS в stderr, иначе RST); 23/26/27 — локальный I/O;
/// прочие — HTTP/транспортная ошибка. Текст stderr в детали не попадает (только
/// код и категория), чтобы исключить URL/токены из ошибок.
pub fn classify_curl_exit(exit_code: Option<i32>, stderr: &str) -> TransportError {
    let stderr_lower = stderr.to_ascii_lowercase();
    let mentions_tls = stderr_lower.contains("ssl")
        || stderr_lower.contains("tls")
        || stderr_lower.contains("handshake")
        || stderr_lower.contains("certificate");
    match exit_code {
        Some(code @ (5 | 6)) => TransportError::Dns(format!("curl exit {code}")),
        Some(28) => TransportError::Timeout("curl exit 28".to_owned()),
        Some(7) => {
            if stderr_lower.contains("timed out") || stderr_lower.contains("timeout") {
                TransportError::Timeout("curl exit 7 (timeout)".to_owned())
            } else {
                TransportError::TcpReset("curl exit 7".to_owned())
            }
        }
        Some(code @ (35 | 51 | 53 | 54 | 58 | 59 | 60 | 64 | 66 | 77 | 80 | 82 | 83 | 90 | 91)) => {
            TransportError::Tls(format!("curl exit {code}"))
        }
        Some(code @ (16 | 18 | 52 | 55 | 92)) => {
            TransportError::TcpReset(format!("curl exit {code}"))
        }
        Some(56) => {
            if mentions_tls {
                TransportError::Tls("curl exit 56 (TLS)".to_owned())
            } else {
                TransportError::TcpReset("curl exit 56".to_owned())
            }
        }
        Some(code @ (23 | 26 | 27)) => TransportError::Io(format!("curl exit {code}")),
        Some(code) => TransportError::Http(format!("curl exit {code}")),
        None => TransportError::Io("curl завершился аварийно (нет кода выхода)".to_owned()),
    }
}

/// Результат чтения stdout `curl.exe` с лимитом тела.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapturedStdout {
    /// Блок заголовков ответа (включая завершающий `\r\n\r\n`).
    pub headers: Vec<u8>,
    /// Тело ответа (не больше `max_bytes`, если лимит задан).
    pub body: Vec<u8>,
    /// Тело было обрезано лимитом `max_bytes` (пришли лишние байты).
    pub truncated: bool,
    /// Заголовки превысили внутренний лимит `MAX_HEADER_BYTES`.
    pub header_overflow: bool,
}

/// Читает вывод `curl.exe -D -` из `reader`: заголовки до `\r\n\r\n`, затем тело.
///
/// При достижении `max_bytes` читает максимум на один байт больше, чтобы отличить
/// точное попадание в лимит (EOF сразу после лимита — не обрезано) от превышения
/// (есть лишние данные — `truncated = true`, чтение прекращается). Заголовки
/// ограничены `MAX_HEADER_BYTES`; при превышении возвращается `header_overflow`.
pub(crate) fn read_curl_stdout<R: Read>(
    reader: &mut R,
    max_bytes: Option<u64>,
) -> io::Result<CapturedStdout> {
    let mut headers: Vec<u8> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let mut headers_done = false;
    let mut truncated = false;
    let mut header_overflow = false;
    let mut buffer = [0u8; 8192];

    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let chunk = &buffer[..read];
        if headers_done {
            if let Some(stop_truncated) = append_body(&mut body, chunk, max_bytes) {
                truncated = stop_truncated;
                break;
            }
            continue;
        }

        headers.extend_from_slice(chunk);
        if let Some(position) = find_header_end(&headers) {
            let remainder = headers[position + 4..].to_vec();
            headers.truncate(position + 4);
            headers_done = true;
            if let Some(stop_truncated) = append_body(&mut body, &remainder, max_bytes) {
                truncated = stop_truncated;
                break;
            }
        } else if headers.len() > MAX_HEADER_BYTES {
            header_overflow = true;
            break;
        }
    }

    Ok(CapturedStdout {
        headers,
        body,
        truncated,
        header_overflow,
    })
}

fn find_header_end(headers: &[u8]) -> Option<usize> {
    headers.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Добавляет `chunk` к телу с учётом лимита. Возвращает `Some(truncated)`, если
/// чтение нужно остановить (данные сверх лимита), иначе `None`.
fn append_body(body: &mut Vec<u8>, chunk: &[u8], max_bytes: Option<u64>) -> Option<bool> {
    let Some(limit) = max_bytes else {
        body.extend_from_slice(chunk);
        return None;
    };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if body.len() >= limit {
        return if chunk.is_empty() { None } else { Some(true) };
    }
    let allowed = limit - body.len();
    if chunk.len() > allowed {
        body.extend_from_slice(&chunk[..allowed]);
        Some(true)
    } else {
        body.extend_from_slice(chunk);
        None
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::*;
    use crate::probes::transport::HttpRequest;

    fn sample_request() -> HttpRequest {
        HttpRequest {
            url: "https://example.com/videoplayback?expire=1".to_owned(),
            headers: vec![("Accept-Language".to_owned(), "en-US".to_owned())],
            max_bytes: Some(256 * 1024),
            range: Some((0, 2_097_151)),
            connect_timeout: Duration::from_secs(3),
            total_timeout: Duration::from_secs(8),
            family: ProbeFamily::Any,
        }
    }

    #[test]
    fn build_args_golden_argv_for_families() {
        for (family, flag) in [
            (ProbeFamily::Any, None),
            (ProbeFamily::V4, Some("-4")),
            (ProbeFamily::V6, Some("-6")),
        ] {
            let mut request = sample_request();
            request.family = family;
            let text = args_to_strings(&build_curl_args(&request).unwrap());
            let mut expected = vec!["-sS".to_owned()];
            if let Some(flag) = flag {
                expected.push(flag.to_owned());
            }
            expected.extend(
                [
                    "--globoff",
                    "--noproxy",
                    "*",
                    "--proto",
                    "=http,https",
                    "--connect-timeout",
                    "3.000",
                    "--max-time",
                    "8.000",
                    "-D",
                    "-",
                    "-w",
                    CURL_TIMINGS_FORMAT,
                    "-H",
                    "Accept-Language: en-US",
                    "-H",
                    "Range: bytes=0-2097151",
                    "--url",
                    "https://example.com/videoplayback?expire=1",
                ]
                .iter()
                .map(|value| (*value).to_owned()),
            );
            assert_eq!(text, expected, "family={family}");
        }
    }

    #[test]
    fn build_post_args_keep_family_flag_before_post_body() {
        let mut request = sample_request();
        request.range = None;
        request.headers.clear();
        request.family = ProbeFamily::V6;
        let text = args_to_strings(&build_curl_post_args(&request).unwrap());
        assert!(text.contains(&"-6".to_owned()));
        let family_pos = text.iter().position(|value| value == "-6").unwrap();
        let data_pos = text
            .iter()
            .position(|value| value == "--data-binary")
            .unwrap();
        let url_pos = text.iter().position(|value| value == "--url").unwrap();
        assert!(family_pos < data_pos && data_pos < url_pos);
    }

    fn args_to_strings(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn build_args_contains_expected_flags_and_values() {
        let args = build_curl_args(&sample_request()).unwrap();
        let text = args_to_strings(&args);
        assert_eq!(text[0], "-sS");
        for expected in [
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "3.000",
            "--max-time",
            "8.000",
            "-D",
            "-",
            "-H",
            "Accept-Language: en-US",
            "Range: bytes=0-2097151",
            "--url",
            "https://example.com/videoplayback?expire=1",
        ] {
            assert!(
                text.iter().any(|value| value == expected),
                "в argv нет {expected:?}: {text:?}"
            );
        }
    }

    #[test]
    fn build_args_respects_subsecond_timeouts() {
        let mut request = sample_request();
        request.connect_timeout = Duration::from_millis(250);
        request.total_timeout = Duration::from_millis(1500);
        request.range = None;
        request.headers.clear();
        let text = args_to_strings(&build_curl_args(&request).unwrap());
        let connect_pos = text.iter().position(|v| v == "--connect-timeout").unwrap();
        assert_eq!(text[connect_pos + 1], "0.250");
        let max_pos = text.iter().position(|v| v == "--max-time").unwrap();
        assert_eq!(text[max_pos + 1], "1.500");
        assert!(!text.iter().any(|value| value.starts_with("Range:")));
    }

    #[test]
    fn build_post_args_uses_stdin_body_and_rejects_range() {
        let mut request = sample_request();
        request.range = None;
        request
            .headers
            .push(("Content-Type".to_owned(), "application/json".to_owned()));
        let text = args_to_strings(&build_curl_post_args(&request).unwrap());
        let data_pos = text
            .iter()
            .position(|v| v == "--data-binary")
            .expect("--data-binary");
        assert_eq!(text[data_pos + 1], "@-");
        let request_pos = text.iter().position(|v| v == "--request").unwrap();
        assert_eq!(text[request_pos + 1], "POST");
        let url_pos = text.iter().position(|v| v == "--url").unwrap();
        assert!(data_pos < url_pos, "--data-binary должен идти до --url");
        assert!(text.iter().any(|v| v == "Content-Type: application/json"));
        assert!(!text.iter().any(|v| v.starts_with("Range:")));

        let with_range = sample_request();
        assert!(matches!(
            build_curl_post_args(&with_range),
            Err(TransportError::Http(_))
        ));
    }

    #[test]
    fn build_args_rejects_bad_input() {
        let mut bad_scheme = sample_request();
        bad_scheme.url = "ftp://example.com/".to_owned();
        assert!(matches!(
            build_curl_args(&bad_scheme),
            Err(TransportError::Http(_))
        ));

        let mut bad_header = sample_request();
        bad_header.headers = vec![("X-Test".to_owned(), "a\r\nInjected: 1".to_owned())];
        assert!(matches!(
            build_curl_args(&bad_header),
            Err(TransportError::Http(_))
        ));

        let mut bad_name = sample_request();
        bad_name.headers = vec![("Bad:Name".to_owned(), "value".to_owned())];
        assert!(matches!(
            build_curl_args(&bad_name),
            Err(TransportError::Http(_))
        ));

        let mut bad_range = sample_request();
        bad_range.range = Some((10, 5));
        assert!(matches!(
            build_curl_args(&bad_range),
            Err(TransportError::Http(_))
        ));

        let mut bad_url = sample_request();
        bad_url.url = "https://example.com/a b".to_owned();
        assert!(matches!(
            build_curl_args(&bad_url),
            Err(TransportError::Http(_))
        ));
    }

    #[test]
    fn parse_headers_handles_http_versions_and_blocks() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(parse_curl_response_headers(raw), Some(200));
        assert_eq!(parse_curl_response_headers(b"HTTP/2 206\r\n"), Some(206));
        let multiple = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 503 Service Unavailable\r\n\r\n";
        assert_eq!(parse_curl_response_headers(multiple), Some(503));
        assert_eq!(parse_curl_response_headers(b"garbage\r\n"), None);
        assert_eq!(parse_curl_response_headers(b""), None);
        assert_eq!(parse_curl_response_headers(b"HTTP/1.1 abc\r\n"), None);
    }

    #[test]
    fn classify_curl_exit_maps_codes() {
        assert!(matches!(
            classify_curl_exit(Some(6), ""),
            TransportError::Dns(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(7), "Failed to connect: Connection refused"),
            TransportError::TcpReset(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(7), "Failed to connect: Connection timed out"),
            TransportError::Timeout(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(28), "Operation timed out"),
            TransportError::Timeout(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(35), "SSL connect error"),
            TransportError::Tls(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(60), "SSL certificate problem"),
            TransportError::Tls(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(56), "OpenSSL SSL_read: error"),
            TransportError::Tls(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(56), "Recv failure: Connection was reset"),
            TransportError::TcpReset(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(52), "Empty reply from server"),
            TransportError::TcpReset(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(23), "write error"),
            TransportError::Io(_)
        ));
        assert!(matches!(
            classify_curl_exit(Some(99), ""),
            TransportError::Http(_)
        ));
        assert!(matches!(
            classify_curl_exit(None, ""),
            TransportError::Io(_)
        ));
    }

    #[test]
    fn read_stdout_splits_headers_and_body() {
        let mut input: &[u8] = b"HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\nhello body";
        let capture = read_curl_stdout(&mut input, None).unwrap();
        assert_eq!(
            capture.headers,
            b"HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\n".to_vec()
        );
        assert_eq!(capture.body, b"hello body".to_vec());
        assert!(!capture.truncated);
        assert!(!capture.header_overflow);
    }

    #[test]
    fn read_stdout_limits_body_and_reports_truncation() {
        let full = b"HTTP/1.1 200 OK\r\n\r\n0123456789";
        let mut input: &[u8] = full;
        let exact = read_curl_stdout(&mut input, Some(10)).unwrap();
        assert_eq!(exact.body, b"0123456789".to_vec());
        assert!(!exact.truncated);

        let mut input: &[u8] = full;
        let over = read_curl_stdout(&mut input, Some(9)).unwrap();
        assert_eq!(over.body, b"012345678".to_vec());
        assert!(over.truncated);

        let mut input: &[u8] = full;
        let big = read_curl_stdout(&mut input, Some(1024)).unwrap();
        assert_eq!(big.body, b"0123456789".to_vec());
        assert!(!big.truncated);
    }

    #[test]
    fn read_stdout_handles_split_delimiters_and_missing_headers() {
        struct ChunkedReader<'a> {
            data: &'a [u8],
            chunk: usize,
        }
        impl Read for ChunkedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.data.is_empty() {
                    return Ok(0);
                }
                let take = self.chunk.min(self.data.len()).min(buf.len());
                buf[..take].copy_from_slice(&self.data[..take]);
                self.data = &self.data[take..];
                Ok(take)
            }
        }
        let payload = b"HTTP/1.1 200 OK\r\nH: v\r\n\r\nabcdef";
        let mut reader = ChunkedReader {
            data: payload,
            chunk: 3,
        };
        let capture = read_curl_stdout(&mut reader, Some(6)).unwrap();
        assert_eq!(capture.headers, b"HTTP/1.1 200 OK\r\nH: v\r\n\r\n".to_vec());
        assert_eq!(capture.body, b"abcdef".to_vec());
        assert!(!capture.truncated);

        let mut reader = ChunkedReader {
            data: b"HTTP/1.1 200 OK\r\nX: 1",
            chunk: 5,
        };
        let capture = read_curl_stdout(&mut reader, None).unwrap();
        assert!(capture.body.is_empty());
        assert_eq!(capture.headers, b"HTTP/1.1 200 OK\r\nX: 1".to_vec());
    }

    #[test]
    fn parse_timings_from_curl_write_out_fixture() {
        let stderr = "curl: (6) Could not resolve host: example.invalid\n__PEREHOD_CURL_TIMINGS__0.036397|0.284519|0.468513|0.513347|0.513406|8.6.112.1|1.1|200|577\n";
        let (clean, timings) = split_curl_stderr(stderr);
        assert_eq!(clean, "curl: (6) Could not resolve host: example.invalid");
        let timings = timings.expect("timings");
        assert_eq!(
            timings,
            HttpTimings {
                dns_ms: Some(36),
                connect_ms: Some(285),
                tls_ms: Some(469),
                ttfb_ms: Some(513),
                total_ms: Some(513),
                remote_ip: Some("8.6.112.1".to_owned()),
                http_version: Some("1.1".to_owned()),
                http_code: Some(200),
                size_download: Some(577),
            }
        );
    }

    #[test]
    fn parse_timings_handles_missing_and_broken_values() {
        // Пустые/битые поля → None, остальные разбираются.
        let line = "abc|1.500|NaN||2.000|not-an-ip|0|000|xyz";
        let timings = parse_curl_timings_line(line).expect("частичные тайминги");
        assert_eq!(timings.dns_ms, None);
        assert_eq!(timings.connect_ms, Some(1500));
        assert_eq!(timings.tls_ms, None);
        assert_eq!(timings.ttfb_ms, None);
        assert_eq!(timings.total_ms, Some(2000));
        assert_eq!(timings.remote_ip, None);
        assert_eq!(timings.http_version, None);
        assert_eq!(timings.http_code, None);
        assert_eq!(timings.size_download, None);

        // Короткая строка (меньше полей) не паникует.
        let short = parse_curl_timings_line("0.010|0.020").expect("короткая строка");
        assert_eq!(short.dns_ms, Some(10));
        assert_eq!(short.connect_ms, Some(20));
        assert_eq!(short.ttfb_ms, None);
        assert_eq!(short.total_ms, None);

        // Отрицательные/бесконечные значения отбрасываются.
        let broken = parse_curl_timings_line("-1|inf|0.0004|0.0005|0.0006|2001:db8::1|2|404|0");
        let broken = broken.expect("битые времена");
        assert_eq!(broken.dns_ms, None);
        assert_eq!(broken.connect_ms, None);
        assert_eq!(broken.tls_ms, Some(0));
        assert_eq!(broken.ttfb_ms, Some(1));
        assert_eq!(broken.total_ms, Some(1));
        assert_eq!(broken.remote_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(broken.http_version.as_deref(), Some("2"));
        assert_eq!(broken.http_code, Some(404));
        assert_eq!(broken.size_download, Some(0));

        // Пустой блок/мусор/отсутствие маркера.
        assert_eq!(parse_curl_timings_line(""), None);
        assert_eq!(parse_curl_timings_line("garbage"), None);
        assert_eq!(parse_curl_timings("no marker here"), None);
        assert_eq!(parse_curl_timings("__PEREHOD_CURL_TIMINGS__\n"), None);
        // Насыщение u32::MAX для огромного времени.
        let huge = parse_curl_timings_line("99999999|0|0|0|0|||200|1").unwrap();
        assert_eq!(huge.dns_ms, Some(u32::MAX));
    }

    #[test]
    fn parse_location_header_is_case_insensitive_and_ignores_garbage() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation:  http://portal.example/login \r\nX: 1\r\n\r\n";
        assert_eq!(
            parse_curl_response_location(raw).as_deref(),
            Some("http://portal.example/login")
        );
        assert_eq!(
            parse_curl_response_location(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
            None
        );
        let multiple =
            b"HTTP/1.1 302\r\nlocation: https://a.example/\r\nLocation: https://b.example/\r\n\r\n";
        assert_eq!(
            parse_curl_response_location(multiple).as_deref(),
            Some("https://b.example/")
        );
    }

    #[test]
    fn read_stdout_flags_header_overflow() {
        let mut data = b"HTTP/1.1 200 OK\r\n".to_vec();
        // Разделитель заголовка находится далеко за внутренним лимитом, поэтому
        // переполнение срабатывает до его обнаружения (поток читается порциями).
        data.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 20_000));
        data.extend_from_slice(b"\r\n\r\nbody");
        let mut input: &[u8] = &data;
        let capture = read_curl_stdout(&mut input, None).unwrap();
        assert!(capture.header_overflow);
        assert!(capture.body.is_empty());
    }
}
