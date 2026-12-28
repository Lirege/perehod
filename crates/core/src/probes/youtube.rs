//! Извлечение `videoplayback`-URL из HTML watch-страницы YouTube и разбор ответа
//! InnerTube player API.
//!
//! HTML watch-страницы YouTube для большинства клиентов содержат только
//! `signatureCipher` (зашифрованную подпись, требующую расшифровки JS-плеером) — прямой
//! URL без параметра `sig`/`lsig` отдаёт 403. Поэтому основной путь пробы
//! `youtube_video` — InnerTube `youtubei/v1/player` (клиент `ANDROID_VR`), а
//! [`extract_videoplayback_url`] используется как фолбэк для HTML:
//! - экранированные JSON-слэши `\/` и unicode-escape `\u0026`/`\u003d` и т.п.;
//! - обычные (`https://...&...`) URL, в том числе в HTML-атрибутах с `&amp;`;
//! - percent-encoded вариант `.../videoplayback%3F...%26...` (декодируется один раз);
//! - URL обязан содержать подпись (`sig=` или `lsig=`) — URL из `signatureCipher`
//!   без подписи отклоняется;
//! - несколько вхождений — возвращается первый валидный абсолютный URL.

/// URL тестового ролика YouTube (watch-страница).
pub const YOUTUBE_WATCH_URL: &str = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
/// Размер Range-фрагмента видео, байт (2 МиБ = 2 097 152).
pub const VIDEO_RANGE_BYTES: u64 = 2 * 1024 * 1024;
/// Минимальная скорость для успешной `youtube_video`-пробы по умолчанию, Мбит/с.
pub const DEFAULT_MIN_MBPS: f32 = 2.0;
/// Лимит чтения watch-страницы, байт (4 МиБ).
pub const WATCH_PAGE_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Браузерный `User-Agent` для запроса watch-страницы (YouTube отдаёт разную разметку
/// минимальным клиентам).
pub const WATCH_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const MARKER: &str = "videoplayback";
/// Максимальное окно поиска схемы URL перед маркером `videoplayback`, байт.
const SCHEME_LOOKBACK_BYTES: usize = 1024;

/// Извлекает первый абсолютный URL `videoplayback` из HTML/JSON watch-страницы.
///
/// Возвращает `None`, если в тексте нет абсолютного http(s)-URL с путём
/// `/videoplayback?...` (относительные ссылки и простое упоминание слова не подходят).
pub fn extract_videoplayback_url(html: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(relative) = html[search_from..].find(MARKER) {
        let marker_idx = search_from + relative;
        search_from = marker_idx + MARKER.len();

        let window_start =
            floor_char_boundary(html, marker_idx.saturating_sub(SCHEME_LOOKBACK_BYTES));
        let prefix = &html[window_start..marker_idx];
        let Some(scheme_pos) = prefix.rfind("https:").or_else(|| prefix.rfind("http:")) else {
            continue;
        };
        let start = window_start + scheme_pos;
        let rest = &html[start..];
        let end = rest.find(is_url_terminator).unwrap_or(rest.len());
        let raw = rest[..end].trim_end_matches('\\');
        let unescaped = unescape_url_in_html(raw);
        if let Some(url) = normalize_videoplayback_url(&unescaped) {
            return Some(url);
        }
    }
    None
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn is_url_terminator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}')
}

/// Разэкранирует URL из HTML/JSON: `\/` → `/`, `\uXXXX` → символ, `&amp;` → `&`.
fn unescape_url_in_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('/') => {
                chars.next();
                out.push('/');
            }
            Some('u') => {
                chars.next();
                let mut code = 0u32;
                let mut digits = 0;
                while digits < 4 {
                    let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(16)) else {
                        break;
                    };
                    code = code * 16 + digit;
                    chars.next();
                    digits += 1;
                }
                if digits == 4 {
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                } else {
                    out.push_str("\\u");
                }
            }
            _ => out.push('\\'),
        }
    }
    if out.contains("&amp;") {
        out = out.replace("&amp;", "&");
    }
    out
}

/// Проверяет, что это абсолютный URL с путём `/videoplayback?...` и подписью
/// (`sig=` или `lsig=`); при необходимости декодирует percent-encoded разделители
/// запроса (`%3F`/`%26`/`%3D`).
pub(crate) fn normalize_videoplayback_url(url: &str) -> Option<String> {
    let scheme_len = if url.starts_with("https://") {
        "https://".len()
    } else if url.starts_with("http://") {
        "http://".len()
    } else {
        return None;
    };
    let marker = "/videoplayback";
    let path_pos = url.find(marker)?;
    if path_pos < scheme_len {
        return None;
    }
    let after_marker = &url[path_pos + marker.len()..];
    let decoded = if after_marker.starts_with("%3F") || after_marker.starts_with("%3f") {
        decode_percent_query(url)
    } else {
        url.to_owned()
    };
    if !decoded.contains("/videoplayback?") || !has_signature_param(&decoded) {
        return None;
    }
    Some(decoded)
}

/// Есть ли в query-строке параметр подписи `sig` или `lsig` (именно ключ, а не
/// значение или часть другого имени).
fn has_signature_param(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    let query = query.split('#').next().unwrap_or(query);
    query.split('&').any(|pair| {
        let key = pair.split_once('=').map(|(key, _)| key).unwrap_or(pair);
        key == "sig" || key == "lsig"
    })
}

/// Минимальное декодирование percent-encoding для query-разделителей
/// (`%3F`→`?`, `%26`→`&`, `%3D`→`=`, `%25`→`%`); полный URL-decode не нужен,
/// значения параметров остаются как есть.
fn decode_percent_query(url: &str) -> String {
    let bytes = url.as_bytes();
    let mut out = String::with_capacity(url.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let replacement = match (bytes[index + 1], bytes[index + 2]) {
                (b'3', b'F' | b'f') => Some('?'),
                (b'2', b'6') => Some('&'),
                (b'3', b'D' | b'd') => Some('='),
                (b'2', b'5') => Some('%'),
                _ => None,
            };
            if let Some(ch) = replacement {
                out.push(ch);
                index += 3;
                continue;
            }
        }
        if let Some(ch) = url[index..].chars().next() {
            out.push(ch);
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: &str = "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1700000000&ei=test&itag=18&sig=FAKE";

    #[test]
    fn extracts_escaped_json_url() {
        let html = r#"<script>var ytInitialPlayerResponse = {"streamingData":{"formats":[{"url":"https:\/\/rr1---sn-test.googlevideo.com\/videoplayback?expire=1700000000\u0026ei=test\u0026itag=18\u0026sig=FAKE","mimeType":"video/mp4"}]}};</script>"#;
        assert_eq!(extract_videoplayback_url(html).as_deref(), Some(EXPECTED));
    }

    #[test]
    fn extracts_plain_url_with_ampersands() {
        let html = format!(r#"<a href="{EXPECTED}">video</a><p>other</p>"#);
        assert_eq!(extract_videoplayback_url(&html).as_deref(), Some(EXPECTED));
    }

    #[test]
    fn extracts_html_attribute_with_amp_entity() {
        let html = r#"<div data-url="https://rr2---sn-test.googlevideo.com/videoplayback?expire=1&amp;itag=18&amp;sig=FAKE"></div>"#;
        assert_eq!(
            extract_videoplayback_url(html).as_deref(),
            Some("https://rr2---sn-test.googlevideo.com/videoplayback?expire=1&itag=18&sig=FAKE")
        );
    }

    #[test]
    fn extracts_percent_encoded_query() {
        let html = "<script>\"https://rr3---sn-test.googlevideo.com/videoplayback%3Fexpire%3D1%26itag%3D18%26sig%3DFAKE\"</script>";
        assert_eq!(
            extract_videoplayback_url(html).as_deref(),
            Some("https://rr3---sn-test.googlevideo.com/videoplayback?expire=1&itag=18&sig=FAKE")
        );
    }

    #[test]
    fn returns_first_valid_url_when_multiple_present() {
        let html = r#"{"a":"https:\/\/rr9---sn-test.googlevideo.com\/videoplayback?expire=0\u0026sig=FIRST","b":"https://rr8---sn-test.googlevideo.com/videoplayback?expire=1&sig=SECOND"}"#;
        assert_eq!(
            extract_videoplayback_url(html).as_deref(),
            Some("https://rr9---sn-test.googlevideo.com/videoplayback?expire=0&sig=FIRST")
        );
    }

    #[test]
    fn skips_mentions_without_absolute_url() {
        let html = r#"<div>videoplayback</div><a href="/videoplayback?expire=1">rel</a>https://example.com/other"#;
        assert_eq!(extract_videoplayback_url(html), None);
        assert_eq!(extract_videoplayback_url(""), None);
    }

    #[test]
    fn unescapes_unicode_equals_and_slashes() {
        let html = r#""https:\/\/rr1---sn-test.googlevideo.com\/videoplayback\u003Fexpire\u003D1\u0026sig\u003DFAKE""#;
        assert_eq!(
            extract_videoplayback_url(html).as_deref(),
            Some("https://rr1---sn-test.googlevideo.com/videoplayback?expire=1&sig=FAKE")
        );
    }

    #[test]
    fn keeps_percent_escapes_inside_query_values() {
        let html = "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1&sig=AB%3DCD";
        assert_eq!(extract_videoplayback_url(html).as_deref(), Some(html));
    }

    #[test]
    fn accepts_lsig_signature_and_exact_key_only() {
        let with_lsig = "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1&lsig=XYZ";
        assert_eq!(
            extract_videoplayback_url(with_lsig).as_deref(),
            Some(with_lsig)
        );
        let no_sig = "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1&signature=XYZ";
        assert_eq!(extract_videoplayback_url(no_sig), None);
        let partial_key = "https://rr1---sn-test.googlevideo.com/videoplayback?expire=1&nosig=XYZ";
        assert_eq!(extract_videoplayback_url(partial_key), None);
    }

    #[test]
    fn rejects_signature_cipher_url_without_signature() {
        let html = r#""signatureCipher":"s=ABC&sp=sig&url=https%3A%2F%2Frr2---sn-test.googlevideo.com%2Fvideoplayback%3Fexpire%3D1%26itag%3D18""#;
        assert_eq!(extract_videoplayback_url(html), None);
        // Percent-encoded query без подписи (как url= внутри signatureCipher).
        let raw = "https://rr2---sn-test.googlevideo.com/videoplayback%3Fexpire%3D1%26itag%3D18";
        assert_eq!(extract_videoplayback_url(raw), None);
    }
}
