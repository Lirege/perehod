//! Импорт подписки (INCY/стандартные форматы): декодирование `incy://crypt1/…`,
//! загрузка по HTTPS (через `curl.exe` или mock-загрузчик), разбор тела,
//! нормализация серверов и безопасное представление [`SubscriptionView`].
//!
//! Секреты (URL подписки, `crypt1`-payload, uuid, пароли, private_key) не
//! попадают в [`SubscriptionView`], в `Debug`-вывод и в ошибки; для хранения
//! используется `servers: Vec<ProxyServer>` (DPAPI-блоб, см. daemon).

pub mod crypt1;
pub mod links;
pub mod parse;
pub mod singbox;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use perehod_common::redact::{mask_crypt1, mask_link, mask_url};
use perehod_common::{
    ProxyServer, ServerView, SkippedReason, SkippedServer, SourceKind, SubscriptionError,
    SubscriptionInput, SubscriptionUserInfo, SubscriptionView,
};
use ring::digest::{digest, SHA256};

pub use crypt1::{
    crypt1_key_fingerprint_hex, decode_crypt1, decode_incy_link, sanitize_provider_name,
    validate_subscription_url, DecodedCrypt1, IncyLink, CRYPT1_KEY_FINGERPRINT, CRYPT1_PREFIX,
};
pub use links::{
    map_utls_fingerprint, normalize_pin, parse_share_link, parse_wireguard_conf,
    parse_xray_outbound, percent_decode,
};
pub use parse::{
    metadata_from_headers, parse_subscription_body, parse_subscription_text, parse_userinfo,
    ParsedSubscription, SubscriptionMetadata, MAX_SERVERS,
};
pub use singbox::{
    build_config, endpoint_to_json, outbound_to_json, parse_singbox_json, server_tag, SingboxError,
    SingboxOptions, BLOCK_TAG, DIRECT_TAG, PROXY_SELECTOR_TAG, TELEGRAM_CIDRS,
};

/// Таймаут подключения загрузчика подписки (сек).
pub const FETCH_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Общий таймаут запроса подписки (сек).
pub const FETCH_TOTAL_TIMEOUT_SECS: u64 = 20;
/// Максимальный размер тела подписки (4 МиБ).
pub const FETCH_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Максимум редиректов.
pub const FETCH_MAX_REDIRECTS: u32 = 5;

/// HTTP-ответ загрузчика подписки (заголовки — в нижнем регистре).
#[derive(Debug, Clone)]
pub struct SubscriptionHttpResponse {
    /// HTTP-статус.
    pub status: u16,
    /// Заголовки ответа (ключи в нижнем регистре).
    pub headers: BTreeMap<String, String>,
    /// Тело ответа (≤ [`FETCH_MAX_BYTES`]).
    pub body: Vec<u8>,
}

/// Загрузчик подписки (в тестах — mock, в бою — [`CurlSubscriptionFetcher`]).
pub trait SubscriptionFetcher {
    /// Выполняет HTTPS GET подписки. Реализация обязана соблюдать таймауты,
    /// лимит размера и HTTPS-only; ошибки не должны содержать URL/токен.
    fn fetch(&mut self, url: &str) -> Result<SubscriptionHttpResponse, SubscriptionError>;
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(prefix: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "perehod-sub-{prefix}-{}-{n}.tmp",
        std::process::id()
    ))
}

/// Реальный загрузчик подписки через `curl.exe` (есть в Windows 10/11).
///
/// Аргументы: только HTTPS (`--proto =https --proto-redir =https`), редиректы
/// ≤ 5, таймауты connect 10 с / total 20 с, лимит размера 4 МиБ, авто-декомпрессия
/// gzip, INCY-совместимые заголовки (`User-Agent: INCY/1.0/Windows`, `x-client: INCY`),
/// без `x-hwid`. Заголовки и тело читаются через временные файлы, которые
/// удаляются после запроса.
#[derive(Debug, Clone)]
pub struct CurlSubscriptionFetcher {
    connect_timeout_secs: u64,
    total_timeout_secs: u64,
}

impl Default for CurlSubscriptionFetcher {
    fn default() -> Self {
        Self {
            connect_timeout_secs: FETCH_CONNECT_TIMEOUT_SECS,
            total_timeout_secs: FETCH_TOTAL_TIMEOUT_SECS,
        }
    }
}

impl CurlSubscriptionFetcher {
    /// Создаёт загрузчик с таймаутами по умолчанию.
    pub fn new() -> Self {
        Self::default()
    }

    /// Переопределяет таймауты (секунды).
    pub fn with_timeouts(mut self, connect_secs: u64, total_secs: u64) -> Self {
        self.connect_timeout_secs = connect_secs.max(1);
        self.total_timeout_secs = total_secs.max(1);
        self
    }
}

fn parse_header_blocks(text: &str) -> BTreeMap<String, String> {
    // При редиректах `-D` пишет несколько блоков заголовков; берём последний.
    let mut result = BTreeMap::new();
    let mut current = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            if !current.is_empty() {
                result = std::mem::take(&mut current);
            }
            continue;
        }
        if line.starts_with("HTTP/") {
            current.clear();
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            current.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    if !current.is_empty() {
        result = current;
    }
    result
}

fn parse_curl_exit(code: i32) -> SubscriptionError {
    match code {
        28 => SubscriptionError::HttpTimeout,
        _ => SubscriptionError::HttpTransport,
    }
}

fn cleanup_temp(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

impl SubscriptionFetcher for CurlSubscriptionFetcher {
    fn fetch(&mut self, url: &str) -> Result<SubscriptionHttpResponse, SubscriptionError> {
        let url = validate_subscription_url(url)?;
        let header_path = unique_temp_path("headers");
        let body_path = unique_temp_path("body");
        let result = self.fetch_inner(&url, &header_path, &body_path);
        cleanup_temp(&[header_path, body_path]);
        result
    }
}

impl CurlSubscriptionFetcher {
    fn fetch_inner(
        &self,
        url: &str,
        header_path: &PathBuf,
        body_path: &PathBuf,
    ) -> Result<SubscriptionHttpResponse, SubscriptionError> {
        let mut command = Command::new("curl.exe");
        command
            .args([
                "-sS",
                "--globoff",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                &FETCH_MAX_REDIRECTS.to_string(),
                "--connect-timeout",
                &self.connect_timeout_secs.to_string(),
                "--max-time",
                &self.total_timeout_secs.to_string(),
                "--max-filesize",
                &FETCH_MAX_BYTES.to_string(),
                "--compressed",
                "-H",
                "User-Agent: INCY/1.0/Windows",
                "-H",
                "x-client: INCY",
                "-H",
                "Accept: */*",
                "-H",
                "Accept-Language: ru-RU",
                "-D",
            ])
            .arg(header_path)
            .arg("-o")
            .arg(body_path)
            .args(["-w", "%{http_code}", "--url", url]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|_| SubscriptionError::HttpTransport)?;
        let deadline = Instant::now() + Duration::from_secs(self.total_timeout_secs + 5);
        let mut child = child;
        let mut status_out = String::new();
        // Дожидаемся завершения с жёстким дедлайном (curl сам ограничен --max-time).
        loop {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    if let Some(mut stdout) = child.stdout.take() {
                        use std::io::Read;
                        let _ = stdout.read_to_string(&mut status_out);
                    }
                    let code = exit.code().unwrap_or(-1);
                    if code != 0 {
                        return Err(parse_curl_exit(code));
                    }
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SubscriptionError::HttpTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return Err(SubscriptionError::HttpTransport),
            }
        }
        let status = status_out.trim().parse::<u16>().unwrap_or(0);
        if status == 0 {
            return Err(SubscriptionError::HttpTransport);
        }
        let headers_text = std::fs::read_to_string(header_path).unwrap_or_default();
        let headers = parse_header_blocks(&headers_text);
        let body = std::fs::read(body_path).unwrap_or_default();
        if body.len() > FETCH_MAX_BYTES {
            return Err(SubscriptionError::TooLarge {
                limit: FETCH_MAX_BYTES,
            });
        }
        Ok(SubscriptionHttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Метаданные с приоритетом заголовков над телом.
fn merge_metadata(
    headers: &BTreeMap<String, String>,
    body_meta: SubscriptionMetadata,
    provider_name: Option<String>,
) -> SubscriptionMetadata {
    let header_meta = metadata_from_headers(headers);
    SubscriptionMetadata {
        title: header_meta.title.or(body_meta.title).or(provider_name),
        description: header_meta.description.or(body_meta.description),
        hide_url: header_meta.hide_url || body_meta.hide_url,
        update_interval_hours: header_meta
            .update_interval_hours
            .or(body_meta.update_interval_hours),
        userinfo: header_meta.userinfo.or(body_meta.userinfo),
        geo_update_interval_hours: header_meta
            .geo_update_interval_hours
            .or(body_meta.geo_update_interval_hours),
    }
}

/// Результат импорта подписки: безопасное представление для UI/IPC и
/// внутренние серверы для DPAPI-хранилища.
pub struct ImportResult {
    /// Безопасное представление (без секретов) — для IPC/UI.
    pub view: SubscriptionView,
    /// Внутренние серверы с секретами (uuid/пароли/private_key) — только в DPAPI.
    pub servers: Vec<ProxyServer>,
    /// Метаданные подписки (имя, интервал, userinfo).
    pub metadata: SubscriptionMetadata,
    /// Источник (`SubscriptionUrl`/`Crypt1`/`Links`/`SingBoxJson`).
    pub source_kind: SourceKind,
    /// Импортировано из `incy://crypt1/...`.
    pub imported_via_crypt1: bool,
    /// URL подписки (если загружалась по сети) — секрет, только для DPAPI.
    pub source_url: Option<String>,
}

impl std::fmt::Debug for ImportResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportResult")
            .field("id", &self.view.id)
            .field("source_kind", &self.source_kind)
            .field("servers", &self.servers.len())
            .field("skipped", &self.view.skipped.len())
            .finish()
    }
}

fn hash_id(seed: &str) -> String {
    let digest = digest(&SHA256, seed.as_bytes());
    format!("sub-{}", hex::encode(&digest.as_ref()[..4]))
}

fn host_of_url(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    Some(authority.split(':').next().unwrap_or(authority))
}

/// Описание источника подписки для [`build_view`] (без секретов).
#[derive(Debug, Clone)]
pub struct ViewSource {
    /// Сид для стабильного `id` (хэшируется, не хранит секрет открыто).
    pub id_seed: String,
    /// Вид источника.
    pub kind: SourceKind,
    /// Импортировано из `incy://crypt1/...`.
    pub imported_via_crypt1: bool,
    /// Маскированный источник для UI.
    pub masked_source: String,
}

/// Собирает [`SubscriptionView`] из результатов разбора (без секретов).
pub fn build_view(
    source: ViewSource,
    metadata: &SubscriptionMetadata,
    servers: &[ProxyServer],
    skipped: &[SkippedServer],
    updated_at: Option<String>,
) -> SubscriptionView {
    let server_views: Vec<ServerView> = servers
        .iter()
        .enumerate()
        .map(|(index, server)| server_view(server, &server_tag(index)))
        .collect();
    let display_name = metadata
        .title
        .clone()
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| "Подписка".to_owned());
    SubscriptionView {
        id: hash_id(&source.id_seed),
        display_name,
        masked_source: source.masked_source,
        source_kind: source.kind,
        imported_via_crypt1: source.imported_via_crypt1,
        hide_url: metadata.hide_url,
        servers: server_views,
        servers_count: servers.len(),
        skipped: skipped.to_vec(),
        update_interval_hours: metadata.update_interval_hours,
        userinfo: metadata.userinfo.clone(),
        updated_at,
    }
}

fn server_view(server: &ProxyServer, tag: &str) -> ServerView {
    let (name, protocol, transport, security) = match server {
        ProxyServer::Vless(s) => (
            s.name.as_str(),
            "vless",
            s.transport.kind_name(),
            tls_security(&s.tls),
        ),
        ProxyServer::Vmess(s) => (
            s.name.as_str(),
            "vmess",
            s.transport.kind_name(),
            tls_security(&s.tls),
        ),
        ProxyServer::Trojan(s) => (
            s.name.as_str(),
            "trojan",
            s.transport.kind_name(),
            tls_security(&s.tls),
        ),
        ProxyServer::Shadowsocks(s) => (s.name.as_str(), "shadowsocks", "tcp", "none"),
        ProxyServer::Hysteria2(s) => (s.name.as_str(), "hysteria2", "quic", "tls"),
        ProxyServer::Socks(s) => (s.name.as_str(), "socks", "tcp", "none"),
        ProxyServer::Http(s) => (
            s.name.as_str(),
            "http",
            "tcp",
            if s.tls.is_some() { "tls" } else { "none" },
        ),
        ProxyServer::Wireguard(w) => (w.name.as_str(), "wireguard", "udp", "none"),
    };
    ServerView {
        name: name.to_owned(),
        protocol: protocol.to_owned(),
        transport: transport.to_owned(),
        security: security.to_owned(),
        tag: tag.to_owned(),
    }
}

fn tls_security(tls: &Option<perehod_common::TlsConfig>) -> &'static str {
    match tls {
        None => "none",
        Some(config) if config.reality.is_some() => "reality",
        Some(_) => "tls",
    }
}

fn truncate_servers(
    servers: &mut Vec<ProxyServer>,
    skipped: &mut Vec<SkippedServer>,
    base_index: usize,
) {
    if servers.len() > MAX_SERVERS {
        let extra = servers.len() - MAX_SERVERS;
        for offset in 0..extra {
            skipped.push(SkippedServer {
                index: base_index + MAX_SERVERS + offset + 1,
                name: None,
                reason: SkippedReason::TooManyServers,
            });
        }
        servers.truncate(MAX_SERVERS);
    }
}

/// Полный импорт подписки/ссылок/JSON (без записи в хранилище).
pub fn import_subscription(
    input: &SubscriptionInput,
    fetcher: &mut dyn SubscriptionFetcher,
    updated_at: Option<&str>,
) -> Result<ImportResult, SubscriptionError> {
    match input {
        SubscriptionInput::SubscriptionUrl(raw_url) => {
            let url = validate_subscription_url(raw_url)?;
            import_from_url(
                &url,
                SourceKind::SubscriptionUrl,
                false,
                None,
                fetcher,
                updated_at,
            )
        }
        SubscriptionInput::IncyKey(key) => match decode_incy_link(key)? {
            IncyLink::Crypt1(decoded) => {
                let masked = mask_crypt1(key.trim());
                let result = import_from_url(
                    &decoded.url,
                    SourceKind::Crypt1,
                    true,
                    decoded.name,
                    fetcher,
                    updated_at,
                )?;
                let mut result = result;
                // Маска — от исходной ссылки crypt1, а не от расшифрованного URL.
                result.view.masked_source = masked;
                Ok(result)
            }
            IncyLink::DirectUrl { url, .. } => import_from_url(
                &url,
                SourceKind::SubscriptionUrl,
                false,
                None,
                fetcher,
                updated_at,
            ),
        },
        SubscriptionInput::Links(links) => import_links(links, updated_at),
        SubscriptionInput::SingBoxJson(text) => import_singbox_json(text, updated_at),
    }
}

fn normalize_header_names(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.clone()))
        .collect()
}

/// Параметры источника для разбора заранее скачанного HTTP-ответа подписки.
struct UrlImportSource<'a> {
    url: &'a str,
    source_kind: SourceKind,
    imported_via_crypt1: bool,
    provider_name: Option<String>,
    masked_source_override: Option<String>,
    updated_at: Option<&'a str>,
}

impl<'a> UrlImportSource<'a> {
    fn plain(url: &'a str, updated_at: Option<&'a str>) -> Self {
        Self {
            url,
            source_kind: SourceKind::SubscriptionUrl,
            imported_via_crypt1: false,
            provider_name: None,
            masked_source_override: None,
            updated_at,
        }
    }
}

/// Итог разбора заранее скачанного HTTP-ответа подписки (без сетевых запросов).
fn finish_url_import(
    source: UrlImportSource<'_>,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ImportResult, SubscriptionError> {
    match status {
        404 | 410 => return Err(SubscriptionError::SubscriptionGone),
        401 | 403 => return Err(SubscriptionError::HwidRequired),
        status if !(200..300).contains(&status) => {
            return Err(SubscriptionError::HttpStatus { status })
        }
        _ => {}
    }
    if body.len() > FETCH_MAX_BYTES {
        return Err(SubscriptionError::TooLarge {
            limit: FETCH_MAX_BYTES,
        });
    }
    let parsed = parse_subscription_body(body)?;
    let mut servers = parsed.servers;
    let mut skipped = parsed.skipped;
    truncate_servers(&mut servers, &mut skipped, 0);
    if servers.is_empty() {
        return Err(SubscriptionError::NoSupportedServers);
    }
    let headers = normalize_header_names(headers);
    let metadata = merge_metadata(&headers, parsed.metadata, source.provider_name);
    let masked_source = source
        .masked_source_override
        .unwrap_or_else(|| match source.source_kind {
            SourceKind::Crypt1 => mask_crypt1(source.url),
            _ => mask_url(source.url),
        });
    let id_seed = match host_of_url(source.url) {
        Some(host) => format!("url:{host}"),
        None => format!("url:{}", hash_id(source.url)),
    };
    let view = build_view(
        ViewSource {
            id_seed,
            kind: source.source_kind,
            imported_via_crypt1: source.imported_via_crypt1,
            masked_source,
        },
        &metadata,
        &servers,
        &skipped,
        source.updated_at.map(str::to_owned),
    );
    Ok(ImportResult {
        view,
        servers,
        metadata,
        source_kind: source.source_kind,
        imported_via_crypt1: source.imported_via_crypt1,
        source_url: Some(source.url.to_owned()),
    })
}

/// Разбирает заранее скачанный HTTP-ответ подписки (без сети).
///
/// `url` — адрес, по которому был получен ответ: обычно `https://...`, либо
/// `incy://crypt1/...` / `incy://add/...` (декодируется локально, чтобы
/// `SubscriptionView.masked_source`/`source_kind`/имя провайдера были как при
/// обычном импорте). Заголовки принимаются в любом регистре имён; статус
/// проверяется так же, как в [`import_subscription`] (`404/410` →
/// `SubscriptionGone`, `401/403` → `HwidRequired`, прочие не-2xx → `HttpStatus`).
/// Тело — base64/plain ссылки, JSON/outbounds, WireGuard `.conf` (как в
/// [`parse_subscription_body`]).
pub fn parse_subscription_response(
    url: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    updated_at: Option<&str>,
) -> Result<ImportResult, SubscriptionError> {
    let trimmed = url.trim();
    if trimmed.starts_with("incy://") {
        return match decode_incy_link(trimmed)? {
            IncyLink::Crypt1(decoded) => finish_url_import(
                UrlImportSource {
                    url: &decoded.url,
                    source_kind: SourceKind::Crypt1,
                    imported_via_crypt1: true,
                    provider_name: decoded.name,
                    masked_source_override: Some(mask_crypt1(trimmed)),
                    updated_at,
                },
                status,
                headers,
                body,
            ),
            IncyLink::DirectUrl { url, .. } => finish_url_import(
                UrlImportSource::plain(&url, updated_at),
                status,
                headers,
                body,
            ),
        };
    }
    let url = validate_subscription_url(trimmed)?;
    finish_url_import(
        UrlImportSource::plain(&url, updated_at),
        status,
        headers,
        body,
    )
}

fn import_from_url(
    url: &str,
    source_kind: SourceKind,
    imported_via_crypt1: bool,
    provider_name: Option<String>,
    fetcher: &mut dyn SubscriptionFetcher,
    updated_at: Option<&str>,
) -> Result<ImportResult, SubscriptionError> {
    let response = fetcher.fetch(url)?;
    let source = UrlImportSource {
        url,
        source_kind,
        imported_via_crypt1,
        provider_name,
        masked_source_override: None,
        updated_at,
    };
    finish_url_import(source, response.status, &response.headers, &response.body)
}

/// Импортирует набор share-ссылок без сети (см. [`SubscriptionInput::Links`]).
pub fn import_links(
    links: &[String],
    updated_at: Option<&str>,
) -> Result<ImportResult, SubscriptionError> {
    if links.is_empty() {
        return Err(SubscriptionError::EmptyInput);
    }
    let mut servers = Vec::new();
    let mut skipped = Vec::new();
    for (index, link) in links.iter().enumerate() {
        let trimmed = link.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_share_link(trimmed) {
            Ok(server) => servers.push(server),
            Err(reason) => skipped.push(SkippedServer {
                index: index + 1,
                name: None,
                reason,
            }),
        }
    }
    truncate_servers(&mut servers, &mut skipped, 0);
    if servers.is_empty() {
        return Err(SubscriptionError::NoSupportedServers);
    }
    let metadata = SubscriptionMetadata::default();
    let masked_source = match links.first() {
        Some(first) if links.len() == 1 => mask_link(first),
        Some(first) => format!("{} (+{})", mask_link(first), links.len() - 1),
        None => "ссылки".to_owned(),
    };
    let id_seed = format!("links:{}", masked_source);
    let view = build_view(
        ViewSource {
            id_seed,
            kind: SourceKind::Links,
            imported_via_crypt1: false,
            masked_source,
        },
        &metadata,
        &servers,
        &skipped,
        updated_at.map(str::to_owned),
    );
    Ok(ImportResult {
        view,
        servers,
        metadata,
        source_kind: SourceKind::Links,
        imported_via_crypt1: false,
        source_url: None,
    })
}

/// Импортирует outbound-ы JSON sing-box без сети (см. [`SubscriptionInput::SingBoxJson`]).
pub fn import_singbox_json(
    text: &str,
    updated_at: Option<&str>,
) -> Result<ImportResult, SubscriptionError> {
    let (servers, skipped_pairs) = parse_singbox_json(text)?;
    let mut skipped: Vec<SkippedServer> = skipped_pairs
        .into_iter()
        .map(|(index, reason)| SkippedServer {
            index,
            name: None,
            reason,
        })
        .collect();
    let mut servers = servers;
    truncate_servers(&mut servers, &mut skipped, 0);
    if servers.is_empty() {
        return Err(SubscriptionError::NoSupportedServers);
    }
    let metadata = SubscriptionMetadata::default();
    let view = build_view(
        ViewSource {
            id_seed: "singbox-json".to_owned(),
            kind: SourceKind::SingBoxJson,
            imported_via_crypt1: false,
            masked_source: "JSON sing-box (••••)".to_owned(),
        },
        &metadata,
        &servers,
        &skipped,
        updated_at.map(str::to_owned),
    );
    Ok(ImportResult {
        view,
        servers,
        metadata,
        source_kind: SourceKind::SingBoxJson,
        imported_via_crypt1: false,
        source_url: None,
    })
}

/// Записывает в [`SubscriptionUserInfo`] поля из `subscription-userinfo` (для тестов/UI).
pub fn userinfo_total(info: &Option<SubscriptionUserInfo>) -> Option<u64> {
    info.as_ref().map(|value| value.total)
}
