//! Модели подписки INCY: вход, санитизированное представление для UI/IPC,
//! внутренняя нормализованная модель серверов (`ProxyServer`) для генератора
//! sing-box JSON и причины пропуска серверов.
//!
//! `ProxyServer` и [`crate::SecretString`] содержат секреты (`uuid`, пароли,
//! `private_key`), поэтому их `Debug` реализован вручную и не печатает секреты.
//! Сериализация `ProxyServer` предназначена только для DPAPI-хранилища
//! (`secrets/subscriptions.bin`), но не для IPC/логов/отчётов.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::redact::{mask_crypt1, mask_link, mask_url, SecretString};

/// Что пользователь/UI передал для импорта подписки или серверов.
///
/// JSON: `{"kind":"subscription_url","value":"https://..."}`,
/// `{"kind":"incy_key","value":"incy://crypt1/..."}`, `{"kind":"links","value":[...]}`,
/// `{"kind":"sing_box_json","value":"..."}`. `Debug` редак­тирован.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SubscriptionInput {
    /// HTTPS-ссылка на подписку.
    SubscriptionUrl(String),
    /// «Ключ INCY»: `incy://crypt1/...`, `incy://add/...`, `incy://import/...`.
    IncyKey(String),
    /// Набор share-ссылок серверов (`vless://...`, `vmess://...`, ...).
    Links(Vec<String>),
    /// JSON sing-box (outbound или `{"outbounds":[...]}`).
    SingBoxJson(String),
}

impl fmt::Debug for SubscriptionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SubscriptionUrl(url) => f
                .debug_tuple("SubscriptionInput::SubscriptionUrl")
                .field(&mask_url(url))
                .finish(),
            Self::IncyKey(key) => f
                .debug_tuple("SubscriptionInput::IncyKey")
                .field(&mask_crypt1(key))
                .finish(),
            Self::Links(links) => {
                let masked: Vec<String> = links.iter().map(|link| mask_link(link)).collect();
                f.debug_tuple("SubscriptionInput::Links")
                    .field(&masked)
                    .finish()
            }
            Self::SingBoxJson(json) => f
                .debug_tuple("SubscriptionInput::SingBoxJson")
                .field(&format!("<json: {} байт, скрыто>", json.len()))
                .finish(),
        }
    }
}

/// Вид источника подписки в [`SubscriptionView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Обычная HTTPS-ссылка подписки.
    SubscriptionUrl,
    /// Ссылка `incy://crypt1/...`.
    Crypt1,
    /// Набор share-ссылок.
    Links,
    /// JSON sing-box.
    SingBoxJson,
}

/// Причина пропуска сервера при импорте.
///
/// JSON: внутренне тегировано по `kind`, например
/// `{"kind":"unsupported_transport","name":"xhttp"}` или `{"kind":"amnezia_wg"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SkippedReason {
    /// Неподдерживаемый транспорт (`xhttp`, `kcp`, ...).
    UnsupportedTransport {
        /// Имя транспорта.
        name: String,
    },
    /// Неподдерживаемый протокол (`ssr`, `tuic`, `hysteria`, ...).
    UnsupportedProtocol {
        /// Имя протокола.
        name: String,
    },
    /// Неподдерживаемая TLS-опция (`ech`, `vcn`, `fm`, `spx`, ...).
    UnsupportedTlsOption {
        /// Имя опции.
        name: String,
    },
    /// AmneziaWG не поддержан sing-box.
    #[serde(rename = "amnezia_wg")]
    AmneziaWg,
    /// Полный Xray-конфиг (inbounds+outbounds) не транслируется.
    #[serde(rename = "full_xray_config_unsupported")]
    FullXrayConfigUnsupported,
    /// Битая ссылка/запись.
    MalformedLink,
    /// Провайдер требует HWID.
    HwidRequired,
    /// Превышен лимит числа серверов (500).
    TooManyServers,
}

/// Пропущенный при импорте сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedServer {
    /// Индекс записи в исходном списке.
    pub index: usize,
    /// Имя сервера, если его удалось извлечь.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Причина пропуска.
    pub reason: SkippedReason,
}

/// Данные `subscription-userinfo` (не секрет).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionUserInfo {
    /// Отдано, байт.
    pub upload: u64,
    /// Скачано, байт.
    pub download: u64,
    /// Всего, байт (`0` — скрыто провайдером).
    pub total: u64,
    /// Срок действия (Unix-секунды), если указан.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire: Option<u64>,
}

/// Безопасное представление сервера для UI/IPC (без uuid/паролей).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerView {
    /// Отображаемое имя сервера.
    pub name: String,
    /// Протокол (`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `socks`, `http`, `wireguard`).
    pub protocol: String,
    /// Транспорт/бейдж (`tcp`, `ws`, `http`, `quic`, `grpc`, `httpupgrade`, `udp`).
    pub transport: String,
    /// Безопасность (`none`, `tls`, `reality`).
    pub security: String,
    /// Тег outbound/endpoint в конфиге sing-box (`srv-NNN`).
    pub tag: String,
}

/// Результат импорта подписки для UI/IPC (без секретов).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionView {
    /// Стабильный id подписки (не содержит секрета).
    pub id: String,
    /// Отображаемое имя (из crypt1 `n` / `profile-title` / `profile-name` / хоста).
    pub display_name: String,
    /// Маскированный источник (`https://host/••••`, `incy://crypt1/••••`, `vless://••••@host:port`).
    pub masked_source: String,
    /// Вид источника.
    pub source_kind: SourceKind,
    /// Импортировано через `incy://crypt1/...`.
    pub imported_via_crypt1: bool,
    /// Заголовок/метаданные `hide-url`.
    pub hide_url: bool,
    /// Безопасные представления серверов.
    pub servers: Vec<ServerView>,
    /// Число серверов (совпадает с `servers.len()`).
    pub servers_count: usize,
    /// Пропущенные серверы с причинами.
    pub skipped: Vec<SkippedServer>,
    /// Интервал обновления подписки, часов.
    pub update_interval_hours: Option<u32>,
    /// Данные `subscription-userinfo`, если были.
    pub userinfo: Option<SubscriptionUserInfo>,
    /// Время последнего обновления (RFC3339 UTC).
    pub updated_at: Option<String>,
}

/// Поддерживаемый протокол сервера подписки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    /// VLESS.
    Vless,
    /// VMess.
    Vmess,
    /// Trojan.
    Trojan,
    /// Shadowsocks.
    Shadowsocks,
    /// Hysteria2 (`hysteria2://` / `hy2://`).
    Hysteria2,
    /// SOCKS5.
    Socks,
    /// HTTP-proxy.
    Http,
    /// WireGuard (в sing-box — `endpoints[]`).
    Wireguard,
}

impl ProxyProtocol {
    /// Строковое имя протокола (совпадает с JSON и `type` outbound sing-box).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Wireguard => "wireguard",
        }
    }
}

/// Транспорт VLESS/VMess/Trojan (в терминах sing-box `transport.type`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Transport {
    /// TCP (в sing-box `transport` отсутствует).
    #[default]
    Tcp,
    /// WebSocket.
    Ws {
        /// Путь (`path`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Заголовок `Host`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// HTTP/2 (`type: "http"`).
    Http {
        /// Список `host`.
        #[serde(default)]
        host: Vec<String>,
        /// Путь.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// QUIC.
    Quic,
    /// gRPC.
    Grpc {
        /// Имя сервиса (`service_name`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_name: Option<String>,
    },
    /// HTTPUpgrade.
    #[serde(rename = "httpupgrade")]
    HttpUpgrade {
        /// Заголовок `Host`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Путь.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
}

impl Transport {
    /// Короткое имя транспорта (`tcp`, `ws`, `http`, `quic`, `grpc`, `httpupgrade`).
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws { .. } => "ws",
            Self::Http { .. } => "http",
            Self::Quic => "quic",
            Self::Grpc { .. } => "grpc",
            Self::HttpUpgrade { .. } => "httpupgrade",
        }
    }
}

/// Отпечаток uTLS (значение `tls.utls.fingerprint` sing-box).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Utls {
    /// Включён ли uTLS.
    pub enabled: bool,
    /// Нормализованный отпечаток (`chrome`, `firefox`, `ios`, ...).
    pub fingerprint: String,
}

impl Default for Utls {
    fn default() -> Self {
        Self {
            enabled: true,
            fingerprint: String::new(),
        }
    }
}

impl Utls {
    /// Создаёт включённый uTLS с заданным fingerprint.
    pub fn new(fingerprint: impl Into<String>) -> Self {
        Self {
            enabled: true,
            fingerprint: fingerprint.into(),
        }
    }
}

/// Параметры Reality (`tls.reality`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reality {
    /// Публичный ключ сервера (`pbk`); в `Debug` скрыт.
    pub public_key: SecretString,
    /// Короткий id (`sid`).
    pub short_id: String,
}

/// TLS-настройки сервера.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// SNI (`tls.server_name`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// ALPN (`tls.alpn`).
    pub alpn: Vec<String>,
    /// uTLS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utls: Option<Utls>,
    /// Reality.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reality: Option<Reality>,
    /// `tls.insecure` (только Hysteria2).
    pub insecure: bool,
    /// Пины публичного ключа сертификата (standard base64).
    pub certificate_public_key_sha256: Vec<String>,
}

/// Обфускация Hysteria2 (`obfs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Obfs {
    /// Тип обфускации (`salamander`, `gecko`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Пароль обфускации; в `Debug` скрыт.
    pub password: SecretString,
}

/// Дополнительные опции Hysteria2.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hysteria2Options {
    /// Диапазоны портов в формате sing-box (`"443:443"`, `"5000:6000"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_ports: Option<Vec<String>>,
    /// Обфускация.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2Obfs>,
    /// Исходящая скорость, Мбит/с.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    /// Входящая скорость, Мбит/с.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
    /// Интервал смены портов (hopping), секунды (в JSON sing-box — строка `"Ns"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_interval_secs: Option<u32>,
}

/// Плагин Shadowsocks (`obfs-local`/`v2ray-plugin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksPlugin {
    /// Имя плагина.
    pub name: String,
    /// Опции плагина (строка как в ссылке).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opts: Option<String>,
}

/// VLESS-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// UUID пользователя; в `Debug` скрыт.
    pub uuid: SecretString,
    /// Flow (`xtls-rprx-vision`), если задан.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// TLS-настройки (None — без TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    /// Транспорт (по умолчанию TCP).
    #[serde(default)]
    pub transport: Transport,
}

/// VMess-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// UUID пользователя; в `Debug` скрыт.
    pub uuid: SecretString,
    /// Метод шифрования (`auto` по умолчанию).
    #[serde(default = "default_vmess_security")]
    pub security: String,
    /// `alter_id` (по умолчанию 0).
    #[serde(default)]
    pub alter_id: u32,
    /// TLS-настройки.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    /// Транспорт.
    #[serde(default)]
    pub transport: Transport,
}

fn default_vmess_security() -> String {
    "auto".to_owned()
}

/// Trojan-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// Пароль; в `Debug` скрыт.
    pub password: SecretString,
    /// TLS-настройки (для Trojan обычно включены).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    /// Транспорт.
    #[serde(default)]
    pub transport: Transport,
}

/// Shadowsocks-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// Метод шифрования.
    pub method: String,
    /// Пароль; в `Debug` скрыт.
    pub password: SecretString,
    /// Плагин, если задан.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<ShadowsocksPlugin>,
}

/// Hysteria2-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Server {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт (может отсутствовать при заданных `server_ports`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Пароль; в `Debug` скрыт.
    pub password: SecretString,
    /// TLS обязателен для Hysteria2.
    pub tls: TlsConfig,
    /// Дополнительные опции (порты, obfs, скорости, hop).
    #[serde(default)]
    pub options: Hysteria2Options,
}

/// SOCKS5-сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// Имя пользователя, если задано.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Пароль, если задан; в `Debug` скрыт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretString>,
}

/// HTTP-proxy сервер.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProxyServer {
    /// Отображаемое имя.
    pub name: String,
    /// Адрес сервера.
    pub server: String,
    /// Порт сервера.
    pub port: u16,
    /// Имя пользователя, если задано.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Пароль, если задан; в `Debug` скрыт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretString>,
    /// TLS (для `https://`-прокси).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
}

/// Peer WireGuard-эндпоинта.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    /// Адрес peer (хост).
    pub address: String,
    /// Порт peer.
    pub port: u16,
    /// Публичный ключ peer; в `Debug` скрыт.
    pub public_key: SecretString,
    /// Pre-shared key, если задан; в `Debug` скрыт.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<SecretString>,
    /// Разрешённые подсети (по умолчанию `0.0.0.0/0`, `::/0`).
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    /// Зарезервированные байты (`reserved`), если заданы.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<Vec<u8>>,
    /// Интервал keepalive, секунд.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive_interval: Option<u16>,
}

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]
}

/// WireGuard-эндпоинт (`endpoints[]` в sing-box 1.14.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardEndpoint {
    /// Отображаемое имя.
    pub name: String,
    /// Локальные адреса интерфейса (`address[]`).
    pub address: Vec<String>,
    /// Приватный ключ; в `Debug` скрыт.
    pub private_key: SecretString,
    /// MTU (в ссылках INCY по умолчанию 1500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Пиры.
    pub peers: Vec<WireGuardPeer>,
}

/// Внутренняя нормализованная модель сервера подписки.
///
/// Сериализуется внутренне тегированной по `protocol` (например,
/// `{"protocol":"vless", ...}`) и предназначена для DPAPI-хранилища и генератора
/// sing-box JSON, но не для IPC/UI: секретные поля (`uuid`, `password`,
/// `private_key`, ключи) лежат в [`SecretString`] и не выводятся в `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProxyServer {
    /// VLESS.
    Vless(VlessServer),
    /// VMess.
    Vmess(VmessServer),
    /// Trojan.
    Trojan(TrojanServer),
    /// Shadowsocks.
    Shadowsocks(ShadowsocksServer),
    /// Hysteria2.
    Hysteria2(Hysteria2Server),
    /// SOCKS5.
    Socks(SocksServer),
    /// HTTP-proxy.
    Http(HttpProxyServer),
    /// WireGuard (эндпоинт).
    Wireguard(WireGuardEndpoint),
}

impl fmt::Debug for ProxyServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless(s) => f
                .debug_struct("ProxyServer::Vless")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("uuid", &s.uuid)
                .finish_non_exhaustive(),
            Self::Vmess(s) => f
                .debug_struct("ProxyServer::Vmess")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("uuid", &s.uuid)
                .finish_non_exhaustive(),
            Self::Trojan(s) => f
                .debug_struct("ProxyServer::Trojan")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("password", &s.password)
                .finish_non_exhaustive(),
            Self::Shadowsocks(s) => f
                .debug_struct("ProxyServer::Shadowsocks")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("password", &s.password)
                .finish_non_exhaustive(),
            Self::Hysteria2(s) => f
                .debug_struct("ProxyServer::Hysteria2")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("password", &s.password)
                .finish_non_exhaustive(),
            Self::Socks(s) => f
                .debug_struct("ProxyServer::Socks")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("password", &s.password)
                .finish_non_exhaustive(),
            Self::Http(s) => f
                .debug_struct("ProxyServer::Http")
                .field("name", &s.name)
                .field("server", &s.server)
                .field("port", &s.port)
                .field("password", &s.password)
                .finish_non_exhaustive(),
            Self::Wireguard(s) => f
                .debug_struct("ProxyServer::Wireguard")
                .field("name", &s.name)
                .field("address", &s.address)
                .field("private_key", &s.private_key)
                .field("peers", &s.peers.len())
                .finish_non_exhaustive(),
        }
    }
}

impl ProxyServer {
    /// Отображаемое имя сервера.
    pub fn name(&self) -> &str {
        match self {
            Self::Vless(s) => &s.name,
            Self::Vmess(s) => &s.name,
            Self::Trojan(s) => &s.name,
            Self::Shadowsocks(s) => &s.name,
            Self::Hysteria2(s) => &s.name,
            Self::Socks(s) => &s.name,
            Self::Http(s) => &s.name,
            Self::Wireguard(s) => &s.name,
        }
    }

    /// Протокол сервера.
    pub fn protocol(&self) -> ProxyProtocol {
        match self {
            Self::Vless(_) => ProxyProtocol::Vless,
            Self::Vmess(_) => ProxyProtocol::Vmess,
            Self::Trojan(_) => ProxyProtocol::Trojan,
            Self::Shadowsocks(_) => ProxyProtocol::Shadowsocks,
            Self::Hysteria2(_) => ProxyProtocol::Hysteria2,
            Self::Socks(_) => ProxyProtocol::Socks,
            Self::Http(_) => ProxyProtocol::Http,
            Self::Wireguard(_) => ProxyProtocol::Wireguard,
        }
    }

    /// Основная пара `(адрес, порт)` сервера, если её можно вывести.
    pub fn primary_endpoint(&self) -> Option<(&str, u16)> {
        match self {
            Self::Vless(s) => Some((&s.server, s.port)),
            Self::Vmess(s) => Some((&s.server, s.port)),
            Self::Trojan(s) => Some((&s.server, s.port)),
            Self::Shadowsocks(s) => Some((&s.server, s.port)),
            Self::Hysteria2(s) => s.port.map(|port| (s.server.as_str(), port)),
            Self::Socks(s) => Some((&s.server, s.port)),
            Self::Http(s) => Some((&s.server, s.port)),
            Self::Wireguard(s) => s
                .peers
                .first()
                .map(|peer| (peer.address.as_str(), peer.port)),
        }
    }

    /// Строит безопасное представление сервера для UI/IPC с заданным тегом.
    pub fn to_server_view(&self, tag: &str) -> ServerView {
        let (transport, security) = match self {
            Self::Vless(s) => (s.transport.kind_name(), tls_security(s.tls.as_ref())),
            Self::Vmess(s) => (s.transport.kind_name(), tls_security(s.tls.as_ref())),
            Self::Trojan(s) => (s.transport.kind_name(), tls_security(s.tls.as_ref())),
            Self::Shadowsocks(_) => ("tcp", "none"),
            Self::Hysteria2(_) => ("udp", "tls"),
            Self::Socks(_) => ("tcp", "none"),
            Self::Http(s) => ("tcp", tls_security(s.tls.as_ref())),
            Self::Wireguard(_) => ("udp", "none"),
        };
        ServerView {
            name: self.name().to_owned(),
            protocol: self.protocol().as_str().to_owned(),
            transport: transport.to_owned(),
            security: security.to_owned(),
            tag: tag.to_owned(),
        }
    }
}

fn tls_security(tls: Option<&TlsConfig>) -> &'static str {
    match tls {
        None => "none",
        Some(config) if config.reality.is_some() => "reality",
        Some(_) => "tls",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SubscriptionError;
    use serde_json::json;

    fn sample_view() -> SubscriptionView {
        SubscriptionView {
            id: "sub-1".to_owned(),
            display_name: "Provider".to_owned(),
            masked_source: "https://sub.example.com/••••".to_owned(),
            source_kind: SourceKind::SubscriptionUrl,
            imported_via_crypt1: false,
            hide_url: false,
            servers: vec![ServerView {
                name: "node-1".to_owned(),
                protocol: "vless".to_owned(),
                transport: "ws".to_owned(),
                security: "reality".to_owned(),
                tag: "srv-001".to_owned(),
            }],
            servers_count: 1,
            skipped: vec![SkippedServer {
                index: 1,
                name: Some("bad".to_owned()),
                reason: SkippedReason::UnsupportedTransport {
                    name: "xhttp".to_owned(),
                },
            }],
            update_interval_hours: Some(24),
            userinfo: Some(SubscriptionUserInfo {
                upload: 10,
                download: 20,
                total: 1000,
                expire: Some(1_800_000_000),
            }),
            updated_at: Some("2026-12-27T10:00:00Z".to_owned()),
        }
    }

    #[test]
    fn subscription_input_serde_shape() {
        let url = SubscriptionInput::SubscriptionUrl("https://sub.example.com/token".to_owned());
        assert_eq!(
            serde_json::to_value(&url).unwrap(),
            json!({"kind": "subscription_url", "value": "https://sub.example.com/token"})
        );
        let key = SubscriptionInput::IncyKey("incy://crypt1/AAAA".to_owned());
        assert_eq!(
            serde_json::to_value(&key).unwrap(),
            json!({"kind": "incy_key", "value": "incy://crypt1/AAAA"})
        );
        let links = SubscriptionInput::Links(vec![
            "vless://uuid@host:443".to_owned(),
            "hysteria2://pw@host:443".to_owned(),
        ]);
        assert_eq!(
            serde_json::to_value(&links).unwrap(),
            json!({"kind": "links", "value": ["vless://uuid@host:443", "hysteria2://pw@host:443"]})
        );
        let sj = SubscriptionInput::SingBoxJson("{\"outbounds\":[]}".to_owned());
        assert_eq!(
            serde_json::to_value(&sj).unwrap(),
            json!({"kind": "sing_box_json", "value": "{\"outbounds\":[]}"})
        );
        for input in [url, key, links, sj] {
            let roundtrip: SubscriptionInput =
                serde_json::from_value(serde_json::to_value(&input).unwrap()).unwrap();
            assert_eq!(roundtrip, input);
        }
    }

    #[test]
    fn subscription_input_debug_is_redacted() {
        let url = SubscriptionInput::SubscriptionUrl(
            "https://sub.example.com/secret-token?x=1".to_owned(),
        );
        let debug = format!("{url:?}");
        assert!(!debug.contains("secret-token"));
        assert!(debug.contains("https://sub.example.com/••••"));

        let key = SubscriptionInput::IncyKey("incy://crypt1/AAECAwQFBgcICQoL".to_owned());
        let debug = format!("{key:?}");
        assert!(!debug.contains("AAECAwQFBgcICQoL"));
        assert!(debug.contains("incy://crypt1/••••"));

        let links = SubscriptionInput::Links(vec![
            "vless://11111111-2222-3333-4444-555555555555@host.example:443".to_owned(),
        ]);
        let debug = format!("{links:?}");
        assert!(!debug.contains("11111111-2222-3333-4444-555555555555"));
        assert!(debug.contains("vless://••••@host.example:443"));

        let sj = SubscriptionInput::SingBoxJson("{\"password\":\"hunter2\"}".to_owned());
        let debug = format!("{sj:?}");
        assert!(!debug.contains("hunter2"));
    }

    #[test]
    fn subscription_view_roundtrip_without_secrets() {
        let view = sample_view();
        let value = serde_json::to_value(&view).unwrap();
        let text = value.to_string();
        assert!(!text.contains("password"));
        assert!(!text.contains("uuid"));
        let roundtrip: SubscriptionView = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip, view);
    }

    #[test]
    fn skipped_reason_serde_shape() {
        assert_eq!(
            serde_json::to_value(SkippedReason::UnsupportedTransport {
                name: "kcp".to_owned()
            })
            .unwrap(),
            json!({"kind": "unsupported_transport", "name": "kcp"})
        );
        assert_eq!(
            serde_json::to_value(SkippedReason::AmneziaWg).unwrap(),
            json!({"kind": "amnezia_wg"})
        );
        assert_eq!(
            serde_json::to_value(SkippedReason::FullXrayConfigUnsupported).unwrap(),
            json!({"kind": "full_xray_config_unsupported"})
        );
        let reason: SkippedReason = serde_json::from_value(json!({
            "kind": "unsupported_protocol", "name": "tuic"
        }))
        .unwrap();
        assert_eq!(
            reason,
            SkippedReason::UnsupportedProtocol {
                name: "tuic".to_owned()
            }
        );
    }

    fn sample_tls() -> TlsConfig {
        TlsConfig {
            server_name: Some("www.microsoft.com".to_owned()),
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            utls: Some(Utls::new("chrome")),
            reality: Some(Reality {
                public_key: SecretString::new("reality-public-key-value"),
                short_id: "0123456789abcdef".to_owned(),
            }),
            insecure: false,
            certificate_public_key_sha256: vec!["cGlu".to_owned()],
        }
    }

    #[test]
    fn proxy_server_all_protocols_roundtrip_and_debug_redacts() {
        let servers = [
            ProxyServer::Vless(VlessServer {
                name: "vless".to_owned(),
                server: "a.example".to_owned(),
                port: 443,
                uuid: SecretString::new("uuid-secret-1"),
                flow: Some("xtls-rprx-vision".to_owned()),
                tls: Some(sample_tls()),
                transport: Transport::Ws {
                    path: Some("/ws".to_owned()),
                    host: Some("cdn.example".to_owned()),
                },
            }),
            ProxyServer::Vmess(VmessServer {
                name: "vmess".to_owned(),
                server: "b.example".to_owned(),
                port: 8443,
                uuid: SecretString::new("uuid-secret-2"),
                security: "auto".to_owned(),
                alter_id: 0,
                tls: None,
                transport: Transport::Grpc {
                    service_name: Some("svc".to_owned()),
                },
            }),
            ProxyServer::Trojan(TrojanServer {
                name: "trojan".to_owned(),
                server: "c.example".to_owned(),
                port: 443,
                password: SecretString::new("trojan-password-1"),
                tls: Some(TlsConfig::default()),
                transport: Transport::Tcp,
            }),
            ProxyServer::Shadowsocks(ShadowsocksServer {
                name: "ss".to_owned(),
                server: "d.example".to_owned(),
                port: 8388,
                method: "aes-256-gcm".to_owned(),
                password: SecretString::new("ss-password-1"),
                plugin: Some(ShadowsocksPlugin {
                    name: "obfs-local".to_owned(),
                    opts: Some("obfs=http".to_owned()),
                }),
            }),
            ProxyServer::Hysteria2(Hysteria2Server {
                name: "hy2".to_owned(),
                server: "e.example".to_owned(),
                port: None,
                password: SecretString::new("hy2-password-1"),
                tls: TlsConfig {
                    insecure: true,
                    ..TlsConfig::default()
                },
                options: Hysteria2Options {
                    server_ports: Some(vec!["443:443".to_owned()]),
                    obfs: Some(Hysteria2Obfs {
                        kind: "salamander".to_owned(),
                        password: SecretString::new("obfs-password-1"),
                    }),
                    up_mbps: Some(100),
                    down_mbps: Some(200),
                    hop_interval_secs: Some(30),
                },
            }),
            ProxyServer::Socks(SocksServer {
                name: "socks".to_owned(),
                server: "f.example".to_owned(),
                port: 1080,
                username: Some("user".to_owned()),
                password: Some(SecretString::new("socks-password-1")),
            }),
            ProxyServer::Http(HttpProxyServer {
                name: "http".to_owned(),
                server: "g.example".to_owned(),
                port: 8080,
                username: Some("user".to_owned()),
                password: Some(SecretString::new("http-password-1")),
                tls: None,
            }),
            ProxyServer::Wireguard(WireGuardEndpoint {
                name: "wg".to_owned(),
                address: vec!["10.0.0.2/32".to_owned()],
                private_key: SecretString::new("wg-private-key-1"),
                mtu: Some(1500),
                peers: vec![WireGuardPeer {
                    address: "h.example".to_owned(),
                    port: 51820,
                    public_key: SecretString::new("wg-public-key-1"),
                    pre_shared_key: Some(SecretString::new("wg-psk-1")),
                    allowed_ips: default_allowed_ips(),
                    reserved: Some(vec![1, 22, 33]),
                    persistent_keepalive_interval: Some(25),
                }],
            }),
        ];

        let secret_fragments = [
            "uuid-secret-1",
            "uuid-secret-2",
            "trojan-password-1",
            "ss-password-1",
            "hy2-password-1",
            "obfs-password-1",
            "socks-password-1",
            "http-password-1",
            "wg-private-key-1",
            "wg-public-key-1",
            "wg-psk-1",
            "reality-public-key-value",
        ];

        for (index, server) in servers.iter().enumerate() {
            let value = serde_json::to_value(server).unwrap();
            assert_eq!(
                value["protocol"],
                json!(server.protocol().as_str()),
                "тег protocol для сервера #{index}"
            );
            let roundtrip: ProxyServer = serde_json::from_value(value).unwrap();
            assert_eq!(&roundtrip, server);

            let debug = format!("{server:?}");
            for secret in secret_fragments {
                assert!(!debug.contains(secret), "Debug утёк {secret}: {debug}");
            }
        }

        let view = servers[0].to_server_view("srv-001");
        assert_eq!(view.protocol, "vless");
        assert_eq!(view.transport, "ws");
        assert_eq!(view.security, "reality");
        assert_eq!(servers[7].to_server_view("srv-008").transport, "udp");
        assert_eq!(servers[4].primary_endpoint(), None);
    }

    #[test]
    fn subscription_error_display_is_safe_and_codes_are_stable() {
        let cases = [
            (SubscriptionError::EmptyInput, "empty_input"),
            (SubscriptionError::InvalidScheme, "invalid_scheme"),
            (
                SubscriptionError::UnsupportedDeepLink {
                    action: "connect".to_owned(),
                },
                "unsupported_deep_link",
            ),
            (
                SubscriptionError::UnsupportedCryptScheme {
                    host: "crypt2".to_owned(),
                },
                "unsupported_crypt_scheme",
            ),
            (
                SubscriptionError::Crypt1Malformed {
                    reason: "base64".to_owned(),
                },
                "crypt1_malformed",
            ),
            (SubscriptionError::Crypt1AuthFailed, "crypt1_auth_failed"),
            (
                SubscriptionError::Crypt1PayloadInvalid {
                    reason: "v".to_owned(),
                },
                "crypt1_payload_invalid",
            ),
            (SubscriptionError::UrlInvalid, "url_invalid"),
            (SubscriptionError::InsecureScheme, "insecure_scheme"),
            (
                SubscriptionError::TooLarge { limit: 4_194_304 },
                "too_large",
            ),
            (SubscriptionError::HttpTimeout, "http_timeout"),
            (SubscriptionError::HttpTransport, "http_transport"),
            (SubscriptionError::HttpStatus { status: 403 }, "http_status"),
            (SubscriptionError::SubscriptionGone, "subscription_gone"),
            (
                SubscriptionError::BodyDecode {
                    reason: "utf8".to_owned(),
                },
                "body_decode",
            ),
            (
                SubscriptionError::JsonInvalid {
                    reason: "syntax".to_owned(),
                },
                "json_invalid",
            ),
            (
                SubscriptionError::NoSupportedServers,
                "no_supported_servers",
            ),
            (SubscriptionError::HwidRequired, "hwid_required"),
            (SubscriptionError::Storage, "storage"),
            (SubscriptionError::Dpapi, "dpapi"),
            (SubscriptionError::UnsupportedInput, "unsupported_input"),
        ];
        for (error, code) in cases {
            assert_eq!(error.code(), code);
            let text = error.to_string();
            assert!(!text.contains("https://"));
            assert!(!text.contains("incy://crypt1/"));
            assert!(!text.is_empty());
        }
    }
}
