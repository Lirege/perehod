//! Модель `StrategyProfile` (seed-профили winws2) и вспомогательные типы полей.
//!
//! Здесь только структуры данных, serde и базовые инварианты типов (например,
//! [`PortSpec::is_valid`]). Семантический валидатор профиля и компилятор argv
//! живут в `perehod-core`.

use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeTuple};
use serde::{Deserialize, Serialize, Serializer};

/// Порт или диапазон портов в нотации winws2.
///
/// В JSON: число (`443`) для [`PortSpec::Port`] или пара `[lo, hi]` для
/// [`PortSpec::Range`]. `Display`: `80` / `19294-19344`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortSpec {
    /// Одиночный порт.
    Port(u16),
    /// Диапазон портов включительно.
    Range {
        /// Нижняя граница.
        lo: u16,
        /// Верхняя граница.
        hi: u16,
    },
}

impl PortSpec {
    /// Создаёт одиночный порт.
    pub fn port(port: u16) -> Self {
        Self::Port(port)
    }

    /// Создаёт диапазон портов.
    pub fn range(lo: u16, hi: u16) -> Self {
        Self::Range { lo, hi }
    }

    /// Возвращает границы `(lo, hi)` (для одиночного порта `lo == hi`).
    pub fn bounds(&self) -> (u16, u16) {
        match *self {
            Self::Port(port) => (port, port),
            Self::Range { lo, hi } => (lo, hi),
        }
    }

    /// Базовая проверка: порт(ы) в 1..=65535 и `lo <= hi`.
    pub fn is_valid(&self) -> bool {
        let (lo, hi) = self.bounds();
        lo >= 1 && lo <= hi
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(port) => write!(f, "{port}"),
            Self::Range { lo, hi } => write!(f, "{lo}-{hi}"),
        }
    }
}

impl Serialize for PortSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Port(port) => serializer.serialize_u16(port),
            Self::Range { lo, hi } => {
                let mut tuple = serializer.serialize_tuple(2)?;
                tuple.serialize_element(&lo)?;
                tuple.serialize_element(&hi)?;
                tuple.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PortSpecVisitor;

        impl<'de> Visitor<'de> for PortSpecVisitor {
            type Value = PortSpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("номер порта (1..65535) или пара [lo, hi]")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let port = u16::try_from(value)
                    .map_err(|_| E::custom(format!("порт вне диапазона u16: {value}")))?;
                Ok(PortSpec::Port(port))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let port = u16::try_from(value)
                    .map_err(|_| E::custom(format!("порт вне диапазона u16: {value}")))?;
                Ok(PortSpec::Port(port))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let lo: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let hi: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(3, &self));
                }
                let lo = u16::try_from(lo)
                    .map_err(|_| de::Error::custom(format!("порт вне диапазона u16: {lo}")))?;
                let hi = u16::try_from(hi)
                    .map_err(|_| de::Error::custom(format!("порт вне диапазона u16: {hi}")))?;
                Ok(PortSpec::Range { lo, hi })
            }
        }

        deserializer.deserialize_any(PortSpecVisitor)
    }
}

/// Протокол фильтра winws2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// Тип payload-фильтра winws2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadType {
    /// `tls_client_hello`.
    TlsClientHello,
    /// `http_req`.
    HttpReq,
    /// `quic_initial`.
    QuicInitial,
    /// `discord_ip_discovery`.
    DiscordIpDiscovery,
    /// `stun`.
    Stun,
    /// `unknown`.
    Unknown,
    /// `known`.
    Known,
    /// `all` (в M1/M2 запрещён валидатором).
    All,
}

impl PayloadType {
    /// Строковое имя payload-типа (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TlsClientHello => "tls_client_hello",
            Self::HttpReq => "http_req",
            Self::QuicInitial => "quic_initial",
            Self::DiscordIpDiscovery => "discord_ip_discovery",
            Self::Stun => "stun",
            Self::Unknown => "unknown",
            Self::Known => "known",
            Self::All => "all",
        }
    }
}

/// Whitelist значений `--filter-l7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterL7 {
    /// HTTP.
    Http,
    /// TLS.
    Tls,
    /// QUIC.
    Quic,
    /// WireGuard.
    Wireguard,
    /// DHT.
    Dht,
    /// Discord.
    Discord,
    /// STUN.
    Stun,
    /// Неизвестный протокол.
    Unknown,
}

impl FilterL7 {
    /// Строковое имя L7-протокола (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::Wireguard => "wireguard",
            Self::Dht => "dht",
            Self::Discord => "discord",
            Self::Stun => "stun",
            Self::Unknown => "unknown",
        }
    }
}

/// Упорядоченный JSON-объект `opts` шага desync.
///
/// Хранит пары в исходном порядке ключей JSON: компилятор обязан выводить
/// `--lua-desync=...` в этом порядке (`docs/formats.md` §3.2). `serde_json::Map`
/// без feature `preserve_order` сортирует ключи, поэтому используется свой тип.
/// Сравнение (`PartialEq`) не зависит от порядка ключей (семантика map); порядок
/// сохраняется при десериализации и последовательной сериализации.
#[derive(Debug, Clone, Default)]
pub struct OptsMap(Vec<(String, serde_json::Value)>);

impl PartialEq for OptsMap {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .0
                .iter()
                .all(|(key, value)| other.get(key) == Some(value))
    }
}

impl OptsMap {
    /// Пустая карта.
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Вставляет значение; существующий ключ заменяется на месте с сохранением позиции.
    pub fn insert(&mut self, key: impl Into<String>, value: serde_json::Value) {
        let key = key.into();
        if let Some((_, existing)) = self.0.iter_mut().find(|(k, _)| *k == key) {
            *existing = value;
        } else {
            self.0.push((key, value));
        }
    }

    /// Значение по ключу.
    pub fn get(&self, key: &str) -> Option<&serde_json::Value> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value)
    }

    /// Есть ли ключ.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Число ключей.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Пуста ли карта.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Пары ключ-значение в порядке JSON.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &serde_json::Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Ключи в порядке JSON.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    /// Значения в порядке JSON.
    pub fn values(&self) -> impl Iterator<Item = &serde_json::Value> {
        self.0.iter().map(|(_, v)| v)
    }

    /// Пары как срез.
    pub fn as_slice(&self) -> &[(String, serde_json::Value)] {
        &self.0
    }
}

impl FromIterator<(String, serde_json::Value)> for OptsMap {
    fn from_iter<T: IntoIterator<Item = (String, serde_json::Value)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

impl Serialize for OptsMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for OptsMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OptsMapVisitor;

        impl<'de> Visitor<'de> for OptsMapVisitor {
            type Value = OptsMap;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON-объект opts")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = OptsMap::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    out.insert(key, value);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(OptsMapVisitor)
    }
}

/// Параметры перехвата WinDivert (`capture.tcp_out`/`capture.udp_out`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSpec {
    /// Исходящие TCP-порты.
    #[serde(default)]
    pub tcp_out: Vec<PortSpec>,
    /// Исходящие UDP-порты.
    #[serde(default)]
    pub udp_out: Vec<PortSpec>,
}

/// Шаг desync в фильтре (`desync[]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesyncStep {
    /// Whitelisted тип Lua-функции (`type` в JSON).
    #[serde(rename = "type")]
    pub r#type: String,
    /// Переопределение payload для шага и последующих.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<PayloadType>>,
    /// Строка `out-range` для шага (если задана).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_range: Option<String>,
    /// Строка `in-range` для шага (если задана).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_range: Option<String>,
    /// Аргументы шага в порядке ключей JSON.
    #[serde(default)]
    pub opts: OptsMap,
}

/// Фильтр профиля (`filters[]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterSpec {
    /// Протокол (`tcp`/`udp`).
    pub proto: Protocol,
    /// Порты фильтра (непусто в валидном профиле).
    pub ports: Vec<PortSpec>,
    /// Пути hostlist относительно корня движка (`lists/...`) или `null`.
    #[serde(default)]
    pub hostlist: Option<Vec<String>>,
    /// Статические домены `--hostlist-domains` или `null`.
    #[serde(default)]
    pub hostlist_domains: Option<Vec<String>>,
    /// Пути `--hostlist-exclude` относительно корня движка или `null`.
    #[serde(default)]
    pub hostlist_exclude: Option<Vec<String>>,
    /// Whitelisted `--filter-l7` или `null`.
    #[serde(default)]
    pub filter_l7: Option<Vec<FilterL7>>,
    /// В M1/M2 всегда `null`; любое ненулевое значение — ошибка валидатора.
    #[serde(default)]
    pub ipset: Option<serde_json::Value>,
    /// Payload-фильтр уровня фильтра (непусто в валидном профиле).
    pub payload: Vec<PayloadType>,
    /// Строка `out-range` уровня фильтра (опционально).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_range: Option<String>,
    /// Строка `in-range` уровня фильтра (опционально).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_range: Option<String>,
    /// Упорядоченные шаги desync.
    pub desync: Vec<DesyncStep>,
    /// Семейство L3 для профильного фильтра (`ipv4`/`ipv6`/`any`; `None` = `any`).
    ///
    /// Для `ipv4`/`ipv6` компилятор выводит `--filter-l3=<значение>`; глобальный
    /// `--wf-l3` не используется (в winws2 2.0.0 это no-op). Поле добавлено аддитивно
    /// в схеме v2 и опускается при сериализации, если не задано.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l3: Option<String>,
}

/// Фильтр по процессам приложения (`app_filter` профиля, схема v2).
///
/// * `mode = "exclude"` — перечисленные процессы исключаются из обхода DPI;
/// * `mode = "only"` — обход применяется только к перечисленным процессам.
/// * `processes` — имена EXE (`[A-Za-z0-9._-]{1,64}.exe`, без путей); валидатор
///   нормализует регистр и требует хотя бы одно имя (≤ 100).
/// * `unknown` — что делать с неизвестными процессами: `"skip"` (не применять обход,
///   поглотить пустым профилем) или `"bypass"` (для `exclude` — пустить через
///   обычные правила; для `only` запрещён, т.к. applist всегда отрицателен для
///   неизвестного процесса). По умолчанию: `bypass` для `exclude`, `skip` для `only`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppFilter {
    /// Режим: `"exclude"` или `"only"`.
    pub mode: String,
    /// Имена процессов EXE.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Поведение для неизвестных процессов (`"skip"`/`"bypass"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<String>,
}

/// Профиль стратегии winws2 (`assets/seed/profiles/<id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrategyProfile {
    /// Идентификатор профиля (равен имени файла без `.json`).
    pub id: String,
    /// Движок; в M1 всегда `"winws2"`.
    pub engine: String,
    /// Человекочитаемое описание.
    pub title: String,
    /// Сервисы, к которым применим профиль (id сервисов + `general`).
    #[serde(default)]
    pub for_services: Vec<String>,
    /// Подсказки по провайдерам (пусто в M1).
    #[serde(default)]
    pub isp_hints: Vec<String>,
    /// Параметры перехвата (`--wf-tcp-out`/`--wf-udp-out`).
    pub capture: CaptureSpec,
    /// Фильтры профиля.
    #[serde(default)]
    pub filters: Vec<FilterSpec>,
    /// Всегда `null` в M1/feed; ненулевое значение — ошибка валидатора.
    #[serde(default)]
    pub raw_args: Option<serde_json::Value>,
    /// Версия схемы профиля: 1 (старые seed-профили, по умолчанию) или 2 (M6.2).
    #[serde(
        default = "default_schema_version",
        skip_serializing_if = "is_schema_version_1"
    )]
    pub schema_version: u32,
    /// Фильтр по процессам приложения (схема v2; в seed-профилях не используется).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<AppFilter>,
}

/// Версия схемы профиля по умолчанию (старые профили без поля).
pub fn default_schema_version() -> u32 {
    1
}

fn is_schema_version_1(version: &u32) -> bool {
    *version == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn port_spec_serde_and_display() {
        let port = PortSpec::port(443);
        assert_eq!(serde_json::to_value(port).unwrap(), json!(443));
        let parsed: PortSpec = serde_json::from_value(json!(443)).unwrap();
        assert_eq!(parsed, port);
        assert_eq!(port.to_string(), "443");

        let range = PortSpec::range(19294, 19344);
        assert_eq!(serde_json::to_value(range).unwrap(), json!([19294, 19344]));
        let parsed: PortSpec = serde_json::from_value(json!([19294, 19344])).unwrap();
        assert_eq!(parsed, range);
        assert_eq!(range.to_string(), "19294-19344");
        assert_eq!(format!("{},{}", port, range), "443,19294-19344");

        let parsed: PortSpec = serde_json::from_value(json!(0)).unwrap();
        assert_eq!(parsed, PortSpec::Port(0));
        assert!(!parsed.is_valid());
        assert!(!PortSpec::range(100, 50).is_valid());
        assert!(range.is_valid());

        assert!(serde_json::from_value::<PortSpec>(json!(70000)).is_err());
        assert!(serde_json::from_value::<PortSpec>(json!(-1)).is_err());
        assert!(serde_json::from_value::<PortSpec>(json!([1])).is_err());
        assert!(serde_json::from_value::<PortSpec>(json!([1, 2, 3])).is_err());
        assert!(serde_json::from_value::<PortSpec>(json!("443")).is_err());
        assert!(serde_json::from_value::<PortSpec>(json!([1, 70000])).is_err());
    }

    #[test]
    fn opts_map_preserves_key_order() {
        let json = r#"{"blob":"fake_default_tls","tls_mod":"rnd,dupsid,sni=www.google.com","tcp_ts":-600000,"ip_id":"zero","repeats":5}"#;
        let opts: OptsMap = serde_json::from_str(json).unwrap();
        let keys: Vec<&str> = opts.keys().collect();
        assert_eq!(keys, ["blob", "tls_mod", "tcp_ts", "ip_id", "repeats"]);
        assert_eq!(opts.get("repeats"), Some(&serde_json::Value::from(5)));
        assert_eq!(opts.get("pos"), None);
        let serialized = serde_json::to_string(&opts).unwrap();
        assert_eq!(serialized, json);
    }

    #[test]
    fn full_profile_roundtrip() {
        let json = json!({
            "id": "general",
            "engine": "winws2",
            "title": "General",
            "for_services": ["youtube", "discord", "general"],
            "isp_hints": [],
            "capture": {"tcp_out": [80, 443], "udp_out": [443, [19294, 19344]]},
            "filters": [{
                "proto": "tcp",
                "ports": [443],
                "hostlist": ["lists/list-google.txt"],
                "hostlist_domains": null,
                "hostlist_exclude": ["lists/list-exclude.txt"],
                "filter_l7": null,
                "ipset": null,
                "payload": ["tls_client_hello"],
                "desync": [
                    {"type": "multisplit", "opts": {"pos": [1], "seqovl": 681, "seqovl_pattern": "tls_google"}},
                    {"type": "fake", "payload": ["http_req"], "out_range": "-n3", "in_range": "x", "opts": {"blob": "tls_sferum"}}
                ]
            }],
            "raw_args": null
        });
        let profile: StrategyProfile = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(
            profile.filters[0].desync[1].payload,
            Some(vec![PayloadType::HttpReq])
        );
        assert_eq!(
            profile.filters[0].desync[1].out_range.as_deref(),
            Some("-n3")
        );
        let back = serde_json::to_value(&profile).unwrap();
        assert_eq!(back, json);
    }

    #[test]
    fn payload_filter_l7_names() {
        assert_eq!(PayloadType::TlsClientHello.as_str(), "tls_client_hello");
        assert_eq!(
            serde_json::to_value(PayloadType::DiscordIpDiscovery).unwrap(),
            json!("discord_ip_discovery")
        );
        assert_eq!(
            serde_json::to_value(FilterL7::Wireguard).unwrap(),
            json!("wireguard")
        );
        assert_eq!(Protocol::Udp.to_string(), "udp");
    }
}
