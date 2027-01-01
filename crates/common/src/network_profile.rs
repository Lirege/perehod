//! Сетевые профили v2 (`network-profiles.json`, `schema_version: 2`).
//!
//! Модуль чистый: без WinAPI, сети и I/O. Содержит модель [`NetworkProfile`],
//! наблюдение текущей сети [`NetworkObservation`] (строится из
//! [`SystemNetworkInfo`]), детерминированный идентификатор профиля
//! `np-<sha256(ssid|bssid|gateway_oui|subnet|dns)[..8]>` и чистые помощники
//! (подсеть IPv4, признак глобального IPv6, хэш LUID/алиаса интерфейса).
//!
//! BSSID (MAC роутера) в открытом виде не хранится — только `bssid_hash`
//! (`sha256:<hex>` от 6 байт MAC). SSID хранится локально (не секрет).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::diagnose::{format_rfc3339_utc, InterfaceKind, NetInterface, SystemNetworkInfo};
use crate::state::ServiceHistory;

/// Версия схемы `network-profiles.json`.
pub const NETWORK_PROFILES_SCHEMA_VERSION: u32 = 2;
/// Максимальная длина пользовательского названия профиля сети (символов).
pub const MAX_PROFILE_LABEL_CHARS: usize = 64;

/// Тип сети профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    /// Wi-Fi.
    Wifi,
    /// Проводной Ethernet.
    Ethernet,
    /// Прочее (VPN/туннель/неизвестно).
    #[default]
    Other,
}

impl NetworkKind {
    /// Строковое имя типа (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
            Self::Other => "other",
        }
    }
}

/// Возможности сети (IPv4/IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkCapabilities {
    /// Есть ли рабочий IPv4-адрес на активном интерфейсе.
    pub ipv4: bool,
    /// Есть ли глобальный IPv6-адрес (2000::/3).
    pub ipv6_global: bool,
    /// Работает ли IPv6 в этой сети (пока `None` — заполняется позже пробами).
    pub ipv6_working: Option<bool>,
}

/// История стратегий для сети (синхронизируется с `state.network.history`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkHistory {
    /// Лучшая стратегия для сети (сводка по сервисам, для отображения).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_strategy: Option<String>,
    /// Лучшие (первые) фрагменты композиции по сервисам (синхронизируется из
    /// `ServiceHistory::best_fragments`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub best_fragments: BTreeMap<String, String>,
    /// Полная история по сервисам (как в `state.network.history`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub service_history: BTreeMap<String, ServiceHistory>,
    /// Объединение плохих стратегий по всем сервисам (сводка).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bad_strategies: Vec<String>,
}

impl NetworkHistory {
    /// Строит историю профиля из `state.network.history` (с пересчётом сводки).
    pub fn from_service_history(history: &BTreeMap<String, ServiceHistory>) -> Self {
        let mut result = Self {
            best_strategy: None,
            best_fragments: BTreeMap::new(),
            service_history: history.clone(),
            bad_strategies: Vec::new(),
        };
        result.refresh_summary();
        result
    }

    /// Пересчитывает сводные поля `best_strategy`/`bad_strategies` и
    /// `best_fragments` из `service_history`.
    pub fn refresh_summary(&mut self) {
        let mut best = self
            .service_history
            .get("youtube")
            .and_then(|history| history.best_strategy.clone());
        if best.is_none() {
            best = self
                .service_history
                .values()
                .find_map(|history| history.best_strategy.clone());
        }
        let mut bad: BTreeSet<String> = BTreeSet::new();
        let mut fragments: BTreeMap<String, String> = BTreeMap::new();
        for (service, history) in &self.service_history {
            for strategy in &history.bad_strategies {
                bad.insert(strategy.clone());
            }
            if let Some(fragment) = history.best_fragments.first() {
                fragments.insert(service.clone(), fragment.clone());
            }
        }
        self.best_strategy = best;
        self.bad_strategies = bad.into_iter().collect();
        self.best_fragments = fragments;
    }

    /// Возвращает историю по сервисам для `state.network.history`.
    ///
    /// Если `service_history` пуста, но есть сводка `best_strategy`/`bad_strategies`
    /// (например, профиль отредактирован вручную), она переносится в сервис `youtube`.
    pub fn to_service_history(&self) -> BTreeMap<String, ServiceHistory> {
        if !self.service_history.is_empty() {
            return self.service_history.clone();
        }
        let mut map = BTreeMap::new();
        if self.best_strategy.is_some()
            || !self.bad_strategies.is_empty()
            || !self.best_fragments.is_empty()
        {
            let best_fragments: Vec<String> = self
                .best_fragments
                .get("youtube")
                .cloned()
                .into_iter()
                .collect();
            map.insert(
                "youtube".to_owned(),
                ServiceHistory {
                    best_strategy: self.best_strategy.clone(),
                    bad_strategies: self.bad_strategies.clone(),
                    best_score_v2: None,
                    best_fragments,
                    ..ServiceHistory::default()
                },
            );
        }
        map
    }
}

/// Профиль сети (элемент `network-profiles.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfile {
    /// Стабильный идентификатор `np-<sha256(ssid|bssid|gateway_oui|subnet|dns)[..8]>`.
    pub id: String,
    /// Человеческое название (по умолчанию «Wi-Fi <ssid>» / «Ethernet <alias>» / «Сеть <id>»).
    pub label: String,
    /// Тип сети.
    pub kind: NetworkKind,
    /// SSID Wi-Fi (для проводных — `null`).
    pub ssid: Option<String>,
    /// `sha256:<hex>` от BSSID (MAC точки доступа в открытом виде не хранится).
    pub bssid_hash: Option<String>,
    /// OUI (`aa-bb-cc`) MAC шлюза, если известен.
    pub gateway_oui: Option<String>,
    /// IP шлюза по умолчанию.
    pub gateway_ip: Option<String>,
    /// Подсеть IPv4 (`192.168.1.0/24`), если известна.
    pub subnet: Option<String>,
    /// DNS-серверы IPv4 активной сети.
    pub dns_v4: Vec<String>,
    /// DNS-серверы IPv6 активной сети.
    pub dns_v6: Vec<String>,
    /// MTU активного интерфейса.
    pub mtu: Option<u32>,
    /// Понятное имя интерфейса (`FriendlyName`).
    pub iface_alias: Option<String>,
    /// `sha256:<hex>` LUID (или алиаса) интерфейса.
    pub iface_luid_hash: Option<String>,
    /// Возможности сети.
    pub capabilities: NetworkCapabilities,
    /// Предпочитаемый сценарий (пока `"auto"`).
    pub preferred_scenario: String,
    /// Время последнего обнаружения сети (RFC3339 UTC).
    pub last_seen_at: String,
    /// История стратегий сети.
    pub history: NetworkHistory,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            kind: NetworkKind::Other,
            ssid: None,
            bssid_hash: None,
            gateway_oui: None,
            gateway_ip: None,
            subnet: None,
            dns_v4: Vec::new(),
            dns_v6: Vec::new(),
            mtu: None,
            iface_alias: None,
            iface_luid_hash: None,
            capabilities: NetworkCapabilities::default(),
            preferred_scenario: "auto".to_owned(),
            last_seen_at: String::new(),
            history: NetworkHistory::default(),
        }
    }
}

impl NetworkProfile {
    /// История по сервисам для `state.network.history`.
    pub fn service_history(&self) -> BTreeMap<String, ServiceHistory> {
        self.history.to_service_history()
    }

    /// Обновляет поля профиля из нового наблюдения сети (id, label, история,
    /// `preferred_scenario` и `last_seen_at` не меняются). Возвращает `true`,
    /// если что-то изменилось.
    pub fn update_from_observation(&mut self, observation: &NetworkObservation) -> bool {
        let before = self.clone();
        self.kind = observation.kind;
        self.ssid = observation.ssid.clone();
        self.bssid_hash = observation.bssid_hash.clone();
        self.gateway_oui = observation.gateway_oui.clone();
        self.gateway_ip = observation.gateway_ip.clone();
        self.subnet = observation.subnet.clone();
        self.dns_v4 = observation.dns_v4.clone();
        self.dns_v6 = observation.dns_v6.clone();
        self.mtu = observation.mtu;
        self.iface_alias = observation.iface_alias.clone();
        self.iface_luid_hash = observation.iface_luid_hash.clone();
        // Результат IPv6-зонда (`ipv6_working`) не входит в наблюдение
        // интерфейсов: сохраняем его для той же сети, пока не перепроверили.
        let previous_working = self.capabilities.ipv6_working;
        let observed_working = observation.capabilities.ipv6_working;
        self.capabilities = observation.capabilities.clone();
        self.capabilities.ipv6_working = match observed_working {
            Some(value) => Some(value),
            None if observation.capabilities.ipv6_global => previous_working,
            None => None,
        };
        *self != before
    }

    /// Синхронизирует историю профиля с `state.network.history`.
    ///
    /// Сводка `best_strategy`/`bad_strategies`/`best_fragments` пересчитывается из
    /// `ServiceHistory`. Если в новой истории нет `best_fragments` (старое
    /// состояние), сохраняются прежние `best_fragments` профиля. Возвращает
    /// `true`, если история изменилась.
    pub fn sync_history_from_state(&mut self, history: &BTreeMap<String, ServiceHistory>) -> bool {
        let mut updated = NetworkHistory::from_service_history(history);
        if updated.best_fragments.is_empty() {
            updated.best_fragments = self.history.best_fragments.clone();
        }
        if updated == self.history {
            return false;
        }
        self.history = updated;
        true
    }
}

/// Наблюдение текущей сети — вход для построения/поиска профиля.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkObservation {
    /// Тип сети.
    pub kind: NetworkKind,
    /// SSID Wi-Fi.
    pub ssid: Option<String>,
    /// `sha256:<hex>` BSSID.
    pub bssid_hash: Option<String>,
    /// OUI шлюза.
    pub gateway_oui: Option<String>,
    /// IP шлюза по умолчанию.
    pub gateway_ip: Option<String>,
    /// Подсеть IPv4.
    pub subnet: Option<String>,
    /// DNS IPv4.
    pub dns_v4: Vec<String>,
    /// DNS IPv6.
    pub dns_v6: Vec<String>,
    /// MTU.
    pub mtu: Option<u32>,
    /// Алиас интерфейса.
    pub iface_alias: Option<String>,
    /// Хэш LUID/алиаса интерфейса.
    pub iface_luid_hash: Option<String>,
    /// Возможности сети.
    pub capabilities: NetworkCapabilities,
}

impl NetworkObservation {
    /// Строит наблюдение из read-only сводки [`SystemNetworkInfo`].
    ///
    /// Выбирает активный интерфейс: совпадающий с LUID основного маршрута IPv4,
    /// иначе поднятый с IPv4, иначе поднятый Wi-Fi/ethernet; при отсутствии
    /// поднятых интерфейсов профиль всё равно строится (`kind = other`).
    pub fn from_system_info(info: &SystemNetworkInfo) -> Self {
        let Some(iface) = select_active_interface(info) else {
            return Self::default();
        };
        let kind = match iface.kind {
            InterfaceKind::Wifi => NetworkKind::Wifi,
            InterfaceKind::Ethernet => NetworkKind::Ethernet,
            InterfaceKind::Other => NetworkKind::Other,
        };
        let subnet = match (
            iface.ipv4.first().map(String::as_str),
            iface.ipv4_prefix_lengths.first().copied(),
        ) {
            (Some(address), Some(prefix)) => ipv4_subnet(address, prefix),
            _ => None,
        };
        let uses_default_route = match (iface.luid, info.default_route_luid_v4) {
            (Some(luid), Some(route_luid)) => luid == route_luid,
            _ => true,
        };
        let gateway_ip = if uses_default_route {
            info.primary_gateway_v4().map(str::to_owned)
        } else {
            None
        };
        let gateway_oui = if gateway_ip.is_some() {
            info.gateway_oui_v4.as_deref().map(str::to_ascii_lowercase)
        } else {
            None
        };
        let ipv4 = iface.up && !iface.ipv4.is_empty();
        // Глобальный IPv6 учитываем на любом поднятом интерфейсе сети, включая
        // туннельные/Teredo: иначе «сломанный IPv6» (global есть, связи нет)
        // неотличим от отсутствия IPv6.
        let ipv6_global = ipv6_global_present(info);
        let iface_alias = if iface.name.trim().is_empty() {
            None
        } else {
            Some(iface.name.trim().to_owned())
        };
        Self {
            kind,
            ssid: iface.ssid.clone().filter(|ssid| !ssid.is_empty()),
            bssid_hash: iface.bssid_hash.clone().filter(|hash| !hash.is_empty()),
            gateway_oui,
            gateway_ip,
            subnet,
            dns_v4: dedupe_preserving_order(&info.dns_servers_v4),
            dns_v6: dedupe_preserving_order(&info.dns_servers_v6),
            mtu: iface.mtu,
            iface_luid_hash: iface_luid_hash(iface.luid, iface_alias.as_deref()),
            iface_alias,
            capabilities: NetworkCapabilities {
                ipv4,
                ipv6_global,
                ipv6_working: None,
            },
        }
    }

    /// Каноническая строка для вычисления id: `ssid|bssid|oui|subnet|dns`
    /// (DNS нормализуются, сортируются и дедуплицируются).
    pub fn canonical_identity(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.ssid.as_deref().unwrap_or(""),
            self.bssid_hash.as_deref().unwrap_or(""),
            self.gateway_oui
                .as_deref()
                .map(|oui| oui.to_ascii_lowercase())
                .unwrap_or_default(),
            self.subnet.as_deref().unwrap_or(""),
            canonical_dns(&self.dns_v4, &self.dns_v6),
        )
    }

    /// Детерминированный идентификатор профиля:
    /// `np-<sha256(ssid|bssid|gateway_oui|subnet|dns)[..8]>`.
    pub fn profile_id(&self) -> String {
        let digest = Sha256::digest(self.canonical_identity().as_bytes());
        let encoded = hex::encode(digest);
        format!("np-{}", &encoded[..8])
    }

    /// Legacy-отпечаток в формате docs (`gw-oui:…|subnet:…|dns:…|mtu:…`) —
    /// используется при миграции истории из старого `state.json`.
    pub fn legacy_fingerprint(&self) -> String {
        let dns = canonical_dns(&self.dns_v4, &self.dns_v6);
        let dns_text = if dns.is_empty() {
            "none".to_owned()
        } else {
            dns
        };
        format!(
            "gw-oui:{}|subnet:{}|dns:{}|mtu:{}",
            self.gateway_oui.as_deref().unwrap_or("none"),
            self.subnet.as_deref().unwrap_or("none"),
            dns_text,
            self.mtu
                .map(|mtu| mtu.to_string())
                .unwrap_or_else(|| "none".to_owned())
        )
    }

    /// Ключ быстрой проверки изменений сети (включает изменяемые поля профиля
    /// сверх id: шлюз, MTU и признаки IPv4/IPv6).
    pub fn fingerprint_key(&self) -> String {
        format!(
            "{}|gw:{}|mtu:{}|v4:{}|v6:{}",
            self.profile_id(),
            self.gateway_ip.as_deref().unwrap_or(""),
            self.mtu.map(|mtu| mtu.to_string()).unwrap_or_default(),
            self.capabilities.ipv4,
            self.capabilities.ipv6_global,
        )
    }

    /// Создаёт новый профиль сети по наблюдению на момент `now`.
    pub fn to_profile(&self, now: SystemTime) -> NetworkProfile {
        let id = self.profile_id();
        NetworkProfile {
            label: default_profile_label(
                self.kind,
                self.ssid.as_deref(),
                self.iface_alias.as_deref(),
                &id,
            ),
            id,
            kind: self.kind,
            ssid: self.ssid.clone(),
            bssid_hash: self.bssid_hash.clone(),
            gateway_oui: self.gateway_oui.clone(),
            gateway_ip: self.gateway_ip.clone(),
            subnet: self.subnet.clone(),
            dns_v4: self.dns_v4.clone(),
            dns_v6: self.dns_v6.clone(),
            mtu: self.mtu,
            iface_alias: self.iface_alias.clone(),
            iface_luid_hash: self.iface_luid_hash.clone(),
            capabilities: self.capabilities.clone(),
            preferred_scenario: "auto".to_owned(),
            last_seen_at: format_rfc3339_utc(now),
            history: NetworkHistory::default(),
        }
    }
}

/// Человеческое название профиля по умолчанию:
/// «Wi-Fi <ssid>» / «Ethernet <alias>» / «Сеть <id>».
pub fn default_profile_label(
    kind: NetworkKind,
    ssid: Option<&str>,
    iface_alias: Option<&str>,
    id: &str,
) -> String {
    match kind {
        NetworkKind::Wifi => match ssid.map(str::trim).filter(|value| !value.is_empty()) {
            Some(ssid) => format!("Wi-Fi {ssid}"),
            None => "Wi-Fi".to_owned(),
        },
        NetworkKind::Ethernet => match iface_alias.map(str::trim).filter(|value| !value.is_empty())
        {
            Some(alias) if alias.to_ascii_lowercase().starts_with("ethernet") => alias.to_owned(),
            Some(alias) => format!("Ethernet {alias}"),
            None => "Ethernet".to_owned(),
        },
        NetworkKind::Other => format!("Сеть {id}"),
    }
}

/// Вычисляет адрес сети IPv4 (`192.168.1.0/24`) по адресу и длине префикса.
pub fn ipv4_subnet(address: &str, prefix_length: u8) -> Option<String> {
    let address: Ipv4Addr = address.trim().parse().ok()?;
    if prefix_length > 32 {
        return None;
    }
    let mask = if prefix_length == 0 {
        0u32
    } else {
        u32::MAX << (32 - u32::from(prefix_length))
    };
    let network = u32::from(address) & mask;
    Some(format!("{}/{}", Ipv4Addr::from(network), prefix_length))
}

/// Есть ли глобальный IPv6 (2000::/3) хотя бы на одном поднятом интерфейсе
/// сети (включая туннельные/Teredo-адаптеры).
pub fn ipv6_global_present(info: &SystemNetworkInfo) -> bool {
    info.interfaces
        .iter()
        .filter(|iface| iface.up)
        .any(|iface| iface.ipv6.iter().any(|address| is_ipv6_global(address)))
}

/// Статус рабочего IPv6 по наличию глобального адреса и результату зонда:
/// `None` — IPv6 нет (зонд не нужен/не выполнялся), `Some(true/false)` —
/// адрес есть, транспорт проходит/не проходит.
pub fn ipv6_working_status(global: bool, reachable: bool) -> Option<bool> {
    if global {
        Some(reachable)
    } else {
        None
    }
}

/// Признак глобального IPv6-адреса (2000::/3, без служебных диапазонов).
pub fn is_ipv6_global(address: &str) -> bool {
    let Ok(address) = address.trim().parse::<Ipv6Addr>() else {
        return false;
    };
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return false;
    }
    let first = address.segments()[0];
    // link-local fe80::/10 и unique local fc00::/7 не являются глобальными.
    if (first & 0xffc0) == 0xfe80 || (first & 0xfe00) == 0xfc00 {
        return false;
    }
    (first & 0xe000) == 0x2000
}

/// Хэш LUID/алиаса интерфейса: `sha256:<hex>` (LUID приоритетнее алиаса).
pub fn iface_luid_hash(luid: Option<u64>, alias: Option<&str>) -> Option<String> {
    if let Some(luid) = luid {
        if luid != 0 {
            let digest = Sha256::digest(format!("luid:{luid}").as_bytes());
            return Some(format!("sha256:{}", hex::encode(digest)));
        }
    }
    let alias = alias?.trim();
    if alias.is_empty() {
        return None;
    }
    let digest = Sha256::digest(format!("alias:{}", alias.to_ascii_lowercase()).as_bytes());
    Some(format!("sha256:{}", hex::encode(digest)))
}

fn select_active_interface(info: &SystemNetworkInfo) -> Option<&NetInterface> {
    let up: Vec<&NetInterface> = info.interfaces.iter().filter(|iface| iface.up).collect();
    if let Some(route_luid) = info.default_route_luid_v4 {
        if let Some(found) = up.iter().find(|iface| iface.luid == Some(route_luid)) {
            return Some(found);
        }
    }
    up.iter()
        .find(|iface| !iface.ipv4.is_empty())
        .copied()
        .or_else(|| up.iter().find(|iface| iface.ssid.is_some()).copied())
        .or_else(|| {
            up.iter()
                .find(|iface| iface.kind == InterfaceKind::Wifi)
                .copied()
        })
        .or_else(|| {
            up.iter()
                .find(|iface| iface.kind == InterfaceKind::Ethernet)
                .copied()
        })
        .or_else(|| up.first().copied())
        .or_else(|| {
            info.interfaces
                .iter()
                .find(|iface| iface.kind == InterfaceKind::Wifi && iface.ssid.is_some())
        })
}

fn dedupe_preserving_order(items: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !result.iter().any(|existing| existing == trimmed) {
            result.push(trimmed.to_owned());
        }
    }
    result
}

fn canonical_dns(v4: &[String], v6: &[String]) -> String {
    let mut items: Vec<String> = v4
        .iter()
        .chain(v6.iter())
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            Some(
                trimmed
                    .parse::<IpAddr>()
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|_| trimmed.to_ascii_lowercase()),
            )
        })
        .collect();
    items.sort();
    items.dedup();
    items.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ServiceHistory;
    use std::time::{Duration, UNIX_EPOCH};

    fn wifi_observation(ssid: &str, dns: &str) -> NetworkObservation {
        NetworkObservation {
            kind: NetworkKind::Wifi,
            ssid: Some(ssid.to_owned()),
            bssid_hash: Some("sha256:aa".to_owned()),
            gateway_oui: Some("aa-bb-cc".to_owned()),
            gateway_ip: Some("192.168.1.1".to_owned()),
            subnet: Some("192.168.1.0/24".to_owned()),
            dns_v4: vec![dns.to_owned()],
            dns_v6: Vec::new(),
            mtu: Some(1500),
            iface_alias: Some("Wi-Fi".to_owned()),
            iface_luid_hash: Some("sha256:luid".to_owned()),
            capabilities: NetworkCapabilities {
                ipv4: true,
                ipv6_global: false,
                ipv6_working: None,
            },
        }
    }

    fn ethernet_observation(dns: &str) -> NetworkObservation {
        NetworkObservation {
            kind: NetworkKind::Ethernet,
            ssid: None,
            bssid_hash: None,
            gateway_oui: Some("11-22-33".to_owned()),
            gateway_ip: Some("10.0.0.1".to_owned()),
            subnet: Some("10.0.0.0/24".to_owned()),
            dns_v4: vec![dns.to_owned()],
            dns_v6: Vec::new(),
            mtu: Some(1500),
            iface_alias: Some("Ethernet".to_owned()),
            iface_luid_hash: Some("sha256:eth".to_owned()),
            capabilities: NetworkCapabilities {
                ipv4: true,
                ipv6_global: true,
                ipv6_working: None,
            },
        }
    }

    #[test]
    fn profile_id_is_deterministic_and_sensitive_to_identity_fields() {
        let wifi = wifi_observation("HomeNet", "192.168.1.1");
        let id = wifi.profile_id();
        assert!(id.starts_with("np-"));
        assert_eq!(id.len(), "np-".len() + 8);
        assert_eq!(id, wifi.profile_id());
        assert_eq!(id, wifi_observation("HomeNet", "192.168.1.1").profile_id());

        // Другой DNS/SSID → другой id.
        assert_ne!(id, wifi_observation("HomeNet", "8.8.8.8").profile_id());
        assert_ne!(id, wifi_observation("OtherNet", "192.168.1.1").profile_id());
        // Wi-Fi и Ethernet различаются (ssid/bssid/oui/subnet).
        let eth = ethernet_observation("10.0.0.1");
        assert_ne!(id, eth.profile_id());
        assert_eq!(
            eth.profile_id(),
            ethernet_observation("10.0.0.1").profile_id()
        );
        assert_ne!(
            eth.profile_id(),
            ethernet_observation("1.1.1.1").profile_id()
        );

        // Порядок DNS и представление IPv6 не влияют на id.
        let mut a = wifi_observation("HomeNet", "8.8.8.8");
        a.dns_v4 = vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()];
        let mut b = wifi_observation("HomeNet", "8.8.8.8");
        b.dns_v4 = vec!["8.8.8.8".to_owned(), "1.1.1.1".to_owned()];
        assert_eq!(a.profile_id(), b.profile_id());
        let mut v6a = wifi_observation("HomeNet", "8.8.8.8");
        v6a.dns_v6 = vec!["2001:0db8:0:0:0:0:0:1".to_owned()];
        let mut v6b = wifi_observation("HomeNet", "8.8.8.8");
        v6b.dns_v6 = vec!["2001:db8::1".to_owned()];
        assert_eq!(v6a.profile_id(), v6b.profile_id());

        // Пустое наблюдение тоже даёт стабильный id.
        let empty = NetworkObservation::default();
        assert!(empty.profile_id().starts_with("np-"));
        assert_eq!(
            empty.profile_id(),
            NetworkObservation::default().profile_id()
        );
    }

    #[test]
    fn default_labels_and_profile_creation() {
        let now = UNIX_EPOCH + Duration::from_secs(1_798_365_600);
        let wifi = wifi_observation("HomeNet", "192.168.1.1");
        let profile = wifi.to_profile(now);
        assert_eq!(profile.id, wifi.profile_id());
        assert_eq!(profile.label, "Wi-Fi HomeNet");
        assert_eq!(profile.preferred_scenario, "auto");
        assert_eq!(profile.last_seen_at, "2026-12-27T10:00:00Z");
        assert_eq!(profile.history, NetworkHistory::default());

        let eth = ethernet_observation("10.0.0.1").to_profile(now);
        assert_eq!(eth.label, "Ethernet");
        assert_eq!(eth.ssid, None);
        assert_eq!(eth.bssid_hash, None);

        let other = NetworkObservation::default();
        let id = other.profile_id();
        let other_profile = other.to_profile(now);
        assert_eq!(other_profile.label, format!("Сеть {id}"));
        assert_eq!(other_profile.kind, NetworkKind::Other);

        assert_eq!(
            default_profile_label(NetworkKind::Wifi, None, Some("Wi-Fi"), "np-1"),
            "Wi-Fi"
        );
        assert_eq!(
            default_profile_label(NetworkKind::Ethernet, None, None, "np-1"),
            "Ethernet"
        );
    }

    #[test]
    fn subnet_and_ipv6_helpers() {
        assert_eq!(
            ipv4_subnet("192.168.1.5", 24).as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(ipv4_subnet("10.20.30.40", 8).as_deref(), Some("10.0.0.0/8"));
        assert_eq!(
            ipv4_subnet("192.168.1.5", 32).as_deref(),
            Some("192.168.1.5/32")
        );
        assert_eq!(ipv4_subnet("192.168.1.5", 0).as_deref(), Some("0.0.0.0/0"));
        assert_eq!(ipv4_subnet("192.168.1.5", 33), None);
        assert_eq!(ipv4_subnet("not-an-ip", 24), None);

        assert!(is_ipv6_global("2001:4860:4860::8888"));
        assert!(is_ipv6_global("2a00:1450:4001:82a::200e"));
        assert!(!is_ipv6_global("fe80::1"));
        assert!(!is_ipv6_global("fc00::1"));
        assert!(!is_ipv6_global("fd12:3456::1"));
        assert!(!is_ipv6_global("::1"));
        assert!(!is_ipv6_global("::"));
        assert!(!is_ipv6_global("ff02::1"));
        assert!(!is_ipv6_global("192.168.1.1"));
        assert!(!is_ipv6_global("garbage"));

        // Глобальный IPv6 на любом поднятом интерфейсе (в т.ч. Teredo/туннель).
        let info = SystemNetworkInfo {
            interfaces: vec![
                NetInterface {
                    name: "Ethernet".to_owned(),
                    kind: InterfaceKind::Ethernet,
                    up: true,
                    ipv4: vec!["192.168.1.5".to_owned()],
                    ipv6: vec!["fe80::1".to_owned()],
                    ..NetInterface::default()
                },
                NetInterface {
                    name: "Teredo Tunneling Pseudo-Interface".to_owned(),
                    kind: InterfaceKind::Other,
                    up: true,
                    ipv6: vec!["2001:0:14c9:d804::1".to_owned()],
                    ..NetInterface::default()
                },
            ],
            ..SystemNetworkInfo::default()
        };
        assert!(ipv6_global_present(&info));
        // Выключенный интерфейс с глобальным адресом не считается.
        let mut down = info.clone();
        down.interfaces[1].up = false;
        assert!(!ipv6_global_present(&down));
        assert_eq!(ipv6_working_status(false, true), None);
        assert_eq!(ipv6_working_status(false, false), None);
        assert_eq!(ipv6_working_status(true, true), Some(true));
        assert_eq!(ipv6_working_status(true, false), Some(false));
    }

    #[test]
    fn update_from_observation_preserves_ipv6_working_until_reprobed() {
        let mut profile = ethernet_observation("10.0.0.1").to_profile(UNIX_EPOCH);
        profile.capabilities.ipv6_working = Some(false);
        // Новое наблюдение (рабочий статус в нём всегда None) не сбрасывает
        // результат зонда для той же сети с глобальным IPv6.
        let mut changed = ethernet_observation("10.0.0.1");
        changed.mtu = Some(1400);
        assert!(profile.update_from_observation(&changed));
        assert!(profile.capabilities.ipv6_global);
        assert_eq!(profile.capabilities.ipv6_working, Some(false));
        assert!(!profile.update_from_observation(&changed));
        // Если глобального IPv6 больше нет — статус сбрасывается в None.
        let mut no_v6 = changed;
        no_v6.capabilities.ipv6_global = false;
        assert!(profile.update_from_observation(&no_v6));
        assert!(!profile.capabilities.ipv6_global);
        assert_eq!(profile.capabilities.ipv6_working, None);
        // Явный результат зонда в наблюдении приоритетнее сохранённого.
        let mut with_probe = no_v6;
        with_probe.capabilities.ipv6_global = true;
        with_probe.capabilities.ipv6_working = Some(true);
        assert!(profile.update_from_observation(&with_probe));
        assert_eq!(profile.capabilities.ipv6_working, Some(true));
    }

    #[test]
    fn observation_from_system_info_selects_route_interface_and_fields() {
        let info = SystemNetworkInfo {
            interfaces: vec![
                NetInterface {
                    name: "Ethernet".to_owned(),
                    kind: InterfaceKind::Ethernet,
                    up: true,
                    ipv4: vec!["10.0.0.5".to_owned()],
                    ipv4_prefix_lengths: vec![24],
                    mtu: Some(1500),
                    luid: Some(7),
                    ..NetInterface::default()
                },
                NetInterface {
                    name: "Wi-Fi".to_owned(),
                    kind: InterfaceKind::Wifi,
                    up: true,
                    ipv4: vec!["192.168.1.5".to_owned()],
                    ipv4_prefix_lengths: vec![24],
                    ipv6: vec!["fe80::1".to_owned(), "2001:db8::5".to_owned()],
                    mtu: Some(1500),
                    ssid: Some("HomeNet".to_owned()),
                    bssid_hash: Some("sha256:abc".to_owned()),
                    luid: Some(9),
                    ..NetInterface::default()
                },
            ],
            default_gateways_v4: vec!["192.168.1.1".to_owned()],
            dns_servers_v4: vec!["192.168.1.1".to_owned(), "8.8.8.8".to_owned()],
            dns_servers_v6: vec!["2001:4860:4860::8888".to_owned()],
            gateway_oui_v4: Some("AA-BB-CC".to_owned()),
            default_route_luid_v4: Some(9),
            ..SystemNetworkInfo::default()
        };
        let obs = NetworkObservation::from_system_info(&info);
        assert_eq!(obs.kind, NetworkKind::Wifi);
        assert_eq!(obs.ssid.as_deref(), Some("HomeNet"));
        assert_eq!(obs.bssid_hash.as_deref(), Some("sha256:abc"));
        assert_eq!(obs.gateway_oui.as_deref(), Some("aa-bb-cc"));
        assert_eq!(obs.gateway_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(obs.subnet.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(obs.dns_v4, vec!["192.168.1.1", "8.8.8.8"]);
        assert_eq!(obs.dns_v6, vec!["2001:4860:4860::8888"]);
        assert_eq!(obs.mtu, Some(1500));
        assert_eq!(obs.iface_alias.as_deref(), Some("Wi-Fi"));
        assert_eq!(obs.iface_luid_hash, iface_luid_hash(Some(9), Some("Wi-Fi")));
        assert!(obs.capabilities.ipv4);
        // 2001:db8::/32 — документационный, но в 2000::/3; проверяем глобальность.
        assert!(obs.capabilities.ipv6_global);
        assert_eq!(obs.capabilities.ipv6_working, None);
    }

    #[test]
    fn observation_without_wifi_api_still_builds_ethernet_profile() {
        let info = SystemNetworkInfo {
            interfaces: vec![NetInterface {
                name: "Ethernet".to_owned(),
                kind: InterfaceKind::Ethernet,
                up: true,
                ipv4: vec!["10.1.2.3".to_owned()],
                ipv4_prefix_lengths: vec![24],
                mtu: Some(1500),
                ..NetInterface::default()
            }],
            default_gateways_v4: vec!["10.1.2.1".to_owned()],
            dns_servers_v4: vec!["10.1.2.1".to_owned()],
            default_route_luid_v4: Some(5),
            ..SystemNetworkInfo::default()
        };
        let obs = NetworkObservation::from_system_info(&info);
        assert_eq!(obs.kind, NetworkKind::Ethernet);
        assert_eq!(obs.ssid, None);
        assert_eq!(obs.bssid_hash, None);
        assert_eq!(obs.subnet.as_deref(), Some("10.1.2.0/24"));
        assert_eq!(obs.iface_luid_hash, iface_luid_hash(None, Some("Ethernet")));
        let profile = obs.to_profile(UNIX_EPOCH);
        assert_eq!(profile.label, "Ethernet");
        assert!(profile.id.starts_with("np-"));

        // Нет поднятых интерфейсов → профиль «other» всё равно строится.
        let empty = NetworkObservation::from_system_info(&SystemNetworkInfo::default());
        assert_eq!(empty.kind, NetworkKind::Other);
        assert!(!empty.capabilities.ipv4);
        assert!(empty.to_profile(UNIX_EPOCH).label.starts_with("Сеть np-"));
    }

    #[test]
    fn observation_gateway_is_dropped_when_route_uses_another_interface() {
        let info = SystemNetworkInfo {
            interfaces: vec![NetInterface {
                name: "Wi-Fi".to_owned(),
                kind: InterfaceKind::Wifi,
                up: true,
                ipv4: vec!["192.168.1.5".to_owned()],
                ipv4_prefix_lengths: vec![24],
                ssid: Some("HomeNet".to_owned()),
                luid: Some(9),
                ..NetInterface::default()
            }],
            default_gateways_v4: vec!["192.168.1.1".to_owned()],
            gateway_oui_v4: Some("aa-bb-cc".to_owned()),
            default_route_luid_v4: Some(999),
            ..SystemNetworkInfo::default()
        };
        let obs = NetworkObservation::from_system_info(&info);
        assert_eq!(obs.kind, NetworkKind::Wifi);
        assert_eq!(obs.gateway_ip, None);
        assert_eq!(obs.gateway_oui, None);
        assert_eq!(obs.subnet.as_deref(), Some("192.168.1.0/24"));
    }

    #[test]
    fn profile_serde_roundtrip_and_backward_defaults() {
        let profile = wifi_observation("HomeNet", "192.168.1.1").to_profile(UNIX_EPOCH);
        let value = serde_json::to_value(&profile).unwrap();
        assert_eq!(value["kind"], "wifi");
        assert_eq!(value["label"], "Wi-Fi HomeNet");
        assert_eq!(
            value["capabilities"]["ipv6_working"],
            serde_json::Value::Null
        );
        let back: NetworkProfile = serde_json::from_value(value).unwrap();
        assert_eq!(back, profile);

        // Минимальный JSON (все поля по умолчанию) читается.
        let minimal: NetworkProfile =
            serde_json::from_str(r#"{"id":"np-1","label":"Сеть"}"#).unwrap();
        assert_eq!(minimal.id, "np-1");
        assert_eq!(minimal.preferred_scenario, "auto");
        assert_eq!(minimal.kind, NetworkKind::Other);
        assert_eq!(minimal.history, NetworkHistory::default());
        assert!(minimal.dns_v4.is_empty());

        // Пример из §4.9 (без service_history/bad_strategies) читается.
        let sample = r#"{
            "id": "np-7f3a2c91",
            "label": "Домашний Wi-Fi",
            "kind": "wifi",
            "ssid": "HomeNet",
            "bssid_hash": "sha256:abc",
            "gateway_oui": "aa-bb-cc",
            "gateway_ip": "192.168.1.1",
            "subnet": "192.168.1.0/24",
            "dns_v4": ["192.168.1.1"],
            "dns_v6": [],
            "mtu": 1500,
            "iface_alias": "Wi-Fi",
            "iface_luid_hash": "sha256:def",
            "capabilities": {"ipv4": true, "ipv6_global": false, "ipv6_working": null},
            "preferred_scenario": "auto",
            "last_seen_at": "2026-12-31T12:00:00Z",
            "history": {"best_strategy": "composed-1", "best_fragments": {"youtube": "frag-youtube-a"}}
        }"#;
        let parsed: NetworkProfile = serde_json::from_str(sample).unwrap();
        assert_eq!(parsed.id, "np-7f3a2c91");
        assert_eq!(parsed.history.best_strategy.as_deref(), Some("composed-1"));
        assert_eq!(
            parsed
                .history
                .best_fragments
                .get("youtube")
                .map(String::as_str),
            Some("frag-youtube-a")
        );
        assert!(parsed.history.service_history.is_empty());
        // Синтез service_history из сводки для совместимости.
        let map = parsed.service_history();
        assert_eq!(
            map.get("youtube").and_then(|h| h.best_strategy.as_deref()),
            Some("composed-1")
        );
    }

    #[test]
    fn history_summary_sync_and_update_from_observation() {
        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: vec!["bad-1".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        history.insert(
            "discord".to_owned(),
            ServiceHistory {
                best_strategy: Some("general-alt".to_owned()),
                bad_strategies: vec!["bad-2".to_owned(), "bad-1".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        let profile_history = NetworkHistory::from_service_history(&history);
        assert_eq!(profile_history.best_strategy.as_deref(), Some("general"));
        assert_eq!(
            profile_history.bad_strategies,
            vec!["bad-1".to_owned(), "bad-2".to_owned()]
        );
        assert_eq!(profile_history.to_service_history(), history);

        let mut profile = wifi_observation("HomeNet", "192.168.1.1").to_profile(UNIX_EPOCH);
        assert!(profile.sync_history_from_state(&history));
        assert_eq!(profile.history.service_history, history);
        assert!(!profile.sync_history_from_state(&history));

        let mut changed = wifi_observation("HomeNet", "192.168.1.1");
        changed.mtu = Some(1400);
        changed.capabilities.ipv6_global = true;
        assert!(profile.update_from_observation(&changed));
        assert_eq!(profile.mtu, Some(1400));
        assert!(profile.capabilities.ipv6_global);
        assert_eq!(profile.label, "Wi-Fi HomeNet");
        assert!(!profile.update_from_observation(&changed));
        // id/история не меняются при обновлении наблюдением.
        assert_eq!(profile.history.service_history, history);
    }

    #[test]
    fn network_history_syncs_best_fragments_from_state_history() {
        let history = BTreeMap::from([
            (
                "youtube".to_owned(),
                ServiceHistory {
                    best_strategy: Some("composed-1".to_owned()),
                    bad_strategies: vec!["bad-a".to_owned()],
                    best_score_v2: Some(0.8),
                    best_fragments: vec![
                        "youtube-tls-zero-multidisorder".to_owned(),
                        "general-tls-fake-tls-alt3".to_owned(),
                    ],
                    ..ServiceHistory::default()
                },
            ),
            (
                "discord".to_owned(),
                ServiceHistory {
                    best_strategy: Some("composed-1".to_owned()),
                    best_fragments: vec!["discord-media-fake-tls".to_owned()],
                    ..ServiceHistory::default()
                },
            ),
        ]);
        let network_history = NetworkHistory::from_service_history(&history);
        assert_eq!(
            network_history
                .best_fragments
                .get("youtube")
                .map(String::as_str),
            Some("youtube-tls-zero-multidisorder")
        );
        assert_eq!(
            network_history
                .best_fragments
                .get("discord")
                .map(String::as_str),
            Some("discord-media-fake-tls")
        );
        assert_eq!(network_history.to_service_history(), history);

        let mut profile = wifi_observation("HomeNet", "192.168.1.1").to_profile(UNIX_EPOCH);
        assert!(profile.sync_history_from_state(&history));
        assert_eq!(
            profile.history.best_fragments,
            network_history.best_fragments
        );
        assert_eq!(profile.history.service_history, history);
        // Состояние без best_fragments (старая схема) сохраняет прежние фрагменты.
        let legacy = BTreeMap::from([(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                ..ServiceHistory::default()
            },
        )]);
        assert!(profile.sync_history_from_state(&legacy));
        assert_eq!(
            profile
                .history
                .best_fragments
                .get("youtube")
                .map(String::as_str),
            Some("youtube-tls-zero-multidisorder")
        );
        // Ручной профиль с best_fragments без service_history синтезирует историю.
        let manual = NetworkProfile {
            history: NetworkHistory {
                best_strategy: Some("composed-1".to_owned()),
                best_fragments: BTreeMap::from([(
                    "youtube".to_owned(),
                    "frag-youtube-a".to_owned(),
                )]),
                ..NetworkHistory::default()
            },
            ..wifi_observation("HomeNet", "192.168.1.1").to_profile(UNIX_EPOCH)
        };
        let synthesized = manual.service_history();
        assert_eq!(
            synthesized["youtube"].best_fragments,
            vec!["frag-youtube-a".to_owned()]
        );
    }

    #[test]
    fn legacy_fingerprint_and_fingerprint_key() {
        let obs = wifi_observation("HomeNet", "8.8.8.8");
        assert_eq!(
            obs.legacy_fingerprint(),
            "gw-oui:aa-bb-cc|subnet:192.168.1.0/24|dns:8.8.8.8|mtu:1500"
        );
        let key = obs.fingerprint_key();
        assert!(key.contains(&obs.profile_id()));
        let mut changed = obs.clone();
        changed.mtu = Some(1400);
        assert_ne!(obs.fingerprint_key(), changed.fingerprint_key());
    }
}
