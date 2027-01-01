//! Read-only сетевая диагностика Windows: интерфейсы, IP-адреса, шлюзы по
//! умолчанию, DNS, MTU, Wi-Fi (SSID/BSSID-хэш), ICMP ping v4/v6 и traceroute.
//!
//! Никакие функции модуля не изменяют систему: используются только
//! `GetAdaptersAddresses`, `GetIpForwardTable2`, `WlanQueryInterface` (чтение
//! текущего подключения) и `IcmpSendEcho2`/`Icmp6SendEcho2`; traceroute
//! выполняется через `ping.exe -i <ttl>` с инъектируемым [`CommandRunner`].
//! ICMP может блокироваться сетью/роутером — функции возвращают `None`/пустой
//! список без паник. Все таймауты ограничены.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use perehod_common::netprobe::{
    wifi_band_channel_from_khz, wifi_link_speed_mbps, PmtuBackend, TracerouteBackend, WifiInfo,
};
use perehod_common::ping::PingBackend;
use perehod_common::{InterfaceKind, NetInterface, ProbeFamily, SystemNetworkInfo};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GetIpNetTable2, Icmp6CreateFile,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, ICMPV6_ECHO_REPLY_LH, ICMP_ECHO_REPLY, IP_ADAPTER_ADDRESSES_LH,
    IP_SUCCESS, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    dot11_BSS_type_any, wlan_interface_state_connected, wlan_intf_opcode_channel_number,
    wlan_intf_opcode_current_connection, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanGetNetworkBssList, WlanOpenHandle, WlanQueryInterface, WLAN_BSS_ENTRY, WLAN_BSS_LIST,
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    SOCKET_ADDRESS,
};

use crate::process::{CommandError, CommandRunner, SystemCommandRunner};

/// Тип адаптера Ethernet (IANA ifType 6).
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
/// Тип адаптера Wi-Fi (IANA ifType 71).
const IF_TYPE_IEEE80211: u32 = 71;
/// Тип loopback-адаптера (пропускается в списке интерфейсов).
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// Максимальный размер буфера `GetAdaptersAddresses`, байт (4 МиБ).
const MAX_ADAPTERS_BUFFER_BYTES: u32 = 4 * 1024 * 1024;
/// Базовый размер буфера `GetAdaptersAddresses`, байт.
const INITIAL_ADAPTERS_BUFFER_BYTES: u32 = 32 * 1024;
/// Версия клиента WLAN API (2 — Windows Vista+).
const WLAN_CLIENT_VERSION: u32 = 2;
/// Максимум прыжков traceroute по умолчанию.
pub const DEFAULT_TRACEROUTE_MAX_HOPS: u8 = 15;
/// Таймаут одного прыжка traceroute по умолчанию (0.5 с).
pub const DEFAULT_TRACEROUTE_HOP_TIMEOUT: Duration = Duration::from_millis(500);
/// Общий таймаут traceroute по умолчанию (15 с).
pub const DEFAULT_TRACEROUTE_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Текущее Wi-Fi-подключение (SSID и хэш BSSID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiConnection {
    /// Имя Wi-Fi сети (SSID, UTF-8 lossy).
    pub ssid: String,
    /// `sha256:<hex>` от 6 байт BSSID (MAC роутера не хранится в открытом виде).
    pub bssid_hash: String,
    /// Описание WLAN-интерфейса.
    pub interface_description: String,
}

/// Результат разбора ответа `ping.exe` (одна строка/ответ).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PingReply {
    /// IP ответившего узла.
    pub ip: Option<String>,
    /// RTT в миллисекундах (если удалось разобрать).
    pub rtt_ms: Option<u32>,
    /// TTL истёк в пути (промежуточный маршрутизатор).
    pub ttl_expired: bool,
    /// Ответ от целевого узла (не TTL-expired).
    pub reached: bool,
}

/// Один прыжок traceroute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracerouteHop {
    /// Номер прыжка (TTL, начиная с 1).
    pub hop: u8,
    /// IP узла или `None`, если ответа не было.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// RTT в миллисекундах.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// Ответа не было (таймаут).
    pub timed_out: bool,
}

/// Инъектируемый бэкенд сетевой диагностики (для mock-тестов).
pub trait NetDiagBackend: Send + Sync {
    /// ICMP ping до хоста/IP; `None` — нет ответа/ICMP недоступен.
    fn icmp_ping(&self, host: &str, timeout: Duration) -> Option<u32>;
    /// Traceroute до хоста (TTL 1..max_hops) с ограничением общего времени.
    fn traceroute(
        &self,
        host: &str,
        max_hops: u8,
        per_hop_timeout: Duration,
        total_timeout: Duration,
    ) -> Vec<TracerouteHop>;
}

/// Системный бэкенд (WinAPI ICMP + `ping.exe` без окна).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNetDiag;

impl SystemNetDiag {
    /// Создаёт системный бэкенд.
    pub fn new() -> Self {
        Self
    }
}

impl NetDiagBackend for SystemNetDiag {
    fn icmp_ping(&self, host: &str, timeout: Duration) -> Option<u32> {
        icmp_ping(host, timeout)
    }

    fn traceroute(
        &self,
        host: &str,
        max_hops: u8,
        per_hop_timeout: Duration,
        total_timeout: Duration,
    ) -> Vec<TracerouteHop> {
        let command_timeout = per_hop_timeout + Duration::from_millis(800);
        let runner = SystemCommandRunner::new(command_timeout);
        traceroute_with_runner(&runner, host, max_hops, per_hop_timeout, total_timeout)
    }
}

/// Собирает read-only сводку по интерфейсам/шлюзам/DNS/MTU/Wi-Fi.
pub fn system_network_info() -> SystemNetworkInfo {
    collect_system_network_info()
}

/// Хост быстрой TCP-проверки рабочего IPv6.
pub const IPV6_PROBE_TCP_HOST: &str = "ipv6.google.com";
/// Порт быстрой TCP-проверки рабочего IPv6.
pub const IPV6_PROBE_TCP_PORT: u16 = 443;
/// Адрес быстрой ICMPv6-проверки рабочего IPv6 (Cloudflare DNS).
pub const IPV6_PROBE_ICMP_TARGET: &str = "2606:4700:4700::1111";
/// Таймаут TCP-зонда IPv6 (1.2 с).
pub const IPV6_PROBE_TCP_TIMEOUT: Duration = Duration::from_millis(1_200);
/// Таймаут ICMPv6-зонда (0.8 с).
pub const IPV6_PROBE_ICMP_TIMEOUT: Duration = Duration::from_millis(800);

/// Быстрый read-only зонд рабочего IPv6: TCP v6 до `ipv6.google.com:443`,
/// затем ICMPv6 echo до `2606:4700:4700::1111` (~2 с суммарно). Не меняет
/// систему и не требует прав администратора.
pub fn ipv6_reachable() -> bool {
    if tcp_connect_rtt(
        IPV6_PROBE_TCP_HOST,
        IPV6_PROBE_TCP_PORT,
        ProbeFamily::V6,
        IPV6_PROBE_TCP_TIMEOUT,
    )
    .is_ok()
    {
        return true;
    }
    match IPV6_PROBE_ICMP_TARGET.parse::<IpAddr>() {
        Ok(ip) => ping_ip(ip, IPV6_PROBE_ICMP_TIMEOUT).is_some(),
        Err(_) => false,
    }
}

/// Чистая (тестируемая) оценка: глобальный IPv6 есть → выполняем зонд
/// (`Some(reachable)`), иначе `None` (IPv6 отсутствует/не проверялся).
pub fn classify_ipv6_working<F>(info: &SystemNetworkInfo, reachable: F) -> Option<bool>
where
    F: FnOnce() -> bool,
{
    if perehod_common::ipv6_global_present(info) {
        Some(reachable())
    } else {
        None
    }
}

/// Read-only определение рабочего IPv6 в текущей сети: `(global, working)`.
/// `global` — есть глобальный адрес (2000::/3) на поднятом интерфейсе (включая
/// Teredo/туннели); `working` — `None` без глобального IPv6, `Some(true/false)`
/// по быстрому TCP/ICMPv6 зонду. Система не изменяется.
pub fn detect_ipv6_working() -> (bool, Option<bool>) {
    let info = system_network_info();
    let global = perehod_common::ipv6_global_present(&info);
    let working = classify_ipv6_working(&info, ipv6_reachable);
    (global, working)
}

/// ICMP ping до хоста/IP (v4 или v6) с таймаутом; RTT в миллисекундах.
///
/// `None` — таймаут, ошибка или ICMP недоступен. Функция не требует прав
/// администратора (использует `IcmpSendEcho2`/`Icmp6SendEcho2`).
pub fn icmp_ping(host: &str, timeout: Duration) -> Option<u32> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || timeout.is_zero() {
        return None;
    }
    let ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else {
        resolve_host(host, timeout)?
    };
    ping_ip(ip, timeout)
}

/// ICMP ping до конкретного IP-адреса.
pub fn ping_ip(ip: IpAddr, timeout: Duration) -> Option<u32> {
    match ip {
        IpAddr::V4(v4) => ping_v4(v4, timeout),
        IpAddr::V6(v6) => ping_v6(v6, timeout),
    }
}

fn ping_v4(ip: Ipv4Addr, timeout: Duration) -> Option<u32> {
    let timeout_ms = timeout_ms(timeout);
    // SAFETY: IcmpCreateFile не имеет предусловий и возвращает handle или ошибку;
    // handle закрывается ниже через IcmpCloseHandle.
    let handle = unsafe { IcmpCreateFile() }.ok()?;
    let result = ping_v4_with_handle(handle, ip, timeout_ms);
    // SAFETY: handle получен от IcmpCreateFile и ещё не закрыт.
    let _ = unsafe { IcmpCloseHandle(handle) };
    result
}

fn ping_v4_with_handle(handle: HANDLE, ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    let payload = [0u8; 8];
    let destination = u32::from_ne_bytes(ip.octets());
    let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16;
    let words = reply_size.div_ceil(std::mem::size_of::<u64>());
    let mut reply_buffer: Vec<u64> = vec![0; words];
    // SAFETY: буфер выровнен под u64 и достаточен по размеру для ICMP_ECHO_REPLY
    // + данных; IcmpSendEcho2 синхронно пишет ответ и возвращает число ответов.
    let replies = unsafe {
        IcmpSendEcho2(
            handle,
            None,
            None,
            None,
            destination,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            None,
            reply_buffer.as_mut_ptr() as *mut c_void,
            (words * std::mem::size_of::<u64>()) as u32,
            timeout_ms,
        )
    };
    if replies == 0 {
        return None;
    }
    // SAFETY: при replies > 0 буфер содержит валидный ICMP_ECHO_REPLY.
    let reply = unsafe { &*(reply_buffer.as_ptr() as *const ICMP_ECHO_REPLY) };
    if reply.Status == IP_SUCCESS {
        Some(reply.RoundTripTime)
    } else {
        None
    }
}

fn ping_v6(ip: Ipv6Addr, timeout: Duration) -> Option<u32> {
    let timeout_ms = timeout_ms(timeout);
    // SAFETY: Icmp6CreateFile не имеет предусловий; handle закрывается ниже.
    let handle = unsafe { Icmp6CreateFile() }.ok()?;
    let result = ping_v6_with_handle(handle, ip, timeout_ms);
    // SAFETY: handle получен от Icmp6CreateFile и ещё не закрыт.
    let _ = unsafe { IcmpCloseHandle(handle) };
    result
}

fn ping_v6_with_handle(handle: HANDLE, ip: Ipv6Addr, timeout_ms: u32) -> Option<u32> {
    let payload = [0u8; 8];
    let source = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..SOCKADDR_IN6::default()
    };
    let destination = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: windows::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: ip.octets() },
        },
        ..SOCKADDR_IN6::default()
    };
    let reply_size = std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() + payload.len() + 24;
    let words = reply_size.div_ceil(std::mem::size_of::<u64>());
    let mut reply_buffer: Vec<u64> = vec![0; words];
    // SAFETY: структуры SOCKADDR_IN6 инициализированы, буфер выровнен и
    // достаточен; Icmp6SendEcho2 синхронно пишет ответ.
    let replies = unsafe {
        Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            &source,
            &destination,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            None,
            reply_buffer.as_mut_ptr() as *mut c_void,
            (words * std::mem::size_of::<u64>()) as u32,
            timeout_ms,
        )
    };
    if replies == 0 {
        return None;
    }
    // SAFETY: при replies > 0 буфер содержит валидный ICMPV6_ECHO_REPLY_LH.
    let reply = unsafe { &*(reply_buffer.as_ptr() as *const ICMPV6_ECHO_REPLY_LH) };
    if reply.Status == IP_SUCCESS {
        Some(reply.RoundTripTime)
    } else {
        None
    }
}

fn timeout_ms(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1)
}

fn resolve_host(host: &str, timeout: Duration) -> Option<IpAddr> {
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let resolved = (host_owned.as_str(), 0u16)
            .to_socket_addrs()
            .ok()
            .and_then(|mut addresses| addresses.next())
            .map(|address: SocketAddr| address.ip());
        let _ = tx.send(resolved);
    });
    rx.recv_timeout(timeout).ok().flatten()
}

/// Текущее Wi-Fi-подключение через `wlanapi` (только чтение).
///
/// `None`, если WLAN API недоступен, Wi-Fi не подключён или сервис WLAN
/// выключен; функция не изменяет систему.
pub fn wifi_current_connection() -> Option<WifiConnection> {
    query_wifi_connected().map(|(connection, _)| connection)
}

/// Метрики текущего Wi-Fi-подключения (только чтение): SSID, хэш BSSID,
/// качество сигнала 0..=100 %, диапазон/канал по центральной частоте и
/// скорость линка.
///
/// `None`, если WLAN API недоступен, Wi-Fi не подключён или сервис WLAN
/// выключен. Открытый MAC BSSID не возвращается — только `bssid_hash`.
pub fn wifi_info() -> Option<WifiInfo> {
    query_wifi_connected().map(|(_, info)| info)
}

fn query_wifi_connected() -> Option<(WifiConnection, WifiInfo)> {
    let mut negotiated: u32 = 0;
    let mut handle = HANDLE::default();
    // SAFETY: WlanOpenHandle пишет negotiated версию и handle при успехе (код 0).
    let open_result = unsafe {
        WlanOpenHandle(
            WLAN_CLIENT_VERSION,
            None,
            &mut negotiated as *mut u32,
            &mut handle as *mut HANDLE,
        )
    };
    if open_result != 0 || handle.is_invalid() {
        return None;
    }
    let mut list_ptr: *mut windows::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO_LIST =
        std::ptr::null_mut();
    // SAFETY: WlanEnumInterfaces выделяет список и пишет указатель; при успехе
    // освобождается WlanFreeMemory.
    let enum_result = unsafe { WlanEnumInterfaces(handle, None, &mut list_ptr as *mut _) };
    if enum_result != 0 || list_ptr.is_null() {
        // SAFETY: handle открыт WlanOpenHandle.
        let _ = unsafe { WlanCloseHandle(handle, None) };
        return None;
    }

    let mut found: Option<(WifiConnection, WifiInfo)> = None;
    // SAFETY: list_ptr валиден до WlanFreeMemory; dwNumberOfItems задаёт число
    // элементов массива InterfaceInfo.
    unsafe {
        let count = (*list_ptr).dwNumberOfItems as usize;
        let items = std::ptr::addr_of!((*list_ptr).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
        for index in 0..count {
            let info = &*items.add(index);
            if info.isState != wlan_interface_state_connected {
                continue;
            }
            let mut data_size: u32 = 0;
            let mut data: *mut c_void = std::ptr::null_mut();
            let query_result = WlanQueryInterface(
                handle,
                &info.InterfaceGuid as *const _,
                wlan_intf_opcode_current_connection,
                None,
                &mut data_size as *mut u32,
                &mut data as *mut *mut c_void,
                None,
            );
            if query_result != 0 || data.is_null() {
                continue;
            }
            let attributes = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
            let mut candidate: Option<(WifiConnection, WifiInfo)> = None;
            let mut has_ssid = false;
            if attributes.isState == wlan_interface_state_connected {
                let association = &attributes.wlanAssociationAttributes;
                let ssid = ssid_to_string(
                    &association.dot11Ssid.ucSSID,
                    association.dot11Ssid.uSSIDLength,
                );
                let bssid_hash = bssid_hash_from_mac(&association.dot11Bssid);
                let interface_description = wide_trimmed(&info.strInterfaceDescription);
                let (band_ghz, channel) =
                    wifi_band_and_channel(handle, &info.InterfaceGuid, &association.dot11Bssid);
                let signal_percent = Some(association.wlanSignalQuality.min(100) as u8);
                let link_speed_mbps =
                    wifi_link_speed_mbps(association.ulRxRate, association.ulTxRate);
                let metrics = WifiInfo {
                    ssid: if ssid.is_empty() {
                        None
                    } else {
                        Some(ssid.clone())
                    },
                    bssid_hash: Some(bssid_hash.clone()),
                    signal_percent,
                    band_ghz,
                    channel,
                    link_speed_mbps,
                };
                has_ssid = !ssid.is_empty();
                candidate = Some((
                    WifiConnection {
                        ssid,
                        bssid_hash,
                        interface_description,
                    },
                    metrics,
                ));
            }
            WlanFreeMemory(data as *const c_void);
            if let Some(candidate) = candidate {
                if has_ssid {
                    found = Some(candidate);
                    break;
                }
                if found.is_none() {
                    found = Some(candidate);
                }
            }
        }
        WlanFreeMemory(list_ptr as *const c_void);
    }
    // SAFETY: handle открыт WlanOpenHandle.
    let _ = unsafe { WlanCloseHandle(handle, None) };
    found
}

/// Диапазон/канал текущего BSS: центральная частота из `WlanGetNetworkBssList`
/// по BSSID; при недоступности списка BSS — только номер канала из
/// `wlan_intf_opcode_channel_number` (диапазон тогда `None`).
///
/// # Safety
/// `handle` должен быть валиден и открыт `WlanOpenHandle`.
unsafe fn wifi_band_and_channel(
    handle: HANDLE,
    interface_guid: &windows::core::GUID,
    bssid: &[u8; 6],
) -> (Option<f64>, Option<u32>) {
    if let Some(freq_khz) = bss_center_frequency_khz(handle, interface_guid, bssid) {
        let (band, channel) = wifi_band_channel_from_khz(freq_khz);
        if band.is_some() || channel.is_some() {
            return (band, channel);
        }
    }
    let mut data_size: u32 = 0;
    let mut data: *mut c_void = std::ptr::null_mut();
    let result = WlanQueryInterface(
        handle,
        interface_guid as *const _,
        wlan_intf_opcode_channel_number,
        None,
        &mut data_size as *mut u32,
        &mut data as *mut *mut c_void,
        None,
    );
    if result != 0 || data.is_null() {
        return (None, None);
    }
    let channel = if (data_size as usize) >= std::mem::size_of::<u32>() {
        Some(*(data as *const u32))
    } else {
        None
    };
    WlanFreeMemory(data as *const c_void);
    (None, channel)
}

/// Центральная частота BSS (кГц) из списка BSS `WlanGetNetworkBssList` по BSSID.
///
/// # Safety
/// `handle` должен быть валиден и открыт `WlanOpenHandle`.
unsafe fn bss_center_frequency_khz(
    handle: HANDLE,
    interface_guid: &windows::core::GUID,
    bssid: &[u8; 6],
) -> Option<u32> {
    let mut list_ptr: *mut WLAN_BSS_LIST = std::ptr::null_mut();
    let result = WlanGetNetworkBssList(
        handle,
        interface_guid as *const _,
        None,
        dot11_BSS_type_any,
        false,
        None,
        &mut list_ptr as *mut _,
    );
    if result != 0 || list_ptr.is_null() {
        return None;
    }
    let mut frequency = None;
    let count = (*list_ptr).dwNumberOfItems as usize;
    let entries = std::ptr::addr_of!((*list_ptr).wlanBssEntries) as *const WLAN_BSS_ENTRY;
    for index in 0..count {
        let entry = &*entries.add(index);
        if &entry.dot11Bssid == bssid && entry.ulChCenterFrequency > 0 {
            frequency = Some(entry.ulChCenterFrequency);
            break;
        }
    }
    WlanFreeMemory(list_ptr as *const c_void);
    frequency
}

/// Преобразует байты SSID (длина ≤ 32) в строку (UTF-8 lossy).
pub fn ssid_to_string(bytes: &[u8], length: u32) -> String {
    let length = usize::try_from(length)
        .unwrap_or(0)
        .min(bytes.len())
        .min(32);
    String::from_utf8_lossy(&bytes[..length]).into_owned()
}

/// Хэш BSSID (MAC-адреса точки доступа): `sha256:<hex>`.
pub fn bssid_hash_from_mac(mac: &[u8; 6]) -> String {
    let digest = Sha256::digest(mac);
    format!("sha256:{}", hex::encode(digest))
}

fn wide_trimmed(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn collect_system_network_info() -> SystemNetworkInfo {
    let route_v4 = default_route_v4();
    let mut info = SystemNetworkInfo {
        default_gateways_v4: default_gateways(AF_INET),
        default_gateways_v6: default_gateways(AF_INET6),
        default_route_luid_v4: route_v4.0,
        gateway_oui_v4: info_gateway_oui(route_v4.1.as_deref()),
        ..SystemNetworkInfo::default()
    };
    if info.gateway_oui_v4.is_none() {
        info.gateway_oui_v4 = info_gateway_oui(info.primary_gateway_v4());
    }
    let wifi = wifi_current_connection();
    let mut wifi_attached = false;

    let Some(buffer) = load_adapters_buffer() else {
        return info;
    };
    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        // SAFETY: current указывает на структуру в валидном буфере, выделенном
        // GetAdaptersAddresses; Next либо null, либо следующий элемент буфера.
        let adapter = unsafe { &*current };
        let if_type = adapter.IfType;
        let friendly_name = pwstr_to_string(adapter.FriendlyName);
        let description = pwstr_to_string(adapter.Description);
        let up = adapter.OperStatus == IfOperStatusUp;
        // SAFETY: NET_LUID_LH — union; чтение поля Value безопасно для любого
        // битового представления (LUID — непрозрачный u64).
        let luid_value = unsafe { adapter.Luid.Value };
        let luid = if luid_value != 0 {
            Some(luid_value)
        } else {
            None
        };
        let kind = match if_type {
            IF_TYPE_ETHERNET_CSMACD => InterfaceKind::Ethernet,
            IF_TYPE_IEEE80211 => InterfaceKind::Wifi,
            _ => InterfaceKind::Other,
        };
        if if_type != IF_TYPE_SOFTWARE_LOOPBACK && (!friendly_name.is_empty() || up) {
            let mut interface = NetInterface {
                name: if friendly_name.is_empty() {
                    description.clone()
                } else {
                    friendly_name
                },
                description,
                kind,
                up,
                mtu: if adapter.Mtu > 0 {
                    Some(adapter.Mtu)
                } else {
                    None
                },
                luid,
                ..NetInterface::default()
            };
            // SAFETY: указатели списков принадлежат валидному буферу адаптеров.
            unsafe {
                let mut unicast = adapter.FirstUnicastAddress;
                while !unicast.is_null() {
                    let entry = &*unicast;
                    if let Some(ip) = socket_address_to_ip(&entry.Address) {
                        match ip {
                            IpAddr::V4(v4) => {
                                interface.ipv4.push(v4.to_string());
                                interface.ipv4_prefix_lengths.push(entry.OnLinkPrefixLength);
                            }
                            IpAddr::V6(v6) => interface.ipv6.push(v6.to_string()),
                        }
                    }
                    unicast = entry.Next;
                }
                if up {
                    let mut dns = adapter.FirstDnsServerAddress;
                    while !dns.is_null() {
                        let entry = &*dns;
                        if let Some(ip) = socket_address_to_ip(&entry.Address) {
                            match ip {
                                IpAddr::V4(v4) => {
                                    let text = v4.to_string();
                                    if !info.dns_servers_v4.contains(&text) {
                                        info.dns_servers_v4.push(text);
                                    }
                                }
                                IpAddr::V6(v6) => {
                                    let text = v6.to_string();
                                    if !info.dns_servers_v6.contains(&text) {
                                        info.dns_servers_v6.push(text);
                                    }
                                }
                            }
                        }
                        dns = entry.Next;
                    }
                }
            }
            if interface.kind == InterfaceKind::Wifi && up && !wifi_attached {
                if let Some(wifi) = &wifi {
                    interface.ssid = Some(wifi.ssid.clone());
                    interface.bssid_hash = Some(wifi.bssid_hash.clone());
                    wifi_attached = true;
                }
            }
            info.interfaces.push(interface);
        }
        current = adapter.Next;
    }
    if !wifi_attached {
        if let Some(wifi) = &wifi {
            let index = info
                .interfaces
                .iter()
                .position(|interface| interface.kind == InterfaceKind::Wifi && interface.up)
                .or_else(|| {
                    info.interfaces
                        .iter()
                        .position(|interface| interface.kind == InterfaceKind::Wifi)
                });
            if let Some(index) = index {
                if let Some(interface) = info.interfaces.get_mut(index) {
                    interface.ssid = Some(wifi.ssid.clone());
                    interface.bssid_hash = Some(wifi.bssid_hash.clone());
                }
            }
        }
    }
    info
}

fn load_adapters_buffer() -> Option<Vec<u64>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = INITIAL_ADAPTERS_BUFFER_BYTES;
    let mut buffer: Vec<u64> = Vec::new();
    loop {
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        buffer.clear();
        buffer.resize(words, 0);
        // SAFETY: буфер выровнен и имеет размер size байт; API пишет связанный
        // список IP_ADAPTER_ADDRESSES_LH; при нехватке возвращает
        // ERROR_BUFFER_OVERFLOW и обновляет size.
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size as *mut u32,
            )
        };
        if result == 0 {
            return Some(buffer);
        }
        if result == ERROR_BUFFER_OVERFLOW.0 && size <= MAX_ADAPTERS_BUFFER_BYTES {
            continue;
        }
        return None;
    }
}

fn pwstr_to_string(value: windows::core::PWSTR) -> String {
    if value.is_null() {
        return String::new();
    }
    // SAFETY: PWSTR из GetAdaptersAddresses указывает на null-терминированную
    // строку в валидном буфере, пока буфер жив.
    unsafe { value.to_string().unwrap_or_default() }
}

fn socket_address_to_ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let ptr = address.lpSockaddr;
    if ptr.is_null() {
        return None;
    }
    // SAFETY: lpSockaddr указывает на SOCKADDR с длиной iSockaddrLength;
    // проверяем минимальный размер и семейство перед чтением варианта.
    unsafe {
        if address.iSockaddrLength < std::mem::size_of::<SOCKADDR>() as i32 {
            return None;
        }
        let family = (*ptr).sa_family;
        if family == AF_INET
            && address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>()
        {
            let sin = &*(ptr as *const SOCKADDR_IN);
            let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )))
        } else if family == AF_INET6
            && address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN6>()
        {
            let sin6 = &*(ptr as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
        } else {
            None
        }
    }
}

fn sockaddr_inet_to_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: читаем тег семейства union, затем соответствующий вариант.
    unsafe {
        if address.si_family == AF_INET {
            let octets = address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )))
        } else if address.si_family == AF_INET6 {
            Some(IpAddr::V6(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte)))
        } else {
            None
        }
    }
}

/// Шлюзы по умолчанию из таблицы маршрутов (`GetIpForwardTable2`), read-only.
pub fn default_gateways(
    family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY,
) -> Vec<String> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2 выделяет таблицу; при успехе освобождается
    // FreeMibTable.
    let result = unsafe { GetIpForwardTable2(family, &mut table) };
    if result.0 != 0 || table.is_null() {
        return Vec::new();
    }
    let mut routes: Vec<(u32, String)> = Vec::new();
    // SAFETY: table валиден и содержит NumEntries строк MIB_IPFORWARD_ROW2.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2;
        for index in 0..count {
            let row = &*rows.add(index);
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let Some(ip) = sockaddr_inet_to_ip(&row.NextHop) else {
                continue;
            };
            if ip.is_unspecified() {
                continue;
            }
            let text = ip.to_string();
            if !routes.iter().any(|(_, existing)| existing == &text) {
                routes.push((row.Metric, text));
            }
        }
        FreeMibTable(table as *const c_void);
    }
    routes.sort_by_key(|(metric, _)| *metric);
    routes.into_iter().map(|(_, ip)| ip).collect()
}

/// Основной маршрут IPv4 по умолчанию: `(LUID интерфейса, IP следующего узла)`.
fn default_route_v4() -> (Option<u64>, Option<String>) {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2 выделяет таблицу; при успехе освобождается
    // FreeMibTable.
    let result = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if result.0 != 0 || table.is_null() {
        return (None, None);
    }
    let mut best: Option<(u32, Option<u64>, String)> = None;
    // SAFETY: table валиден и содержит NumEntries строк MIB_IPFORWARD_ROW2.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2;
        for index in 0..count {
            let row = &*rows.add(index);
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let Some(ip) = sockaddr_inet_to_ip(&row.NextHop) else {
                continue;
            };
            if ip.is_unspecified() || !ip.is_ipv4() {
                continue;
            }
            let luid = row.InterfaceLuid.Value;
            let luid = if luid != 0 { Some(luid) } else { None };
            let entry = (row.Metric, luid, ip.to_string());
            if best.as_ref().is_none_or(|(metric, _, _)| entry.0 < *metric) {
                best = Some(entry);
            }
        }
        FreeMibTable(table as *const c_void);
    }
    match best {
        Some((_, luid, ip)) => (luid, Some(ip)),
        None => (None, None),
    }
}

/// Преобразует первые 3 байта MAC-адреса в OUI `aa-bb-cc` (нижний регистр).
pub fn oui_from_mac_bytes(prefix: &[u8; 3]) -> String {
    format!("{:02x}-{:02x}-{:02x}", prefix[0], prefix[1], prefix[2])
}

/// Ищет OUI MAC-адреса шлюза в ARP/neighbor-таблице (read-only `GetIpNetTable2`).
fn info_gateway_oui(gateway_ip: Option<&str>) -> Option<String> {
    let gateway: IpAddr = gateway_ip?.trim().parse().ok()?;
    if !gateway.is_ipv4() {
        return None;
    }
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIpNetTable2 выделяет таблицу; при успехе освобождается FreeMibTable.
    let result = unsafe { GetIpNetTable2(AF_INET, &mut table) };
    if result.0 != 0 || table.is_null() {
        return None;
    }
    let mut oui: Option<String> = None;
    // SAFETY: table валиден и содержит NumEntries строк MIB_IPNET_ROW2.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_IPNET_ROW2;
        for index in 0..count {
            let row = &*rows.add(index);
            if sockaddr_inet_to_ip(&row.Address) != Some(gateway) {
                continue;
            }
            if row.PhysicalAddressLength >= 3 {
                let prefix = [
                    row.PhysicalAddress[0],
                    row.PhysicalAddress[1],
                    row.PhysicalAddress[2],
                ];
                // Нулевой MAC — незаполненная запись ARP; пропускаем.
                if prefix != [0, 0, 0] && prefix != [0xff, 0xff, 0xff] {
                    oui = Some(oui_from_mac_bytes(&prefix));
                    break;
                }
            }
        }
        FreeMibTable(table as *const c_void);
    }
    oui
}

/// Разбирает ответ `ping.exe` (английский или русский вывод).
///
/// Ищет строки ответа (`Reply from`/`Ответ от`), извлекает IP, RTT (`time=`/
/// `время=`) и признак истечения TTL (`TTL expired`/`TTL истек`/`срок жизни`).
pub fn parse_ping_reply(output: &str) -> PingReply {
    let mut reply = PingReply::default();
    for line in output.lines() {
        let lower = line.to_lowercase();
        let is_reply = lower.contains("reply from") || lower.contains("ответ от");
        if !is_reply {
            continue;
        }
        let expired = lower.contains("ttl expired")
            || lower.contains("ttl истек")
            || lower.contains("ttl истёк")
            || lower.contains("срок жизни")
            || lower.contains("время жизни");
        let reached = !expired && (lower.contains("ttl=") || lower.contains("ttl ="));
        if !expired && !reached {
            continue;
        }
        reply.ttl_expired = expired;
        reply.reached = reached;
        reply.ip = extract_ip_from_ping_line(line);
        reply.rtt_ms = extract_rtt_ms(&lower);
        if reply.reached || reply.ttl_expired {
            return reply;
        }
    }
    reply
}

fn extract_ip_from_ping_line(line: &str) -> Option<String> {
    // Отбрасываем всё до "from"/"от" (в нижнем регистре ищем маркер).
    let lower = line.to_lowercase();
    let start = lower
        .find("reply from")
        .map(|pos| pos + "reply from".len())
        .or_else(|| lower.find("ответ от").map(|pos| pos + "ответ от".len()))?;
    let rest = line.get(start..).unwrap_or("");
    for raw_token in rest.split_whitespace() {
        let token = raw_token
            .trim_matches(|ch: char| matches!(ch, ':' | ',' | ';' | '[' | ']' | '(' | ')' | '.'));
        if let Ok(ip) = token.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }
    None
}

fn extract_rtt_ms(lower_line: &str) -> Option<u32> {
    const MARKERS: [&str; 6] = ["time=", "time<", "time =", "время=", "время<", "время ="];
    for marker in MARKERS {
        let Some(position) = lower_line.find(marker) else {
            continue;
        };
        let rest = &lower_line[position + marker.len()..];
        let digits: String = rest
            .trim_start()
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        if let Ok(ms) = digits.parse::<u32>() {
            return Some(ms);
        }
    }
    None
}

/// Выполняет traceroute через `ping.exe -i <ttl>` с инъектируемым раннером.
///
/// Суммарное время ограничено `total_timeout`; при исчерпании бюджета
/// оставшиеся прыжки не выполняются. Отсутствие ответа на прыжок даёт
/// `timed_out = true` с `ip = None`.
pub fn traceroute_with_runner(
    runner: &dyn CommandRunner,
    host: &str,
    max_hops: u8,
    per_hop_timeout: Duration,
    total_timeout: Duration,
) -> Vec<TracerouteHop> {
    let host = host.trim();
    if host.is_empty() || max_hops == 0 {
        return Vec::new();
    }
    let started = Instant::now();
    let deadline = started + total_timeout;
    let hop_wait_ms = u32::try_from(per_hop_timeout.as_millis())
        .unwrap_or(u32::MAX)
        .clamp(100, 5000);
    let mut hops = Vec::new();
    for ttl in 1..=max_hops {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let ttl_text = ttl.to_string();
        let remaining_ms = u32::try_from(deadline.saturating_duration_since(now).as_millis())
            .unwrap_or(u32::MAX)
            .max(1);
        let effective_wait = hop_wait_ms.min(remaining_ms).to_string();
        let output = runner.run(
            "ping.exe",
            &["-n", "1", "-w", &effective_wait, "-i", &ttl_text, host],
        );
        let Ok(output) = output else {
            hops.push(TracerouteHop {
                hop: ttl,
                ip: None,
                rtt_ms: None,
                timed_out: true,
            });
            continue;
        };
        let reply = parse_ping_reply(&output.stdout);
        if let Some(ip) = reply.ip {
            let reached = reply.reached;
            hops.push(TracerouteHop {
                hop: ttl,
                ip: Some(ip),
                rtt_ms: reply.rtt_ms,
                timed_out: false,
            });
            if reached {
                break;
            }
        } else {
            hops.push(TracerouteHop {
                hop: ttl,
                ip: None,
                rtt_ms: None,
                timed_out: true,
            });
        }
    }
    hops
}

/// Системный traceroute с таймаутами по умолчанию (≤ 15 с суммарно).
pub fn traceroute(host: &str) -> Vec<TracerouteHop> {
    let command_timeout = DEFAULT_TRACEROUTE_HOP_TIMEOUT + Duration::from_millis(800);
    let runner = SystemCommandRunner::new(command_timeout);
    traceroute_with_runner(
        &runner,
        host,
        DEFAULT_TRACEROUTE_MAX_HOPS,
        DEFAULT_TRACEROUTE_HOP_TIMEOUT,
        DEFAULT_TRACEROUTE_TOTAL_TIMEOUT,
    )
}

// ---------------------------------------------------------------------------
// T6.1.2: системные примитивы пинга (ICMP/TCP/HTTP) и `SystemPingBackend`.
// ---------------------------------------------------------------------------

/// ICMP echo до IP-адреса с возвратом RTT в миллисекундах (`f64`).
///
/// Обёртка над [`ping_ip`]: `None` — таймаут/нет ответа/ICMP недоступен.
pub fn icmp_ping_rtt(ip: &IpAddr, timeout: Duration) -> Option<f64> {
    ping_ip(*ip, timeout).map(f64::from)
}

/// Резолвит хост в IP-адреса с фильтром семейства (`Any` — сначала IPv4,
/// затем IPv6, чтобы не зависать на сломанном IPv6).
///
/// Литералы IP возвращаются сразу (с проверкой семейства); DNS-резолв
/// ограничен `timeout` и выполняется в отдельном потоке (никогда не паникует).
fn resolve_hosts_family(
    host: &str,
    family: ProbeFamily,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("пустой хост".to_owned());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let matches = match family {
            ProbeFamily::V4 => ip.is_ipv4(),
            ProbeFamily::V6 => ip.is_ipv6(),
            ProbeFamily::Any => true,
        };
        return if matches {
            Ok(vec![ip])
        } else {
            Err("адрес не соответствует семейству".to_owned())
        };
    }
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let addrs: Vec<IpAddr> = (host_owned.as_str(), 0u16)
            .to_socket_addrs()
            .map(|iter| iter.map(|address| address.ip()).collect())
            .unwrap_or_default();
        let _ = tx.send(addrs);
    });
    let wait = if timeout.is_zero() {
        Duration::from_millis(100)
    } else {
        timeout
    };
    let addrs = rx
        .recv_timeout(wait)
        .map_err(|_| "таймаут DNS".to_owned())?;
    let filtered: Vec<IpAddr> = match family {
        ProbeFamily::V4 => addrs.into_iter().filter(IpAddr::is_ipv4).collect(),
        ProbeFamily::V6 => addrs.into_iter().filter(IpAddr::is_ipv6).collect(),
        ProbeFamily::Any => {
            let mut ordered: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv4).collect();
            if ordered.is_empty() {
                ordered = addrs.into_iter().filter(IpAddr::is_ipv6).collect();
            }
            ordered
        }
    };
    if filtered.is_empty() {
        Err("не удалось определить адрес".to_owned())
    } else {
        Ok(filtered)
    }
}

/// Резолвит хост в первый IP нужного семейства (см. [`resolve_hosts_family`]).
pub fn resolve_host_family(host: &str, family: ProbeFamily, timeout: Duration) -> Option<IpAddr> {
    resolve_hosts_family(host, family, timeout)
        .ok()
        .and_then(|addrs| addrs.into_iter().next())
}

/// TCP connect RTT (`TcpStream::connect_timeout`) до `host:port`, мс.
///
/// Адреса резолвятся с фильтром семейства и перебираются по очереди в рамках
/// общего таймаута. Возвращает время установления соединения (0.01 мс) или
/// безопасную ошибку без секретов.
pub fn tcp_connect_rtt(
    host: &str,
    port: u16,
    family: ProbeFamily,
    timeout: Duration,
) -> Result<f64, String> {
    if port == 0 {
        return Err("некорректный порт".to_owned());
    }
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if !valid_probe_host(host) {
        return Err("некорректный хост".to_owned());
    }
    let timeout = if timeout.is_zero() {
        Duration::from_millis(100)
    } else {
        timeout
    };
    let deadline = Instant::now() + timeout;
    let addrs = resolve_hosts_family(host, family, timeout)?;
    let mut last_error = String::from("не удалось подключиться");
    for ip in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_error = "таймаут TCP".to_owned();
            break;
        }
        let started = Instant::now();
        match TcpStream::connect_timeout(&SocketAddr::new(ip, port), remaining) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                return Ok((elapsed_ms * 100.0).round() / 100.0);
            }
            Err(error) => {
                last_error = match error.kind() {
                    std::io::ErrorKind::TimedOut => "таймаут TCP".to_owned(),
                    std::io::ErrorKind::ConnectionRefused => "соединение отклонено".to_owned(),
                    _ => "ошибка TCP-подключения".to_owned(),
                };
            }
        }
    }
    Err(last_error)
}

/// Маркер строки таймингов `curl.exe -w` для HTTP-пинга.
const CURL_PING_MARKER: &str = "__PEREHOD_PING__";
/// Формат `-w` для HTTP-пинга: `http_code|time_starttransfer|time_total|time_connect|remote_ip`.
const CURL_PING_FORMAT: &str = "__PEREHOD_PING__|%{http_code}|%{time_starttransfer}|%{time_total}|%{time_connect}|%{remote_ip}\n";

/// Проверяет хост/IP цели зонда (без пробелов, управляющих символов и URL).
fn valid_probe_host(host: &str) -> bool {
    !host.is_empty()
        && host.chars().count() <= 255
        && !host.starts_with('-')
        && !host.contains("://")
        && !host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn duration_to_u32_ms(timeout: Duration, default_ms: u32, min: u32, max: u32) -> u32 {
    if timeout.is_zero() {
        return default_ms;
    }
    let millis = timeout.as_millis();
    u32::try_from(millis).unwrap_or(u32::MAX).clamp(min, max)
}

fn format_curl_seconds(millis: u32) -> String {
    format!("{:.3}", f64::from(millis) / 1000.0)
}

fn validate_http_ping_url(url: &str) -> Result<(), String> {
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

fn build_curl_ping_args(
    url: &str,
    family: ProbeFamily,
    timeout_ms: u32,
) -> Result<Vec<String>, String> {
    validate_http_ping_url(url)?;
    let timeout_ms = timeout_ms.clamp(100, 30_000);
    let connect_ms = timeout_ms.min(3000);
    let mut args: Vec<String> = vec!["-sS".to_owned()];
    match family {
        ProbeFamily::V4 => args.push("-4".to_owned()),
        ProbeFamily::V6 => args.push("-6".to_owned()),
        ProbeFamily::Any => {}
    }
    args.extend([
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
        "-w".to_owned(),
        CURL_PING_FORMAT.to_owned(),
        "--url".to_owned(),
        url.trim().to_owned(),
    ]);
    Ok(args)
}

fn classify_curl_ping_exit(status: Option<i32>) -> String {
    match status {
        Some(6) => "DNS не разрешён".to_owned(),
        Some(7) => "TCP-соединение не установлено".to_owned(),
        Some(28) => "таймаут HTTP".to_owned(),
        Some(code @ (35 | 51 | 53 | 54 | 58 | 59 | 60 | 64 | 66 | 77 | 80 | 82 | 83 | 90 | 91)) => {
            format!("ошибка TLS (curl {code})")
        }
        Some(code) => format!("ошибка curl (код {code})"),
        None => "curl завершился аварийно".to_owned(),
    }
}

fn parse_seconds_field_ms(value: &str) -> Option<f64> {
    if value.is_empty() {
        return None;
    }
    let seconds: f64 = value.parse().ok()?;
    if seconds.is_finite() && seconds >= 0.0 {
        Some(seconds * 1000.0)
    } else {
        None
    }
}

fn parse_curl_ping_output(stdout: &str, status: Option<i32>) -> Result<f64, String> {
    if status != Some(0) {
        return Err(classify_curl_ping_exit(status));
    }
    let Some(line) = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with(CURL_PING_MARKER))
    else {
        return Err("нет таймингов ответа".to_owned());
    };
    let rest = line[CURL_PING_MARKER.len()..].trim_start_matches('|');
    let fields: Vec<&str> = rest.split('|').collect();
    let field = |index: usize| fields.get(index).map(|value| value.trim()).unwrap_or("");
    let code = field(0);
    let code_ok = code
        .parse::<u16>()
        .map(|value| (100..=599).contains(&value))
        .unwrap_or(false);
    if !code_ok {
        return Err("нет HTTP-ответа".to_owned());
    }
    let ttfb = parse_seconds_field_ms(field(1));
    let total = parse_seconds_field_ms(field(2));
    match ttfb.or(total) {
        Some(ms) if ms.is_finite() && ms >= 0.0 => Ok((ms * 100.0).round() / 100.0),
        _ => Err("нет таймингов ответа".to_owned()),
    }
}

fn http_probe_rtt_with_runner(
    runner: &dyn CommandRunner,
    url: &str,
    family: ProbeFamily,
    timeout_ms: u32,
) -> Result<f64, String> {
    let args = build_curl_ping_args(url, family, timeout_ms)?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner.run("curl.exe", &arg_refs) {
        Ok(output) => parse_curl_ping_output(&output.stdout, output.status),
        Err(CommandError::Timeout { .. }) => Err("таймаут HTTP".to_owned()),
        Err(CommandError::Spawn { .. }) => Err("не удалось запустить curl.exe".to_owned()),
        Err(CommandError::Wait { .. }) => Err("ошибка выполнения curl.exe".to_owned()),
    }
}

/// HTTP(S)-пинг через `curl.exe`: время до первого байта ответа (TTFB), мс.
///
/// GET без следования редиректам и без системного прокси, `-4`/`-6` по
/// семейству, таймауты `--connect-timeout`/`--max-time`. Любой HTTP-статус
/// 100..=599 считается ответом (сервер достижим); ошибки curl возвращаются
/// безопасной строкой без URL/секретов.
pub fn http_probe_rtt(url: &str, family: ProbeFamily, timeout: Duration) -> Result<f64, String> {
    let timeout_ms = duration_to_u32_ms(timeout, 1500, 100, 30_000);
    let command_timeout = Duration::from_millis(u64::from(timeout_ms) + 1500);
    let runner = SystemCommandRunner::new(command_timeout);
    http_probe_rtt_with_runner(&runner, url, family, timeout_ms)
}

/// Системный бэкенд пинга для `perehod_core::ping::run_ping_targets`:
/// ICMP (`IcmpSendEcho2`/`Icmp6SendEcho2`), TCP connect (`TcpStream`),
/// HTTP TTFB (`curl.exe -w`), шлюз по умолчанию из таблицы маршрутов.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPingBackend;

impl SystemPingBackend {
    /// Создаёт системный бэкенд пинга.
    pub fn new() -> Self {
        Self
    }
}

impl PingBackend for SystemPingBackend {
    fn icmp(
        &mut self,
        host: &str,
        family: ProbeFamily,
        timeout_ms: u32,
    ) -> Result<Option<f64>, String> {
        let timeout_ms = timeout_ms.clamp(50, 5000);
        let timeout = Duration::from_millis(u64::from(timeout_ms));
        let started = Instant::now();
        let Some(ip) = resolve_host_family(host, family, timeout) else {
            return Err("не удалось определить адрес".to_owned());
        };
        // Резолв и ICMP echo делят один таймаут, чтобы бюджет ядра не превышался.
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining < Duration::from_millis(10) {
            return Ok(None);
        }
        // Ok(None) — ICMP не ответил/недоступен: для не-шлюза ядро сделает
        // fallback на TCP.
        Ok(icmp_ping_rtt(&ip, remaining))
    }

    fn tcp(
        &mut self,
        host: &str,
        port: u16,
        family: ProbeFamily,
        timeout_ms: u32,
    ) -> Result<f64, String> {
        let timeout = Duration::from_millis(u64::from(timeout_ms.clamp(50, 30_000)));
        tcp_connect_rtt(host, port, family, timeout)
    }

    fn http(&mut self, url: &str, family: ProbeFamily, timeout_ms: u32) -> Result<f64, String> {
        let timeout = Duration::from_millis(u64::from(timeout_ms.clamp(50, 30_000)));
        http_probe_rtt(url, family, timeout)
    }

    fn resolve_gateway(&mut self, family: ProbeFamily) -> Option<String> {
        let address_family = match family {
            ProbeFamily::V6 => AF_INET6,
            ProbeFamily::Any | ProbeFamily::V4 => AF_INET,
        };
        default_gateways(address_family).into_iter().next()
    }

    fn resolve_host(&mut self, host: &str, family: ProbeFamily) -> Option<IpAddr> {
        resolve_host_family(host, family, Duration::from_millis(1500))
    }
}

// ---------------------------------------------------------------------------
// T6.1.4: PMTU (`ping -f -l`) и `tracert -d` — системные бэкенды.
// ---------------------------------------------------------------------------

/// Таймаут одного хопа `tracert -w` по умолчанию, мс.
pub const DEFAULT_TRACERT_HOP_TIMEOUT_MS: u32 = 700;
/// Максимум хопов `tracert -h` по умолчанию.
pub const DEFAULT_TRACERT_MAX_HOPS: u8 = 12;
/// Общий лимит времени процесса `tracert.exe` (бюджет §5.3: ≤ 15 с).
pub const DEFAULT_TRACERT_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Максимальный payload `ping -l` (IPv4).
const PING_DF_MAX_PAYLOAD: u32 = 65_500;

fn build_ping_df_args(payload_bytes: u32, timeout_ms: u32, host: &str) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "1".to_owned(),
        "-w".to_owned(),
        timeout_ms.to_string(),
        "-f".to_owned(),
        "-l".to_owned(),
        payload_bytes.to_string(),
        host.to_owned(),
    ]
}

fn ping_df_payload_with_runner(
    runner: &dyn CommandRunner,
    host: &str,
    payload_bytes: u32,
    timeout_ms: u32,
) -> Result<bool, String> {
    let host = host.trim();
    if !valid_probe_host(host) {
        return Err("некорректный хост".to_owned());
    }
    if payload_bytes == 0 || payload_bytes > PING_DF_MAX_PAYLOAD {
        return Err("некорректный размер пакета".to_owned());
    }
    let timeout_ms = timeout_ms.clamp(100, 5000);
    let args = build_ping_df_args(payload_bytes, timeout_ms, host);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner.run("ping.exe", &arg_refs) {
        // ping.exe: код 0 — хотя бы один ответ; 1 — фрагментация запрещена
        // (DF) или нет ответа. Таймаут процесса/ошибка запуска — Err.
        Ok(output) => Ok(output.status == Some(0)),
        Err(CommandError::Timeout { .. }) => Err("таймаут ping.exe".to_owned()),
        Err(CommandError::Spawn { .. }) => Err("не удалось запустить ping.exe".to_owned()),
        Err(CommandError::Wait { .. }) => Err("ошибка выполнения ping.exe".to_owned()),
    }
}

/// Проверка IPv4 PMTU-пробы: проходит ли `ping.exe -f -l <payload>` (DF) до
/// `host` за `timeout` (без прав администратора).
///
/// `Ok(true)` — ответ получен; `Ok(false)` — фрагментация запрещена/нет
/// ответа; `Err` — `ping.exe` не запустился/таймаут процесса.
pub fn ping_df_payload(host: &str, payload_bytes: u32, timeout: Duration) -> Result<bool, String> {
    let timeout_ms = duration_to_u32_ms(timeout, 600, 100, 5000);
    let command_timeout = Duration::from_millis(u64::from(timeout_ms) + 1500);
    let runner = SystemCommandRunner::new(command_timeout);
    ping_df_payload_with_runner(&runner, host, payload_bytes, timeout_ms)
}

/// Системный бэкенд PMTU: `ping.exe -f -l` (IPv4, DF), без администратора.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPmtuBackend;

impl SystemPmtuBackend {
    /// Создаёт системный бэкенд PMTU.
    pub fn new() -> Self {
        Self
    }
}

impl PmtuBackend for SystemPmtuBackend {
    fn probe_icmp_df(
        &mut self,
        host: &str,
        payload_bytes: u32,
        timeout_ms: u32,
    ) -> Result<bool, String> {
        ping_df_payload(
            host,
            payload_bytes,
            Duration::from_millis(u64::from(timeout_ms.max(1))),
        )
    }
}

fn build_tracert_args(target: &str, max_hops: u8, hop_timeout_ms: u32) -> Vec<String> {
    vec![
        "-d".to_owned(),
        "-h".to_owned(),
        max_hops.to_string(),
        "-w".to_owned(),
        hop_timeout_ms.to_string(),
        "-4".to_owned(),
        target.to_owned(),
    ]
}

fn tracert_total_timeout_ms(max_hops: u8, hop_timeout_ms: u32) -> u64 {
    let worst = u64::from(max_hops) * 3 * u64::from(hop_timeout_ms) + 2000;
    let limit = DEFAULT_TRACERT_TOTAL_TIMEOUT.as_millis() as u64;
    worst.min(limit).max(1000)
}

fn tracert_with_runner(
    runner: &dyn CommandRunner,
    target: &str,
    max_hops: u8,
    hop_timeout_ms: u32,
) -> Result<String, String> {
    let target = target.trim();
    if !valid_probe_host(target) {
        return Err("некорректная цель".to_owned());
    }
    let hops = max_hops.clamp(1, 30);
    let hop_ms = hop_timeout_ms.clamp(100, 2000);
    let args = build_tracert_args(target, hops, hop_ms);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner.run("tracert.exe", &arg_refs) {
        Ok(output) if output.success() => Ok(output.stdout),
        Ok(output) => Err(format!("tracert exit {:?}", output.status)),
        Err(CommandError::Timeout { .. }) => Err("таймаут tracert".to_owned()),
        Err(CommandError::Spawn { .. }) => Err("не удалось запустить tracert.exe".to_owned()),
        Err(CommandError::Wait { .. }) => Err("ошибка выполнения tracert.exe".to_owned()),
    }
}

/// Сырой вывод `tracert.exe -d -h <max_hops> -w <hop_timeout_ms> -4 <target>`.
///
/// Общий таймаут процесса — не больше [`DEFAULT_TRACERT_TOTAL_TIMEOUT`] (15 с).
/// Ошибки возвращаются безопасной строкой (без stderr/секретов).
pub fn tracert_raw(target: &str, max_hops: u8, hop_timeout_ms: u32) -> Result<String, String> {
    let hops = max_hops.clamp(1, 30);
    let hop_ms = hop_timeout_ms.clamp(100, 2000);
    let total_ms = tracert_total_timeout_ms(hops, hop_ms);
    let runner = SystemCommandRunner::new(Duration::from_millis(total_ms));
    tracert_with_runner(&runner, target, hops, hop_ms)
}

/// Системный бэкенд трассировки: `tracert.exe -d` (без DNS-резолва имён хопов).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTracerouteBackend;

impl SystemTracerouteBackend {
    /// Создаёт системный бэкенд трассировки.
    pub fn new() -> Self {
        Self
    }
}

impl TracerouteBackend for SystemTracerouteBackend {
    fn tracert(
        &mut self,
        target: &str,
        max_hops: u8,
        hop_timeout_ms: u32,
    ) -> Result<String, String> {
        tracert_raw(target, max_hops, hop_timeout_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{CommandError, CommandOutput};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[test]
    fn ssid_and_bssid_helpers() {
        assert_eq!(ssid_to_string(b"HomeNet\0\0", 7), "HomeNet");
        assert_eq!(ssid_to_string(b"abc", 32), "abc");
        assert_eq!(ssid_to_string(b"abc", 0), "");
        let hash = bssid_hash_from_mac(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), "sha256:".len() + 64);
        assert_eq!(
            hash,
            bssid_hash_from_mac(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        );
    }

    #[test]
    fn parse_ping_reply_english_and_russian() {
        let star = parse_ping_reply("Reply from 10.0.0.1: TTL expired in transit.\n");
        assert!(star.ttl_expired);
        assert!(!star.reached);
        assert_eq!(star.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(star.rtt_ms, None);

        let expired_ru = "Ответ от 192.168.1.1: число байт=32 время=4мс TTL=1\nПревышен срок жизни (TTL) при передаче.";
        let reply = parse_ping_reply(expired_ru);
        assert!(reply.ttl_expired || reply.reached);
        // Строка "Ответ от" с TTL=1 и временем — разбирается как ответ.
        assert_eq!(reply.ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(reply.rtt_ms, Some(4));

        let reached_en = "Reply from 8.8.8.8: bytes=32 time=12ms TTL=117\n";
        let reply = parse_ping_reply(reached_en);
        assert!(reply.reached);
        assert!(!reply.ttl_expired);
        assert_eq!(reply.ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(reply.rtt_ms, Some(12));

        let reached_ru = "Ответ от 8.8.8.8: число байт=32 время=15мс TTL=57\n";
        let reply = parse_ping_reply(reached_ru);
        assert!(reply.reached);
        assert_eq!(reply.rtt_ms, Some(15));

        let timeout =
            parse_ping_reply("Request timed out.\nПревышен интервал ожидания для запроса.\n");
        assert!(!timeout.reached);
        assert!(!timeout.ttl_expired);
        assert_eq!(timeout.ip, None);
        assert_eq!(timeout.rtt_ms, None);
    }

    #[test]
    fn parse_ping_reply_ttl_expired_russian_phrase() {
        let expired = "Ответ от 10.1.1.1: TTL истек при передаче.\n";
        let reply = parse_ping_reply(expired);
        assert!(reply.ttl_expired);
        assert!(!reply.reached);
        assert_eq!(reply.ip.as_deref(), Some("10.1.1.1"));
    }

    struct MockRunner {
        responses: Mutex<VecDeque<Result<CommandOutput, CommandError>>>,
        calls: Mutex<Vec<String>>,
    }

    impl MockRunner {
        fn new(responses: Vec<Result<CommandOutput, CommandError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
            self.calls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("{program} {}", args.join(" ")));
            self.responses
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .unwrap_or_else(|| {
                    Err(CommandError::Wait {
                        program: program.to_owned(),
                        message: "нет ответа".to_owned(),
                    })
                })
        }
    }

    fn ping_output(line: &str) -> Result<CommandOutput, CommandError> {
        Ok(CommandOutput {
            status: Some(0),
            stdout: line.to_owned(),
            stderr: String::new(),
        })
    }

    #[test]
    fn traceroute_with_runner_parses_hops_and_stops_at_destination() {
        let runner = MockRunner::new(vec![
            ping_output("Reply from 192.168.1.1: TTL expired in transit.\r\n"),
            ping_output("Reply from 10.20.30.40: TTL expired in transit.\r\n"),
            ping_output("Reply from 8.8.8.8: bytes=32 time=18ms TTL=117\r\n"),
        ]);
        let hops = traceroute_with_runner(
            &runner,
            "8.8.8.8",
            10,
            Duration::from_millis(200),
            Duration::from_secs(15),
        );
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].hop, 1);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert!(!hops[0].timed_out);
        assert_eq!(hops[1].hop, 2);
        assert_eq!(hops[1].ip.as_deref(), Some("10.20.30.40"));
        assert_eq!(hops[2].hop, 3);
        assert_eq!(hops[2].ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(hops[2].rtt_ms, Some(18));
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].starts_with("ping.exe -n 1 -w 200 -i 1 8.8.8.8"));
        assert!(calls[2].contains("-i 3 8.8.8.8"));
    }

    #[test]
    fn traceroute_handles_unknown_hops_and_runner_errors() {
        let runner = MockRunner::new(vec![
            ping_output("Request timed out.\r\n"),
            Err(CommandError::Timeout {
                program: "ping.exe".to_owned(),
                timeout_ms: 200,
            }),
            ping_output("Reply from 8.8.4.4: bytes=32 time=25ms TTL=55\r\n"),
        ]);
        let hops = traceroute_with_runner(
            &runner,
            "example.com",
            5,
            Duration::from_millis(200),
            Duration::from_secs(15),
        );
        assert_eq!(hops.len(), 3);
        assert!(hops[0].timed_out);
        assert_eq!(hops[0].ip, None);
        assert!(hops[1].timed_out);
        assert!(!hops[2].timed_out);
        assert_eq!(hops[2].ip.as_deref(), Some("8.8.4.4"));
    }

    struct SlowRunner {
        calls: Mutex<usize>,
    }

    impl CommandRunner for SlowRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
            *self.calls.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            std::thread::sleep(Duration::from_millis(10));
            Ok(CommandOutput {
                status: Some(0),
                stdout: "Reply from 10.0.0.1: TTL expired in transit.\r\n".to_owned(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn traceroute_respects_total_budget() {
        let runner = SlowRunner {
            calls: Mutex::new(0),
        };
        let hops = traceroute_with_runner(
            &runner,
            "8.8.8.8",
            10,
            Duration::from_millis(500),
            Duration::from_millis(5),
        );
        // Первый прыжок занял больше бюджета; второй не запускается.
        assert_eq!(hops.len(), 1);
        assert_eq!(*runner.calls.lock().unwrap_or_else(|e| e.into_inner()), 1);
    }

    #[test]
    fn oui_from_mac_bytes_formats_lowercase_hex() {
        assert_eq!(oui_from_mac_bytes(&[0xAA, 0xBB, 0xCC]), "aa-bb-cc");
        assert_eq!(oui_from_mac_bytes(&[0x00, 0x0F, 0x42]), "00-0f-42");
    }

    #[test]
    fn system_network_info_is_cheap_for_watcher_polling() {
        // Прогрев (первый вызов может подгружать wlanapi/iphlpapi).
        let _ = system_network_info();
        let started = Instant::now();
        for _ in 0..10 {
            let info = system_network_info();
            let _ = info.has_up_interface();
        }
        let elapsed = started.elapsed();
        eprintln!(
            "system_network_info: 10 вызовов за {elapsed:?} (в среднем {:?})",
            elapsed / 10
        );
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    fn system_network_info_is_read_only_and_safe() {
        // Read-only: вызов не меняет систему и не паникует даже без сети.
        let info = system_network_info();
        let _ = info.has_up_interface();
        let _ = info.primary_gateway_v4();
        // ICMP до заведомо недоступного адреса не паникует и укладывается в таймаут.
        let started = Instant::now();
        let _ = icmp_ping("192.0.2.1", Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn resolve_host_family_handles_literals_and_filters() {
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(
            resolve_host_family("127.0.0.1", ProbeFamily::Any, Duration::from_millis(200)),
            Some(v4)
        );
        assert_eq!(
            resolve_host_family("127.0.0.1", ProbeFamily::V4, Duration::from_millis(200)),
            Some(v4)
        );
        assert_eq!(
            resolve_host_family("127.0.0.1", ProbeFamily::V6, Duration::from_millis(200)),
            None
        );
        assert_eq!(
            resolve_host_family("[::1]", ProbeFamily::V6, Duration::from_millis(200)),
            Some(v6)
        );
        assert_eq!(
            resolve_host_family("::1", ProbeFamily::V4, Duration::from_millis(200)),
            None
        );
        assert_eq!(
            resolve_host_family("", ProbeFamily::Any, Duration::from_millis(200)),
            None
        );
        // localhost резолвится из hosts; для Any предпочитаем IPv4.
        let localhost = resolve_host_family("localhost", ProbeFamily::Any, Duration::from_secs(2));
        assert!(localhost.is_some_and(|ip| ip.is_ipv4()));
    }

    #[test]
    fn tcp_connect_rtt_loopback_and_errors() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let rtt = tcp_connect_rtt(
            "127.0.0.1",
            port,
            ProbeFamily::V4,
            Duration::from_millis(500),
        )
        .expect("loopback connect");
        assert!((0.0..500.0).contains(&rtt), "rtt={rtt}");
        drop(listener);
        assert!(tcp_connect_rtt(
            "127.0.0.1",
            port,
            ProbeFamily::V4,
            Duration::from_millis(200)
        )
        .is_err());
        assert!(tcp_connect_rtt(
            "127.0.0.1",
            port,
            ProbeFamily::V6,
            Duration::from_millis(200)
        )
        .is_err());
        assert!(
            tcp_connect_rtt("127.0.0.1", 0, ProbeFamily::V4, Duration::from_millis(200)).is_err()
        );
        assert!(
            tcp_connect_rtt("bad host", 443, ProbeFamily::V4, Duration::from_millis(200)).is_err()
        );
    }

    #[test]
    fn icmp_ping_rtt_unreachable_respects_timeout() {
        let started = Instant::now();
        let unreachable =
            icmp_ping_rtt(&"192.0.2.1".parse().expect("ip"), Duration::from_millis(60));
        assert!(unreachable.is_none());
        assert!(started.elapsed() < Duration::from_secs(3));
        // Loopback не обязан отвечать в изолированной среде, но не паникует.
        let _ = icmp_ping_rtt(
            &"127.0.0.1".parse().expect("ip"),
            Duration::from_millis(200),
        );
    }

    #[test]
    fn http_curl_ping_args_and_fixture_parser() {
        let args =
            build_curl_ping_args("https://example.com/", ProbeFamily::V4, 1200).expect("args");
        assert_eq!(args.first().map(String::as_str), Some("-sS"));
        assert!(args.contains(&"-4".to_owned()));
        let flag = |name: &str, list: &[String]| {
            let pos = list.iter().position(|arg| arg == name).expect(name);
            list[pos + 1].clone()
        };
        assert_eq!(flag("--noproxy", &args), "*");
        assert_eq!(flag("--max-time", &args), "1.200");
        assert_eq!(flag("--connect-timeout", &args), "1.200");
        assert_eq!(flag("-w", &args), CURL_PING_FORMAT);
        assert_eq!(flag("--url", &args), "https://example.com/");

        let args_v6 =
            build_curl_ping_args("https://example.com/", ProbeFamily::V6, 2500).expect("args v6");
        assert!(args_v6.contains(&"-6".to_owned()));
        assert_eq!(flag("--connect-timeout", &args_v6), "2.500");
        let args_any = build_curl_ping_args("http://example.com/", ProbeFamily::Any, 10_000)
            .expect("args any");
        assert!(!args_any.contains(&"-4".to_owned()));
        assert!(!args_any.contains(&"-6".to_owned()));
        assert_eq!(flag("--connect-timeout", &args_any), "3.000");
        assert_eq!(flag("--max-time", &args_any), "10.000");

        assert!(build_curl_ping_args("ftp://example.com/", ProbeFamily::Any, 1000).is_err());
        assert!(
            build_curl_ping_args("https://user:pass@example.com/", ProbeFamily::Any, 1000).is_err()
        );
        assert!(build_curl_ping_args("https://example.com/a b", ProbeFamily::Any, 1000).is_err());
        assert!(build_curl_ping_args("http://", ProbeFamily::Any, 1000).is_err());

        // Фикстура S3: TTFB 0.513347 с → 513.35 мс.
        let stdout = "__PEREHOD_PING__|200|0.513347|0.513406|0.284519|8.6.112.1\n";
        assert_eq!(parse_curl_ping_output(stdout, Some(0)).unwrap(), 513.35);
        assert_eq!(
            parse_curl_ping_output(
                "__PEREHOD_PING__|403|0.100|0.120|0.050|203.0.113.1\n",
                Some(0)
            )
            .unwrap(),
            100.0
        );
        assert!(parse_curl_ping_output("__PEREHOD_PING__|000|0|0|0|\n", Some(0)).is_err());
        assert!(parse_curl_ping_output("garbage", Some(0)).is_err());
        assert_eq!(
            parse_curl_ping_output("", Some(28)).unwrap_err(),
            "таймаут HTTP"
        );
        assert_eq!(
            parse_curl_ping_output("", Some(6)).unwrap_err(),
            "DNS не разрешён"
        );
        assert!(parse_curl_ping_output("", Some(35))
            .unwrap_err()
            .contains("TLS"));
        assert!(parse_curl_ping_output(stdout, Some(28)).is_err());

        let runner = MockRunner::new(vec![Ok(CommandOutput {
            status: Some(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        })]);
        let rtt =
            http_probe_rtt_with_runner(&runner, "https://example.com/", ProbeFamily::V4, 1200)
                .expect("http rtt");
        assert_eq!(rtt, 513.35);
        let calls = runner.calls.lock().unwrap();
        assert!(calls[0].starts_with("curl.exe -sS -4 --globoff --noproxy *"));
        assert!(calls[0].contains("--url https://example.com/"));
    }

    #[test]
    fn ping_df_payload_args_and_exit_codes() {
        let reply = |status: Option<i32>, stdout: &str| {
            Ok(CommandOutput {
                status,
                stdout: stdout.to_owned(),
                stderr: String::new(),
            })
        };
        let runner = MockRunner::new(vec![
            reply(
                Some(0),
                "Reply from 1.1.1.1: bytes=1472 time=28ms TTL=59\r\n",
            ),
            reply(Some(1), "Packet needs to be fragmented but DF set.\r\n"),
            Err(CommandError::Spawn {
                program: "ping.exe".to_owned(),
                message: "нет".to_owned(),
            }),
            Err(CommandError::Timeout {
                program: "ping.exe".to_owned(),
                timeout_ms: 600,
            }),
        ]);
        assert!(ping_df_payload_with_runner(&runner, "1.1.1.1", 1472, 600).unwrap());
        assert!(!ping_df_payload_with_runner(&runner, "1.1.1.1", 1500, 600).unwrap());
        assert!(ping_df_payload_with_runner(&runner, "1.1.1.1", 1472, 600).is_err());
        assert!(ping_df_payload_with_runner(&runner, "1.1.1.1", 1472, 600).is_err());
        {
            let calls = runner.calls.lock().unwrap();
            assert_eq!(calls[0], "ping.exe -n 1 -w 600 -f -l 1472 1.1.1.1");
            assert_eq!(calls[1], "ping.exe -n 1 -w 600 -f -l 1500 1.1.1.1");
            assert_eq!(calls.len(), 4);
        }
        // Валидация до запуска процесса.
        assert!(ping_df_payload_with_runner(&runner, "bad host", 1472, 600).is_err());
        assert!(ping_df_payload_with_runner(&runner, "1.1.1.1", 0, 600).is_err());
        assert_eq!(runner.calls.lock().unwrap().len(), 4);
    }

    #[test]
    fn tracert_runner_args_and_errors() {
        let runner = MockRunner::new(vec![
            Ok(CommandOutput {
                status: Some(0),
                stdout: "  1    <1 ms    <1 ms    <1 ms  192.168.0.1\r\nTrace complete.\r\n"
                    .to_owned(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status: Some(1),
                stdout: String::new(),
                stderr: String::new(),
            }),
            Err(CommandError::Timeout {
                program: "tracert.exe".to_owned(),
                timeout_ms: 15_000,
            }),
        ]);
        let raw = tracert_with_runner(&runner, "1.1.1.1", 8, 700).unwrap();
        assert!(raw.contains("192.168.0.1"));
        assert_eq!(
            tracert_with_runner(&runner, "1.1.1.1", 8, 700).unwrap_err(),
            "tracert exit Some(1)"
        );
        assert_eq!(
            tracert_with_runner(&runner, "1.1.1.1", 8, 700).unwrap_err(),
            "таймаут tracert"
        );
        {
            let calls = runner.calls.lock().unwrap();
            assert_eq!(calls[0], "tracert.exe -d -h 8 -w 700 -4 1.1.1.1");
            assert_eq!(calls.len(), 3);
        }
        assert!(tracert_with_runner(&runner, "bad target", 8, 700).is_err());
        assert_eq!(runner.calls.lock().unwrap().len(), 3);

        // Общий таймаут процесса ограничен 15 с.
        assert_eq!(tracert_total_timeout_ms(12, 700), 15_000);
        assert_eq!(tracert_total_timeout_ms(2, 500), 5000);
        assert_eq!(tracert_total_timeout_ms(30, 2000), 15_000);
    }

    #[test]
    fn system_ping_pmtu_trace_backends_smoke() {
        let mut ping = SystemPingBackend::new();
        assert_eq!(
            ping.resolve_host("127.0.0.1", ProbeFamily::V4),
            Some("127.0.0.1".parse().unwrap())
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let rtt = ping
            .tcp("127.0.0.1", port, ProbeFamily::V4, 500)
            .expect("tcp loopback");
        assert!(rtt >= 0.0);
        assert!(ping.http("ftp://bad", ProbeFamily::Any, 200).is_err());
        let _ = ping.resolve_gateway(ProbeFamily::Any);

        let mut pmtu = SystemPmtuBackend::new();
        assert!(pmtu.probe_icmp_df("bad host", 1252, 100).is_err());
        let mut trace = SystemTracerouteBackend::new();
        assert!(trace.tracert("bad target", 8, 700).is_err());
    }

    #[test]
    fn wifi_info_smoke_is_read_only() {
        // На Ethernet вернёт None; на Wi-Fi — валидные поля (read-only).
        let started = Instant::now();
        let info = wifi_info();
        if let Some(info) = info {
            if let Some(hash) = &info.bssid_hash {
                assert!(hash.starts_with("sha256:"));
            }
            if let Some(signal) = info.signal_percent {
                assert!(signal <= 100);
            }
            if let Some(band) = info.band_ghz {
                assert!(
                    (2.4 - band).abs() < 0.1
                        || (5.0 - band).abs() < 0.1
                        || (6.0 - band).abs() < 0.1
                );
            }
        }
        let _ = wifi_current_connection();
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn classify_ipv6_working_skips_probe_without_global_address() {
        // Нет глобального IPv6 → None, зонд не вызывается.
        let mut called = false;
        let working = classify_ipv6_working(&perehod_common::SystemNetworkInfo::default(), || {
            called = true;
            true
        });
        assert_eq!(working, None);
        assert!(!called);
        // Глобальный адрес на поднятом интерфейсе (в т.ч. Teredo/туннель) → зонд.
        let info = perehod_common::SystemNetworkInfo {
            interfaces: vec![perehod_common::NetInterface {
                name: "Teredo Tunneling Pseudo-Interface".to_owned(),
                kind: perehod_common::InterfaceKind::Other,
                up: true,
                ipv6: vec!["2001:0:14c9:d804::1".to_owned()],
                ..perehod_common::NetInterface::default()
            }],
            ..perehod_common::SystemNetworkInfo::default()
        };
        assert_eq!(classify_ipv6_working(&info, || false), Some(false));
        assert_eq!(classify_ipv6_working(&info, || true), Some(true));
    }
}
