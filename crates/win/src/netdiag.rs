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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use perehod_common::{InterfaceKind, NetInterface, SystemNetworkInfo};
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
    wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
    WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    SOCKET_ADDRESS,
};

use crate::process::{CommandRunner, SystemCommandRunner};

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

    let mut found: Option<WifiConnection> = None;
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
            if attributes.isState == wlan_interface_state_connected {
                let ssid = ssid_to_string(
                    &attributes.wlanAssociationAttributes.dot11Ssid.ucSSID,
                    attributes.wlanAssociationAttributes.dot11Ssid.uSSIDLength,
                );
                let bssid_hash =
                    bssid_hash_from_mac(&attributes.wlanAssociationAttributes.dot11Bssid);
                let interface_description = wide_trimmed(&info.strInterfaceDescription);
                if !ssid.is_empty() {
                    found = Some(WifiConnection {
                        ssid,
                        bssid_hash,
                        interface_description,
                    });
                }
            }
            WlanFreeMemory(data as *const c_void);
            if found.is_some() {
                break;
            }
        }
        WlanFreeMemory(list_ptr as *const c_void);
    }
    // SAFETY: handle открыт WlanOpenHandle.
    let _ = unsafe { WlanCloseHandle(handle, None) };
    found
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
}
