//! Preflight-проверка конфликтов с чужими VPN/WinDivert (M6.0).
//!
//! Функции модуля только читают состояние системы: перечисление интерфейсов
//! (`netdiag`), процессов (`process`) и служб Windows (`EnumServicesStatusExW`).
//! Чужие адаптеры/процессы/службы **никогда не изменяются** — только
//! возвращаются предупреждения с понятными русскими текстами.

use perehod_common::NetInterface;
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    ENUM_SERVICE_TYPE, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

use crate::netdiag;
use crate::netguard::{NetSnapshot, ScState, ServiceSnapshot, WINDIVERT_SERVICE_NAMES};
use crate::process;

/// Вид предупреждения preflight: сторонний VPN-адаптер.
pub const WARNING_KIND_FOREIGN_ADAPTER: &str = "foreign_adapter";
/// Вид предупреждения preflight: сторонний VPN-процесс.
pub const WARNING_KIND_FOREIGN_PROCESS: &str = "foreign_process";
/// Вид предупреждения preflight: сторонняя служба WinDivert.
pub const WARNING_KIND_FOREIGN_WINDIVERT: &str = "foreign_windivert";

/// Одно предупреждение preflight-проверки.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightWarning {
    /// Стабильный вид предупреждения (`foreign_adapter`/`foreign_process`/`foreign_windivert`).
    pub kind: String,
    /// Понятный русский текст (без секретов и путей).
    pub message_ru: String,
}

/// Итог preflight-проверки конфликтов.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreflightReport {
    /// Предупреждения (по одному на найденный конфликт).
    pub warnings: Vec<PreflightWarning>,
    /// Имена сторонних VPN-адаптеров.
    pub foreign_adapters: Vec<String>,
    /// Имена сторонних VPN-процессов (нижний регистр).
    pub foreign_processes: Vec<String>,
    /// Имена активных сторонних служб/драйверов `WinDivert*`.
    pub foreign_windivert: Vec<String>,
}

impl PreflightReport {
    /// Конфликтов не найдено.
    pub fn is_clean(&self) -> bool {
        self.warnings.is_empty()
    }

    /// Тексты предупреждений для `DiagnosticsResult.preflight_warnings`.
    pub fn warning_messages(&self) -> Vec<String> {
        self.warnings
            .iter()
            .map(|warning| warning.message_ru.clone())
            .collect()
    }
}

fn contains_foreign_adapter_marker(combined: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "wintun",
        "wireguard",
        "openvpn",
        "tap-windows",
        "tap adapter",
        "tap-adapter",
        "tun adapter",
        "tun-adapter",
        "tun tunnel",
        "tun device",
        "zerotier",
        "tailscale",
        "radmin vpn",
        "radminvpn",
        "cloudflare warp",
        "warp",
        "anyconnect",
        "globalprotect",
        "softether",
        "hamachi",
        "nordlynx",
        "mullvad",
        "protonvpn",
        "psiphon",
    ];
    if PATTERNS.iter().any(|pattern| combined.contains(pattern)) {
        return true;
    }
    // Общие метки TUN/VPN как отдельные слова (чтобы не ловить «fortune» и т.п.).
    for token in ["tun", "vpn"] {
        if combined == token
            || combined.starts_with(&format!("{token} "))
            || combined.starts_with(&format!("{token}-"))
            || combined.contains(&format!(" {token} "))
            || combined.contains(&format!(" {token}-"))
            || combined.contains(&format!("-{token} "))
            || combined.contains(&format!("_{token}_"))
        {
            return true;
        }
    }
    false
}

/// Является ли интерфейс/описание сторонним VPN/TUN-адаптером.
///
/// Наши адаптеры (`perehod-tun`, любые с `perehod`/`sing-box` в имени или
/// описании) не считаются чужими.
pub fn is_foreign_vpn_adapter(interface: &NetInterface) -> bool {
    // Отключённый/отсутствующий адаптер (Not Present, Down) сейчас не создаёт
    // конфликта маршрутизации и не должен шуметь предупреждением.
    if !interface.up {
        return false;
    }
    let combined = format!("{} {}", interface.name, interface.description).to_lowercase();
    if combined.contains("perehod") || combined.contains("sing-box") || combined.contains("singbox")
    {
        return false;
    }
    contains_foreign_adapter_marker(&combined)
}

/// Является ли процесс сторонним VPN-клиентом/службой (имя exe в нижнем регистре).
///
/// Наши процессы (`perehod*.exe`, `winws2.exe`, `sing-box.exe`, `tg-ws-proxy*`)
/// чужими не считаются.
pub fn is_foreign_vpn_process(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    const OUR_PROCESSES: &[&str] = &[
        "perehod.exe",
        "perehod-daemon.exe",
        "perehod-ui.exe",
        "perehod-ctl.exe",
        "winws2.exe",
        "sing-box.exe",
        "tg-ws-proxy.exe",
        "tgwsproxy_windows.exe",
    ];
    if OUR_PROCESSES.contains(&name.as_str()) {
        return false;
    }
    const EXACT: &[&str] = &[
        "wireguard.exe",
        "openvpn.exe",
        "openvpn-gui.exe",
        "warp-svc.exe",
        "cloudflared.exe",
        "tailscaled.exe",
        "tailscale-ipn.exe",
        "zerotierone.exe",
        "zerotier-one_x64.exe",
        "radminvpn.exe",
        "mullvad.exe",
        "mullvad-daemon.exe",
        "nordvpn.exe",
        "nordvpn-service.exe",
        "protonvpn.exe",
        "protonvpn-service.exe",
        "anyconnect.exe",
        "vpnui.exe",
        "vpnagent.exe",
        "psiphon3.exe",
        "hamachi.exe",
        "softethervpn.exe",
        "vpnclient.exe",
    ];
    const PREFIXES: &[&str] = &[
        "zerotier",
        "radminvpn",
        "wireguard",
        "openvpn",
        "tailscale",
        "mullvad",
        "nordvpn",
        "protonvpn",
    ];
    EXACT.contains(&name.as_str()) || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Имя службы/драйвера относится к семейству WinDivert (`WinDivert*`).
pub fn is_windivert_service_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().starts_with("windivert")
}

/// Является ли служба WinDivert чужой (активной и не нашей).
///
/// Наши службы (как в существующем коде `cleanup_our_windivert`): имена из
/// [`WINDIVERT_SERVICE_NAMES`] (`WinDivert`/`WinDivert14`) либо служба,
/// появившаяся после нашего снапшота (в снапшоте `Absent`, сейчас активна).
/// Службы с другими именами `WinDivert*` (например `WinDivert1.4` от другого
/// продукта) считаются сторонними; `STOPPED`/`ABSENT` конфликтом не являются.
pub fn is_foreign_windivert_service(
    service: &ServiceSnapshot,
    before: Option<&NetSnapshot>,
) -> bool {
    if !is_windivert_service_name(&service.name) {
        return false;
    }
    if matches!(service.state, ScState::Stopped | ScState::Absent) {
        return false;
    }
    if WINDIVERT_SERVICE_NAMES
        .iter()
        .any(|ours| service.name.eq_ignore_ascii_case(ours))
    {
        return false;
    }
    if let Some(before) = before {
        if before.service_state(&service.name).map(ScState::is_absent) == Some(true) {
            // Появилась после нашего снапшота — наша (cleanup_our_windivert).
            return false;
        }
    }
    true
}

fn foreign_adapter_message(name: &str) -> String {
    format!(
        "Обнаружен сторонний VPN-адаптер «{name}» — возможны конфликты маршрутизации; Perehod его не изменяет"
    )
}

fn foreign_process_message(name: &str) -> String {
    format!(
        "Обнаружен сторонний VPN-процесс «{name}» — возможны конфликты маршрутизации; Perehod его не изменяет"
    )
}

fn foreign_windivert_message(name: &str, state: &ScState) -> String {
    format!(
        "Обнаружена сторонняя служба WinDivert «{name}» (состояние {state}) — возможны конфликты перехвата трафика; Perehod её не изменяет"
    )
}

/// Чистая функция preflight-детекта по уже собранным спискам.
///
/// `before` — снапшот NetGuard (если есть): помогает отличить наши службы
/// WinDivert, появившиеся после снапшота, от чужих/предсуществующих.
pub fn detect_conflicts(
    interfaces: &[NetInterface],
    processes: &[String],
    windivert_services: &[ServiceSnapshot],
    before: Option<&NetSnapshot>,
) -> PreflightReport {
    let mut report = PreflightReport::default();

    for interface in interfaces {
        if !is_foreign_vpn_adapter(interface) {
            continue;
        }
        let name = if interface.name.trim().is_empty() {
            interface.description.trim().to_string()
        } else {
            interface.name.trim().to_string()
        };
        if name.is_empty() || report.foreign_adapters.iter().any(|seen| seen == &name) {
            continue;
        }
        report.foreign_adapters.push(name.clone());
        report.warnings.push(PreflightWarning {
            kind: WARNING_KIND_FOREIGN_ADAPTER.to_string(),
            message_ru: foreign_adapter_message(&name),
        });
    }

    for process in processes {
        let lower = process.trim().to_ascii_lowercase();
        if !is_foreign_vpn_process(&lower)
            || report.foreign_processes.iter().any(|seen| seen == &lower)
        {
            continue;
        }
        report.foreign_processes.push(lower.clone());
        report.warnings.push(PreflightWarning {
            kind: WARNING_KIND_FOREIGN_PROCESS.to_string(),
            message_ru: foreign_process_message(&lower),
        });
    }

    for service in windivert_services {
        if !is_foreign_windivert_service(service, before) {
            continue;
        }
        let name = service.name.trim().to_string();
        if name.is_empty() || report.foreign_windivert.iter().any(|seen| seen == &name) {
            continue;
        }
        report.foreign_windivert.push(name.clone());
        report.warnings.push(PreflightWarning {
            kind: WARNING_KIND_FOREIGN_WINDIVERT.to_string(),
            message_ru: foreign_windivert_message(&name, &service.state),
        });
    }

    report
}

/// Перечисляет службы Windows (Win32 + драйверы) через `EnumServicesStatusExW`
/// и возвращает только `WinDivert*`. Best-effort: при ошибке API — пустой список.
pub fn system_windivert_services() -> Vec<ServiceSnapshot> {
    // SAFETY: OpenSCManagerW с NULL-именами открывает локальную базу служб;
    // handle закрывается ниже через CloseServiceHandle.
    let scm = match unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)
    } {
        Ok(handle) => handle,
        Err(_) => return Vec::new(),
    };
    let mut result = system_windivert_services_from_scm(scm);
    // SAFETY: scm валиден и открыт выше; закрываем ровно один раз.
    let _ = unsafe { CloseServiceHandle(scm) };
    // Службы могут вернуться в произвольном порядке — сортируем для стабильности.
    result.sort_by_key(|service| service.name.to_lowercase());
    result
}

fn system_windivert_services_from_scm(
    scm: windows::Win32::System::Services::SC_HANDLE,
) -> Vec<ServiceSnapshot> {
    let mut result: Vec<ServiceSnapshot> = Vec::new();
    let mut resume: u32 = 0;
    let mut buffer_bytes: u32 = 256 * 1024;
    const MAX_BUFFER_BYTES: u32 = 8 * 1024 * 1024;
    let service_type = ENUM_SERVICE_TYPE(SERVICE_WIN32.0 | SERVICE_DRIVER.0);

    loop {
        let words = (buffer_bytes as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buffer: Vec<u64> = vec![0; words];
        let mut bytes_needed: u32 = 0;
        let mut returned: u32 = 0;
        let mut next_resume = resume;
        // SAFETY: буфер выровнен (u64) и имеет размер buffer_bytes; API пишет
        // массив ENUM_SERVICE_STATUS_PROCESSW и строки в этот буфер; указатели
        // на строки валидны, пока буфер жив (читаем их до конца итерации).
        let call = unsafe {
            let slice = std::slice::from_raw_parts_mut(
                buffer.as_mut_ptr() as *mut u8,
                buffer.len() * std::mem::size_of::<u64>(),
            );
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                service_type,
                SERVICE_STATE_ALL,
                Some(slice),
                &mut bytes_needed,
                &mut returned,
                Some(&mut next_resume),
                PCWSTR::null(),
            )
        };
        let more_data = match call {
            Ok(()) => false,
            Err(error) if crate::handle::win32_code(&error) == ERROR_MORE_DATA.0 => true,
            Err(_) => return result,
        };
        if returned > 0 {
            // SAFETY: API вернул returned записей ENUM_SERVICE_STATUS_PROCESSW
            // в начале буфера; строки по указателям живут в том же буфере.
            unsafe {
                let entries = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
                for index in 0..returned as usize {
                    let entry = &*entries.add(index);
                    let name = if entry.lpServiceName.is_null() {
                        String::new()
                    } else {
                        entry.lpServiceName.to_string().unwrap_or_default()
                    };
                    if !is_windivert_service_name(&name) {
                        continue;
                    }
                    let state = ScState::from_code(entry.ServiceStatusProcess.dwCurrentState.0);
                    if !result
                        .iter()
                        .any(|existing| existing.name.eq_ignore_ascii_case(&name))
                    {
                        result.push(ServiceSnapshot { name, state });
                    }
                }
            }
        }
        if !more_data {
            break;
        }
        resume = next_resume;
        if bytes_needed > buffer_bytes && returned == 0 {
            if bytes_needed > MAX_BUFFER_BYTES {
                break;
            }
            buffer_bytes = bytes_needed;
            resume = 0;
        }
    }
    result
}

/// Собирает preflight-отчёт по реальному состоянию системы (только чтение).
pub fn detect_conflicts_system() -> PreflightReport {
    let interfaces = netdiag::system_network_info().interfaces;
    let processes = process::running_process_names().unwrap_or_default();
    let services = system_windivert_services();
    detect_conflicts(&interfaces, &processes, &services, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::InterfaceKind;

    fn iface(name: &str, description: &str) -> NetInterface {
        NetInterface {
            name: name.to_string(),
            description: description.to_string(),
            kind: InterfaceKind::Other,
            up: true,
            ..NetInterface::default()
        }
    }

    fn service(name: &str, state: ScState) -> ServiceSnapshot {
        ServiceSnapshot {
            name: name.to_string(),
            state,
        }
    }

    #[test]
    fn foreign_and_our_adapters_are_classified() {
        assert!(is_foreign_vpn_adapter(&iface(
            "wg0",
            "Wintun Userspace Tunnel"
        )));
        assert!(is_foreign_vpn_adapter(&iface(
            "Ethernet 3",
            "TAP-Windows Adapter V9"
        )));
        assert!(is_foreign_vpn_adapter(&iface(
            "WireGuard Tunnel",
            "WireGuard"
        )));
        assert!(is_foreign_vpn_adapter(&iface(
            "OpenVPN Data Channel Offload",
            "OpenVPN"
        )));
        assert!(is_foreign_vpn_adapter(&iface("Radmin VPN", "Radmin VPN")));
        assert!(is_foreign_vpn_adapter(&iface(
            "ZeroTier One [abc]",
            "ZeroTier Virtual Port"
        )));
        assert!(is_foreign_vpn_adapter(&iface(
            "Tailscale",
            "Tailscale Tunnel"
        )));
        // Наши и обычные адаптеры чужими не считаются.
        assert!(!is_foreign_vpn_adapter(&iface(
            "perehod-tun",
            "Wintun Userspace Tunnel"
        )));
        assert!(!is_foreign_vpn_adapter(&iface(
            "sing-box",
            "Wintun Userspace Tunnel"
        )));
        assert!(!is_foreign_vpn_adapter(&iface(
            "Ethernet 2",
            "Realtek PCIe GbE Family Controller"
        )));
        assert!(!is_foreign_vpn_adapter(&iface("Wi-Fi", "Intel Wi-Fi 6")));
        assert!(!is_foreign_vpn_adapter(&iface(
            "Fortune adapter",
            "Some device"
        )));
        let mut down = iface("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter");
        down.up = false;
        assert!(
            !is_foreign_vpn_adapter(&down),
            "отключённый адаптер не создаёт конфликта"
        );
    }

    #[test]
    fn foreign_and_our_processes_are_classified() {
        for name in [
            "wireguard.exe",
            "openvpn.exe",
            "openvpn-gui.exe",
            "warp-svc.exe",
            "cloudflared.exe",
            "tailscaled.exe",
            "zerotier-one_x64.exe",
            "radminvpn.exe",
        ] {
            assert!(is_foreign_vpn_process(name), "{name} должен быть чужим");
        }
        for name in [
            "perehod.exe",
            "perehod-daemon.exe",
            "perehod-ui.exe",
            "perehod-ctl.exe",
            "winws2.exe",
            "sing-box.exe",
            "tg-ws-proxy.exe",
            "explorer.exe",
            "chrome.exe",
        ] {
            assert!(!is_foreign_vpn_process(name), "{name} не чужой");
        }
    }

    #[test]
    fn foreign_windivert_services_exclude_ours_and_inactive() {
        assert!(is_foreign_windivert_service(
            &service("WinDivert1.4", ScState::Running),
            None
        ));
        // Управляемые имена WinDivert/WinDivert14 — наши, не чужие.
        assert!(!is_foreign_windivert_service(
            &service("WinDivert", ScState::Running),
            None
        ));
        assert!(!is_foreign_windivert_service(
            &service("WinDivert14", ScState::Running),
            None
        ));
        assert!(!is_foreign_windivert_service(
            &service("WinDivert", ScState::Stopped),
            None
        ));
        assert!(!is_foreign_windivert_service(
            &service("WinDivert", ScState::Absent),
            None
        ));
        // Служба с другим именем, появившаяся после нашего снапшота (была
        // Absent) — наша, не чужая; предсуществующая — чужая.
        let before_ours = NetSnapshot {
            win_divert_services: vec![service("WinDivert1.4", ScState::Absent)],
            ..NetSnapshot::default()
        };
        assert!(!is_foreign_windivert_service(
            &service("WinDivert1.4", ScState::Running),
            Some(&before_ours)
        ));
        let before_foreign = NetSnapshot {
            win_divert_services: vec![service("WinDivert1.4", ScState::Running)],
            ..NetSnapshot::default()
        };
        assert!(is_foreign_windivert_service(
            &service("WinDivert1.4", ScState::Running),
            Some(&before_foreign)
        ));
    }

    #[test]
    fn detect_conflicts_reports_foreign_and_ignores_ours() {
        let interfaces = vec![
            iface("perehod-tun", "Wintun Userspace Tunnel"),
            iface("Radmin VPN", "Radmin VPN"),
            iface("Ethernet 2", "Realtek PCIe GbE"),
        ];
        let processes = vec![
            "perehod.exe".to_string(),
            "winws2.exe".to_string(),
            "wireguard.exe".to_string(),
            "wireguard.exe".to_string(),
        ];
        let services = vec![
            service("WinDivert", ScState::Running),
            service("WinDivert9", ScState::Stopped),
            service("WinDivert1.4", ScState::Running),
        ];
        let report = detect_conflicts(&interfaces, &processes, &services, None);
        assert!(!report.is_clean());
        assert_eq!(report.foreign_adapters, vec!["Radmin VPN".to_string()]);
        assert_eq!(report.foreign_processes, vec!["wireguard.exe".to_string()]);
        assert_eq!(report.foreign_windivert, vec!["WinDivert1.4".to_string()]);
        assert_eq!(report.warnings.len(), 3, "warnings={:?}", report.warnings);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.kind == WARNING_KIND_FOREIGN_ADAPTER
                && w.message_ru.contains("Radmin VPN")
                && w.message_ru.contains("Perehod его не изменяет")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.kind == WARNING_KIND_FOREIGN_PROCESS
                && w.message_ru.contains("wireguard.exe")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.kind == WARNING_KIND_FOREIGN_WINDIVERT
                && w.message_ru.contains("WinDivert1.4")));
    }

    #[test]
    fn detect_conflicts_empty_or_only_ours_is_clean() {
        let report = detect_conflicts(&[], &[], &[], None);
        assert!(report.is_clean());
        assert!(report.warning_messages().is_empty());

        let interfaces = vec![
            iface("perehod-tun", "Wintun Userspace Tunnel"),
            iface("Ethernet", "Intel Ethernet"),
        ];
        let processes = vec!["perehod.exe".to_string(), "sing-box.exe".to_string()];
        let services = vec![service("WinDivert", ScState::Stopped)];
        let report = detect_conflicts(&interfaces, &processes, &services, None);
        assert!(report.is_clean(), "report={report:?}");
    }

    #[test]
    fn system_windivert_services_call_does_not_panic() {
        // На обычной машине WinDivert-служб может не быть; проверяем только
        // отсутствие паники и корректность формата имён.
        for service in system_windivert_services() {
            assert!(is_windivert_service_name(&service.name));
        }
        let _ = detect_conflicts_system();
    }
}
