//! Windows-интеграция Perehod: примитивы для службы daemon.
//!
//! Крейт предоставляет безопасные обёртки над WinAPI:
//! - [`job`] — Job Object supervisor с `KILL_ON_JOB_CLOSE` (запуск движков,
//!   надёжное завершение дерева процессов);
//! - [`pipe`] — named pipe сервер/клиент с ACL и JSON-lines фреймингом
//!   (лимит 1 МиБ);
//! - [`dpapi`] — шифрование секретов `CryptProtectData` в machine scope;
//! - [`netguard`] — снапшот/восстановление сетевого состояния (TCP timestamps,
//!   службы WinDivert, хэш `hosts`, маршрут/DNS);
//! - [`session`] — запуск процесса в активной пользовательской сессии
//!   (`WTSQueryUserToken` + `CreateProcessAsUserW`) и определение профиля
//!   активного пользователя (`GetUserProfileDirectoryW`);
//! - [`mutex`] — single instance через именованный мьютекс;
//! - [`process`] — запуск дочерних процессов без окна, захват вывода с
//!   таймаутом, инъекция команд ([`process::CommandRunner`]).
//!
//! Все опасные вызовы WinAPI сосредоточены в этом крейте и снабжены
//! комментариями `// SAFETY:`; handle-ы закрываются через RAII (`OwnedHandle`).

#![warn(missing_docs)]

mod handle;

pub mod dnsbench;
pub mod dpapi;
pub mod job;
pub mod mutex;
pub mod netdiag;
pub mod netguard;
pub mod pipe;
pub mod preflight;
pub mod process;
pub mod secrets;
pub mod session;
pub mod speedtest;

pub use dnsbench::{
    resolve_system, system_dns_servers, SystemDnsBackend, DEFAULT_DNS_RESOLVE_TIMEOUT_MS,
    MAX_DNS_RESOLVE_TIMEOUT_MS, MIN_DNS_RESOLVE_TIMEOUT_MS,
};
pub use dpapi::{protect_machine, unprotect_machine, DpapiError};
pub use job::{JobError, JobSupervisor, ManagedProcess, KILL_TREE_TIMEOUT};
pub use mutex::{AcquireError, SingleInstance};
pub use netdiag::{
    bssid_hash_from_mac, classify_ipv6_working, default_gateways, detect_ipv6_working,
    http_probe_rtt, icmp_ping, icmp_ping_rtt, ipv6_reachable, parse_ping_reply, ping_df_payload,
    ping_ip, resolve_host_family, ssid_to_string, system_network_info, tcp_connect_rtt, traceroute,
    traceroute_with_runner, tracert_raw, wifi_current_connection, wifi_info, NetDiagBackend,
    PingReply, SystemNetDiag, SystemPingBackend, SystemPmtuBackend, SystemTracerouteBackend,
    TracerouteHop, WifiConnection, DEFAULT_TRACEROUTE_HOP_TIMEOUT, DEFAULT_TRACEROUTE_MAX_HOPS,
    DEFAULT_TRACEROUTE_TOTAL_TIMEOUT, DEFAULT_TRACERT_HOP_TIMEOUT_MS, DEFAULT_TRACERT_MAX_HOPS,
    DEFAULT_TRACERT_TOTAL_TIMEOUT, IPV6_PROBE_ICMP_TARGET, IPV6_PROBE_ICMP_TIMEOUT,
    IPV6_PROBE_TCP_HOST, IPV6_PROBE_TCP_PORT, IPV6_PROBE_TCP_TIMEOUT,
};
pub use netguard::{
    apply_interface_dns, capture_snapshot, cleanup_our_windivert, diff_summary, flush_dns_cache,
    parse_sc_state, parse_tcp_timestamps, read_snapshot_file, remove_snapshot_file,
    restore_default_routes, restore_dns_servers, restore_mtu, restore_qos_policies,
    restore_snapshot, restore_system_snapshot, restore_timestamps, save_snapshot_file,
    set_interface_mtu, set_tcp_autotuning, DefaultRouteSpec, IfaceDns, IfaceMtu, NetSnapshot,
    NetguardError, RestoreReport, ScState, ServiceSnapshot, TcpGlobals, NETGUARD_SNAPSHOT_FILE,
    NET_SNAPSHOT_SCHEMA_VERSION, QOS_POLICY_PREFIX, WINDIVERT_SERVICE_NAMES,
};
pub use pipe::{
    encode_line, ClientId, ClientIdentity, FrameDecoder, FrameError, PipeClient, PipeError,
    PipeEvent, PipeServer, PipeServerHandle, PIPE_SECURITY_SDDL,
};
pub use preflight::{
    detect_conflicts, detect_conflicts_system, is_foreign_vpn_adapter, is_foreign_vpn_process,
    is_foreign_windivert_service, PreflightReport, PreflightWarning,
};
pub use process::{
    decode_console_output, is_process_alive, kill_pid, process_image_path, quote_windows_arg,
    run_capture, running_process_names, spawn_process, CommandError, CommandOutput, CommandRunner,
    ProcessError, ProcessHandle, ProcessSpec, SystemCommandRunner, WaitStatus,
};
pub use secrets::{LoadedSecrets, SecretStore, SecretsError};
pub use session::{
    active_console_session_id, active_user_local_app_data_dir, active_user_profile_dir,
    current_session_id, launch_in_active_user_session, SessionError, SessionProcess,
};
pub use speedtest::{
    download_with_runner, latency_during_download_system, latency_sample_system,
    parse_retry_after_headers, upload_with_runner, SystemSpeedtestBackend, CURL_SPEED_FORMAT,
    CURL_SPEED_MARKER, MAX_UPLOAD_BYTES, RANGE_DOWNLOAD_BYTES,
};
