//! NetGuard: снапшот сетевого состояния и безопасное восстановление.
//!
//! Снапшот фиксирует:
//! - TCP timestamps (`netsh interface tcp show global`, `Option<bool>`);
//! - состояние служб WinDivert / WinDivert14 (`sc query <name>`);
//! - SHA-256 файла `hosts`;
//! - маршрут по умолчанию (`GetIpForwardTable2`) и DNS-серверы активных
//!   адаптеров (`GetAdaptersAddresses`) — read-only WinAPI, без PowerShell.
//!
//! Восстановление меняет только то, что изменилось, и трогает службы
//! WinDivert **только** появившиеся после нашего снапшота (были `Absent` до,
//! существуют после). Все команды `netsh`/`sc.exe` выполняются через
//! инъектируемый [`CommandRunner`], поэтому логика восстановления проверяется
//! юнит-тестами без изменения системы.

use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::core::PWSTR;
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SERVICE_DOES_NOT_EXIST};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};

use crate::process::{CommandError, CommandRunner, SystemCommandRunner};

/// Службы WinDivert, состояние которых фиксируется и восстанавливается.
pub const WINDIVERT_SERVICE_NAMES: [&str; 2] = ["WinDivert", "WinDivert14"];

/// Версия схемы `NetSnapshot` (2 — расширенный снапшот; 0/отсутствует у v1).
pub const NET_SNAPSHOT_SCHEMA_VERSION: u32 = 2;

/// Имя файла персистентного снапшота NetGuard (`run\netguard-snapshot.json`).
pub const NETGUARD_SNAPSHOT_FILE: &str = "netguard-snapshot.json";

/// Префикс QoS-политик, принадлежащих Perehod (чужие политики не трогаем).
pub const QOS_POLICY_PREFIX: &str = "Perehod-";

/// Тип loopback-адаптера (пропускается при снапшоте интерфейсов).
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// Скрипт PowerShell: список QoS-политик (по одной на строку).
const PS_LIST_QOS_POLICIES: &str =
    "Get-NetQosPolicy -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }";

/// Скрипт PowerShell: маршруты по умолчанию IPv4/IPv6 в формате
/// `prefix|next_hop|interface_alias|route_metric`.
const PS_LIST_DEFAULT_ROUTES: &str = "Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0' } | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.DestinationPrefix,$_.NextHop,$_.InterfaceAlias,$_.RouteMetric }";

/// Скрипт PowerShell: DNS-серверы по интерфейсам в формате
/// `interface_index|address_family|interface_alias|servers(comma)`.
const PS_LIST_DNS_SERVERS: &str = "Get-DnsClientServerAddress | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.InterfaceIndex,[int]$_.AddressFamily,$_.InterfaceAlias,($_.ServerAddresses -join ',') }";

/// Скрипт PowerShell: MTU по интерфейсам в формате
/// `interface_index|address_family|interface_alias|mtu`.
const PS_LIST_INTERFACE_MTU: &str = "Get-NetIPInterface | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.InterfaceIndex,[int]$_.AddressFamily,$_.InterfaceAlias,$_.NlMtu }";

/// Имя файла `hosts` относительно `%SystemRoot%\System32\drivers\etc`.
const HOSTS_RELATIVE_PATH: [&str; 4] = ["System32", "drivers", "etc", "hosts"];

/// Код `ERROR_SERVICE_NOT_ACTIVE` (служба не запущена — `sc stop` вернул 1062).
const ERROR_SERVICE_NOT_ACTIVE_CODE: i32 = 1062;
/// Код `ERROR_SERVICE_MARKED_FOR_DELETE` (служба уже помечена на удаление).
const ERROR_SERVICE_MARKED_FOR_DELETE_CODE: i32 = 1072;

/// Состояние службы по данным `sc query <name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScState {
    /// `1` — STOPPED.
    Stopped,
    /// `2` — START_PENDING.
    StartPending,
    /// `3` — STOP_PENDING.
    StopPending,
    /// `4` — RUNNING.
    Running,
    /// `5` — CONTINUE_PENDING.
    ContinuePending,
    /// `6` — PAUSE_PENDING.
    PausePending,
    /// `7` — PAUSED.
    Paused,
    /// Служба не установлена (`ERROR_SERVICE_DOES_NOT_EXIST` / код 1060).
    Absent,
    /// Неизвестное/неразобранное состояние (код из вывода или код возврата `sc`).
    Unknown(u32),
}

impl ScState {
    /// Преобразует числовой код состояния `sc query` (1..=7) в [`ScState`].
    pub fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Stopped,
            2 => Self::StartPending,
            3 => Self::StopPending,
            4 => Self::Running,
            5 => Self::ContinuePending,
            6 => Self::PausePending,
            7 => Self::Paused,
            other => Self::Unknown(other),
        }
    }

    /// Служба отсутствует в системе.
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    /// Служба в активном/запущенном состоянии (требует `sc stop` перед удалением).
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Running
                | Self::StartPending
                | Self::ContinuePending
                | Self::PausePending
                | Self::Paused
        )
    }

    /// Состояние достоверно известно и служба существует.
    pub fn is_known_service_state(&self) -> bool {
        !matches!(self, Self::Absent | Self::Unknown(_))
    }
}

impl std::fmt::Display for ScState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => write!(f, "STOPPED"),
            Self::StartPending => write!(f, "START_PENDING"),
            Self::StopPending => write!(f, "STOP_PENDING"),
            Self::Running => write!(f, "RUNNING"),
            Self::ContinuePending => write!(f, "CONTINUE_PENDING"),
            Self::PausePending => write!(f, "PAUSE_PENDING"),
            Self::Paused => write!(f, "PAUSED"),
            Self::Absent => write!(f, "отсутствует"),
            Self::Unknown(code) => write!(f, "неизвестно (код {code})"),
        }
    }
}

/// Состояние одной службы в снапшоте.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    /// Имя службы (`WinDivert`, `WinDivert14`).
    pub name: String,
    /// Состояние на момент снапшота.
    pub state: ScState,
}

/// DNS-серверы одного интерфейса (IPv4/IPv6) в снапшоте NetGuard v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IfaceDns {
    /// LUID интерфейса Windows.
    pub luid: u64,
    /// Понятное имя интерфейса (`FriendlyName`).
    pub name: String,
    /// IPv4 DNS-серверы интерфейса (в порядке опроса).
    pub servers_v4: Vec<String>,
    /// IPv6 DNS-серверы интерфейса (в порядке опроса).
    pub servers_v6: Vec<String>,
}

/// MTU одного интерфейса (IPv4/IPv6) в снапшоте NetGuard v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IfaceMtu {
    /// LUID интерфейса Windows.
    pub luid: u64,
    /// Понятное имя интерфейса (`FriendlyName`).
    pub name: String,
    /// MTU IPv4 (`None` — не определён).
    pub mtu_v4: Option<u32>,
    /// MTU IPv6 (`None` — не определён).
    pub mtu_v6: Option<u32>,
}

/// Глобальные TCP-параметры (`netsh interface tcp show global`) в снапшоте.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TcpGlobals {
    /// Уровень автонастройки окна приёма (`normal`, `restricted`, ...).
    pub autotuninglevel: Option<String>,
    /// Receive-Side Scaling (`enabled`/`disabled`).
    pub rss: Option<String>,
    /// TCP timestamps RFC 1323.
    pub timestamps: Option<bool>,
    /// ECN (`enabled`/`disabled`).
    pub ecn: Option<String>,
    /// Эвристики (если присутствуют в выводе).
    pub heuristics: Option<String>,
    /// Chimney offload (если присутствует в выводе).
    pub chimney: Option<String>,
}

/// Снапшот сетевого состояния до включения движков (v2, аддитивно к v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NetSnapshot {
    /// Версия схемы: 2 — v2; 0 у старых v1-снапшотов (новые поля по умолчанию).
    pub schema_version: u32,
    /// Включены ли TCP timestamps (`None` — не удалось определить).
    pub tcp_timestamps_enabled: Option<bool>,
    /// Состояние служб WinDivert / WinDivert14.
    pub win_divert_services: Vec<ServiceSnapshot>,
    /// SHA-256 файла `hosts` в hex (нижний регистр); `None` — файл недоступен.
    pub hosts_hash: Option<String>,
    /// Маршрут по умолчанию IPv4 (человекочитаемая строка); `None` — не определён.
    pub default_route: Option<String>,
    /// DNS-серверы активных IPv4-адаптеров.
    pub dns_servers: Vec<String>,
    /// DNS-серверы по интерфейсам (v4/v6).
    pub dns_by_interface: Vec<IfaceDns>,
    /// MTU по интерфейсам (v4/v6).
    pub mtu_by_interface: Vec<IfaceMtu>,
    /// Маршруты по умолчанию IPv4 (`0.0.0.0/0 via <hop> (if <iface>, metric <m>)`).
    pub default_routes_v4: Vec<String>,
    /// Маршруты по умолчанию IPv6 (`::/0 via <hop> (if <iface>, metric <m>)`).
    pub default_routes_v6: Vec<String>,
    /// Глобальные TCP-параметры (`None` — не удалось прочитать).
    pub tcp_globals: Option<TcpGlobals>,
    /// Имена QoS-политик Perehod (`Perehod-*`) на момент снапшота.
    pub qos_policies_owned: Vec<String>,
}

impl NetSnapshot {
    /// Возвращает сохранённое состояние службы по имени.
    pub fn service_state(&self, name: &str) -> Option<&ScState> {
        self.win_divert_services
            .iter()
            .find(|service| service.name.eq_ignore_ascii_case(name))
            .map(|service| &service.state)
    }

    /// Является ли снапшот расширенным (v2): новые поля заполнялись при снятии.
    pub fn is_v2(&self) -> bool {
        self.schema_version >= NET_SNAPSHOT_SCHEMA_VERSION
    }
}

/// Отчёт восстановления сети по снапшоту NetGuard.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreReport {
    /// TCP timestamps были изменены командой `netsh`.
    pub timestamps_restored: bool,
    /// Удалённые наши QoS-политики (`Perehod-*`).
    pub qos_removed: Vec<String>,
    /// Восстановленные DNS-записи интерфейсов (`<iface> v4|v6`).
    pub dns_restored: Vec<String>,
    /// Восстановленные MTU интерфейсов (`<iface> v4=<n>|v6=<n>`).
    pub mtu_restored: Vec<String>,
    /// Удалённые лишние маршруты по умолчанию.
    pub routes_removed: Vec<String>,
    /// Возвращённые маршруты по умолчанию из снапшота.
    pub routes_added: Vec<String>,
    /// Ошибки отдельных шагов восстановления (не прерывают остальные шаги).
    pub errors: Vec<String>,
}

impl RestoreReport {
    /// Все шаги выполнены без ошибок.
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// Было ли что-то фактически изменено.
    pub fn changed(&self) -> bool {
        self.timestamps_restored
            || !self.qos_removed.is_empty()
            || !self.dns_restored.is_empty()
            || !self.mtu_restored.is_empty()
            || !self.routes_removed.is_empty()
            || !self.routes_added.is_empty()
    }
}

/// Действие, выполненное (или не выполненное) при очистке службы WinDivert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupAction {
    /// Службы уже не было — команд не выполняли.
    AlreadyAbsent,
    /// Служба была в снапшоте до нас (или состояние не `Absent`) — не трогали.
    LeftAlone,
    /// Служба появилась после снапшота: остановлена и удалена.
    StoppedAndDeleted,
    /// Служба появилась после снапшота и уже была остановлена: удалена без stop.
    Deleted,
    /// Служба появилась после снапшота и уже помечена на удаление (`sc delete` → 1072).
    DeletePending,
}

/// Запись об обработке одной службы WinDivert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupEntry {
    /// Имя службы.
    pub name: String,
    /// Состояние из снапшота до запуска (или `Unknown(0)`, если записи не было).
    pub before: ScState,
    /// Состояние, наблюдаемое после остановки движков.
    pub observed: ScState,
    /// Выполненное действие.
    pub action: CleanupAction,
}

/// Отчёт очистки WinDivert-служб.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CleanupReport {
    /// Записи по каждой отслеживаемой службе.
    pub entries: Vec<CleanupEntry>,
}

impl CleanupReport {
    /// Имена служб, которые были остановлены/удалены нами.
    pub fn removed_names(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.action,
                    CleanupAction::StoppedAndDeleted
                        | CleanupAction::Deleted
                        | CleanupAction::DeletePending
                )
            })
            .map(|entry| entry.name.as_str())
            .collect()
    }

    /// Была ли удалена хотя бы одна служба.
    pub fn any_removed(&self) -> bool {
        !self.removed_names().is_empty()
    }
}

/// Ошибки NetGuard.
#[derive(Debug, thiserror::Error)]
pub enum NetguardError {
    /// Не удалось выполнить внешнюю команду (запуск/таймаут/ожидание).
    #[error("ошибка выполнения команды: {0}")]
    Command(#[from] CommandError),
    /// Команда завершилась с ненулевым кодом.
    #[error("команда {program} завершилась с кодом {code}")]
    CommandFailed {
        /// Имя программы.
        program: String,
        /// Код выхода (или -1, если код недоступен).
        code: i32,
    },
    /// Не удалось остановить нашу службу WinDivert.
    #[error("не удалось остановить службу {name}: код {code}")]
    ServiceStopFailed {
        /// Имя службы.
        name: String,
        /// Код выхода `sc stop`.
        code: i32,
    },
    /// Не удалось удалить нашу службу WinDivert.
    #[error("не удалось удалить службу {name}: код {code}")]
    ServiceDeleteFailed {
        /// Имя службы.
        name: String,
        /// Код выхода `sc delete`.
        code: i32,
    },
    /// Очистка WinDivert запрещена, пока процессы движков не остановлены.
    #[error("нельзя очищать службы WinDivert, пока процессы движков не остановлены")]
    ProcessesRunning,
    /// Ошибка чтения/записи файла персистентного снапшота.
    #[error("ошибка файла снапшота {path}: {reason}")]
    SnapshotFile {
        /// Путь к файлу.
        path: String,
        /// Причина (без секретов).
        reason: String,
    },
    /// Некорректное значение при восстановлении (защита от повреждённых данных).
    #[error("некорректные данные восстановления: {0}")]
    InvalidData(String),
}

/// Разбирает логическое значение TCP-параметра (`enabled`/`disabled` и русские формы).
fn parse_bool_value(value: &str) -> Option<bool> {
    let value = value.trim().to_lowercase();
    if value.contains("disabled") || value.contains("отключ") || value.contains("выключ")
    {
        return Some(false);
    }
    if value.contains("enabled") || value.contains("включ") {
        return Some(true);
    }
    None
}

/// Разбирает вывод `netsh interface tcp show global` (русский или английский).
///
/// Ищет строку с `timestamps` или `метк... времени` и значение
/// `enabled`/`disabled`/`включ...`/`отключ...`/`выключ...` после двоеточия.
/// Возвращает `None`, если строка не найдена или значение не распознано.
pub fn parse_tcp_timestamps(output: &str) -> Option<bool> {
    for line in output.lines() {
        let lower = line.to_lowercase();
        let is_timestamps_line =
            lower.contains("timestamps") || (lower.contains("метк") && lower.contains("времени"));
        if !is_timestamps_line {
            continue;
        }
        let (_, rhs) = line.split_once(':')?;
        if let Some(value) = parse_bool_value(rhs) {
            return Some(value);
        }
    }
    None
}

/// Разбирает вывод `netsh interface tcp show global` в [`TcpGlobals`].
///
/// Поддерживает английские и русские подписи; отсутствующие параметры остаются
/// `None`; при мусоре возвращает структуру с `None`-полями (без паники).
pub fn parse_tcp_globals(output: &str) -> TcpGlobals {
    let mut globals = TcpGlobals::default();
    for line in output.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_lowercase();
        let value = rhs.trim().to_lowercase();
        if key.is_empty() || value.is_empty() {
            continue;
        }
        if key.contains("autotuning")
            || key.contains("auto-tuning")
            || key.contains("auto tuning")
            || key.contains("автонастройк")
            || (key.contains("автоматическ") && key.contains("окна"))
        {
            globals.autotuninglevel = Some(value);
        } else if key.contains("rss")
            || key.contains("receive-side scaling")
            || (key.contains("масштабир") && key.contains("прием"))
        {
            globals.rss = Some(value);
        } else if key.contains("timestamps") || (key.contains("метк") && key.contains("времени"))
        {
            if let Some(enabled) = parse_bool_value(&value) {
                globals.timestamps = Some(enabled);
            }
        } else if key.contains("ecn") {
            globals.ecn = Some(value);
        } else if key.contains("heuristic") || key.contains("эвристик") {
            globals.heuristics = Some(value);
        } else if key.contains("chimney") || key.contains("дымоход") {
            globals.chimney = Some(value);
        }
    }
    globals
}

/// Читает `tcp_globals` через `netsh interface tcp show global`.
///
/// Любая ошибка (запуск, ненулевой код, нераспознанный вывод) → `None`
/// (снапшот не должен падать из-за необязательного поля).
pub fn query_tcp_globals(runner: &dyn CommandRunner) -> Option<TcpGlobals> {
    let output = match runner.run("netsh", &["interface", "tcp", "show", "global"]) {
        Ok(output) => output,
        Err(_) => return None,
    };
    if !output.success() {
        return None;
    }
    let globals = parse_tcp_globals(&output.stdout);
    if globals == TcpGlobals::default() {
        None
    } else {
        Some(globals)
    }
}

/// Проверяет, что имя QoS-политики принадлежит Perehod: строгий префикс
/// `Perehod-` с непустым суффиксом и без управляющих символов/кавычек.
pub fn is_owned_qos_policy(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(QOS_POLICY_PREFIX) else {
        return false;
    };
    !suffix.trim().is_empty()
        && !name
            .chars()
            .any(|ch| ch.is_control() || ch == '\'' || ch == '"' || ch == '`')
}

/// Разбирает вывод `Get-NetQosPolicy`: оставляет только наши политики
/// (`Perehod-*`); чужие имена не попадают в список.
pub fn parse_qos_policies_owned(output: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in output.lines() {
        let name = line.trim();
        if !is_owned_qos_policy(name) {
            continue;
        }
        if !names.iter().any(|existing| existing == name) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

/// Запрашивает у PowerShell список наших QoS-политик (`Perehod-*`).
pub fn query_qos_policies_owned(runner: &dyn CommandRunner) -> Result<Vec<String>, NetguardError> {
    let output = runner.run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            PS_LIST_QOS_POLICIES,
        ],
    )?;
    if !output.success() {
        return Err(NetguardError::CommandFailed {
            program: "powershell (Get-NetQosPolicy)".to_string(),
            code: output.exit_code().unwrap_or(-1),
        });
    }
    Ok(parse_qos_policies_owned(&output.stdout))
}

/// Канонизирует IP-строку (IPv4/IPv6) для сравнения; при ошибке парсинга
/// возвращает `None`.
pub fn canonical_ip(text: &str) -> Option<String> {
    text.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn normalize_ip_list(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|item| {
            let trimmed = item.trim();
            canonical_ip(trimmed).unwrap_or_else(|| trimmed.to_lowercase())
        })
        .filter(|item| !item.is_empty())
        .collect()
}

fn same_ip_list(a: &[String], b: &[String]) -> bool {
    normalize_ip_list(a) == normalize_ip_list(b)
}

/// Форматирует маршрут по умолчанию в строку снапшота.
pub fn format_default_route(prefix: &str, next_hop: &str, iface: &str, metric: u32) -> String {
    format!("{prefix} via {next_hop} (if {iface}, metric {metric})")
}

/// Разобранный маршрут по умолчанию из строки снапшота.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRouteSpec {
    /// Префикс назначения (`0.0.0.0/0` или `::/0`).
    pub prefix: String,
    /// IP следующего узла.
    pub next_hop: String,
    /// Имя/алиас интерфейса.
    pub iface: String,
    /// Метрика маршрута.
    pub metric: u32,
}

/// Разбирает строку маршрута по умолчанию, созданную [`format_default_route`].
pub fn parse_default_route(route: &str) -> Option<DefaultRouteSpec> {
    let (prefix, rest) = route.trim().split_once(" via ")?;
    let (next_hop, tail) = rest.rsplit_once(" (if ")?;
    let tail = tail.strip_suffix(')')?;
    let (iface, metric_text) = tail.rsplit_once(", metric ")?;
    let metric = metric_text.trim().parse::<u32>().ok()?;
    if prefix.trim().is_empty() || next_hop.trim().is_empty() || iface.trim().is_empty() {
        return None;
    }
    Some(DefaultRouteSpec {
        prefix: prefix.trim().to_owned(),
        next_hop: next_hop.trim().to_owned(),
        iface: iface.trim().to_owned(),
        metric,
    })
}

/// Разбирает вывод `Get-NetRoute` (маршруты по умолчанию IPv4/IPv6).
pub fn parse_default_routes_output(output: &str) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 {
            continue;
        }
        let prefix = parts[0].trim();
        let next_hop = parts[1].trim();
        let metric_text = parts[parts.len() - 1].trim();
        let iface = parts[2..parts.len() - 1].join("|");
        let iface = iface.trim();
        let Ok(metric) = metric_text.parse::<u32>() else {
            continue;
        };
        if prefix.is_empty() || next_hop.is_empty() || iface.is_empty() {
            continue;
        }
        let route = format_default_route(prefix, next_hop, iface, metric);
        match prefix {
            "0.0.0.0/0" => {
                if !v4.contains(&route) {
                    v4.push(route);
                }
            }
            "::/0" if !v6.contains(&route) => {
                v6.push(route);
            }
            _ => {}
        }
    }
    v4.sort();
    v6.sort();
    (v4, v6)
}

/// Читает маршруты по умолчанию IPv4/IPv6 через PowerShell (`Get-NetRoute`).
///
/// Формат строк совпадает с [`format_default_route`] — тем же пользуется
/// восстановление, поэтому снятое и текущее значения сравнимы напрямую.
pub fn query_default_routes(
    runner: &dyn CommandRunner,
) -> Result<(Vec<String>, Vec<String>), NetguardError> {
    let output = runner.run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            PS_LIST_DEFAULT_ROUTES,
        ],
    )?;
    if !output.success() {
        return Err(NetguardError::CommandFailed {
            program: "powershell (Get-NetRoute)".to_string(),
            code: output.exit_code().unwrap_or(-1),
        });
    }
    Ok(parse_default_routes_output(&output.stdout))
}

/// Разбирает вывод `Get-DnsClientServerAddress` в список DNS по интерфейсам.
///
/// `luid` в результате равен 0 (PowerShell отдаёт `InterfaceIndex`/alias);
/// сопоставление со снапшотом идёт по имени интерфейса.
pub fn parse_dns_client_servers(output: &str) -> Vec<IfaceDns> {
    let mut result: Vec<IfaceDns> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(4, '|');
        let Some(Ok(_index)) = parts.next().map(str::trim).map(str::parse::<u32>) else {
            continue;
        };
        let Some(Ok(family)) = parts.next().map(str::trim).map(str::parse::<i32>) else {
            continue;
        };
        let Some(name) = parts.next().map(str::trim) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let servers_raw = parts.next().unwrap_or("");
        let servers: Vec<String> = servers_raw
            .split(',')
            .map(str::trim)
            .filter(|server| !server.is_empty())
            .map(|server| canonical_ip(server).unwrap_or_else(|| server.to_lowercase()))
            .collect();
        let index = match result
            .iter()
            .position(|existing| existing.name.eq_ignore_ascii_case(name))
        {
            Some(index) => index,
            None => {
                result.push(IfaceDns {
                    luid: 0,
                    name: name.to_owned(),
                    servers_v4: Vec::new(),
                    servers_v6: Vec::new(),
                });
                result.len() - 1
            }
        };
        match family {
            2 => result[index].servers_v4 = servers,
            23 => result[index].servers_v6 = servers,
            _ => {}
        }
    }
    result.sort_by_key(|entry| entry.name.to_lowercase());
    result
}

/// Разбирает вывод `Get-NetIPInterface` в список MTU по интерфейсам.
pub fn parse_net_ip_interfaces(output: &str) -> Vec<IfaceMtu> {
    let mut result: Vec<IfaceMtu> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(family) = parts[1].trim().parse::<i32>() else {
            continue;
        };
        let mtu_text = parts[parts.len() - 1].trim();
        let mtu = mtu_text.parse::<u32>().ok();
        let name = parts[2..parts.len() - 1].join("|");
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let index = match result
            .iter()
            .position(|existing| existing.name.eq_ignore_ascii_case(name))
        {
            Some(index) => index,
            None => {
                result.push(IfaceMtu {
                    luid: 0,
                    name: name.to_owned(),
                    mtu_v4: None,
                    mtu_v6: None,
                });
                result.len() - 1
            }
        };
        match family {
            2 => result[index].mtu_v4 = mtu,
            23 => result[index].mtu_v6 = mtu,
            _ => {}
        }
    }
    result.sort_by_key(|entry| entry.name.to_lowercase());
    result
}

fn query_current_dns(runner: &dyn CommandRunner) -> Result<Vec<IfaceDns>, NetguardError> {
    let output = runner.run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            PS_LIST_DNS_SERVERS,
        ],
    )?;
    if !output.success() {
        return Err(NetguardError::CommandFailed {
            program: "powershell (Get-DnsClientServerAddress)".to_string(),
            code: output.exit_code().unwrap_or(-1),
        });
    }
    Ok(parse_dns_client_servers(&output.stdout))
}

fn query_current_mtu(runner: &dyn CommandRunner) -> Result<Vec<IfaceMtu>, NetguardError> {
    let output = runner.run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            PS_LIST_INTERFACE_MTU,
        ],
    )?;
    if !output.success() {
        return Err(NetguardError::CommandFailed {
            program: "powershell (Get-NetIPInterface)".to_string(),
            code: output.exit_code().unwrap_or(-1),
        });
    }
    Ok(parse_net_ip_interfaces(&output.stdout))
}

/// Разбирает состояние службы из вывода `sc query <name>`.
///
/// Ищет строку вида `STATE : 4  RUNNING` / `СОСТОЯНИЕ : 4  RUNNING` (метка
/// локализуется, поэтому ориентируемся на код 1..=7 после двоеточия и
/// следующее за ним слово состояния).
pub fn parse_sc_state_output(output: &str) -> Option<ScState> {
    for line in output.lines() {
        let Some((_, rhs)) = line.split_once(':') else {
            continue;
        };
        let mut tokens = rhs.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        let Ok(code) = first.parse::<u32>() else {
            continue;
        };
        if !(1..=7).contains(&code) {
            continue;
        }
        let Some(second) = tokens.next() else {
            continue;
        };
        if !second.chars().any(|ch| ch.is_alphabetic()) {
            continue;
        }
        return Some(ScState::from_code(code));
    }
    None
}

/// Определяет состояние службы по коду выхода и выводу `sc query <name>`.
///
/// Код 1060 (`ERROR_SERVICE_DOES_NOT_EXIST`) в коде выхода или тексте вывода
/// означает [`ScState::Absent`]. При прочих ненулевых кодах возвращается
/// [`ScState::Unknown`] с кодом выхода.
pub fn parse_sc_state(exit_code: Option<i32>, stdout: &str, stderr: &str) -> ScState {
    let absent_code = ERROR_SERVICE_DOES_NOT_EXIST.0 as i32;
    if exit_code == Some(absent_code)
        || stdout.contains(&absent_code.to_string())
        || stderr.contains(&absent_code.to_string())
    {
        return ScState::Absent;
    }
    if let Some(state) = parse_sc_state_output(stdout) {
        return state;
    }
    if let Some(code) = exit_code {
        if code != 0 {
            return ScState::Unknown(code.max(0) as u32);
        }
    }
    ScState::Unknown(0)
}

/// Путь к системному файлу `hosts` (`%SystemRoot%\System32\drivers\etc\hosts`).
pub fn default_hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut path = root;
    for part in HOSTS_RELATIVE_PATH {
        path.push(part);
    }
    path
}

/// Считает SHA-256 файла `hosts` (hex, нижний регистр).
///
/// Возвращает `None`, если файл недоступен для чтения.
pub fn hash_hosts_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(hex::encode(digest))
}

/// Запрашивает TCP timestamps через `netsh interface tcp show global`.
///
/// Ошибка запуска/таймаута команды — `Err`; ненулевой код или нераспознанный
/// вывод — `Ok(None)`.
pub fn query_tcp_timestamps(runner: &dyn CommandRunner) -> Result<Option<bool>, NetguardError> {
    let output = runner.run("netsh", &["interface", "tcp", "show", "global"])?;
    if !output.success() {
        return Ok(None);
    }
    Ok(parse_tcp_timestamps(&output.stdout))
}

/// Запрашивает состояние службы через `sc.exe query <name>`.
pub fn query_service_state(
    runner: &dyn CommandRunner,
    name: &str,
) -> Result<ScState, NetguardError> {
    let output = runner.run("sc.exe", &["query", name])?;
    Ok(parse_sc_state(
        output.exit_code(),
        &output.stdout,
        &output.stderr,
    ))
}

/// Снимает снапшот сетевого состояния (только чтение, без изменения системы).
pub fn capture_snapshot(runner: &dyn CommandRunner) -> Result<NetSnapshot, NetguardError> {
    let tcp_timestamps_enabled = query_tcp_timestamps(runner)?;
    let tcp_globals = query_tcp_globals(runner);
    let mut win_divert_services = Vec::with_capacity(WINDIVERT_SERVICE_NAMES.len());
    for name in WINDIVERT_SERVICE_NAMES {
        let state = query_service_state(runner, name)?;
        win_divert_services.push(ServiceSnapshot {
            name: name.to_string(),
            state,
        });
    }
    let hosts_hash = hash_hosts_file(&default_hosts_path());
    let default_route = capture_default_route();
    let dns_servers = capture_dns_servers();
    let (dns_by_interface, mtu_by_interface) = capture_interface_dns_mtu();
    let (default_routes_v4, default_routes_v6) = query_default_routes(runner).unwrap_or_default();
    // Маршруты через псевдоинтерфейсы (Teredo/ISATAP/6to4) не снимаем и не
    // восстанавливаем: ими управляет система, они временные и не относятся к обходу.
    let default_routes_v4 = default_routes_v4
        .into_iter()
        .filter(|route| !default_route_is_pseudo(route))
        .collect();
    let default_routes_v6 = default_routes_v6
        .into_iter()
        .filter(|route| !default_route_is_pseudo(route))
        .collect();
    let qos_policies_owned = query_qos_policies_owned(runner).unwrap_or_default();
    Ok(NetSnapshot {
        schema_version: NET_SNAPSHOT_SCHEMA_VERSION,
        tcp_timestamps_enabled,
        win_divert_services,
        hosts_hash,
        default_route,
        dns_servers,
        dns_by_interface,
        mtu_by_interface,
        default_routes_v4,
        default_routes_v6,
        tcp_globals,
        qos_policies_owned,
    })
}

fn pwstr_lossy(value: PWSTR) -> String {
    if value.is_null() {
        return String::new();
    }
    // SAFETY: PWSTR из GetAdaptersAddresses указывает на null-терминированную
    // строку в валидном буфере, пока буфер жив.
    unsafe { value.to_string().unwrap_or_default() }
}

fn sockaddr_ptr_ip(ptr: *const SOCKADDR) -> Option<IpAddr> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: ptr взят из IP_ADAPTER_DNS_SERVER_ADDRESS_XP; проверяем семейство
    // (AF_INET/AF_INET6) перед чтением соответствующего варианта SOCKADDR.
    unsafe {
        match (*ptr).sa_family {
            AF_INET => {
                let sin = &*(ptr as *const SOCKADDR_IN);
                let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::new(
                    octets[0], octets[1], octets[2], octets[3],
                )))
            }
            AF_INET6 => {
                let sin6 = &*(ptr as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// Снимает DNS-серверы (v4/v6) и MTU активных интерфейсов (read-only WinAPI).
pub fn capture_interface_dns_mtu() -> (Vec<IfaceDns>, Vec<IfaceMtu>) {
    // Юникаст-адреса нужны, чтобы понять, какие семейства (v4/v6) есть у
    // интерфейса: MTU задаём только для присутствующих семейств (иначе
    // Teredo/v6-only адаптер получил бы фиктивный mtu_v4).
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    const MAX_BUFFER_BYTES: u32 = 4 * 1024 * 1024;
    loop {
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        buffer.clear();
        buffer.resize(words, 0);
        // SAFETY: буфер выровнен и имеет размер size байт; API пишет связанный
        // список IP_ADAPTER_ADDRESSES_LH; при нехватке возвращает
        // ERROR_BUFFER_OVERFLOW и обновляет size.
        let res = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if res == 0 {
            break;
        }
        if res == ERROR_BUFFER_OVERFLOW.0 && size <= MAX_BUFFER_BYTES {
            continue;
        }
        return (Vec::new(), Vec::new());
    }

    let mut dns_out: Vec<IfaceDns> = Vec::new();
    let mut mtu_out: Vec<IfaceMtu> = Vec::new();
    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        // SAFETY: current указывает на структуру в валидном буфере адаптеров.
        let adapter = unsafe { &*current };
        let if_type = adapter.IfType;
        let up = adapter.OperStatus == IfOperStatusUp;
        // SAFETY: NET_LUID_LH — union; чтение поля Value безопасно (u64).
        let luid = unsafe { adapter.Luid.Value };
        if up && if_type != IF_TYPE_SOFTWARE_LOOPBACK && luid != 0 {
            let friendly = pwstr_lossy(adapter.FriendlyName);
            let name = if friendly.is_empty() {
                pwstr_lossy(adapter.Description)
            } else {
                friendly
            };
            if !name.is_empty() {
                let mut iface_dns = IfaceDns {
                    luid,
                    name: name.clone(),
                    servers_v4: Vec::new(),
                    servers_v6: Vec::new(),
                };
                let mut has_v4 = false;
                let mut has_v6 = false;
                // SAFETY: списки адресов/DNS принадлежат валидному буферу адаптеров.
                unsafe {
                    let mut unicast = adapter.FirstUnicastAddress;
                    while !unicast.is_null() {
                        let entry = &*unicast;
                        if let Some(ip) = sockaddr_ptr_ip(entry.Address.lpSockaddr) {
                            match ip {
                                IpAddr::V4(_) => has_v4 = true,
                                IpAddr::V6(_) => has_v6 = true,
                            }
                        }
                        unicast = entry.Next;
                    }
                    let mut dns = adapter.FirstDnsServerAddress;
                    while !dns.is_null() {
                        let entry = &*dns;
                        if !entry.Address.lpSockaddr.is_null()
                            && entry.Address.iSockaddrLength as usize
                                >= std::mem::size_of::<SOCKADDR>()
                        {
                            match sockaddr_ptr_ip(entry.Address.lpSockaddr) {
                                Some(IpAddr::V4(v4)) => {
                                    let text = v4.to_string();
                                    if !iface_dns.servers_v4.contains(&text) {
                                        iface_dns.servers_v4.push(text);
                                    }
                                }
                                Some(IpAddr::V6(v6)) => {
                                    let text = v6.to_string();
                                    if !iface_dns.servers_v6.contains(&text) {
                                        iface_dns.servers_v6.push(text);
                                    }
                                }
                                None => {}
                            }
                        }
                        dns = entry.Next;
                    }
                }
                dns_out.push(iface_dns);
                let mtu = if adapter.Mtu > 0 {
                    Some(adapter.Mtu)
                } else {
                    None
                };
                mtu_out.push(IfaceMtu {
                    luid,
                    name,
                    mtu_v4: if has_v4 { mtu } else { None },
                    mtu_v6: if has_v6 { mtu } else { None },
                });
            }
        }
        current = adapter.Next;
    }
    dns_out.sort_by(|a, b| {
        a.luid
            .cmp(&b.luid)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    mtu_out.sort_by(|a, b| {
        a.luid
            .cmp(&b.luid)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    (dns_out, mtu_out)
}

/// Восстанавливает TCP timestamps к значению снапшота, только если текущее
/// значение отличается (или не распознано).
///
/// Возвращает `true`, если команда `netsh ... set global timestamps=...`
/// выполнялась. Если в снапшоте значение `None`, ничего не делает.
pub fn restore_timestamps(
    runner: &dyn CommandRunner,
    snapshot: &NetSnapshot,
) -> Result<bool, NetguardError> {
    let Some(target) = snapshot.tcp_timestamps_enabled else {
        return Ok(false);
    };
    let current = query_tcp_timestamps(runner)?;
    if current == Some(target) {
        return Ok(false);
    }
    let value = if target {
        "timestamps=enabled"
    } else {
        "timestamps=disabled"
    };
    let output = runner.run("netsh", &["interface", "tcp", "set", "global", value])?;
    if !output.success() {
        return Err(NetguardError::CommandFailed {
            program: "netsh".to_string(),
            code: output.exit_code().unwrap_or(-1),
        });
    }
    Ok(true)
}

/// Устанавливает MTU IPv4 интерфейса через
/// `netsh interface ipv4 set subinterface "<alias>" mtu=<mtu> store=persistent`.
///
/// Имя интерфейса валидируется (без кавычек/управляющих символов); допустимый
/// диапазон MTU — 576..=9000 байт. Используется оптимизатором (T6.1.7b) и
/// откатом; логика проверяется mock-раннером без изменения системы.
pub fn set_interface_mtu(
    runner: &dyn CommandRunner,
    iface_alias: &str,
    mtu: u32,
) -> Result<(), NetguardError> {
    validate_netsh_name(iface_alias)?;
    if !(576..=9000).contains(&mtu) {
        return Err(NetguardError::InvalidData(format!(
            "некорректный MTU {mtu} (допустимо 576..=9000)"
        )));
    }
    apply_mtu(runner, "ipv4", iface_alias, mtu)
}

/// Устанавливает глобальный TCP-параметр автонастройки окна приёма:
/// `netsh interface tcp set global autotuninglevel=<normal|restricted|disabled>`.
///
/// Другие значения отклоняются [`NetguardError::InvalidData`] без запуска
/// команды (S5: `disabled` вреден, но откат к сохранённому значению должен
/// уметь вернуть и его).
pub fn set_tcp_autotuning(runner: &dyn CommandRunner, value: &str) -> Result<(), NetguardError> {
    let normalized = value.trim().to_ascii_lowercase();
    if !matches!(normalized.as_str(), "normal" | "restricted" | "disabled") {
        return Err(NetguardError::InvalidData(format!(
            "некорректное значение autotuninglevel «{value}» (ожидается normal, restricted или disabled)"
        )));
    }
    let arg = format!("autotuninglevel={normalized}");
    run_command_checked(
        runner,
        "netsh",
        &["interface", "tcp", "set", "global", &arg],
        "netsh (set global autotuninglevel)",
    )
}

fn validate_netsh_name(name: &str) -> Result<(), NetguardError> {
    if name.trim().is_empty() || name.chars().any(|ch| ch == '"' || ch.is_control()) {
        return Err(NetguardError::InvalidData(format!(
            "некорректное имя интерфейса «{name}»"
        )));
    }
    Ok(())
}

fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

fn run_command_checked(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    label: &str,
) -> Result<(), NetguardError> {
    let output = runner.run(program, args)?;
    if output.success() {
        Ok(())
    } else {
        Err(NetguardError::CommandFailed {
            program: label.to_string(),
            code: output.exit_code().unwrap_or(-1),
        })
    }
}

/// Удаляет только наши QoS-политики (`Perehod-*`), появившиеся после снапшота.
///
/// Политики из снапшота (`qos_policies_owned`) сохраняются; чужие имена
/// (без строгого префикса `Perehod-`) не удаляются никогда. Повторный вызов
/// после успешного удаления не выполняет команд удаления.
pub fn restore_qos_policies(
    runner: &dyn CommandRunner,
    snapshot: &NetSnapshot,
) -> Result<Vec<String>, NetguardError> {
    let current = query_qos_policies_owned(runner)?;
    let keep: HashSet<String> = snapshot
        .qos_policies_owned
        .iter()
        .filter(|name| is_owned_qos_policy(name))
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut removed = Vec::new();
    for name in current {
        if !is_owned_qos_policy(&name) {
            continue;
        }
        if keep.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        let escaped = escape_powershell_single_quoted(&name);
        let script =
            format!("Remove-NetQosPolicy -Name '{escaped}' -Confirm:$false -ErrorAction Stop");
        run_command_checked(
            runner,
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            &format!("powershell (Remove-NetQosPolicy {name})"),
        )?;
        removed.push(name);
    }
    Ok(removed)
}

fn apply_dns_servers(
    runner: &dyn CommandRunner,
    proto: &str,
    name: &str,
    servers: &[String],
) -> Result<(), NetguardError> {
    validate_netsh_name(name)?;
    let name_arg = format!("name=\"{name}\"");
    if servers.is_empty() {
        return run_command_checked(
            runner,
            "netsh",
            &[
                "interface",
                proto,
                "set",
                "dnsservers",
                &name_arg,
                "source=dhcp",
            ],
            "netsh (set dnsservers dhcp)",
        );
    }
    let mut canonical: Vec<String> = Vec::with_capacity(servers.len());
    for server in servers {
        let Some(ip) = canonical_ip(server) else {
            return Err(NetguardError::InvalidData(format!(
                "некорректный DNS-сервер «{server}»"
            )));
        };
        canonical.push(ip);
    }
    let first = &canonical[0];
    run_command_checked(
        runner,
        "netsh",
        &[
            "interface",
            proto,
            "set",
            "dnsservers",
            &name_arg,
            "source=static",
            &format!("address={first}"),
            "register=primary",
            "validate=no",
        ],
        "netsh (set dnsservers)",
    )?;
    for (index, server) in canonical.iter().enumerate().skip(1) {
        run_command_checked(
            runner,
            "netsh",
            &[
                "interface",
                proto,
                "add",
                "dnsservers",
                &name_arg,
                &format!("address={server}"),
                &format!("index={}", index + 1),
                "validate=no",
            ],
            "netsh (add dnsservers)",
        )?;
    }
    Ok(())
}

/// Применяет DNS-серверы (`ipv4`/`ipv6`) к интерфейсу через `netsh`
/// (`source=dhcp` при пустом списке, иначе `source=static` + `add` для
/// остальных серверов). Используется DNS-щитом (T6.2.5).
pub fn apply_interface_dns(
    runner: &dyn CommandRunner,
    proto: &str,
    name: &str,
    servers: &[String],
) -> Result<(), NetguardError> {
    if proto != "ipv4" && proto != "ipv6" {
        return Err(NetguardError::InvalidData(format!(
            "некорректный протокол DNS «{proto}» (ожидается ipv4/ipv6)"
        )));
    }
    apply_dns_servers(runner, proto, name, servers)
}

/// Очищает DNS-кэш Windows (`ipconfig /flushdns`).
pub fn flush_dns_cache(runner: &dyn CommandRunner) -> Result<(), NetguardError> {
    run_command_checked(runner, "ipconfig", &["/flushdns"], "ipconfig (flushdns)")
}

/// Восстанавливает DNS-серверы интерфейсов к значениям снапшота, если текущие
/// значения отличаются (сравнение по интерфейсам/семействам).
pub fn restore_dns_servers(
    runner: &dyn CommandRunner,
    snapshot: &NetSnapshot,
) -> Result<Vec<String>, NetguardError> {
    if snapshot.dns_by_interface.is_empty() {
        return Ok(Vec::new());
    }
    let current = query_current_dns(runner)?;
    let mut restored = Vec::new();
    for snap_iface in &snapshot.dns_by_interface {
        let Some(cur_iface) = current.iter().find(|current| {
            (snap_iface.luid != 0 && current.luid == snap_iface.luid)
                || current.name.eq_ignore_ascii_case(&snap_iface.name)
        }) else {
            continue;
        };
        if !same_ip_list(&cur_iface.servers_v4, &snap_iface.servers_v4) {
            apply_dns_servers(runner, "ipv4", &snap_iface.name, &snap_iface.servers_v4)?;
            restored.push(format!("{} v4", snap_iface.name));
        }
        if !same_ip_list(&cur_iface.servers_v6, &snap_iface.servers_v6) {
            apply_dns_servers(runner, "ipv6", &snap_iface.name, &snap_iface.servers_v6)?;
            restored.push(format!("{} v6", snap_iface.name));
        }
    }
    Ok(restored)
}

fn apply_mtu(
    runner: &dyn CommandRunner,
    proto: &str,
    name: &str,
    mtu: u32,
) -> Result<(), NetguardError> {
    validate_netsh_name(name)?;
    let mtu_arg = format!("mtu={mtu}");
    run_command_checked(
        runner,
        "netsh",
        &[
            "interface",
            proto,
            "set",
            "subinterface",
            name,
            &mtu_arg,
            "store=persistent",
        ],
        "netsh (set subinterface mtu)",
    )
}

/// Восстанавливает MTU интерфейсов к значениям снапшота, если текущее значение
/// отличается (сравнение по интерфейсам/семействам).
pub fn restore_mtu(
    runner: &dyn CommandRunner,
    snapshot: &NetSnapshot,
) -> Result<Vec<String>, NetguardError> {
    if snapshot.mtu_by_interface.is_empty() {
        return Ok(Vec::new());
    }
    let current = query_current_mtu(runner)?;
    let mut restored = Vec::new();
    for snap_iface in &snapshot.mtu_by_interface {
        let Some(cur_iface) = current.iter().find(|current| {
            (snap_iface.luid != 0 && current.luid == snap_iface.luid)
                || current.name.eq_ignore_ascii_case(&snap_iface.name)
        }) else {
            continue;
        };
        if let Some(target) = snap_iface.mtu_v4 {
            if cur_iface.mtu_v4 != Some(target) {
                apply_mtu(runner, "ipv4", &snap_iface.name, target)?;
                restored.push(format!("{} v4={target}", snap_iface.name));
            }
        }
        if let Some(target) = snap_iface.mtu_v6 {
            if cur_iface.mtu_v6 != Some(target) {
                apply_mtu(runner, "ipv6", &snap_iface.name, target)?;
                restored.push(format!("{} v6={target}", snap_iface.name));
            }
        }
    }
    Ok(restored)
}

fn normalize_route(route: &str) -> String {
    if let Some(spec) = parse_default_route(route) {
        let hop = canonical_ip(&spec.next_hop).unwrap_or_else(|| spec.next_hop.to_lowercase());
        format!(
            "{}|{}|{}|{}",
            spec.prefix.to_lowercase(),
            hop,
            spec.iface.to_lowercase(),
            spec.metric
        )
    } else {
        route.trim().to_lowercase()
    }
}

fn remove_default_route(
    runner: &dyn CommandRunner,
    spec: &DefaultRouteSpec,
) -> Result<(), NetguardError> {
    validate_netsh_name(&spec.iface)?;
    let prefix = escape_powershell_single_quoted(&spec.prefix);
    let iface = escape_powershell_single_quoted(&spec.iface);
    let hop = escape_powershell_single_quoted(&spec.next_hop);
    let script = format!(
        "Remove-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias '{iface}' -NextHop '{hop}' -RouteMetric {} -Confirm:$false -ErrorAction Stop",
        spec.metric
    );
    run_command_checked(
        runner,
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        "powershell (Remove-NetRoute)",
    )
}

fn add_default_route(
    runner: &dyn CommandRunner,
    spec: &DefaultRouteSpec,
) -> Result<(), NetguardError> {
    validate_netsh_name(&spec.iface)?;
    let prefix = escape_powershell_single_quoted(&spec.prefix);
    let iface = escape_powershell_single_quoted(&spec.iface);
    let hop = escape_powershell_single_quoted(&spec.next_hop);
    let script = format!(
        "New-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias '{iface}' -NextHop '{hop}' -RouteMetric {} -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop",
        spec.metric
    );
    run_command_checked(
        runner,
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        "powershell (New-NetRoute)",
    )
}

/// Маршрут по умолчанию идёт через временный псевдоинтерфейс (Teredo, ISATAP,
/// 6to4)? Такие маршруты принадлежат системе и не восстанавливаются NetGuard'ом.
fn default_route_is_pseudo(route: &str) -> bool {
    let Some(spec) = parse_default_route(route) else {
        return false;
    };
    let iface = spec.iface.to_ascii_lowercase();
    iface.contains("teredo")
        || iface.contains("pseudo-interface")
        || iface.contains("isatap")
        || iface.contains("6to4")
}

/// Восстанавливает маршруты по умолчанию IPv4/IPv6 к набору из снапшота:
/// удаляет лишние default-маршруты и возвращает недостающие. Чужие (не
/// default) маршруты и маршруты псевдоинтерфейсов (Teredo/ISATAP/6to4) не
/// запрашиваются и не изменяются.
pub fn restore_default_routes(
    runner: &dyn CommandRunner,
    snapshot: &NetSnapshot,
) -> Result<(Vec<String>, Vec<String>), NetguardError> {
    if snapshot.default_routes_v4.is_empty() && snapshot.default_routes_v6.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let (cur_v4, cur_v6) = query_default_routes(runner)?;
    let cur_v4: Vec<String> = cur_v4
        .into_iter()
        .filter(|route| !default_route_is_pseudo(route))
        .collect();
    let cur_v6: Vec<String> = cur_v6
        .into_iter()
        .filter(|route| !default_route_is_pseudo(route))
        .collect();
    let snap_v4: Vec<String> = snapshot
        .default_routes_v4
        .iter()
        .filter(|route| !default_route_is_pseudo(route))
        .cloned()
        .collect();
    let snap_v6: Vec<String> = snapshot
        .default_routes_v6
        .iter()
        .filter(|route| !default_route_is_pseudo(route))
        .cloned()
        .collect();
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for (snap_routes, cur_routes) in [(&snap_v4, &cur_v4), (&snap_v6, &cur_v6)] {
        let snap_keys: HashSet<String> = snap_routes.iter().map(|r| normalize_route(r)).collect();
        let cur_keys: HashSet<String> = cur_routes.iter().map(|r| normalize_route(r)).collect();
        if snap_keys == cur_keys {
            continue;
        }
        for route in cur_routes {
            if snap_keys.contains(&normalize_route(route)) {
                continue;
            }
            if let Some(spec) = parse_default_route(route) {
                remove_default_route(runner, &spec)?;
                removed.push(route.clone());
            }
        }
        for route in snap_routes {
            if cur_keys.contains(&normalize_route(route)) {
                continue;
            }
            let spec = parse_default_route(route).ok_or_else(|| {
                NetguardError::InvalidData(format!("некорректный маршрут в снапшоте: «{route}»"))
            })?;
            add_default_route(runner, &spec)?;
            added.push(route.clone());
        }
    }
    Ok((removed, added))
}

/// Идемпотентно восстанавливает сетевое состояние по снапшоту v2:
/// TCP timestamps, наши QoS-политики, DNS/MTU интерфейсов и default-маршруты.
///
/// Ошибки отдельных шагов собираются в [`RestoreReport::errors`] и не
/// прерывают остальные шаги. Старые снапшоты v1 (без `schema_version >= 2`)
/// восстанавливают только timestamps (совместимость).
pub fn restore_snapshot(runner: &dyn CommandRunner, snapshot: &NetSnapshot) -> RestoreReport {
    let mut report = RestoreReport::default();
    match restore_timestamps(runner, snapshot) {
        Ok(true) => report.timestamps_restored = true,
        Ok(false) => {}
        Err(error) => report.errors.push(format!("timestamps: {error}")),
    }
    if !snapshot.is_v2() {
        return report;
    }
    match restore_qos_policies(runner, snapshot) {
        Ok(removed) => report.qos_removed = removed,
        Err(error) => report.errors.push(format!("qos: {error}")),
    }
    match restore_dns_servers(runner, snapshot) {
        Ok(restored) => report.dns_restored = restored,
        Err(error) => report.errors.push(format!("dns: {error}")),
    }
    match restore_mtu(runner, snapshot) {
        Ok(restored) => report.mtu_restored = restored,
        Err(error) => report.errors.push(format!("mtu: {error}")),
    }
    match restore_default_routes(runner, snapshot) {
        Ok((removed, added)) => {
            report.routes_removed = removed;
            report.routes_added = added;
        }
        Err(error) => report.errors.push(format!("routes: {error}")),
    }
    report
}

/// Выполняет `restore_snapshot` с реальным исполнителем команд.
pub fn restore_system_snapshot(snapshot: &NetSnapshot) -> RestoreReport {
    let runner = SystemCommandRunner::new(Duration::from_secs(10));
    restore_snapshot(&runner, snapshot)
}

static SNAPSHOT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Атомарно сохраняет снапшот NetGuard в JSON-файл (temp + `sync_all` + rename).
pub fn save_snapshot_file(path: &Path, snapshot: &NetSnapshot) -> Result<(), NetguardError> {
    let path_text = path.display().to_string();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| NetguardError::SnapshotFile {
                path: path_text.clone(),
                reason: format!("не удалось создать каталог: {error}"),
            })?;
        }
    }
    let mut bytes =
        serde_json::to_vec_pretty(snapshot).map_err(|error| NetguardError::SnapshotFile {
            path: path_text.clone(),
            reason: format!("ошибка сериализации: {error}"),
        })?;
    bytes.push(b'\n');
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(NETGUARD_SNAPSHOT_FILE);
    let counter = SNAPSHOT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path =
        path.with_file_name(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
    let result = (|| -> Result<(), NetguardError> {
        let mut file =
            std::fs::File::create(&temp_path).map_err(|error| NetguardError::SnapshotFile {
                path: path_text.clone(),
                reason: format!("не удалось создать временный файл: {error}"),
            })?;
        file.write_all(&bytes)
            .map_err(|error| NetguardError::SnapshotFile {
                path: path_text.clone(),
                reason: format!("не удалось записать: {error}"),
            })?;
        file.sync_all()
            .map_err(|error| NetguardError::SnapshotFile {
                path: path_text.clone(),
                reason: format!("не удалось синхронизировать: {error}"),
            })?;
        drop(file);
        std::fs::rename(&temp_path, path).map_err(|error| NetguardError::SnapshotFile {
            path: path_text.clone(),
            reason: format!("не удалось переименовать: {error}"),
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

/// Читает снапшот NetGuard из файла.
///
/// `Ok(None)` — файла нет; `Err` — файл битый/нечитаемый (вызывающий код
/// логирует предупреждение и удаляет/перезаписывает файл).
pub fn read_snapshot_file(path: &Path) -> Result<Option<NetSnapshot>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<NetSnapshot>(&text)
            .map(Some)
            .map_err(|error| format!("некорректный JSON снапшота: {error}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("не удалось прочитать файл снапшота: {error}")),
    }
}

/// Удаляет файл снапшота NetGuard (отсутствие файла — не ошибка).
pub fn remove_snapshot_file(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("не удалось удалить файл снапшота: {error}")),
    }
}

/// Останавливает и удаляет службы WinDivert, которые появились после снапшота.
///
/// Правила:
/// - службы, которых не было в снапшоте (`Absent`), а после запуска движков
///   появились (любое известное состояние) — наши: при необходимости
///   `sc stop`, затем `sc delete`;
/// - службы, присутствовавшие в снапшоте (или с неизвестным состоянием до) —
///   чужие/предсуществующие: не трогаем;
/// - `after_processes_killed == false` — ошибка [`NetguardError::ProcessesRunning`],
///   команды не выполняются.
///
/// Идемпотентно: повторный вызов после успешной очистки не находит служб.
pub fn cleanup_our_windivert(
    runner: &dyn CommandRunner,
    before: &NetSnapshot,
    after_processes_killed: bool,
) -> Result<CleanupReport, NetguardError> {
    if !after_processes_killed {
        return Err(NetguardError::ProcessesRunning);
    }
    let mut report = CleanupReport::default();
    for name in WINDIVERT_SERVICE_NAMES {
        let before_state = before
            .service_state(name)
            .cloned()
            .unwrap_or(ScState::Unknown(0));
        let observed = query_service_state(runner, name)?;

        if observed.is_absent() {
            report.entries.push(CleanupEntry {
                name: name.to_string(),
                before: before_state,
                observed,
                action: CleanupAction::AlreadyAbsent,
            });
            continue;
        }
        if !(before_state.is_absent() && observed.is_known_service_state()) {
            report.entries.push(CleanupEntry {
                name: name.to_string(),
                before: before_state,
                observed,
                action: CleanupAction::LeftAlone,
            });
            continue;
        }

        // Служба наша (появилась после снапшота).
        let mut stopped = false;
        if observed.is_active() {
            let out = runner.run("sc.exe", &["stop", name])?;
            let code = out.exit_code();
            if out.success() {
                stopped = true;
            } else if code == Some(ERROR_SERVICE_DOES_NOT_EXIST.0 as i32) {
                report.entries.push(CleanupEntry {
                    name: name.to_string(),
                    before: before_state,
                    observed: ScState::Absent,
                    action: CleanupAction::AlreadyAbsent,
                });
                continue;
            } else if code == Some(ERROR_SERVICE_NOT_ACTIVE_CODE) {
                stopped = false;
            } else {
                return Err(NetguardError::ServiceStopFailed {
                    name: name.to_string(),
                    code: code.unwrap_or(-1),
                });
            }
        }

        let del = runner.run("sc.exe", &["delete", name])?;
        let del_code = del.exit_code();
        let action = if del.success() {
            if stopped {
                CleanupAction::StoppedAndDeleted
            } else {
                CleanupAction::Deleted
            }
        } else if del_code == Some(ERROR_SERVICE_DOES_NOT_EXIST.0 as i32) {
            CleanupAction::AlreadyAbsent
        } else if del_code == Some(ERROR_SERVICE_MARKED_FOR_DELETE_CODE) {
            CleanupAction::DeletePending
        } else {
            return Err(NetguardError::ServiceDeleteFailed {
                name: name.to_string(),
                code: del_code.unwrap_or(-1),
            });
        };
        report.entries.push(CleanupEntry {
            name: name.to_string(),
            before: before_state,
            observed,
            action,
        });
    }
    Ok(report)
}

/// Человекочитаемая сводка отличий двух снапшотов (на русском).
///
/// Пустой вектор означает, что снапшоты совпадают.
pub fn diff_summary(before: &NetSnapshot, after: &NetSnapshot) -> Vec<String> {
    let mut lines = Vec::new();
    if before.tcp_timestamps_enabled != after.tcp_timestamps_enabled {
        lines.push(format!(
            "TCP timestamps: {} -> {}",
            fmt_opt_bool(before.tcp_timestamps_enabled),
            fmt_opt_bool(after.tcp_timestamps_enabled)
        ));
    }
    let mut names: BTreeMap<String, (Option<ScState>, Option<ScState>)> = BTreeMap::new();
    for service in &before.win_divert_services {
        names.entry(service.name.clone()).or_insert((None, None)).0 = Some(service.state.clone());
    }
    for service in &after.win_divert_services {
        names.entry(service.name.clone()).or_insert((None, None)).1 = Some(service.state.clone());
    }
    for (name, (before_state, after_state)) in names {
        if before_state != after_state {
            lines.push(format!(
                "Служба {name}: {} -> {}",
                fmt_opt_state(before_state.as_ref()),
                fmt_opt_state(after_state.as_ref())
            ));
        }
    }
    if before.hosts_hash != after.hosts_hash {
        lines.push(format!(
            "hosts SHA-256: {} -> {}",
            fmt_opt_hash(before.hosts_hash.as_deref()),
            fmt_opt_hash(after.hosts_hash.as_deref())
        ));
    }
    if before.default_route != after.default_route {
        lines.push(format!(
            "Маршрут по умолчанию: {} -> {}",
            fmt_opt_str(before.default_route.as_deref()),
            fmt_opt_str(after.default_route.as_deref())
        ));
    }
    if before.dns_servers != after.dns_servers {
        lines.push(format!(
            "DNS-серверы: [{}] -> [{}]",
            before.dns_servers.join(", "),
            after.dns_servers.join(", ")
        ));
    }
    lines
}

fn fmt_opt_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "включено",
        Some(false) => "выключено",
        None => "неизвестно",
    }
}

fn fmt_opt_state(state: Option<&ScState>) -> String {
    match state {
        Some(state) => state.to_string(),
        None => "нет данных".to_string(),
    }
}

fn fmt_opt_hash(hash: Option<&str>) -> String {
    match hash {
        Some(hash) => hash.to_string(),
        None => "нет данных".to_string(),
    }
}

fn fmt_opt_str(value: Option<&str>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "нет данных".to_string(),
    }
}

/// Читает IPv4-адрес из `SOCKADDR_IN` в точечную нотацию.
fn ipv4_string(addr: &SOCKADDR_IN) -> String {
    // SAFETY: чтение union-поля IN_ADDR::S_un::S_addr (Copy, u32) — валидное
    // чтение активного варианта; байты в сетевом порядке совпадают с октетами.
    let octets = unsafe { addr.sin_addr.S_un.S_addr }.to_ne_bytes();
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

/// Извлекает IPv4-адрес из `SOCKADDR_INET` (если семейство IPv4).
fn sockaddr_inet_v4(addr: &SOCKADDR_INET) -> Option<String> {
    // SAFETY: читаем тег семейства `si_family`, затем вариант `Ipv4` только
    // если семейство AF_INET; оба поля — Copy-значения union.
    unsafe {
        if addr.si_family != AF_INET {
            return None;
        }
        Some(ipv4_string(&addr.Ipv4))
    }
}

/// Извлекает IPv4-адрес из указателя `SOCKADDR` (например, DNS-сервер адаптера).
fn sockaddr_ptr_v4(ptr: *const SOCKADDR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: указатель пришёл из IP_ADAPTER_DNS_SERVER_ADDRESS_XP; проверяем
    // sa_family перед приведением к SOCKADDR_IN (размер проверен вызывающим).
    unsafe {
        if (*ptr).sa_family != AF_INET {
            return None;
        }
        let sin = &*(ptr as *const SOCKADDR_IN);
        Some(ipv4_string(sin))
    }
}

/// Маршрут по умолчанию IPv4 через `GetIpForwardTable2` (read-only).
///
/// Возвращает строку `0.0.0.0/0 via <next_hop> (if <index>, metric <m>)` для
/// маршрута с минимальной метрикой или `None`, если таблица недоступна/пуста.
pub fn capture_default_route() -> Option<String> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2(AF_INET) выделяет таблицу и пишет указатель
    // в table; при успехе владение буфером переходит нам (освобождаем FreeMibTable).
    let result = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if result.0 != 0 || table.is_null() {
        return None;
    }
    let mut best: Option<(u32, String)> = None;
    // SAFETY: table валиден и содержит NumEntries строк MIB_IPFORWARD_ROW2,
    // идущих подряд начиная с поля Table; буфер освобождается ниже ровно один раз.
    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2;
        for index in 0..count {
            let row = &*rows.add(index);
            let family = row.DestinationPrefix.Prefix.si_family;
            if family != AF_INET || row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let Some(next_hop) = sockaddr_inet_v4(&row.NextHop) else {
                continue;
            };
            let route = format!(
                "0.0.0.0/0 via {next_hop} (if {}, metric {})",
                row.InterfaceIndex, row.Metric
            );
            if best.as_ref().is_none_or(|(metric, _)| row.Metric < *metric) {
                best = Some((row.Metric, route));
            }
        }
        FreeMibTable(table as *const c_void);
    }
    best.map(|(_, route)| route)
}

/// DNS-серверы IPv4 активных адаптеров через `GetAdaptersAddresses` (read-only).
pub fn capture_dns_servers() -> Vec<String> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    let mut size: u32 = 16 * 1024;
    // Vec<u64> гарантирует выравнивание под структуры IP Helper.
    let mut buffer: Vec<u64> = Vec::new();
    const MAX_BUFFER_BYTES: u32 = 4 * 1024 * 1024;
    loop {
        let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
        buffer.resize(words, 0);
        // SAFETY: buffer имеет достаточный размер size байт и выровнен;
        // API пишет связанный список IP_ADAPTER_ADDRESSES_LH; при нехватке
        // возвращает ERROR_BUFFER_OVERFLOW и обновляет size.
        let res = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if res == 0 {
            break;
        }
        if res == ERROR_BUFFER_OVERFLOW.0 && size <= MAX_BUFFER_BYTES {
            continue;
        }
        return Vec::new();
    }

    let mut servers: Vec<String> = Vec::new();
    let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        // SAFETY: current указывает на структуру в валидном буфере, выделенном
        // API; Next либо null, либо указывает на следующую структуру буфера.
        let adapter = unsafe { &*current };
        if adapter.OperStatus == IfOperStatusUp {
            let mut dns = adapter.FirstDnsServerAddress;
            while !dns.is_null() {
                // SAFETY: dns указывает на IP_ADAPTER_DNS_SERVER_ADDRESS_XP в
                // том же буфере; Next — следующий элемент или null.
                let entry = unsafe { &*dns };
                let address = entry.Address;
                if address.iSockaddrLength as usize >= std::mem::size_of::<SOCKADDR_IN>() {
                    if let Some(ip) = sockaddr_ptr_v4(address.lpSockaddr) {
                        if !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
                dns = entry.Next;
            }
        }
        current = adapter.Next;
    }
    servers
}

/// Выполняет read-only `capture_snapshot` с реальным исполнителем команд.
pub fn capture_system_snapshot() -> Result<NetSnapshot, NetguardError> {
    let runner = SystemCommandRunner::new(Duration::from_secs(10));
    capture_snapshot(&runner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::CommandOutput;
    use std::collections::VecDeque;
    use std::sync::Mutex;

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

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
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
                        program: program.to_string(),
                        message: "нет заготовленного ответа в MockRunner".to_string(),
                    })
                })
        }
    }

    fn ok(stdout: &str) -> Result<CommandOutput, CommandError> {
        Ok(CommandOutput {
            status: Some(0),
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    fn exit(code: i32, stdout: &str) -> Result<CommandOutput, CommandError> {
        Ok(CommandOutput {
            status: Some(code),
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    fn sc_running() -> String {
        "STATE              : 4  RUNNING\n".to_string()
    }

    fn sc_absent() -> CommandOutput {
        CommandOutput {
            status: Some(1060),
            stdout: "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n".to_string(),
            stderr: String::new(),
        }
    }

    fn snapshot(
        timestamps: Option<bool>,
        win_divert: ScState,
        win_divert14: ScState,
    ) -> NetSnapshot {
        NetSnapshot {
            tcp_timestamps_enabled: timestamps,
            win_divert_services: vec![
                ServiceSnapshot {
                    name: "WinDivert".to_string(),
                    state: win_divert,
                },
                ServiceSnapshot {
                    name: "WinDivert14".to_string(),
                    state: win_divert14,
                },
            ],
            hosts_hash: Some("hash-old".to_string()),
            default_route: Some("0.0.0.0/0 via 192.168.1.1".to_string()),
            dns_servers: vec!["192.168.1.1".to_string()],
            ..NetSnapshot::default()
        }
    }

    fn v2_snapshot() -> NetSnapshot {
        NetSnapshot {
            schema_version: NET_SNAPSHOT_SCHEMA_VERSION,
            tcp_timestamps_enabled: Some(true),
            win_divert_services: Vec::new(),
            hosts_hash: None,
            default_route: None,
            dns_servers: Vec::new(),
            dns_by_interface: vec![IfaceDns {
                luid: 7,
                name: "Ethernet".to_string(),
                servers_v4: vec!["192.168.1.1".to_string()],
                servers_v6: vec!["fd00::1".to_string()],
            }],
            mtu_by_interface: vec![IfaceMtu {
                luid: 7,
                name: "Ethernet".to_string(),
                mtu_v4: Some(1500),
                mtu_v6: Some(1500),
            }],
            default_routes_v4: vec!["0.0.0.0/0 via 192.168.1.1 (if Ethernet, metric 0)".to_string()],
            default_routes_v6: vec!["::/0 via fe80::1 (if Ethernet, metric 10)".to_string()],
            tcp_globals: None,
            qos_policies_owned: vec!["Perehod-Old".to_string()],
        }
    }

    #[test]
    fn parse_tcp_timestamps_english_and_russian() {
        let en = "TCP Global Parameters\n----------------------------------------------\nRFC 1323 Timestamps                 : enabled \nInitial RTO : 1000\n";
        assert_eq!(parse_tcp_timestamps(en), Some(true));
        let en_off = "RFC 1323 Timestamps                 : disabled \n";
        assert_eq!(parse_tcp_timestamps(en_off), Some(false));

        let ru = "Глобальные параметры TCP\n----------------------------------------------\nМетки времени RFC 1323                 : enabled \nНачальное RTO                         : 1000 \n";
        assert_eq!(parse_tcp_timestamps(ru), Some(true));
        let ru_off = "Метки времени RFC 1323                 : disabled \n";
        assert_eq!(parse_tcp_timestamps(ru_off), Some(false));
        let ru_words = "Метки времени RFC 1323 : включено\n";
        assert_eq!(parse_tcp_timestamps(ru_words), Some(true));
        let ru_words_off = "Метки времени RFC 1323 : отключено\n";
        assert_eq!(parse_tcp_timestamps(ru_words_off), Some(false));
        let ru_disabled_word = "Метки времени : выключено\n";
        assert_eq!(parse_tcp_timestamps(ru_disabled_word), Some(false));
    }

    #[test]
    fn parse_tcp_timestamps_missing_or_garbage() {
        assert_eq!(parse_tcp_timestamps(""), None);
        assert_eq!(parse_tcp_timestamps("No such line : enabled\n"), None);
        assert_eq!(parse_tcp_timestamps("Timestamps : maybe\n"), None);
        assert_eq!(
            parse_tcp_timestamps("Timestamps without colon enabled\n"),
            None
        );
    }

    #[test]
    fn parse_sc_states_english_russian_and_absent() {
        assert_eq!(
            parse_sc_state(Some(0), "SERVICE_NAME: Spooler\n        TYPE : 110\n        STATE              : 4  RUNNING\n", ""),
            ScState::Running
        );
        assert_eq!(
            parse_sc_state(Some(0), "СОСТОЯНИЕ : 4  RUNNING\n", ""),
            ScState::Running
        );
        assert_eq!(
            parse_sc_state(Some(0), "STATE              : 1  STOPPED\n", ""),
            ScState::Stopped
        );
        assert_eq!(
            parse_sc_state(Some(0), "STATE : 2  START_PENDING\n", ""),
            ScState::StartPending
        );
        assert_eq!(
            parse_sc_state(Some(0), "STATE : 7  PAUSED\n", ""),
            ScState::Paused
        );
        assert_eq!(
            parse_sc_state(Some(1060), "[SC] OpenService FAILED 1060:\n", ""),
            ScState::Absent
        );
        // Отсутствие службы определяется и по тексту вывода, даже если код не передан.
        assert_eq!(
            parse_sc_state(
                None,
                "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n",
                ""
            ),
            ScState::Absent
        );
        assert_eq!(parse_sc_state(Some(1060), "", ""), ScState::Absent);
        assert_eq!(
            parse_sc_state(Some(5), "Access is denied.\n", ""),
            ScState::Unknown(5)
        );
        assert_eq!(
            parse_sc_state(Some(0), "garbage\n", ""),
            ScState::Unknown(0)
        );
        assert_eq!(parse_sc_state_output("COD : 0 (0x0)\n"), None);
    }

    #[test]
    fn sc_state_helpers() {
        assert!(ScState::Running.is_active());
        assert!(ScState::StartPending.is_active());
        assert!(!ScState::Stopped.is_active());
        assert!(!ScState::Absent.is_active());
        assert!(ScState::Stopped.is_known_service_state());
        assert!(!ScState::Absent.is_known_service_state());
        assert!(!ScState::Unknown(9).is_known_service_state());
        assert_eq!(ScState::from_code(6), ScState::PausePending);
        assert_eq!(ScState::from_code(42), ScState::Unknown(42));
    }

    #[test]
    fn restore_timestamps_no_change_skips_set() {
        let runner = MockRunner::new(vec![ok("Timestamps : enabled\n")]);
        let snap = snapshot(Some(true), ScState::Absent, ScState::Absent);
        assert!(!restore_timestamps(&runner, &snap).expect("restore"));
        assert_eq!(runner.calls(), vec!["netsh interface tcp show global"]);
    }

    #[test]
    fn restore_timestamps_changed_runs_set() {
        let runner = MockRunner::new(vec![ok("Метки времени RFC 1323 : enabled\n"), ok("Ok.\n")]);
        let snap = snapshot(Some(false), ScState::Absent, ScState::Absent);
        assert!(restore_timestamps(&runner, &snap).expect("restore"));
        assert_eq!(
            runner.calls(),
            vec![
                "netsh interface tcp show global",
                "netsh interface tcp set global timestamps=disabled",
            ]
        );
    }

    #[test]
    fn restore_timestamps_unknown_current_attempts_set() {
        let runner = MockRunner::new(vec![ok("garbage\n"), ok("Ok.\n")]);
        let snap = snapshot(Some(true), ScState::Absent, ScState::Absent);
        assert!(restore_timestamps(&runner, &snap).expect("restore"));
        assert_eq!(
            runner.calls(),
            vec![
                "netsh interface tcp show global",
                "netsh interface tcp set global timestamps=enabled",
            ]
        );
    }

    #[test]
    fn restore_timestamps_none_in_snapshot_is_noop() {
        let runner = MockRunner::new(vec![]);
        let snap = snapshot(None, ScState::Absent, ScState::Absent);
        assert!(!restore_timestamps(&runner, &snap).expect("restore"));
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn restore_timestamps_set_failure_is_error() {
        let runner = MockRunner::new(vec![ok("Timestamps : enabled\n"), exit(1, "denied\n")]);
        let snap = snapshot(Some(false), ScState::Absent, ScState::Absent);
        let res = restore_timestamps(&runner, &snap);
        assert!(
            matches!(res, Err(NetguardError::CommandFailed { .. })),
            "res={res:?}"
        );
    }

    #[test]
    fn cleanup_removes_only_new_windivert_services() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![
            // query WinDivert → RUNNING
            ok(&sc_running()),
            // sc stop WinDivert
            ok("stopped\n"),
            // sc delete WinDivert
            ok("deleted\n"),
            // query WinDivert14 → отсутствует (1060)
            Ok(sc_absent()),
        ]);
        let report = cleanup_our_windivert(&runner, &before, true).expect("cleanup");
        assert_eq!(
            runner.calls(),
            vec![
                "sc.exe query WinDivert",
                "sc.exe stop WinDivert",
                "sc.exe delete WinDivert",
                "sc.exe query WinDivert14",
            ]
        );
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].action, CleanupAction::StoppedAndDeleted);
        assert_eq!(report.entries[1].action, CleanupAction::AlreadyAbsent);
        assert_eq!(report.removed_names(), vec!["WinDivert"]);
        assert!(report.any_removed());
    }

    #[test]
    fn cleanup_leaves_preexisting_services_alone() {
        let before = snapshot(Some(true), ScState::Running, ScState::Stopped);
        let runner = MockRunner::new(vec![ok(&sc_running()), ok("STATE : 1 STOPPED\n")]);
        let report = cleanup_our_windivert(&runner, &before, true).expect("cleanup");
        assert_eq!(
            runner.calls(),
            vec!["sc.exe query WinDivert", "sc.exe query WinDivert14"]
        );
        assert_eq!(report.entries[0].action, CleanupAction::LeftAlone);
        assert_eq!(report.entries[1].action, CleanupAction::LeftAlone);
        assert!(!report.any_removed());
    }

    #[test]
    fn cleanup_deletes_stopped_new_service_without_stop() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![
            ok("STATE : 1  STOPPED\n"),
            ok("deleted\n"),
            Ok(sc_absent()),
        ]);
        let report = cleanup_our_windivert(&runner, &before, true).expect("cleanup");
        assert_eq!(
            runner.calls(),
            vec![
                "sc.exe query WinDivert",
                "sc.exe delete WinDivert",
                "sc.exe query WinDivert14",
            ]
        );
        assert_eq!(report.entries[0].action, CleanupAction::Deleted);
    }

    #[test]
    fn cleanup_tolerates_sc_stop_not_active_and_delete_pending() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![
            ok("STATE : 4 RUNNING\n"),
            exit(1062, "FAILED 1062: service not started\n"),
            exit(1072, "FAILED 1072: marked for delete\n"),
            Ok(sc_absent()),
        ]);
        let report = cleanup_our_windivert(&runner, &before, true).expect("cleanup");
        assert_eq!(report.entries[0].action, CleanupAction::DeletePending);
    }

    #[test]
    fn cleanup_refuses_while_processes_alive() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![]);
        let res = cleanup_our_windivert(&runner, &before, false);
        assert!(matches!(res, Err(NetguardError::ProcessesRunning)));
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn cleanup_reports_stop_and_delete_failures() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![ok(&sc_running()), exit(5, "Access denied\n")]);
        let res = cleanup_our_windivert(&runner, &before, true);
        assert!(
            matches!(res, Err(NetguardError::ServiceStopFailed { code: 5, .. })),
            "res={res:?}"
        );

        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        let runner = MockRunner::new(vec![
            ok(&sc_running()),
            ok("stopped\n"),
            exit(5, "Access denied\n"),
        ]);
        let res = cleanup_our_windivert(&runner, &before, true);
        assert!(
            matches!(res, Err(NetguardError::ServiceDeleteFailed { code: 5, .. })),
            "res={res:?}"
        );
    }

    #[test]
    fn cleanup_missing_snapshot_entry_is_left_alone() {
        let before = NetSnapshot {
            tcp_timestamps_enabled: Some(true),
            win_divert_services: vec![],
            hosts_hash: None,
            default_route: None,
            dns_servers: vec![],
            ..NetSnapshot::default()
        };
        let runner = MockRunner::new(vec![ok(&sc_running()), ok(&sc_running())]);
        let report = cleanup_our_windivert(&runner, &before, true).expect("cleanup");
        assert_eq!(report.entries[0].action, CleanupAction::LeftAlone);
        assert_eq!(report.entries[1].action, CleanupAction::LeftAlone);
    }

    #[test]
    fn diff_summary_reports_changes() {
        let before = snapshot(Some(true), ScState::Absent, ScState::Absent);
        assert!(diff_summary(&before, &before).is_empty());
        let after = NetSnapshot {
            tcp_timestamps_enabled: Some(false),
            win_divert_services: vec![
                ServiceSnapshot {
                    name: "WinDivert".to_string(),
                    state: ScState::Running,
                },
                ServiceSnapshot {
                    name: "WinDivert14".to_string(),
                    state: ScState::Absent,
                },
            ],
            hosts_hash: Some("hash-new".to_string()),
            default_route: Some("0.0.0.0/0 via 10.0.0.1".to_string()),
            dns_servers: vec!["1.1.1.1".to_string()],
            ..NetSnapshot::default()
        };
        let lines = diff_summary(&before, &after);
        assert_eq!(lines.len(), 5, "lines={lines:?}");
        assert!(lines.iter().any(|l| l.contains("TCP timestamps")));
        assert!(lines
            .iter()
            .any(|l| l.contains("WinDivert") && l.contains("RUNNING")));
        assert!(lines.iter().any(|l| l.contains("hosts")));
        assert!(lines.iter().any(|l| l.contains("Маршрут")));
        assert!(lines.iter().any(|l| l.contains("DNS")));
    }

    #[test]
    fn hosts_hash_matches_sha256_vector() {
        let dir = std::env::temp_dir().join(format!(
            "perehod-win-test-hosts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("hosts");
        std::fs::write(&path, b"hello\n").expect("write hosts");
        assert_eq!(
            hash_hosts_file(&path).as_deref(),
            Some("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03")
        );
        assert_eq!(hash_hosts_file(&dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_tcp_globals_english_russian_and_garbage() {
        let en = "TCP Global Parameters\n----------------------------------------------\nReceive-Side Scaling State          : enabled\nChimney Offload State               : disabled\nReceive Window Auto-Tuning Level    : normal\nAdd-On Congestion Control Provider  : default\nECN Capability                      : disabled\nRFC 1323 Timestamps                 : enabled\nHeuristics                          : disabled\n";
        let globals = parse_tcp_globals(en);
        assert_eq!(globals.rss.as_deref(), Some("enabled"));
        assert_eq!(globals.chimney.as_deref(), Some("disabled"));
        assert_eq!(globals.autotuninglevel.as_deref(), Some("normal"));
        assert_eq!(globals.ecn.as_deref(), Some("disabled"));
        assert_eq!(globals.timestamps, Some(true));
        assert_eq!(globals.heuristics.as_deref(), Some("disabled"));

        let ru = "Глобальные параметры TCP\n----------------------------------------------\nСостояние масштабирования на стороне приема          : enabled \nУровень автонастройки окна получения    : normal \nПоставщик дополнительного компонента контроля перегрузки  : default \nМощность ECN                      : disabled \nМетки времени RFC 1323                 : enabled \n";
        let globals = parse_tcp_globals(ru);
        assert_eq!(globals.rss.as_deref(), Some("enabled"));
        assert_eq!(globals.autotuninglevel.as_deref(), Some("normal"));
        assert_eq!(globals.ecn.as_deref(), Some("disabled"));
        assert_eq!(globals.timestamps, Some(true));
        assert_eq!(globals.heuristics, None);
        assert_eq!(globals.chimney, None);

        let garbage = parse_tcp_globals("garbage without colon\n: empty key\n");
        assert_eq!(garbage, TcpGlobals::default());
    }

    #[test]
    fn query_tcp_globals_returns_none_on_error() {
        let runner = MockRunner::new(vec![exit(1, "")]);
        assert_eq!(query_tcp_globals(&runner), None);
        let runner = MockRunner::new(vec![Err(CommandError::Wait {
            program: "netsh".to_string(),
            message: "mock error".to_string(),
        })]);
        assert_eq!(query_tcp_globals(&runner), None);
        let runner = MockRunner::new(vec![ok("Метки времени RFC 1323 : enabled\n")]);
        let globals = query_tcp_globals(&runner).expect("globals");
        assert_eq!(globals.timestamps, Some(true));
        assert_eq!(
            runner.calls(),
            vec!["netsh interface tcp show global".to_string()]
        );
    }

    #[test]
    fn qos_parser_filters_only_owned_policies() {
        let output = "Perehod-Game-1\nChromePolicy\nPerehod-\nPerehod-B\nPerehod-Game-1\nMy-Perehod-X\nPerehodCustom\nPerehod-Bad'Name\n";
        assert_eq!(
            parse_qos_policies_owned(output),
            vec!["Perehod-B".to_string(), "Perehod-Game-1".to_string()]
        );
        assert!(parse_qos_policies_owned("").is_empty());
        assert!(parse_qos_policies_owned("Default\nOther\n").is_empty());
        assert!(is_owned_qos_policy("Perehod-Game"));
        assert!(!is_owned_qos_policy("Perehod-"));
        assert!(!is_owned_qos_policy("PerehodCustom"));
        assert!(!is_owned_qos_policy("X-Perehod-Game"));
    }

    #[test]
    fn query_qos_policies_owned_uses_powershell_and_filters() {
        let runner = MockRunner::new(vec![ok("Perehod-A\nForeign\nPerehod-B\nSomeOther\n")]);
        let names = query_qos_policies_owned(&runner).expect("qos");
        assert_eq!(
            names,
            vec!["Perehod-A".to_string(), "Perehod-B".to_string()]
        );
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].starts_with("powershell -NoProfile -NonInteractive -Command "));
        assert!(calls[0].contains("Get-NetQosPolicy"));
    }

    #[test]
    fn snapshot_v1_json_is_readable_and_v2_roundtrips() {
        let v1_json = r#"{
            "tcp_timestamps_enabled": true,
            "win_divert_services": [{"name": "WinDivert", "state": "absent"}],
            "hosts_hash": "abc",
            "default_route": "0.0.0.0/0 via 192.168.1.1",
            "dns_servers": ["192.168.1.1"]
        }"#;
        let v1: NetSnapshot = serde_json::from_str(v1_json).expect("v1 snapshot");
        assert_eq!(v1.schema_version, 0);
        assert!(!v1.is_v2());
        assert_eq!(v1.tcp_timestamps_enabled, Some(true));
        assert!(v1.dns_by_interface.is_empty());
        assert!(v1.mtu_by_interface.is_empty());
        assert!(v1.default_routes_v4.is_empty());
        assert!(v1.default_routes_v6.is_empty());
        assert!(v1.tcp_globals.is_none());
        assert!(v1.qos_policies_owned.is_empty());

        let v2 = v2_snapshot();
        let json = serde_json::to_string(&v2).expect("serialize v2");
        let parsed: NetSnapshot = serde_json::from_str(&json).expect("parse v2");
        assert_eq!(parsed, v2);
        assert!(parsed.is_v2());
    }

    #[test]
    fn snapshot_file_roundtrip_and_corrupt_detection() {
        let dir = std::env::temp_dir().join(format!(
            "perehod-netguard-file-{}-{}",
            std::process::id(),
            SNAPSHOT_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let path = dir.join(NETGUARD_SNAPSHOT_FILE);
        assert_eq!(read_snapshot_file(&path), Ok(None));
        let snap = v2_snapshot();
        save_snapshot_file(&path, &snap).expect("save");
        assert_eq!(read_snapshot_file(&path), Ok(Some(snap.clone())));
        // Старые временные файлы не остаются.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());

        std::fs::write(&path, b"{not-json").expect("corrupt");
        assert!(read_snapshot_file(&path).is_err());
        remove_snapshot_file(&path).expect("remove");
        assert_eq!(read_snapshot_file(&path), Ok(None));
        remove_snapshot_file(&path).expect("idempotent remove");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_qos_removes_only_new_owned_policies_and_is_idempotent() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![
            ok("Perehod-Old\nPerehod-New\nForeign-Policy\n"),
            ok("Ok.\n"),
            // повторный вызов: осталась только Perehod-Old из снапшота
            ok("Perehod-Old\nForeign-Policy\n"),
        ]);
        let removed = restore_qos_policies(&runner, &snap).expect("qos restore");
        assert_eq!(removed, vec!["Perehod-New".to_string()]);
        let removed_again = restore_qos_policies(&runner, &snap).expect("repeat");
        assert!(removed_again.is_empty());
        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].contains("Get-NetQosPolicy"));
        assert!(calls[1].contains("Remove-NetQosPolicy -Name 'Perehod-New'"));
        assert!(!calls[1].contains("Foreign-Policy"));
        assert!(calls[2].contains("Get-NetQosPolicy"));
        assert!(!calls.iter().any(|call| call.contains("Foreign-Policy")));
    }

    #[test]
    fn restore_qos_keeps_owned_policies_from_snapshot_without_changes() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![ok("Perehod-Old\n")]);
        let removed = restore_qos_policies(&runner, &snap).expect("noop");
        assert!(removed.is_empty());
        assert_eq!(runner.calls().len(), 1);
        assert!(runner.calls()[0].contains("Get-NetQosPolicy"));
    }

    #[test]
    fn restore_dns_restores_only_changed_family_and_unchanged_is_not_touched() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![
            // Изменён IPv6 (v4 совпадает), v6 отличается.
            ok("13|2|Ethernet|192.168.1.1\n13|23|Ethernet|fd00::2\n"),
            ok("Ok.\n"),
            // Повторный вызов: всё совпадает.
            ok("13|2|Ethernet|192.168.1.1\n13|23|Ethernet|fd00::1\n"),
        ]);
        let restored = restore_dns_servers(&runner, &snap).expect("dns restore");
        assert_eq!(restored, vec!["Ethernet v6".to_string()]);
        let restored_again = restore_dns_servers(&runner, &snap).expect("repeat");
        assert!(restored_again.is_empty());
        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].contains("Get-DnsClientServerAddress"));
        assert_eq!(
            calls[1],
            "netsh interface ipv6 set dnsservers name=\"Ethernet\" source=static address=fd00::1 register=primary validate=no"
        );
        assert!(calls[2].contains("Get-DnsClientServerAddress"));
        assert!(!calls
            .iter()
            .any(|call| call.contains("set dnsservers") && !call.contains("ipv6")));
    }

    #[test]
    fn restore_dns_sets_multiple_servers_and_resets_to_dhcp_when_snapshot_empty() {
        let snap = NetSnapshot {
            schema_version: NET_SNAPSHOT_SCHEMA_VERSION,
            dns_by_interface: vec![
                IfaceDns {
                    luid: 1,
                    name: "Ethernet".to_string(),
                    servers_v4: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
                    servers_v6: vec![],
                },
                IfaceDns {
                    luid: 2,
                    name: "Wi-Fi".to_string(),
                    servers_v4: vec![],
                    servers_v6: vec![],
                },
            ],
            ..NetSnapshot::default()
        };
        let runner = MockRunner::new(vec![
            ok("1|2|Ethernet|192.168.1.1\n1|23|Ethernet|\n2|2|Wi-Fi|10.0.0.1\n2|23|Wi-Fi|\n"),
            ok("Ok.\n"),
            ok("Ok.\n"),
            ok("Ok.\n"),
        ]);
        let restored = restore_dns_servers(&runner, &snap).expect("dns restore");
        assert_eq!(
            restored,
            vec!["Ethernet v4".to_string(), "Wi-Fi v4".to_string()]
        );
        let calls = runner.calls();
        assert_eq!(
            calls[1],
            "netsh interface ipv4 set dnsservers name=\"Ethernet\" source=static address=1.1.1.1 register=primary validate=no"
        );
        assert_eq!(
            calls[2],
            "netsh interface ipv4 add dnsservers name=\"Ethernet\" address=8.8.8.8 index=2 validate=no"
        );
        assert_eq!(
            calls[3],
            "netsh interface ipv4 set dnsservers name=\"Wi-Fi\" source=dhcp"
        );
    }

    #[test]
    fn restore_mtu_restores_changed_and_skips_unchanged_and_idempotent() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![
            ok("13|2|Ethernet|1400\n13|23|Ethernet|1500\n"),
            ok("Ok.\n"),
            ok("13|2|Ethernet|1500\n13|23|Ethernet|1500\n"),
        ]);
        let restored = restore_mtu(&runner, &snap).expect("mtu restore");
        assert_eq!(restored, vec!["Ethernet v4=1500".to_string()]);
        let again = restore_mtu(&runner, &snap).expect("repeat mtu");
        assert!(again.is_empty());
        let calls = runner.calls();
        assert_eq!(calls.len(), 3);
        assert!(calls[0].contains("Get-NetIPInterface"));
        assert_eq!(
            calls[1],
            "netsh interface ipv4 set subinterface Ethernet mtu=1500 store=persistent"
        );
        assert!(calls[2].contains("Get-NetIPInterface"));
    }

    #[test]
    fn restore_mtu_unchanged_makes_no_changes() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![ok("13|2|Ethernet|1500\n13|23|Ethernet|1500\n")]);
        let restored = restore_mtu(&runner, &snap).expect("mtu noop");
        assert!(restored.is_empty());
        assert_eq!(runner.calls().len(), 1);
    }

    #[test]
    fn default_route_format_parse_roundtrip() {
        let route = format_default_route("0.0.0.0/0", "192.168.1.1", "Ethernet 2", 25);
        assert_eq!(
            route,
            "0.0.0.0/0 via 192.168.1.1 (if Ethernet 2, metric 25)"
        );
        let spec = parse_default_route(&route).expect("parse");
        assert_eq!(spec.prefix, "0.0.0.0/0");
        assert_eq!(spec.next_hop, "192.168.1.1");
        assert_eq!(spec.iface, "Ethernet 2");
        assert_eq!(spec.metric, 25);
        assert!(parse_default_route("garbage").is_none());

        let (v4, v6) = parse_default_routes_output(
            "0.0.0.0/0|192.168.1.1|Ethernet 2|25\n::/0|fe80::1|Ethernet 2|10\n10.0.0.0/8|0.0.0.0|Ethernet 2|0\n",
        );
        assert_eq!(v4, vec![route]);
        assert_eq!(
            v6,
            vec!["::/0 via fe80::1 (if Ethernet 2, metric 10)".to_string()]
        );
    }

    #[test]
    fn restore_default_routes_removes_extra_adds_missing_and_ignores_foreign() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![
            // Текущие default-маршруты: лишний v4 и отсутствует маршрут из снапшота,
            // v6 совпадает; не-default маршрут в выводе фильтруется парсером.
            ok("0.0.0.0/0|192.168.1.254|Ethernet|5\n::/0|fe80::1|Ethernet|10\n10.0.0.0/8|0.0.0.0|Ethernet|0\n"),
            ok("Ok.\n"),
            ok("Ok.\n"),
            // Повторный вызов: состояние совпадает со снапшотом.
            ok("::/0|fe80::1|Ethernet|10\n0.0.0.0/0|192.168.1.1|Ethernet|0\n"),
        ]);
        let (removed, added) = restore_default_routes(&runner, &snap).expect("routes restore");
        assert_eq!(
            removed,
            vec!["0.0.0.0/0 via 192.168.1.254 (if Ethernet, metric 5)".to_string()]
        );
        assert_eq!(
            added,
            vec!["0.0.0.0/0 via 192.168.1.1 (if Ethernet, metric 0)".to_string()]
        );
        let (removed_again, added_again) =
            restore_default_routes(&runner, &snap).expect("repeat routes");
        assert!(removed_again.is_empty());
        assert!(added_again.is_empty());
        let calls = runner.calls();
        assert_eq!(calls.len(), 4);
        assert!(calls[0].contains("Get-NetRoute"));
        assert!(calls[1].contains("Remove-NetRoute") && calls[1].contains("192.168.1.254"));
        assert!(calls[2].contains("New-NetRoute") && calls[2].contains("192.168.1.1"));
        assert!(calls[3].contains("Get-NetRoute"));
        assert!(!calls.iter().any(|call| call.contains("10.0.0.0/8")
            || call.contains("Remove-NetRoute -DestinationPrefix '10.")));
    }

    #[test]
    fn restore_default_routes_ignores_tunnel_pseudo_interface_routes() {
        assert!(default_route_is_pseudo(
            "::/0 via :: (if Teredo Tunneling Pseudo-Interface, metric 256)"
        ));
        assert!(!default_route_is_pseudo(
            "0.0.0.0/0 via 192.168.1.1 (if Ethernet, metric 0)"
        ));
        let mut snap = v2_snapshot();
        snap.default_routes_v4 =
            vec!["0.0.0.0/0 via 192.168.1.1 (if Ethernet, metric 0)".to_string()];
        snap.default_routes_v6 =
            vec!["::/0 via :: (if Teredo Tunneling Pseudo-Interface, metric 256)".to_string()];
        // Teredo-маршрута сейчас нет (временный псевдоинтерфейс), но NetGuard
        // не пытается его восстанавливать — только сверяет физический v4.
        let runner = MockRunner::new(vec![ok("0.0.0.0/0|192.168.1.1|Ethernet|0\n")]);
        let (removed, added) = restore_default_routes(&runner, &snap).expect("routes restore");
        assert!(removed.is_empty());
        assert!(added.is_empty());
        assert_eq!(runner.calls().len(), 1);
        assert!(!runner
            .calls()
            .iter()
            .any(|call| call.contains("New-NetRoute") || call.contains("Remove-NetRoute")));
    }

    #[test]
    fn restore_default_routes_unchanged_does_not_modify() {
        let snap = v2_snapshot();
        let runner = MockRunner::new(vec![ok(
            "::/0|fe80::1|Ethernet|10\n0.0.0.0/0|192.168.1.1|Ethernet|0\n",
        )]);
        let (removed, added) = restore_default_routes(&runner, &snap).expect("noop");
        assert!(removed.is_empty());
        assert!(added.is_empty());
        assert_eq!(runner.calls().len(), 1);
    }

    #[test]
    fn restore_snapshot_v1_only_restores_timestamps() {
        let snap = snapshot(Some(true), ScState::Absent, ScState::Absent);
        assert!(!snap.is_v2());
        let runner = MockRunner::new(vec![ok("Timestamps : enabled\n")]);
        let report = restore_snapshot(&runner, &snap);
        assert!(report.errors.is_empty(), "errors={:?}", report.errors);
        assert!(!report.changed());
        assert_eq!(runner.calls(), vec!["netsh interface tcp show global"]);
    }

    #[test]
    fn restore_snapshot_v2_noop_reads_but_changes_nothing() {
        let mut snap = v2_snapshot();
        snap.tcp_timestamps_enabled = Some(true);
        snap.qos_policies_owned = vec!["Perehod-Old".to_string()];
        let runner = MockRunner::new(vec![
            // timestamps
            ok("Timestamps : enabled\n"),
            // qos: только Perehod-Old
            ok("Perehod-Old\n"),
            // dns
            ok("13|2|Ethernet|192.168.1.1\n13|23|Ethernet|fd00::1\n"),
            // mtu
            ok("13|2|Ethernet|1500\n13|23|Ethernet|1500\n"),
            // routes
            ok("0.0.0.0/0|192.168.1.1|Ethernet|0\n::/0|fe80::1|Ethernet|10\n"),
        ]);
        let report = restore_snapshot(&runner, &snap);
        assert!(report.is_ok(), "errors={:?}", report.errors);
        assert!(!report.changed(), "report={report:?}");
        let calls = runner.calls();
        assert_eq!(calls.len(), 5, "calls={calls:?}");
        assert_eq!(calls[0], "netsh interface tcp show global");
        assert!(calls[1].contains("Get-NetQosPolicy"));
        assert!(calls[2].contains("Get-DnsClientServerAddress"));
        assert!(calls[3].contains("Get-NetIPInterface"));
        assert!(calls[4].contains("Get-NetRoute"));
        assert!(!calls.iter().any(|call| call.contains("Remove-")
            || call.contains("New-Net")
            || call.contains("set dnsservers")
            || call.contains("set subinterface")
            || call.contains("set global")));
    }

    #[test]
    fn set_interface_mtu_runs_netsh_and_validates_input() {
        let runner = MockRunner::new(vec![ok("Ok.\n")]);
        set_interface_mtu(&runner, "Ethernet 2", 1400).expect("mtu");
        assert_eq!(
            runner.calls(),
            vec!["netsh interface ipv4 set subinterface Ethernet 2 mtu=1400 store=persistent"]
        );

        // Некорректное имя/MTU — ошибка без запуска команды.
        let runner = MockRunner::new(Vec::new());
        assert!(matches!(
            set_interface_mtu(&runner, "bad\"name", 1400),
            Err(NetguardError::InvalidData(_))
        ));
        assert!(matches!(
            set_interface_mtu(&runner, "Ethernet", 100),
            Err(NetguardError::InvalidData(_))
        ));
        assert!(runner.calls().is_empty());

        // Ненулевой код netsh — ошибка команды.
        let runner = MockRunner::new(vec![exit(1, "")]);
        assert!(matches!(
            set_interface_mtu(&runner, "Ethernet", 1400),
            Err(NetguardError::CommandFailed { .. })
        ));
    }

    #[test]
    fn set_tcp_autotuning_runs_netsh_and_rejects_unknown_values() {
        let runner = MockRunner::new(vec![ok("Ok.\n")]);
        set_tcp_autotuning(&runner, " Normal ").expect("normal");
        assert_eq!(
            runner.calls(),
            vec!["netsh interface tcp set global autotuninglevel=normal"]
        );

        let runner = MockRunner::new(vec![ok("Ok.\n")]);
        set_tcp_autotuning(&runner, "restricted").expect("restricted");
        assert_eq!(
            runner.calls(),
            vec!["netsh interface tcp set global autotuninglevel=restricted"]
        );

        let runner = MockRunner::new(Vec::new());
        for bad in ["", "disabled; rm -rf", "enabled", "custom"] {
            assert!(matches!(
                set_tcp_autotuning(&runner, bad),
                Err(NetguardError::InvalidData(_))
            ));
        }
        assert!(runner.calls().is_empty());

        let runner = MockRunner::new(vec![exit(5, "")]);
        assert!(matches!(
            set_tcp_autotuning(&runner, "normal"),
            Err(NetguardError::CommandFailed { .. })
        ));
    }

    #[test]
    fn read_only_system_snapshot_works() {
        let runner = SystemCommandRunner::new(Duration::from_secs(10));
        let snap = capture_snapshot(&runner).expect("read-only capture");
        assert_eq!(snap.schema_version, NET_SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(snap.win_divert_services.len(), 2);
        assert_eq!(snap.win_divert_services[0].name, "WinDivert");
        assert_eq!(snap.win_divert_services[1].name, "WinDivert14");
        // На обычной Windows строка timestamps присутствует и распознаётся
        // (русская или английская локализация, OEM-кодировка декодируется).
        assert!(
            snap.tcp_timestamps_enabled.is_some(),
            "не удалось определить TCP timestamps из вывода netsh"
        );
        assert!(snap.hosts_hash.is_some(), "hosts должен читаться");
        // default_route/dns_servers зависят от конфигурации сети; проверяем
        // только, что вызовы не паникуют (значения опциональны).
        let _ = &snap.default_route;
        let _ = &snap.dns_servers;
    }
}
