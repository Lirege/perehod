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

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SERVICE_DOES_NOT_EXIST};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN, SOCKADDR_INET};

use crate::process::{CommandError, CommandRunner, SystemCommandRunner};

/// Службы WinDivert, состояние которых фиксируется и восстанавливается.
pub const WINDIVERT_SERVICE_NAMES: [&str; 2] = ["WinDivert", "WinDivert14"];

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

/// Снапшот сетевого состояния до включения движков.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSnapshot {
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
}

impl NetSnapshot {
    /// Возвращает сохранённое состояние службы по имени.
    pub fn service_state(&self, name: &str) -> Option<&ScState> {
        self.win_divert_services
            .iter()
            .find(|service| service.name.eq_ignore_ascii_case(name))
            .map(|service| &service.state)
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
        let value = rhs.trim().to_lowercase();
        if value.contains("disabled") || value.contains("отключ") || value.contains("выключ")
        {
            return Some(false);
        }
        if value.contains("enabled") || value.contains("включ") {
            return Some(true);
        }
    }
    None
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
    Ok(NetSnapshot {
        tcp_timestamps_enabled,
        win_divert_services,
        hosts_hash,
        default_route,
        dns_servers,
    })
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
    fn read_only_system_snapshot_works() {
        let runner = SystemCommandRunner::new(Duration::from_secs(10));
        let snap = capture_snapshot(&runner).expect("read-only capture");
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
