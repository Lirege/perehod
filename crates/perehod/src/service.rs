//! Управление службой Windows `perehod-daemon` (`perehod.exe service ...`).
//!
//! Команды `status`, `start`, `stop`, `restart` работают через SCM API
//! (`OpenSCManagerW`/`OpenServiceW`/`StartServiceW`/`ControlService`).

use std::ffi::OsString;
use std::io::Write;
use std::time::{Duration, Instant};

use perehod_daemon::service::SERVICE_NAME;
use windows::core::{Error, PCWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, WIN32_ERROR,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTINUE_PENDING, SERVICE_CONTROL_STOP,
    SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

/// Сколько ждать перехода службы в целевое состояние.
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Интервал опроса состояния службы.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Текст справки `perehod.exe service`.
const USAGE: &str = "Использование: perehod service <status|start|stop|restart>";

/// Разобранное действие команды `service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceAction {
    /// Показать состояние службы.
    Status,
    /// Запустить службу.
    Start,
    /// Остановить службу.
    Stop,
    /// Перезапустить службу.
    Restart,
}

/// Разбирает аргументы после `service` (без имени программы и слова `service`).
pub(crate) fn parse_action(args: &[OsString]) -> Result<ServiceAction, String> {
    let Some(first) = args.first() else {
        return Err("не указано действие".to_owned());
    };
    if args.len() > 1 {
        let extra: Vec<String> = args[1..]
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        return Err(format!("лишние аргументы: {}", extra.join(" ")));
    }
    let action = first.to_string_lossy();
    match action.as_ref() {
        "status" => Ok(ServiceAction::Status),
        "start" => Ok(ServiceAction::Start),
        "stop" => Ok(ServiceAction::Stop),
        "restart" => Ok(ServiceAction::Restart),
        other => Err(format!(
            "неизвестное действие «{other}» (ожидается status, start, stop или restart)"
        )),
    }
}

/// Выполняет команду `perehod.exe service <действие>` и возвращает код выхода.
pub(crate) fn run(args: &[OsString]) -> u8 {
    match parse_action(args) {
        Ok(ServiceAction::Status) => command_status(),
        Ok(ServiceAction::Start) => command_start(),
        Ok(ServiceAction::Stop) => command_stop(),
        Ok(ServiceAction::Restart) => command_restart(),
        Err(message) => {
            err_line(format!("perehod service: {message}"));
            err_line(USAGE);
            2
        }
    }
}

/// RAII-обёртка дескриптора SCM/службы: закрывает через `CloseServiceHandle`.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: дескриптор открыт OpenSCManagerW/OpenServiceW и ещё не закрыт.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win32_code(error: &Error) -> u32 {
    WIN32_ERROR::from_error(error)
        .map(|code| code.0)
        .unwrap_or(error.code().0 as u32)
}

fn is_access_denied(error: &Error) -> bool {
    win32_code(error) == ERROR_ACCESS_DENIED.0
}

fn out_line(text: impl AsRef<str>) {
    let _ = writeln!(std::io::stdout(), "{}", text.as_ref());
}

fn err_line(text: impl AsRef<str>) {
    let _ = writeln!(std::io::stderr(), "{}", text.as_ref());
}

fn report_manager_error(error: &Error) -> u8 {
    if is_access_denied(error) {
        err_line("Требуются права администратора.");
        5
    } else {
        err_line(format!(
            "Не удалось подключиться к менеджеру служб: {error}"
        ));
        1
    }
}

fn report_service_error(error: &Error, action: &str) -> u8 {
    if is_access_denied(error) {
        err_line("Требуются права администратора.");
        5
    } else {
        err_line(format!(
            "Не удалось {action} службу {SERVICE_NAME}: {error}"
        ));
        1
    }
}

fn open_manager() -> Result<ScHandle, Error> {
    // SAFETY: NULL в именах машины/базы означает локальный SCM; доступ только на подключение.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.map(ScHandle)
}

fn open_service(access: u32) -> Result<ScHandle, u8> {
    let manager = match open_manager() {
        Ok(manager) => manager,
        Err(error) => return Err(report_manager_error(&error)),
    };
    let name = wide(SERVICE_NAME);
    // SAFETY: manager — валидный дескриптор SCM; name — нуль-терминированная строка UTF-16.
    match unsafe { OpenServiceW(manager.0, PCWSTR(name.as_ptr()), access) } {
        Ok(handle) => Ok(ScHandle(handle)),
        Err(error) => {
            if win32_code(&error) == ERROR_SERVICE_DOES_NOT_EXIST.0 {
                err_line(format!("Служба {SERVICE_NAME} не установлена."));
                Err(1)
            } else {
                Err(report_service_error(&error, "открыть"))
            }
        }
    }
}

fn query_status(service: &ScHandle) -> Result<SERVICE_STATUS, Error> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: service открыт с SERVICE_QUERY_STATUS; status — валидный указатель.
    unsafe { QueryServiceStatus(service.0, &mut status) }.map(|()| status)
}

fn state_label(state: SERVICE_STATUS_CURRENT_STATE) -> String {
    if state == SERVICE_STOPPED {
        "остановлена (Stopped)".to_owned()
    } else if state == SERVICE_START_PENDING {
        "запускается (Start Pending)".to_owned()
    } else if state == SERVICE_STOP_PENDING {
        "останавливается (Stop Pending)".to_owned()
    } else if state == SERVICE_RUNNING {
        "работает (Running)".to_owned()
    } else if state == SERVICE_CONTINUE_PENDING {
        "возобновляется (Continue Pending)".to_owned()
    } else if state == SERVICE_PAUSE_PENDING {
        "ставится на паузу (Pause Pending)".to_owned()
    } else if state == SERVICE_PAUSED {
        "на паузе (Paused)".to_owned()
    } else {
        format!("неизвестное состояние ({})", state.0)
    }
}

fn wait_for_state(
    service: &ScHandle,
    target: SERVICE_STATUS_CURRENT_STATE,
) -> Result<SERVICE_STATUS, Error> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        let status = query_status(service)?;
        if status.dwCurrentState == target || Instant::now() >= deadline {
            return Ok(status);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn command_status() -> u8 {
    let service = match open_service(SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(code) => return code,
    };
    match query_status(&service) {
        Ok(status) => {
            out_line(format!(
                "Служба {SERVICE_NAME}: {}",
                state_label(status.dwCurrentState)
            ));
            0
        }
        Err(error) => report_service_error(&error, "опросить"),
    }
}

fn command_start() -> u8 {
    let service = match open_service(SERVICE_START | SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(code) => return code,
    };
    let status = match query_status(&service) {
        Ok(status) => status,
        Err(error) => return report_service_error(&error, "опросить"),
    };
    if status.dwCurrentState == SERVICE_RUNNING {
        out_line(format!("Служба {SERVICE_NAME} уже работает (Running)."));
        return 0;
    }
    if status.dwCurrentState != SERVICE_START_PENDING {
        // SAFETY: service открыт с SERVICE_START; аргументы запуска не передаются.
        if let Err(error) = unsafe { StartServiceW(service.0, None) } {
            let code = win32_code(&error);
            if code == ERROR_SERVICE_ALREADY_RUNNING.0 {
                out_line(format!("Служба {SERVICE_NAME} уже работает (Running)."));
                return 0;
            }
            if code == ERROR_ACCESS_DENIED.0 {
                err_line("Требуются права администратора.");
                return 5;
            }
            err_line(format!(
                "Не удалось запустить службу {SERVICE_NAME}: {error}"
            ));
            return 1;
        }
    }
    let status = match wait_for_state(&service, SERVICE_RUNNING) {
        Ok(status) => status,
        Err(error) => return report_service_error(&error, "опросить"),
    };
    if status.dwCurrentState == SERVICE_RUNNING {
        out_line(format!("Служба {SERVICE_NAME} запущена (Running)."));
        0
    } else {
        err_line(format!(
            "Служба {SERVICE_NAME} не перешла в состояние Running за 30 с (сейчас: {}).",
            state_label(status.dwCurrentState)
        ));
        1
    }
}

fn command_stop() -> u8 {
    let service = match open_service(SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(code) => return code,
    };
    let status = match query_status(&service) {
        Ok(status) => status,
        Err(error) => return report_service_error(&error, "опросить"),
    };
    if status.dwCurrentState == SERVICE_STOPPED {
        out_line(format!("Служба {SERVICE_NAME} уже остановлена (Stopped)."));
        return 0;
    }
    if status.dwCurrentState != SERVICE_STOP_PENDING {
        let mut control_status = SERVICE_STATUS::default();
        // SAFETY: service открыт с SERVICE_STOP; control_status — валидный указатель.
        if let Err(error) =
            unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut control_status) }
        {
            let code = win32_code(&error);
            if code == ERROR_ACCESS_DENIED.0 {
                err_line("Требуются права администратора.");
                return 5;
            }
            if code == ERROR_SERVICE_NOT_ACTIVE.0 {
                out_line(format!("Служба {SERVICE_NAME} уже остановлена (Stopped)."));
                return 0;
            }
            if code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0 {
                err_line(format!(
                    "Служба {SERVICE_NAME} не принимает команду остановки (сейчас: {}).",
                    state_label(status.dwCurrentState)
                ));
                return 1;
            }
            err_line(format!(
                "Не удалось остановить службу {SERVICE_NAME}: {error}"
            ));
            return 1;
        }
    }
    let status = match wait_for_state(&service, SERVICE_STOPPED) {
        Ok(status) => status,
        Err(error) => return report_service_error(&error, "опросить"),
    };
    if status.dwCurrentState == SERVICE_STOPPED {
        out_line(format!("Служба {SERVICE_NAME} остановлена (Stopped)."));
        0
    } else {
        err_line(format!(
            "Служба {SERVICE_NAME} не перешла в состояние Stopped за 30 с (сейчас: {}).",
            state_label(status.dwCurrentState)
        ));
        1
    }
}

fn command_restart() -> u8 {
    let state = {
        let service = match open_service(SERVICE_QUERY_STATUS) {
            Ok(service) => service,
            Err(code) => return code,
        };
        match query_status(&service) {
            Ok(status) => status.dwCurrentState,
            Err(error) => return report_service_error(&error, "опросить"),
        }
    };
    if state != SERVICE_STOPPED {
        let code = command_stop();
        if code != 0 {
            return code;
        }
    }
    command_start()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_service_actions() {
        assert_eq!(parse_action(&args(&["status"])), Ok(ServiceAction::Status));
        assert_eq!(parse_action(&args(&["start"])), Ok(ServiceAction::Start));
        assert_eq!(parse_action(&args(&["stop"])), Ok(ServiceAction::Stop));
        assert_eq!(
            parse_action(&args(&["restart"])),
            Ok(ServiceAction::Restart)
        );
    }

    #[test]
    fn rejects_bad_service_actions() {
        assert!(parse_action(&[]).is_err());
        assert!(parse_action(&args(&["bogus"])).is_err());
        assert!(parse_action(&args(&["status", "extra"])).is_err());
        assert!(parse_action(&args(&["start", "stop"])).is_err());
    }

    #[test]
    fn maps_service_states_to_russian_labels() {
        assert_eq!(state_label(SERVICE_RUNNING), "работает (Running)");
        assert_eq!(state_label(SERVICE_STOPPED), "остановлена (Stopped)");
        assert_eq!(
            state_label(SERVICE_START_PENDING),
            "запускается (Start Pending)"
        );
        assert_eq!(
            state_label(SERVICE_STOP_PENDING),
            "останавливается (Stop Pending)"
        );
        assert_eq!(state_label(SERVICE_PAUSED), "на паузе (Paused)");
        assert_eq!(
            state_label(SERVICE_STATUS_CURRENT_STATE(99)),
            "неизвестное состояние (99)"
        );
    }

    #[test]
    fn detects_access_denied_win32_errors() {
        let denied = Error::from(WIN32_ERROR(ERROR_ACCESS_DENIED.0));
        assert!(is_access_denied(&denied));
        assert_eq!(win32_code(&denied), 5);
        let not_found = Error::from(WIN32_ERROR(ERROR_SERVICE_DOES_NOT_EXIST.0));
        assert!(!is_access_denied(&not_found));
        assert_eq!(win32_code(&not_found), 1060);
    }
}
