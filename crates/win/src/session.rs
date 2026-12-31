//! Запуск процесса в активной пользовательской сессии (для tg-ws-proxy и
//! других пользовательских компонентов, запускаемых из службы SYSTEM).
//!
//! Последовательность: `WTSGetActiveConsoleSessionId` → `WTSQueryUserToken`
//! (требует SYSTEM/`SeTcbPrivilege`) → `DuplicateTokenEx(TokenPrimary)` →
//! `CreateEnvironmentBlock` + слияние дополнительных переменных окружения →
//! `CreateProcessAsUserW` с `CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT` и
//! рабочим столом `winsta0\default`.
//!
//! Под обычным пользователем `WTSQueryUserToken` возвращает отказ
//! (`ERROR_PRIVILEGE_NOT_HELD`/`ERROR_ACCESS_DENIED`) — функции возвращают
//! [`SessionError::SessionUnavailable`]/[`SessionError::AccessDenied`] без запуска
//! процесса и без паники.
//!
//! [`active_user_profile_dir`] использует то же получение токена и
//! `GetUserProfileDirectoryW`, чтобы служба готовила данные в профиле активного
//! пользователя, а не в профиле SYSTEM.

use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_TOKEN,
    ERROR_PRIVILEGE_NOT_HELD, HANDLE,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::GetUserProfileDirectoryW;

use crate::handle::{handle_of, last_error_code, os_to_wide, owned_from_handle, win32_code};
use crate::process::{
    build_command_line, encode_environment_block, parse_environment_block, ProcessError,
    ProcessHandle, WaitStatus,
};

/// Рабочий стол пользовательской сессии, на котором создаётся процесс.
const USER_DESKTOP: &str = "winsta0\\default";
/// Ограничение сканирования блока окружения (в элементах UTF-16; ~512 КиБ).
const MAX_ENV_BLOCK_WIDE: usize = 262_144;

/// Ошибки запуска процесса в пользовательской сессии.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// Нет активной консольной сессии пользователя.
    #[error("нет активной консольной сессии пользователя")]
    NoActiveSession,
    /// Токен пользовательской сессии недоступен (запуск возможен только из
    /// службы с правами SYSTEM/`SeTcbPrivilege`).
    #[error("токен пользовательской сессии недоступен (код Windows {code}); запуск возможен только из службы SYSTEM")]
    SessionUnavailable {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Доступ к токену/запуску в пользовательской сессии запрещён.
    #[error("доступ к пользовательской сессии запрещён (код Windows {code})")]
    AccessDenied {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось создать процесс (`CreateProcessAsUserW`).
    #[error("не удалось запустить процесс в пользовательской сессии: код Windows {code}")]
    Spawn {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Прочая ошибка Windows при работе с токеном/окружением сессии.
    #[error("ошибка Windows ({operation}): код {code}")]
    Api {
        /// Имя операции WinAPI.
        operation: &'static str,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Некорректные аргументы запуска (NUL в строке, пустой путь).
    #[error("некорректные аргументы запуска: {0}")]
    InvalidArgument(&'static str),
}

/// Процесс, запущенный в пользовательской сессии.
pub struct SessionProcess {
    process: ProcessHandle,
    session_id: u32,
}

impl SessionProcess {
    /// PID процесса.
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    /// Идентификатор сессии, в которой запущен процесс.
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// Жив ли процесс.
    pub fn is_alive(&self) -> bool {
        self.process.is_alive()
    }

    /// Ожидает завершения процесса не дольше `timeout`.
    pub fn wait(&self, timeout: Duration) -> Result<WaitStatus, ProcessError> {
        self.process.wait(timeout)
    }

    /// Принудительно завершает процесс (`TerminateProcess`).
    pub fn terminate(&self) -> Result<(), ProcessError> {
        self.process.terminate()
    }

    /// Завершает процесс и ждёт его выхода не дольше `timeout`.
    pub fn terminate_and_wait(&self, timeout: Duration) -> Result<(), ProcessError> {
        self.process.terminate_and_wait(timeout)
    }
}

impl std::fmt::Debug for SessionProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionProcess")
            .field("pid", &self.process.pid())
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// Запускает `exe` с аргументами в активной интерактивной сессии пользователя.
///
/// `env` добавляет/переопределяет переменные окружения пользователя (блок
/// окружения строится из `CreateEnvironmentBlock` токена пользователя и
/// сортируется по имени). `cwd` — рабочий каталог процесса.
///
/// Требует прав SYSTEM/`SeTcbPrivilege`; под обычным пользователем возвращает
/// [`SessionError::SessionUnavailable`] или [`SessionError::AccessDenied`].
pub fn launch_in_active_user_session(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<SessionProcess, SessionError> {
    if exe.as_os_str().is_empty() {
        return Err(SessionError::InvalidArgument("пустой путь к программе"));
    }
    let session_id = active_console_session_id_or_err()?;
    let token = query_user_token(session_id)?;
    let primary = duplicate_primary_token(&token)?;

    // 3. Окружение пользователя (+ переопределения вызывающего).
    let mut env_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: primary — валидный primary-токен пользователя; функция выделяет
    // блок окружения (освобождается DestroyEnvironmentBlock) либо ошибку.
    let env_created =
        unsafe { CreateEnvironmentBlock(&mut env_ptr, Some(handle_of(&primary)), false) }.is_ok()
            && !env_ptr.is_null();
    let base_env = if env_created {
        // SAFETY: env_ptr указывает на блок окружения UTF-16, завершённый
        // двойным нулём; читаем до освобождения блока.
        let parsed = unsafe { read_env_block(env_ptr as *const u16) };
        // SAFETY: блок выделен CreateEnvironmentBlock; освобождаем ровно один раз.
        let _ = unsafe { DestroyEnvironmentBlock(env_ptr) };
        parsed
    } else {
        Vec::new()
    };
    for (key, value) in env {
        if key.is_empty() || key.contains('\0') || key.contains('=') || value.contains('\0') {
            return Err(SessionError::InvalidArgument(
                "некорректная переменная окружения",
            ));
        }
    }
    let env_block = encode_environment_block(base_env, env);

    // 4. Командная строка, пути и рабочий стол.
    let program_wide = os_to_wide(exe.as_os_str());
    if program_wide.len() <= 1 || program_wide[..program_wide.len() - 1].contains(&0) {
        return Err(SessionError::InvalidArgument(
            "некорректный путь к программе",
        ));
    }
    let cwd_wide = os_to_wide(cwd.as_os_str());
    if cwd_wide[..cwd_wide.len() - 1].contains(&0) {
        return Err(SessionError::InvalidArgument(
            "некорректный рабочий каталог",
        ));
    }
    let program_text = exe.to_string_lossy().into_owned();
    let command_line = build_command_line(&program_text, args)
        .map_err(|_| SessionError::InvalidArgument("некорректная командная строка"))?;
    let mut command_line_wide: Vec<u16> = command_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut desktop_wide: Vec<u16> = USER_DESKTOP.encode_utf16().chain([0, 0]).collect();

    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let flags = PROCESS_CREATION_FLAGS(CREATE_NO_WINDOW.0 | CREATE_UNICODE_ENVIRONMENT.0);

    // SAFETY: все указатели ведут на живые буферы (UTF-16 с нулевым
    // терминатором для имени, каталога, окружения и рабочего стола);
    // command_line_wide изменяемый и переживает вызов; handle токена валиден;
    // дескрипторы не наследуются.
    let create_result = unsafe {
        CreateProcessAsUserW(
            Some(handle_of(&primary)),
            PCWSTR(program_wide.as_ptr()),
            Some(PWSTR(command_line_wide.as_mut_ptr())),
            None,
            None,
            false,
            flags,
            Some(env_block.as_ptr() as *const c_void),
            PCWSTR(cwd_wide.as_ptr()),
            &startup,
            &mut info,
        )
    };
    if let Err(err) = create_result {
        let code = win32_code(&err);
        return Err(if code == ERROR_ACCESS_DENIED.0 {
            SessionError::AccessDenied { code }
        } else {
            SessionError::Spawn { code }
        });
    }

    let process_handle = owned_from_handle(info.hProcess).ok_or(SessionError::Spawn {
        code: last_error_code(),
    })?;
    // Handle главного потока не нужен: закрываем сразу (OwnedHandle в Drop).
    let thread_handle = owned_from_handle(info.hThread);
    drop(thread_handle);
    Ok(SessionProcess {
        process: ProcessHandle::from_owned(process_handle, info.dwProcessId),
        session_id,
    })
}

/// Возвращает каталог профиля активного пользователя консольной сессии
/// (например, `C:\Users\gents`).
///
/// Последовательность: `WTSGetActiveConsoleSessionId` → `WTSQueryUserToken`
/// (требует SYSTEM/`SeTcbPrivilege`) → `DuplicateTokenEx(TokenPrimary)` →
/// `GetUserProfileDirectoryW` (двухфазно: сначала размер буфера, затем путь).
///
/// Нужен службе SYSTEM, чтобы готовить пользовательские данные (например,
/// `tg-ws-proxy`) в профиле активного пользователя, а не в профиле SYSTEM.
/// Под обычным пользователем возвращает [`SessionError::SessionUnavailable`]
/// или [`SessionError::AccessDenied`] без паники.
pub fn active_user_profile_dir() -> Result<PathBuf, SessionError> {
    let session_id = active_console_session_id_or_err()?;
    let token = query_user_token(session_id)?;
    let primary = duplicate_primary_token(&token)?;

    let mut size: u32 = 0;
    // SAFETY: primary — валидный primary-токен пользователя с доступом
    // TOKEN_QUERY; первый вызов с NULL-буфером по документации заполняет size
    // требуемым размером (включая завершающий NUL, в TCHAR) и возвращает
    // ERROR_INSUFFICIENT_BUFFER.
    let first = unsafe { GetUserProfileDirectoryW(handle_of(&primary), None, &mut size) };
    if let Err(err) = first {
        let code = win32_code(&err);
        if code != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return Err(map_token_error("GetUserProfileDirectoryW", code));
        }
    }
    if size == 0 {
        return Err(SessionError::Api {
            operation: "GetUserProfileDirectoryW",
            code: ERROR_INVALID_PARAMETER.0,
        });
    }
    let mut buffer: Vec<u16> = vec![0u16; size as usize];
    // SAFETY: buffer содержит ровно size элементов u16 (для wide-функции
    // размер в TCHAR равен числу u16); функция пишет путь с завершающим NUL
    // в пределах буфера, primary остаётся валидным до конца вызова.
    if let Err(err) = unsafe {
        GetUserProfileDirectoryW(
            handle_of(&primary),
            Some(PWSTR(buffer.as_mut_ptr())),
            &mut size,
        )
    } {
        let code = win32_code(&err);
        return Err(map_token_error("GetUserProfileDirectoryW", code));
    }
    let len = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    if len == 0 {
        return Err(SessionError::InvalidArgument("пустой профиль пользователя"));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

/// Возвращает `<профиль активного пользователя>\AppData\Local` — базу для
/// пользовательских данных процессов, запускаемых службой в сессии
/// пользователя (например, `C:\Users\gents\AppData\Local`).
pub fn active_user_local_app_data_dir() -> Result<PathBuf, SessionError> {
    Ok(active_user_profile_dir()?.join("AppData").join("Local"))
}

/// Возвращает id активной консольной сессии Windows или `None`, если активной
/// консольной сессии нет (`WTSGetActiveConsoleSessionId` вернул `0xFFFFFFFF`).
pub fn active_console_session_id() -> Option<u32> {
    // SAFETY: функция не имеет предусловий; возвращает id активной
    // консольной сессии или 0xFFFFFFFF, если сессии нет.
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        None
    } else {
        Some(session_id)
    }
}

/// Возвращает id сессии текущего процесса (0 — системная/служебная сессия).
pub fn current_session_id() -> Option<u32> {
    let mut session_id = 0u32;
    // SAFETY: буфер session_id валиден; ProcessIdToSessionId пишет id сессии
    // для указанного PID текущего процесса.
    let ok = unsafe { ProcessIdToSessionId(std::process::id(), &mut session_id) }.is_ok();
    if ok {
        Some(session_id)
    } else {
        None
    }
}

/// Возвращает id активной консольной сессии или [`SessionError::NoActiveSession`].
fn active_console_session_id_or_err() -> Result<u32, SessionError> {
    active_console_session_id().ok_or(SessionError::NoActiveSession)
}

/// Запрашивает токен пользователя активной консольной сессии (`WTSQueryUserToken`).
fn query_user_token(session_id: u32) -> Result<OwnedHandle, SessionError> {
    let mut raw_token = HANDLE(std::ptr::null_mut());
    // SAFETY: session_id валиден; WTSQueryUserToken пишет новый handle токена
    // в raw_token (владение переходит нам) или возвращает ошибку.
    if let Err(err) = unsafe { WTSQueryUserToken(session_id, &mut raw_token) } {
        let code = win32_code(&err);
        return Err(map_token_error("WTSQueryUserToken", code));
    }
    owned_from_handle(raw_token).ok_or(SessionError::Api {
        operation: "WTSQueryUserToken",
        code: last_error_code(),
    })
}

/// Дублирует токен пользователя как primary (`DuplicateTokenEx`).
fn duplicate_primary_token(token: &OwnedHandle) -> Result<OwnedHandle, SessionError> {
    let mut raw_primary = HANDLE(std::ptr::null_mut());
    // SAFETY: token — валидный handle пользовательского токена; DuplicateTokenEx
    // создаёт новый primary-токен с полным доступом.
    if let Err(err) = unsafe {
        DuplicateTokenEx(
            handle_of(token),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut raw_primary,
        )
    } {
        let code = win32_code(&err);
        return Err(map_token_error("DuplicateTokenEx", code));
    }
    owned_from_handle(raw_primary).ok_or(SessionError::Api {
        operation: "DuplicateTokenEx",
        code: last_error_code(),
    })
}

fn map_token_error(operation: &'static str, code: u32) -> SessionError {
    if code == ERROR_PRIVILEGE_NOT_HELD.0
        || code == ERROR_NO_TOKEN.0
        || code == ERROR_INVALID_PARAMETER.0
    {
        SessionError::SessionUnavailable { code }
    } else if code == ERROR_ACCESS_DENIED.0 {
        SessionError::AccessDenied { code }
    } else {
        SessionError::Api { operation, code }
    }
}

/// Читает блок окружения Windows (UTF-16, `KEY=VALUE\0...\0\0`) по указателю.
///
/// # Safety
/// `ptr` должен указывать на валидный блок окружения, завершённый двойным нулём,
/// доступный для чтения на время вызова.
unsafe fn read_env_block(ptr: *const u16) -> Vec<(String, String)> {
    if ptr.is_null() {
        return Vec::new();
    }
    let mut len = 0usize;
    loop {
        if len >= MAX_ENV_BLOCK_WIDE {
            break;
        }
        // SAFETY: по контракту функции ptr указывает на блок UTF-16;
        // ограничиваем длину сканирования MAX_ENV_BLOCK_WIDE.
        let current = unsafe { *ptr.add(len) };
        if current == 0 {
            // Конец блока — два нуля подряд.
            if len + 1 >= MAX_ENV_BLOCK_WIDE {
                break;
            }
            // SAFETY: len + 1 < MAX_ENV_BLOCK_WIDE по проверке выше.
            let next = unsafe { *ptr.add(len + 1) };
            if next == 0 {
                break;
            }
        }
        len += 1;
    }
    // SAFETY: len не превышает MAX_ENV_BLOCK_WIDE и не выходит за пределы блока.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    parse_environment_block(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn system32_exe(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    #[test]
    fn launch_under_regular_user_returns_session_unavailable() {
        let cmd = system32_exe("cmd.exe");
        let system32 = system32_exe("");
        let args = vec!["/C".to_string(), "exit".to_string(), "0".to_string()];
        let result = launch_in_active_user_session(&cmd, &args, &system32, &[]);
        match result {
            Err(SessionError::SessionUnavailable { .. })
            | Err(SessionError::AccessDenied { .. }) => {}
            Err(other) => panic!("неожиданная ошибка запуска в сессии: {other}"),
            Ok(process) => {
                // Так может случиться только если тесты запущены из SYSTEM;
                // аккуратно завершаем процесс и сообщаем об этом.
                let _ = process.terminate();
                let _ = process.wait(Duration::from_secs(5));
                panic!("тест ожидает запуск под обычным пользователем, а не из SYSTEM");
            }
        }
    }

    #[test]
    fn launch_rejects_empty_program_path() {
        let res = launch_in_active_user_session(Path::new(""), &[], Path::new(r"C:\Windows"), &[]);
        assert_eq!(
            res.err(),
            Some(SessionError::InvalidArgument("пустой путь к программе"))
        );
    }

    #[test]
    fn session_error_display_is_safe() {
        let msg = SessionError::SessionUnavailable { code: 1314 }.to_string();
        assert!(msg.contains("1314"));
        assert!(msg.contains("SYSTEM"));
        let msg = SessionError::Spawn { code: 2 }.to_string();
        assert!(msg.contains("2"));
    }

    #[test]
    fn active_user_profile_dir_under_regular_user_returns_error_or_valid_path() {
        match active_user_profile_dir() {
            Err(SessionError::SessionUnavailable { .. })
            | Err(SessionError::AccessDenied { .. }) => {}
            Err(other) => panic!("неожиданная ошибка профиля активной сессии: {other}"),
            Ok(path) => {
                // Так может случиться только если тесты запущены из SYSTEM;
                // проверяем, что путь валиден, и не паникуем.
                assert!(
                    path.is_absolute(),
                    "ожидался абсолютный путь: {}",
                    path.display()
                );
                assert!(
                    path.is_dir(),
                    "профиль должен существовать: {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn active_user_local_app_data_dir_is_profile_subdir() {
        match active_user_local_app_data_dir() {
            Err(SessionError::SessionUnavailable { .. })
            | Err(SessionError::AccessDenied { .. }) => {}
            Err(other) => panic!("неожиданная ошибка LocalAppData активной сессии: {other}"),
            Ok(local) => {
                assert!(local.ends_with(Path::new("AppData").join("Local")));
                let profile = active_user_profile_dir().unwrap();
                assert_eq!(local, profile.join("AppData").join("Local"));
            }
        }
    }
}
