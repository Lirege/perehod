//! Запуск дочерних процессов, захват вывода с таймаутом и инъекция команд.
//!
//! Используется `netguard` (read-only команды `netsh`/`sc.exe`) и адаптерами
//! движков. Все процессы создаются без окна (`CREATE_NO_WINDOW`).

use std::collections::BTreeMap;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};
use windows::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, OpenProcess, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, STARTUPINFOW,
};

use crate::handle::{
    handle_of, last_error_code, os_to_wide, owned_from_handle, to_wide, win32_code,
};

/// Максимальное время ожидания завершения процесса после `TerminateProcess`.
const KILL_WAIT_TIMEOUT_MS: u32 = 5_000;

/// Таймаут по умолчанию для [`SystemCommandRunner`] (10 секунд).
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// Описание процесса для запуска.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    program: PathBuf,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    env: Vec<(String, String)>,
    new_process_group: bool,
}

impl ProcessSpec {
    /// Создаёт спецификацию процесса с указанным исполняемым файлом.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            new_process_group: false,
        }
    }

    /// Добавляет один аргумент командной строки.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Добавляет несколько аргументов командной строки.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Задаёт рабочий каталог процесса.
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Добавляет или переопределяет переменную окружения (без учёта регистра имени).
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Включает `CREATE_NEW_PROCESS_GROUP` для процесса.
    pub fn new_process_group(mut self, enabled: bool) -> Self {
        self.new_process_group = enabled;
        self
    }

    /// Путь к исполняемому файлу.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Аргументы командной строки.
    pub fn arguments(&self) -> &[String] {
        &self.args
    }

    /// Рабочий каталог (если задан).
    pub fn working_dir(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Дополнительные/переопределённые переменные окружения.
    pub fn env_overrides(&self) -> &[(String, String)] {
        &self.env
    }

    /// Включена ли новая группа процессов.
    pub fn is_new_process_group(&self) -> bool {
        self.new_process_group
    }
}

/// Результат ожидания процесса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStatus {
    /// Процесс завершился с указанным кодом выхода.
    Exited(u32),
    /// Процесс ещё выполняется; истёк таймаут ожидания.
    TimedOut,
}

/// Ошибки работы с процессами.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessError {
    /// Не удалось создать процесс.
    #[error("не удалось запустить процесс {program}: код Windows {code}")]
    Spawn {
        /// Путь к исполняемому файлу.
        program: String,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось завершить процесс.
    #[error("не удалось завершить процесс (pid {pid}): код Windows {code}")]
    Terminate {
        /// PID процесса.
        pid: u32,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось открыть процесс по PID.
    #[error("не удалось открыть процесс (pid {pid}): код Windows {code}")]
    Open {
        /// PID процесса.
        pid: u32,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Процесс не завершился за отведённое время.
    #[error("процесс (pid {pid}) не завершился за {timeout_ms} мс")]
    WaitTimeout {
        /// PID процесса.
        pid: u32,
        /// Таймаут ожидания в миллисекундах.
        timeout_ms: u64,
    },
    /// Ошибка ожидания процесса.
    #[error("ошибка ожидания процесса (pid {pid}): код Windows {code}")]
    Wait {
        /// PID процесса.
        pid: u32,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Некорректный аргумент (например, NUL внутри строки или PID 0).
    #[error("некорректный аргумент запуска процесса: {0}")]
    InvalidArgument(&'static str),
    /// Не удалось возобновить главный поток процесса после `CREATE_SUSPENDED`.
    #[error("не удалось возобновить поток процесса: код Windows {code}")]
    Resume {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось перечислить процессы (`CreateToolhelp32Snapshot`).
    #[error("не удалось перечислить процессы: код Windows {code}")]
    Enumeration {
        /// Код ошибки Windows.
        code: u32,
    },
}

/// Владеющий handle процесса с PID.
pub struct ProcessHandle {
    process: OwnedHandle,
    pid: u32,
}

impl ProcessHandle {
    /// Создаёт обёртку из владеющего handle процесса.
    pub(crate) fn from_owned(process: OwnedHandle, pid: u32) -> Self {
        Self { process, pid }
    }

    /// Идентификатор процесса.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Сырой handle процесса (владение остаётся у обёртки).
    pub(crate) fn raw(&self) -> HANDLE {
        handle_of(&self.process)
    }

    /// Проверяет, что процесс ещё выполняется.
    ///
    /// Использует `WaitForSingleObject(handle, 0)`: `WAIT_TIMEOUT` означает, что
    /// процесс жив. Не требует прав на завершение процесса.
    pub fn is_alive(&self) -> bool {
        // SAFETY: handle процесса валиден, пока жив Self; ожидание с нулевым
        // таймаутом только проверяет состояние объекта ядра.
        unsafe { WaitForSingleObject(self.raw(), 0) == WAIT_TIMEOUT }
    }

    /// Ожидает завершения процесса не дольше `timeout`.
    pub fn wait(&self, timeout: Duration) -> Result<WaitStatus, ProcessError> {
        let ms = duration_to_timeout_ms(timeout);
        // SAFETY: handle процесса валиден; функция лишь ожидает сигнала объекта.
        let res = unsafe { WaitForSingleObject(self.raw(), ms) };
        if res == WAIT_OBJECT_0 {
            let mut code = 0u32;
            // SAFETY: handle валиден и указывает на процесс; буфер code живой.
            unsafe { GetExitCodeProcess(self.raw(), &mut code) }.map_err(|err| {
                ProcessError::Wait {
                    pid: self.pid,
                    code: win32_code(&err),
                }
            })?;
            Ok(WaitStatus::Exited(code))
        } else if res == WAIT_TIMEOUT {
            Ok(WaitStatus::TimedOut)
        } else {
            Err(ProcessError::Wait {
                pid: self.pid,
                code: last_error_code(),
            })
        }
    }

    /// Код выхода, если процесс уже завершился.
    pub fn exit_code(&self) -> Result<Option<u32>, ProcessError> {
        if self.is_alive() {
            return Ok(None);
        }
        let mut code = 0u32;
        // SAFETY: handle валиден и указывает на процесс; буфер code живой.
        unsafe { GetExitCodeProcess(self.raw(), &mut code) }.map_err(|err| ProcessError::Wait {
            pid: self.pid,
            code: win32_code(&err),
        })?;
        Ok(Some(code))
    }

    /// Принудительно завершает процесс (`TerminateProcess`, код выхода 1).
    ///
    /// Идемпотентно: для уже завершившегося процесса возвращает `Ok(())`.
    /// Ожидание завершения выполняет вызывающий код через [`Self::wait`].
    pub fn terminate(&self) -> Result<(), ProcessError> {
        if !self.is_alive() {
            return Ok(());
        }
        // SAFETY: handle валиден и открыт с правом PROCESS_TERMINATE (handle из
        // CreateProcess имеет полные права); завершаем только свой процесс.
        match unsafe { TerminateProcess(self.raw(), 1) } {
            Ok(()) => Ok(()),
            Err(err) => {
                if !self.is_alive() {
                    Ok(())
                } else {
                    Err(ProcessError::Terminate {
                        pid: self.pid,
                        code: win32_code(&err),
                    })
                }
            }
        }
    }

    /// Завершает процесс и ждёт его выхода не дольше `timeout`.
    pub fn terminate_and_wait(&self, timeout: Duration) -> Result<(), ProcessError> {
        self.terminate()?;
        match self.wait(timeout)? {
            WaitStatus::Exited(_) => Ok(()),
            WaitStatus::TimedOut => Err(ProcessError::WaitTimeout {
                pid: self.pid,
                timeout_ms: duration_to_u64_ms(timeout),
            }),
        }
    }
}

impl std::fmt::Debug for ProcessHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessHandle")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

/// Запускает процесс и сразу возобновляет его выполнение.
pub fn spawn_process(spec: &ProcessSpec) -> Result<ProcessHandle, ProcessError> {
    let (process, thread) = spawn_suspended(spec)?;
    resume_thread(thread)?;
    Ok(process)
}

/// Запускает процесс приостановленным (`CREATE_SUSPENDED`).
///
/// Возвращает handle процесса и handle главного потока. Вызывающий обязан
/// возобновить поток через [`resume_thread`] (или завершить процесс).
pub(crate) fn spawn_suspended(
    spec: &ProcessSpec,
) -> Result<(ProcessHandle, OwnedHandle), ProcessError> {
    let program_wide = os_to_wide(spec.program().as_os_str());
    if program_wide.len() <= 1 || program_wide[..program_wide.len() - 1].contains(&0) {
        return Err(ProcessError::InvalidArgument(
            "некорректный путь к программе",
        ));
    }
    for (key, value) in &spec.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(ProcessError::InvalidArgument(
                "некорректная переменная окружения",
            ));
        }
    }
    let program_text = spec.program().to_string_lossy();
    let command_line = build_command_line(&program_text, &spec.args)?;
    let mut command_line_wide = to_wide(&command_line);

    let cwd_wide = spec.cwd.as_ref().map(|dir| os_to_wide(dir.as_os_str()));

    let base_env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let key = k.to_string_lossy().into_owned();
            if key.is_empty() || key.contains('\0') {
                return None;
            }
            let value = v.to_string_lossy().into_owned();
            if value.contains('\0') {
                return None;
            }
            Some((key, value))
        })
        .collect();
    let env_block = encode_environment_block(base_env, &spec.env);
    if env_block.len() < 2 {
        return Err(ProcessError::InvalidArgument("пустой блок окружения"));
    }

    let mut flags = CREATE_NO_WINDOW.0 | CREATE_UNICODE_ENVIRONMENT.0 | CREATE_SUSPENDED.0;
    if spec.new_process_group {
        flags |= CREATE_NEW_PROCESS_GROUP.0;
    }

    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let cwd_param = match &cwd_wide {
        Some(wide) => PCWSTR(wide.as_ptr()),
        None => PCWSTR::null(),
    };

    // SAFETY: все указатели ведут на живые буферы с нулевым терминатором,
    // command_line_wide изменяемый и переживает вызов; окружение в формате
    // UTF-16 с двойным нулём; дескрипторы не наследуются.
    unsafe {
        CreateProcessW(
            PCWSTR(program_wide.as_ptr()),
            Some(PWSTR(command_line_wide.as_mut_ptr())),
            None,
            None,
            false,
            PROCESS_CREATION_FLAGS(flags),
            Some(env_block.as_ptr() as *const c_void),
            cwd_param,
            &startup,
            &mut info,
        )
    }
    .map_err(|err| ProcessError::Spawn {
        program: program_text.clone().into_owned(),
        code: win32_code(&err),
    })?;

    let process_owned = owned_from_handle(info.hProcess).ok_or_else(|| ProcessError::Spawn {
        program: program_text.clone().into_owned(),
        code: last_error_code(),
    })?;
    let thread_owned = match owned_from_handle(info.hThread) {
        Some(thread) => thread,
        None => {
            // Процесс создан, но handle потока невалиден: завершаем процесс,
            // чтобы не оставить осиротевший suspended-процесс.
            let _ = terminate_raw(handle_of(&process_owned), 1);
            return Err(ProcessError::Spawn {
                program: program_text.into_owned(),
                code: last_error_code(),
            });
        }
    };
    let process = ProcessHandle::from_owned(process_owned, info.dwProcessId);
    Ok((process, thread_owned))
}

/// Возобновляет главный поток приостановленного процесса.
pub(crate) fn resume_thread(thread: OwnedHandle) -> Result<(), ProcessError> {
    // SAFETY: handle потока валиден и принадлежит только что созданному
    // приостановленному процессу.
    let prev = unsafe { ResumeThread(handle_of(&thread)) };
    if prev == u32::MAX {
        return Err(ProcessError::Resume {
            code: last_error_code(),
        });
    }
    Ok(())
}

fn terminate_raw(handle: HANDLE, code: u32) -> bool {
    // SAFETY: handle процесса валиден и открыт с правом на завершение.
    unsafe { TerminateProcess(handle, code).is_ok() }
}

/// Проверяет, существует ли процесс с данным PID и ещё выполняется.
///
/// Best-effort: PID может быть переиспользован ОС; при отказе в доступе к
/// процессу считается, что он существует.
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: OpenProcess не имеет опасных предусловий; handle закрывается
    // через OwnedHandle сразу после проверки.
    match unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    } {
        Ok(raw) => match owned_from_handle(raw) {
            Some(handle) => {
                // SAFETY: handle валиден; нулевой таймаут проверяет состояние.
                unsafe { WaitForSingleObject(handle_of(&handle), 0) == WAIT_TIMEOUT }
            }
            None => false,
        },
        Err(err) => {
            // Доступ запрещён — процесс существует, но мы не можем его открыть.
            win32_code(&err) == ERROR_ACCESS_DENIED.0
        }
    }
}

/// Завершает процесс по PID (`TerminateProcess`) и ждёт его исчезновения.
///
/// Возвращает `Ok(true)`, если процесс был жив и завершён, и `Ok(false)`, если
/// процесса уже не было (идемпотентно). Нулевой PID отклоняется.
pub fn kill_pid(pid: u32) -> Result<bool, ProcessError> {
    if pid == 0 {
        return Err(ProcessError::InvalidArgument("PID 0"));
    }
    // SAFETY: OpenProcess лишь открывает handle по PID; handle закрывается
    // через OwnedHandle.
    let raw = match unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    } {
        Ok(raw) => raw,
        Err(err) => {
            let code = win32_code(&err);
            if code == ERROR_INVALID_PARAMETER.0 {
                return Ok(false);
            }
            return Err(ProcessError::Open { pid, code });
        }
    };
    let handle = match owned_from_handle(raw) {
        Some(handle) => handle,
        None => return Ok(false),
    };
    // SAFETY: handle валиден; проверяем, не завершился ли процесс ранее.
    if unsafe { WaitForSingleObject(handle_of(&handle), 0) == WAIT_OBJECT_0 } {
        return Ok(false);
    }
    // SAFETY: handle открыт с правом PROCESS_TERMINATE и указывает на нужный
    // процесс; завершаем его с кодом 1.
    match unsafe { TerminateProcess(handle_of(&handle), 1) } {
        Ok(()) => {}
        Err(err) => {
            let code = win32_code(&err);
            // Процесс мог завершиться сам между проверкой и TerminateProcess.
            // SAFETY: handle всё ещё валиден.
            if unsafe { WaitForSingleObject(handle_of(&handle), 0) == WAIT_OBJECT_0 } {
                return Ok(false);
            }
            return Err(ProcessError::Terminate { pid, code });
        }
    }
    // SAFETY: handle открыт с правом SYNCHRONIZE; ждём завершения процесса.
    let res = unsafe { WaitForSingleObject(handle_of(&handle), KILL_WAIT_TIMEOUT_MS) };
    if res == WAIT_OBJECT_0 {
        Ok(true)
    } else if res == WAIT_TIMEOUT {
        Err(ProcessError::WaitTimeout {
            pid,
            timeout_ms: u64::from(KILL_WAIT_TIMEOUT_MS),
        })
    } else {
        Err(ProcessError::Wait {
            pid,
            code: last_error_code(),
        })
    }
}

/// Возвращает PID всех процессов-потомков `root_pid` (рекурсивно) в порядке от
/// листьев к корню; сам `root_pid` в список не входит.
///
/// Нужен для корректной остановки процессов с дочерними (например, `tg-ws-proxy`
/// от PyInstaller: bootloader запускает второй процесс того же exe, который держит
/// порт). Нулевой PID отклоняется.
pub fn descendant_pids(root_pid: u32) -> Result<Vec<u32>, ProcessError> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    if root_pid == 0 {
        return Err(ProcessError::InvalidArgument("PID 0"));
    }
    // SAFETY: snapshot — валидный handle снимка (закрывается CloseHandle);
    // PROCESSENTRY32W инициализирован с dwSize, Process32FirstW/NextW заполняют
    // его только при успехе. Значения PID/PPID читаются из заполненной записи.
    let entries = unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|error| {
            ProcessError::Enumeration {
                code: error.code().0 as u32,
            }
        })?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut entries: Vec<(u32, u32)> = Vec::new();
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                entries.push((entry.th32ProcessID, entry.th32ParentProcessID));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        entries
    };
    Ok(descendants_from_entries(&entries, root_pid))
}

/// Возвращает полный путь к исполняемому файлу процесса по PID
/// (`QueryFullProcessImageNameW`, без учёта коротких имён).
///
/// `None`, если PID равен 0, процесс недоступен или уже завершился.
pub fn process_image_path(pid: u32) -> Option<String> {
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

    if pid == 0 {
        return None;
    }
    // SAFETY: OpenProcess открывает handle с минимальным правом на запрос пути;
    // handle закрывается через OwnedHandle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = owned_from_handle(raw)?;
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: буфер валиден и достаточен (до 1024 UTF-16); API пишет длину в len.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle_of(&handle),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    if !ok || len == 0 {
        return None;
    }
    let used = (len as usize).min(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..used]))
}

/// Возвращает PID процессов, чей полный путь к исполняемому файлу совпадает с
/// `exe_path` (без учёта регистра; префикс `\\?\` игнорируется).
///
/// Нужен для очистки осиротевших процессов движка (например, дочернего процесса
/// `tg-ws-proxy` от PyInstaller) после аварийного завершения службы.
pub fn pids_for_executable(exe_path: &Path) -> Result<Vec<u32>, ProcessError> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

    fn normalize(path: &str) -> String {
        path.trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_lowercase()
    }

    let target_raw = exe_path.to_string_lossy();
    if target_raw.trim().is_empty() {
        return Err(ProcessError::InvalidArgument("пустой путь к exe"));
    }
    let target = normalize(&target_raw);

    // SAFETY: snapshot — валидный handle снимка (закрывается CloseHandle);
    // PROCESSENTRY32W инициализирован с dwSize, Process32FirstW/NextW заполняют
    // его только при успехе; PID читаются из заполненной записи. Каждый процесс
    // открывается с минимальным правом на запрос пути; handle закрывается OwnedHandle.
    let mut result = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|error| {
            ProcessError::Enumeration {
                code: error.code().0 as u32,
            }
        })?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut pids: Vec<u32> = Vec::new();
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID != 0 && entry.th32ProcessID != 4 {
                    pids.push(entry.th32ProcessID);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        for pid in pids {
            let Ok(raw) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                continue;
            };
            let Some(handle) = owned_from_handle(raw) else {
                continue;
            };
            let mut buffer = [0u16; 1024];
            let mut len = buffer.len() as u32;
            if QueryFullProcessImageNameW(
                handle_of(&handle),
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
            {
                let text = String::from_utf16_lossy(&buffer[..len as usize]);
                if normalize(&text) == target {
                    result.push(pid);
                }
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    Ok(result)
}

/// Обходит дерево процессов по таблице `(pid, parent_pid)` и возвращает потомков
/// `root_pid` в порядке от листьев к корню (без защиты от циклов через visited).
fn descendants_from_entries(entries: &[(u32, u32)], root_pid: u32) -> Vec<u32> {
    fn collect(entries: &[(u32, u32)], parent: u32, out: &mut Vec<u32>, visited: &mut Vec<u32>) {
        for &(pid, ppid) in entries {
            if ppid == parent && pid != parent && !visited.contains(&pid) {
                visited.push(pid);
                collect(entries, pid, out, visited);
                out.push(pid);
            }
        }
    }
    let mut out = Vec::new();
    let mut visited = vec![root_pid];
    collect(entries, root_pid, &mut out, &mut visited);
    out
}

/// Результат выполнения внешней команды (`netsh`, `sc.exe` и т.п.).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandOutput {
    /// Код выхода процесса (`None`, если процесс завершился не через `ExitProcess`).
    pub status: Option<i32>,
    /// Декодированный stdout (OEM-кодировка консоли → UTF-8).
    pub stdout: String,
    /// Декодированный stderr (OEM-кодировка консоли → UTF-8).
    pub stderr: String,
}

impl CommandOutput {
    /// Код выхода процесса.
    pub fn exit_code(&self) -> Option<i32> {
        self.status
    }

    /// Успешно ли завершилась команда (код выхода 0).
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Ошибка выполнения внешней команды.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// Не удалось запустить команду.
    #[error("не удалось запустить команду {program}: {message}")]
    Spawn {
        /// Имя/путь программы.
        program: String,
        /// Текст ошибки ОС (без аргументов и секретов).
        message: String,
    },
    /// Команда не завершилась за отведённое время (процесс убит).
    #[error("команда {program} не завершилась за {timeout_ms} мс")]
    Timeout {
        /// Имя/путь программы.
        program: String,
        /// Таймаут в миллисекундах.
        timeout_ms: u64,
    },
    /// Ошибка ожидания/завершения процесса.
    #[error("ошибка ожидания команды {program}: {message}")]
    Wait {
        /// Имя/путь программы.
        program: String,
        /// Текст ошибки ОС.
        message: String,
    },
}

/// Выполняет команду без окна, захватывает stdout/stderr и ограничивает время.
///
/// При таймауте дочерний процесс убивается, потоки чтения завершаются.
/// Вывод декодируется из OEM-кодировки консоли (cp866 на русской Windows,
/// cp437 на английской) в UTF-8.
pub fn run_capture(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandOutput, CommandError> {
    let program_name = program.to_string_lossy().into_owned();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        command.creation_flags(CREATE_NO_WINDOW.0);
    }
    let mut child = command.spawn().map_err(|err| CommandError::Spawn {
        program: program_name.clone(),
        message: err.to_string(),
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || read_all(stdout_pipe));
    let stderr_thread = std::thread::spawn(move || read_all(stderr_pipe));

    let timeout_ms = duration_to_timeout_ms(timeout);
    // SAFETY: handle дочернего процесса валиден, пока жив `child`; ожидание не
    // освобождает handle и не затрагивает память.
    let wait_res = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), timeout_ms) };
    if wait_res == WAIT_TIMEOUT {
        let _ = child.kill();
        let _ = child.wait();
        let _ = join_reader(stdout_thread);
        let _ = join_reader(stderr_thread);
        return Err(CommandError::Timeout {
            program: program_name,
            timeout_ms: duration_to_u64_ms(timeout),
        });
    }
    if wait_res == windows::Win32::Foundation::WAIT_FAILED {
        let message = format!("код Windows {}", last_error_code());
        let _ = child.kill();
        let _ = child.wait();
        let _ = join_reader(stdout_thread);
        let _ = join_reader(stderr_thread);
        return Err(CommandError::Wait {
            program: program_name,
            message,
        });
    }

    let status = child.wait().map_err(|err| CommandError::Wait {
        program: program_name.clone(),
        message: err.to_string(),
    })?;
    let stdout_bytes = join_reader(stdout_thread);
    let stderr_bytes = join_reader(stderr_thread);
    Ok(CommandOutput {
        status: status.code(),
        stdout: decode_console_output(&stdout_bytes),
        stderr: decode_console_output(&stderr_bytes),
    })
}

fn join_reader(handle: std::thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    handle.join().unwrap_or_default()
}

fn read_all<R: std::io::Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        let _ = reader.read_to_end(&mut buf);
    }
    buf
}

/// Декодирует вывод консольной программы в UTF-8.
///
/// `netsh` на Windows 10/11 пишет UTF-8 (в т.ч. при перенаправленном выводе),
/// а `sc.exe` — в OEM-кодировке консоли (cp866 на русской Windows, cp437 на
/// английской). Функция сначала пробует строгий UTF-8, затем декодирует через
/// `MultiByteToWideChar(CP_OEMCP)`.
pub fn decode_console_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // netsh (Windows 10/11) пишет UTF-8 при перенаправленном выводе, а sc.exe —
    // в OEM-кодировке консоли. Сначала пробуем строгий UTF-8, затем OEM.
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    // Первый вызов: узнаём длину UTF-16 буфера.
    // SAFETY: передаём валидный срез байт и None для выходного буфера;
    // MultiByteToWideChar только читает вход.
    let needed =
        unsafe { MultiByteToWideChar(CP_OEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: выходной буфер имеет достаточную длину (needed элементов),
    // входной срез валиден; функция заполняет wide и возвращает число символов.
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    wide.truncate(written as usize);
    String::from_utf16_lossy(&wide)
}

/// Инъектируемый исполнитель команд (для тестов NetGuard без изменения системы).
pub trait CommandRunner: Send + Sync {
    /// Запускает программу с аргументами и возвращает захваченный вывод.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError>;
}

/// Реальный исполнитель команд: `Command` без окна, таймаут, захват вывода.
#[derive(Debug, Clone)]
pub struct SystemCommandRunner {
    timeout: Duration,
}

impl SystemCommandRunner {
    /// Создаёт исполнитель с указанным таймаутом на команду.
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Таймаут на выполнение одной команды.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl Default for SystemCommandRunner {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
        run_capture(Path::new(program), args, self.timeout)
    }
}

/// Строит командную строку Windows из пути и аргументов (с корректным экранированием).
pub(crate) fn build_command_line(program: &str, args: &[String]) -> Result<String, ProcessError> {
    if program.contains('\0') {
        return Err(ProcessError::InvalidArgument("NUL в пути к программе"));
    }
    let mut line = quote_windows_arg(program);
    for arg in args {
        if arg.contains('\0') {
            return Err(ProcessError::InvalidArgument("NUL в аргументе"));
        }
        line.push(' ');
        line.push_str(&quote_windows_arg(arg));
    }
    Ok(line)
}

/// Экранирует один аргумент командной строки по правилам MSVCRT/`CommandLineToArgvW`.
///
/// Аргументы с пробелами/табами/кавычками заключаются в кавычки; обратные слэши
/// перед кавычкой и в конце аргумента удваиваются.
pub fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = arg
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r'));
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Кодирует блочное окружение Windows (UTF-16, `KEY=VALUE\0...\0\0`).
///
/// Базовые пары и переопределения объединяются по имени без учёта регистра
/// (переопределения побеждают), затем сортируются по имени (регистронезависимо),
/// как требует `CreateProcess*` с `CREATE_UNICODE_ENVIRONMENT`.
pub(crate) fn encode_environment_block(
    base: impl IntoIterator<Item = (String, String)>,
    overrides: &[(String, String)],
) -> Vec<u16> {
    let mut map: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for (key, value) in base {
        let norm = key.to_uppercase();
        let mut entry: Vec<u16> = OsStr::new(&key).encode_wide().collect();
        entry.push(u16::from(b'='));
        entry.extend(OsStr::new(&value).encode_wide());
        entry.push(0);
        map.insert(norm, entry);
    }
    for (key, value) in overrides {
        let norm = key.to_uppercase();
        let mut entry: Vec<u16> = OsStr::new(key).encode_wide().collect();
        entry.push(u16::from(b'='));
        entry.extend(OsStr::new(value).encode_wide());
        entry.push(0);
        map.insert(norm, entry);
    }
    let mut block = Vec::new();
    if map.is_empty() {
        block.extend_from_slice(&[0, 0]);
        return block;
    }
    for entry in map.values() {
        block.extend_from_slice(entry);
    }
    block.push(0);
    block
}

/// Разбирает блочное окружение Windows (`KEY=VALUE\0...\0\0`) в пары строк.
///
/// Служебные переменные, начинающиеся с `=` (например `=C:`), пропускаются.
pub(crate) fn parse_environment_block(wide: &[u16]) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut idx = 0usize;
    while idx < wide.len() {
        let start = idx;
        while idx < wide.len() && wide[idx] != 0 {
            idx += 1;
        }
        if idx == start {
            // Двойной NUL — конец блока.
            break;
        }
        let entry = String::from_utf16_lossy(&wide[start..idx]);
        idx += 1;
        if entry.starts_with('=') {
            continue;
        }
        if let Some((key, value)) = entry.split_once('=') {
            if !key.is_empty() {
                result.push((key.to_string(), value.to_string()));
            }
        }
    }
    result
}

/// Ограничивает `Duration` диапазоном `0..=u32::MAX-1` (без `INFINITE`).
pub(crate) fn duration_to_timeout_ms(timeout: Duration) -> u32 {
    let ms = timeout.as_millis();
    if ms >= u128::from(u32::MAX) {
        u32::MAX - 1
    } else {
        ms as u32
    }
}

fn duration_to_u64_ms(timeout: Duration) -> u64 {
    let ms = timeout.as_millis();
    u64::try_from(ms).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_arg_rules() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg("a\tb"), "\"a\tb\"");
        assert_eq!(quote_windows_arg("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_windows_arg("C:\\path\\"), "C:\\path\\");
        assert_eq!(
            quote_windows_arg("C:\\Program Files\\dir\\"),
            "\"C:\\Program Files\\dir\\\\\""
        );
        assert_eq!(quote_windows_arg("a\\\"b"), "\"a\\\\\\\"b\"");
    }

    #[test]
    fn environment_block_roundtrip_and_sorting() {
        let base = vec![
            ("zeta".to_string(), "1".to_string()),
            ("Alpha".to_string(), "old".to_string()),
        ];
        let overrides = vec![
            ("ALPHA".to_string(), "new".to_string()),
            ("Beta".to_string(), "2".to_string()),
        ];
        let block = encode_environment_block(base, &overrides);
        // Должен заканчиваться двойным нулём.
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
        let parsed = parse_environment_block(&block);
        assert_eq!(
            parsed,
            vec![
                ("ALPHA".to_string(), "new".to_string()),
                ("Beta".to_string(), "2".to_string()),
                ("zeta".to_string(), "1".to_string()),
            ]
        );
    }

    #[test]
    fn environment_block_empty_is_double_null() {
        let block = encode_environment_block(Vec::new(), &[]);
        assert_eq!(block, vec![0, 0]);
        assert!(parse_environment_block(&block).is_empty());
    }

    #[test]
    fn parse_environment_skips_hidden_entries() {
        let mut wide: Vec<u16> = "=C:=C:\\".encode_utf16().collect();
        wide.push(0);
        wide.extend("Path=C:\\Windows".encode_utf16());
        wide.push(0);
        wide.push(0);
        let parsed = parse_environment_block(&wide);
        assert_eq!(
            parsed,
            vec![("Path".to_string(), "C:\\Windows".to_string())]
        );
    }

    #[test]
    fn decode_console_output_ascii() {
        assert_eq!(
            decode_console_output(b"STATE : 4 RUNNING"),
            "STATE : 4 RUNNING"
        );
        assert_eq!(decode_console_output(b""), "");
        // UTF-8 (вывод netsh на Windows 10/11) декодируется без искажений.
        assert_eq!(
            decode_console_output("Метки времени RFC 1323 : enabled".as_bytes()),
            "Метки времени RFC 1323 : enabled"
        );
    }

    #[test]
    fn run_capture_echo_and_exit_code() {
        let cmd = system32_exe("cmd.exe");
        let out = run_capture(&cmd, &["/C", "echo hello"], Duration::from_secs(10))
            .expect("cmd /C echo должен выполниться");
        assert!(
            out.success(),
            "status={:?}, stderr={}",
            out.status,
            out.stderr
        );
        assert!(out.stdout.contains("hello"), "stdout={}", out.stdout);
        assert_eq!(out.exit_code(), Some(0));

        let failed = run_capture(&cmd, &["/C", "exit 5"], Duration::from_secs(10))
            .expect("cmd /C exit должен выполниться");
        assert!(!failed.success());
        assert_eq!(failed.exit_code(), Some(5));
    }

    #[test]
    fn run_capture_captures_stderr() {
        let cmd = system32_exe("cmd.exe");
        let out = run_capture(&cmd, &["/C", "echo oops 1>&2"], Duration::from_secs(10))
            .expect("cmd должен выполниться");
        assert!(out.stderr.contains("oops"), "stderr={}", out.stderr);
    }

    #[test]
    fn run_capture_timeout_kills_child() {
        let ping = system32_exe("ping.exe");
        let started = std::time::Instant::now();
        let res = run_capture(
            &ping,
            &["-n", "20", "127.0.0.1"],
            Duration::from_millis(150),
        );
        assert!(
            matches!(res, Err(CommandError::Timeout { .. })),
            "res={res:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn run_capture_spawn_error() {
        let res = run_capture(
            Path::new(r"C:\definitely-no-such-dir-perehod\missing.exe"),
            &[],
            Duration::from_secs(2),
        );
        assert!(
            matches!(res, Err(CommandError::Spawn { .. })),
            "res={res:?}"
        );
    }

    #[test]
    fn spawn_with_cwd_env_and_exit_code() {
        let dir = unique_temp_dir("cwd-env");
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("marker.txt"), b"ok").expect("marker");
        let cmd = system32_exe("cmd.exe");
        let spec = ProcessSpec::new(&cmd)
            .args(
                ["/C", "if exist marker.txt exit %PER_CODE%", "exit 9"]
                    .iter()
                    .map(|s| s.to_string()),
            )
            .cwd(&dir)
            .env("PER_CODE", "7");
        let handle = spawn_process(&spec).expect("spawn");
        let status = handle.wait(Duration::from_secs(10)).expect("wait");
        assert_eq!(status, WaitStatus::Exited(7));
        assert!(!handle.is_alive());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_with_new_process_group() {
        let cmd = system32_exe("cmd.exe");
        let spec = ProcessSpec::new(&cmd)
            .args(["/C", "exit 0"])
            .new_process_group(true);
        let handle = spawn_process(&spec).expect("spawn");
        assert_eq!(
            handle.wait(Duration::from_secs(10)).expect("wait"),
            WaitStatus::Exited(0)
        );
    }

    #[test]
    fn is_process_alive_and_kill_pid() {
        let me = std::process::id();
        assert!(is_process_alive(me));
        assert!(!is_process_alive(0));
        assert!(!is_process_alive(u32::MAX - 1));

        let ping = system32_exe("ping.exe");
        let spec = ProcessSpec::new(&ping).args(["-n", "30", "127.0.0.1"]);
        let handle = spawn_process(&spec).expect("spawn ping");
        let pid = handle.pid();
        assert!(handle.is_alive());
        assert!(is_process_alive(pid));
        assert_eq!(
            handle.wait(Duration::from_millis(50)),
            Ok(WaitStatus::TimedOut)
        );

        let killed = kill_pid(pid).expect("kill_pid");
        assert!(killed);
        assert!(!is_process_alive(pid));
        assert!(!handle.is_alive());
        // Повторное убийство идемпотентно.
        assert_eq!(kill_pid(pid), Ok(false));
        assert!(kill_pid(0).is_err());
        drop(handle);
    }

    #[test]
    fn descendants_from_entries_orders_leaves_first_and_avoids_cycles() {
        // Дерево: 10 -> 20 -> 40, 20 -> 30, 50 (не потомок), плюс цикл 60 <-> 61.
        let entries = [
            (10, 1),
            (20, 10),
            (30, 20),
            (40, 20),
            (50, 1),
            (60, 61),
            (61, 60),
            (20, 20), // самоссылка не должна зациклить обход
        ];
        let descendants = descendants_from_entries(&entries, 10);
        assert_eq!(descendants, vec![30, 40, 20]);
        assert!(!descendants.contains(&10));
        assert!(!descendants.contains(&50));
        let cyclic = descendants_from_entries(&entries, 60);
        assert_eq!(cyclic, vec![61]);
        assert!(descendant_pids(0).is_err());
        // Для текущего процесса вызов не падает (потомков может не быть).
        assert!(descendant_pids(std::process::id()).is_ok());
    }

    #[test]
    fn process_image_path_returns_current_exe() {
        assert_eq!(process_image_path(0), None);
        let exe = std::env::current_exe().expect("current_exe");
        let path = process_image_path(std::process::id()).expect("путь текущего процесса");
        let expected = exe
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_lowercase();
        assert_eq!(path.replace('/', "\\").to_lowercase(), expected);
    }

    #[test]
    fn pids_for_executable_finds_current_process() {
        let exe = std::env::current_exe().expect("current_exe");
        let pids = pids_for_executable(&exe).expect("pids");
        assert!(
            pids.contains(&std::process::id()),
            "текущий PID {} не найден среди {pids:?} для {exe:?}",
            std::process::id()
        );
        let missing = exe.with_file_name("perehod-no-such-exe.exe");
        assert!(pids_for_executable(&missing).expect("pids").is_empty());
        assert!(pids_for_executable(Path::new("")).is_err());
    }

    fn system32_exe(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "perehod-win-test-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ))
    }
}

/// Перечисляет имена исполняемых файлов всех процессов в нижнем регистре
/// (`vgc.exe`, `faceitclient.exe`, ...). Используется для автопаузы обхода при
/// запуске античитов.
#[allow(clippy::items_after_test_module)]
pub fn running_process_names() -> Result<Vec<String>, ProcessError> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: snapshot — валидный handle снимка (закрывается CloseHandle);
    // PROCESSENTRY32W инициализирован с dwSize, Process32FirstW/NextW заполняют
    // его только при успехе; буфер szExeFile ограничен NUL-терминатором.
    let names = unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|error| {
            ProcessError::Enumeration {
                code: error.code().0 as u32,
            }
        })?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut names: Vec<String> = Vec::new();
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&ch| ch == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if !name.is_empty() {
                    names.push(name);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        names.sort();
        names.dedup();
        names
    };
    Ok(names)
}
