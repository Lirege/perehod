//! Job Object supervisor: запуск дочерних процессов с `KILL_ON_JOB_CLOSE`.
//!
//! Процесс создаётся приостановленным (`CREATE_SUSPENDED`), назначается в job
//! object, затем возобновляется — это исключает гонку, при которой процесс
//! успевает породить потомков вне job object. При закрытии последнего handle
//! job object (в том числе при `Drop`) ОС завершает все процессы job.

use std::ffi::c_void;
use std::os::windows::io::OwnedHandle;
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_LIMIT_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, WaitForSingleObject};

use crate::handle::{handle_of, last_error_code, owned_from_handle, win32_code};
use crate::process::{
    duration_to_timeout_ms, resume_thread, spawn_suspended, ProcessError, ProcessHandle,
    ProcessSpec, WaitStatus,
};

/// Таймаут ожидания завершения всех процессов job при `kill_tree` (5 секунд).
pub const KILL_TREE_TIMEOUT: Duration = Duration::from_secs(5);

/// Ошибки Job Object supervisor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    /// Не удалось создать job object.
    #[error("не удалось создать job object: код Windows {code}")]
    CreateJob {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось настроить лимиты job object (`KILL_ON_JOB_CLOSE`).
    #[error("не удалось настроить job object: код Windows {code}")]
    Configure {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось назначить процесс в job object.
    #[error("не удалось назначить процесс в job object: код Windows {code}")]
    Assign {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось возобновить поток процесса.
    #[error("не удалось возобновить поток процесса: код Windows {code}")]
    Resume {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось завершить job object.
    #[error("не удалось завершить job object: код Windows {code}")]
    Terminate {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось запросить сведения job object.
    #[error("не удалось запросить сведения job object: код Windows {code}")]
    Query {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось дублировать handle job object.
    #[error("не удалось дублировать handle job object: код Windows {code}")]
    Duplicate {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Ошибка запуска процесса.
    #[error(transparent)]
    Spawn(#[from] ProcessError),
}

/// Владеющий handle job object с `KILL_ON_JOB_CLOSE`.
struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    /// Создаёт job object с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    fn create() -> Result<Self, JobError> {
        // SAFETY: безымянный job object с атрибутами по умолчанию; функция
        // возвращает новый handle или ошибку.
        let raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|err| {
            JobError::CreateJob {
                code: win32_code(&err),
            }
        })?;
        let handle = owned_from_handle(raw).ok_or_else(|| JobError::CreateJob {
            code: last_error_code(),
        })?;
        let job = Self { handle };
        job.configure_kill_on_close()?;
        Ok(job)
    }

    /// Включает лимит `KILL_ON_JOB_CLOSE`.
    fn configure_kill_on_close(&self) -> Result<(), JobError> {
        let info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
                LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                ..Default::default()
            },
            ..Default::default()
        };
        let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        // SAFETY: структура info инициализирована и живёт во время вызова;
        // размер передан точно; handle валиден.
        unsafe {
            SetInformationJobObject(
                handle_of(&self.handle),
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size,
            )
        }
        .map_err(|err| JobError::Configure {
            code: win32_code(&err),
        })
    }

    fn raw(&self) -> HANDLE {
        handle_of(&self.handle)
    }

    /// Создаёт ещё один handle на тот же job object (через `DuplicateHandle`).
    fn duplicate(&self) -> Result<Self, JobError> {
        let mut dup = HANDLE(std::ptr::null_mut());
        // SAFETY: оба псевдо-handle текущего процесса валидны, исходный handle
        // job object валиден; DuplicateHandle пишет новый handle в dup.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.raw(),
                GetCurrentProcess(),
                &mut dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .map_err(|err| JobError::Duplicate {
            code: win32_code(&err),
        })?;
        let handle = owned_from_handle(dup).ok_or_else(|| JobError::Duplicate {
            code: last_error_code(),
        })?;
        Ok(Self { handle })
    }

    fn terminate(&self, exit_code: u32) -> Result<(), JobError> {
        // SAFETY: handle job object валиден; TerminateJobObject завершает все
        // процессы, назначенные в этот job.
        unsafe { TerminateJobObject(self.raw(), exit_code) }.map_err(|err| JobError::Terminate {
            code: win32_code(&err),
        })
    }

    fn active_processes(&self) -> Result<u32, JobError> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let size = std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32;
        // SAFETY: буфер info достаточен для запрошенного класса информации;
        // handle валиден.
        unsafe {
            QueryInformationJobObject(
                Some(self.raw()),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut c_void,
                size,
                None,
            )
        }
        .map_err(|err| JobError::Query {
            code: win32_code(&err),
        })?;
        Ok(info.ActiveProcesses)
    }
}

/// Супервизор job object: создаёт job и запускает в нём процессы.
///
/// `JobSupervisor::spawn(spec)` создаёт отдельный job на один процесс;
/// `JobSupervisor::new()` + [`JobSupervisor::spawn_in`] позволяют объединить
/// несколько процессов в один job.
pub struct JobSupervisor {
    job: JobObject,
}

impl JobSupervisor {
    /// Создаёт новый job object с `KILL_ON_JOB_CLOSE` (без процессов).
    pub fn new() -> Result<Self, JobError> {
        Ok(Self {
            job: JobObject::create()?,
        })
    }

    /// Запускает процесс в отдельном новом job object.
    ///
    /// Процесс создаётся без окна и приостановленным, назначается в job и
    /// возобновляется. Возвращённый [`ManagedProcess`] владеет единственным
    /// handle job: при его `Drop` (или закрытии) процессы job завершаются ОС.
    pub fn spawn(spec: &ProcessSpec) -> Result<ManagedProcess, JobError> {
        let supervisor = Self::new()?;
        supervisor.spawn_in(spec)
    }

    /// Запускает процесс в этом job object.
    ///
    /// Job остаётся жив, пока жив хотя бы один его handle: сам `JobSupervisor`
    /// или любой порождённый [`ManagedProcess`]. Для гарантированного
    /// завершения процессов используйте [`ManagedProcess::kill_tree`] или
    /// [`JobSupervisor::terminate_all`].
    pub fn spawn_in(&self, spec: &ProcessSpec) -> Result<ManagedProcess, JobError> {
        // Дублируем handle job заранее, чтобы ошибка дублирования не оставила
        // запущенный процесс без владельца.
        let job = self.job.duplicate()?;
        let (process, thread) = spawn_suspended(spec)?;

        // SAFETY: job и process — валидные handle; процесс приостановлен и ещё
        // не выполнял пользовательский код, поэтому его потомки не могут
        // оказаться вне job.
        if let Err(err) = unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } {
            let _ = process.terminate();
            return Err(JobError::Assign {
                code: win32_code(&err),
            });
        }
        if let Err(err) = resume_thread(thread) {
            let _ = process.terminate();
            return Err(match err {
                ProcessError::Resume { code } => JobError::Resume { code },
                other => JobError::Spawn(other),
            });
        }
        Ok(ManagedProcess { job, process })
    }

    /// Немедленно завершает все процессы job object.
    ///
    /// Не ждёт фактического завершения; для ожидания используйте
    /// [`ManagedProcess::kill_tree`].
    pub fn terminate_all(&self, exit_code: u32) -> Result<(), JobError> {
        self.job.terminate(exit_code)
    }

    /// Число активных процессов в job object.
    pub fn active_processes(&self) -> Result<u32, JobError> {
        self.job.active_processes()
    }
}

impl std::fmt::Debug for JobSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobSupervisor").finish_non_exhaustive()
    }
}

/// Процесс, запущенный внутри job object с `KILL_ON_JOB_CLOSE`.
pub struct ManagedProcess {
    job: JobObject,
    process: ProcessHandle,
}

impl ManagedProcess {
    /// PID корневого процесса.
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    /// Проверяет, что корневой процесс ещё выполняется.
    pub fn is_alive(&self) -> bool {
        self.process.is_alive()
    }

    /// Ожидает завершения корневого процесса не дольше `timeout`.
    pub fn wait(&self, timeout: Duration) -> Result<WaitStatus, ProcessError> {
        self.process.wait(timeout)
    }

    /// Код выхода корневого процесса, если он уже завершился.
    pub fn exit_code(&self) -> Result<Option<u32>, ProcessError> {
        self.process.exit_code()
    }

    /// Завершает только корневой процесс (`TerminateProcess`).
    ///
    /// Потомки, оставшиеся в job, будут завершены при закрытии job; для
    /// завершения всего дерева используйте [`Self::kill_tree`].
    pub fn terminate(&self) -> Result<(), ProcessError> {
        self.process.terminate()
    }

    /// Число активных процессов в job object (включая потомков).
    pub fn active_processes(&self) -> Result<u32, JobError> {
        self.job.active_processes()
    }

    /// Завершает всё дерево процессов через `TerminateJobObject` и ждёт
    /// сигнала job object (все процессы завершены) не дольше [`KILL_TREE_TIMEOUT`].
    ///
    /// Идемпотентно: для уже завершённых процессов возвращает `Ok(())`.
    pub fn kill_tree(&self) -> Result<(), ProcessError> {
        self.kill_tree_with_timeout(KILL_TREE_TIMEOUT)
    }

    /// То же, что [`Self::kill_tree`], с явным таймаутом ожидания.
    ///
    /// Сначала `TerminateJobObject`, затем ожидание сигнала job object (все
    /// процессы job завершены) и дополнительная проверка выхода корневого
    /// процесса по его handle — без гонок «kill вернулся, а процесс ещё жив».
    pub fn kill_tree_with_timeout(&self, timeout: Duration) -> Result<(), ProcessError> {
        let pid = self.process.pid();
        let started = std::time::Instant::now();
        if let Err(err) = self.job.terminate(1) {
            let code = match err {
                JobError::Terminate { code } => code,
                _ => 0,
            };
            return Err(ProcessError::Terminate { pid, code });
        }
        // Job object становится сигнальным, когда число активных процессов
        // достигает нуля.
        let remaining = timeout.saturating_sub(started.elapsed());
        // SAFETY: handle job object валиден, пока жив self.
        let res = unsafe { WaitForSingleObject(self.job.raw(), duration_to_timeout_ms(remaining)) };
        if res == WAIT_TIMEOUT {
            return Err(ProcessError::WaitTimeout {
                pid,
                timeout_ms: timeout_ms_u64(timeout),
            });
        }
        if res != WAIT_OBJECT_0 {
            return Err(ProcessError::Wait {
                pid,
                code: last_error_code(),
            });
        }
        // Убеждаемся, что корневой процесс действительно завершён.
        let remaining = timeout.saturating_sub(started.elapsed());
        match self.process.wait(remaining)? {
            WaitStatus::Exited(_) => Ok(()),
            WaitStatus::TimedOut => Err(ProcessError::WaitTimeout {
                pid,
                timeout_ms: timeout_ms_u64(timeout),
            }),
        }
    }

    /// Явно завершает дерево процессов и освобождает handle job.
    ///
    /// Потребляет `self`; после успеха процессы job мертвы. Идемпотентно
    /// сочетается с `Drop` (повторного завершения не происходит).
    pub fn shutdown(self) -> Result<(), ProcessError> {
        self.kill_tree()
    }
}

fn timeout_ms_u64(timeout: Duration) -> u64 {
    timeout.as_millis().min(u128::from(u64::MAX)) as u64
}

impl std::fmt::Debug for ManagedProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedProcess")
            .field("pid", &self.process.pid())
            .field("alive", &self.process.is_alive())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Instant;

    fn system32_exe(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    fn ping_spec() -> ProcessSpec {
        ProcessSpec::new(system32_exe("ping.exe")).args(["-n", "30", "127.0.0.1"])
    }

    fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut cond: F) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn spawn_runs_and_kill_tree_is_idempotent() {
        let managed = JobSupervisor::spawn(&ping_spec()).expect("spawn ping in job");
        assert!(managed.pid() != 0);
        assert!(managed.is_alive());
        assert!(managed.active_processes().unwrap_or(0) >= 1);
        assert_eq!(
            managed.wait(Duration::from_millis(50)),
            Ok(WaitStatus::TimedOut)
        );

        managed.kill_tree().expect("kill_tree");
        assert!(!managed.is_alive());
        assert_eq!(managed.active_processes().expect("active"), 0);
        assert!(matches!(
            managed.wait(Duration::from_secs(1)),
            Ok(WaitStatus::Exited(_))
        ));
        // Идемпотентность teardown.
        managed.kill_tree().expect("kill_tree повторно");
        assert!(matches!(managed.exit_code(), Ok(Some(_))));
    }

    #[test]
    fn kill_tree_kills_child_processes() {
        let cmd = system32_exe("cmd.exe");
        let spec = ProcessSpec::new(&cmd).args(["/C", "ping -n 30 127.0.0.1"]);
        let managed = JobSupervisor::spawn(&spec).expect("spawn cmd");
        // cmd должен успеть породить ping (2 активных процесса в job).
        let saw_two = wait_until(Duration::from_secs(5), || {
            managed.active_processes().unwrap_or(0) >= 2
        });
        assert!(saw_two, "cmd не породил дочерний ping за 5 с");
        managed.kill_tree().expect("kill_tree");
        assert_eq!(managed.active_processes().expect("active"), 0);
        assert!(!managed.is_alive());
    }

    #[test]
    fn drop_closes_job_and_kills_process() {
        let managed = JobSupervisor::spawn(&ping_spec()).expect("spawn ping in job");
        let pid = managed.pid();
        assert!(crate::process::is_process_alive(pid));
        drop(managed);
        let died = wait_until(Duration::from_secs(5), || {
            !crate::process::is_process_alive(pid)
        });
        assert!(died, "процесс pid {pid} остался жив после Drop job object");
    }

    #[test]
    fn shared_job_supervisor_terminates_all() {
        let supervisor = JobSupervisor::new().expect("job");
        let first = supervisor.spawn_in(&ping_spec()).expect("spawn 1");
        let second = supervisor.spawn_in(&ping_spec()).expect("spawn 2");
        // ping под CREATE_NO_WINDOW может породить conhost.exe внутри job,
        // поэтому точное число процессов не фиксируем — важно, что их ≥ 2.
        assert!(supervisor.active_processes().expect("active") >= 2);
        assert!(first.is_alive() && second.is_alive());
        let first_pid = first.pid();
        let second_pid = second.pid();
        supervisor.terminate_all(1).expect("terminate_all");
        // TerminateJobObject инициирует завершение асинхронно; проверяем
        // фактическую смерть процессов с таймаутом.
        assert!(wait_until(Duration::from_secs(5), || {
            !crate::process::is_process_alive(first_pid)
                && !crate::process::is_process_alive(second_pid)
        }));
        assert!(!first.is_alive());
        assert!(!second.is_alive());
    }

    #[test]
    fn shutdown_consumes_process_and_kills() {
        let managed = JobSupervisor::spawn(&ping_spec()).expect("spawn");
        let pid = managed.pid();
        managed.shutdown().expect("shutdown");
        assert!(!crate::process::is_process_alive(pid));
    }

    #[test]
    fn terminate_only_root_process() {
        let managed = JobSupervisor::spawn(&ping_spec()).expect("spawn");
        managed.terminate().expect("terminate");
        assert!(matches!(
            managed.wait(Duration::from_secs(2)),
            Ok(WaitStatus::Exited(_))
        ));
        assert!(!managed.is_alive());
    }
}
