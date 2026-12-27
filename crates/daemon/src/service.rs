//! Режим службы Windows (`windows-service`): диспетчер SCM, обработчик
//! Stop/Shutdown → [`ShutdownSignal`], статусы StartPending/Running/StopPending/Stopped.

use std::ffi::OsString;
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

use crate::app::{run_daemon, DaemonHooks, ShutdownSignal};
use crate::cli::RunOptions;

/// Имя службы Windows (совпадает с `scripts/install.ps1`).
pub const SERVICE_NAME: &str = "perehod-daemon";

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Запускает диспетчер службы Windows и блокирует поток до остановки службы.
///
/// Вызывать только из `main` при запуске без `--console`. Вне SCM возвращает
/// ошибку `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`.
pub fn start_dispatcher() -> windows_service::Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_status(
    state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code,
        checkpoint: 0,
        wait_hint,
        process_id: None,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let shutdown = ShutdownSignal::new();
    let handler_shutdown = shutdown.clone();
    let event_handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                handler_shutdown.request();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
        Ok(handle) => handle,
        Err(error) => {
            eprintln!("perehod-daemon: не удалось зарегистрировать обработчик службы: {error}");
            return;
        }
    };
    let _ = status_handle.set_service_status(service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        Duration::from_secs(10),
    ));

    let ready_handle = status_handle;
    let stopping_handle = status_handle;
    let hooks = DaemonHooks {
        on_ready: Some(Box::new(move || {
            if let Err(error) = ready_handle.set_service_status(service_status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                ServiceExitCode::Win32(0),
                Duration::default(),
            )) {
                tracing::error!("не удалось перевести службу в состояние Running: {error}");
            }
        })),
        on_stopping: Some(Box::new(move || {
            let _ = stopping_handle.set_service_status(service_status(
                ServiceState::StopPending,
                ServiceControlAccept::empty(),
                ServiceExitCode::Win32(0),
                Duration::from_secs(10),
            ));
        })),
    };

    let options = RunOptions::service();
    match run_daemon(&options, shutdown, hooks) {
        Ok(()) => {
            let _ = status_handle.set_service_status(service_status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::Win32(0),
                Duration::default(),
            ));
        }
        Err(error) => {
            tracing::error!("служба perehod-daemon завершилась с ошибкой: {error}");
            let _ = status_handle.set_service_status(service_status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                Duration::default(),
            ));
        }
    }
}
