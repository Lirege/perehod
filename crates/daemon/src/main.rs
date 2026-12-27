//! Точка входа `perehod-daemon`: служба Windows (без аргументов), консольный
//! режим `--console`, `--version`, `--help`.

use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::OnceLock;

use perehod_daemon::app::{run_daemon, DaemonHooks, DaemonRunError, ShutdownSignal};
use perehod_daemon::cli::{parse_args, CliCommand, USAGE};
use perehod_daemon::service;
use windows::core::BOOL;
use windows::Win32::System::Console::SetConsoleCtrlHandler;

/// Код выхода при попытке запустить второй экземпляр демона.
const EXIT_ALREADY_RUNNING: u8 = 3;

static CONSOLE_SHUTDOWN: OnceLock<ShutdownSignal> = OnceLock::new();

/// Обработчик Ctrl+C/Ctrl+Break/закрытия консоли: запрашивает graceful shutdown.
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    if let Some(signal) = CONSOLE_SHUTDOWN.get() {
        signal.request();
    }
    BOOL(1)
}

fn register_console_handler() -> Result<(), String> {
    // SAFETY: передаём указатель на валидную extern "system" функцию с сигнатурой
    // PHANDLER_ROUTINE; функция не хранит пользовательских указателей.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
        .map_err(|error| error.to_string())
}

fn exit_code_for(error: &DaemonRunError) -> u8 {
    match error {
        DaemonRunError::AlreadyRunning => EXIT_ALREADY_RUNNING,
        _ => 1,
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_args(args) {
        Ok(CliCommand::Version) => {
            println!("perehod-daemon {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Run(options)) => {
            if options.console {
                let shutdown = ShutdownSignal::new();
                let _ = CONSOLE_SHUTDOWN.set(shutdown.clone());
                if let Err(error) = register_console_handler() {
                    eprintln!("perehod-daemon: не удалось установить обработчик Ctrl+C: {error}");
                    return ExitCode::from(1);
                }
                match run_daemon(&options, shutdown, DaemonHooks::default()) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("perehod-daemon: {error}");
                        ExitCode::from(exit_code_for(&error))
                    }
                }
            } else {
                match service::start_dispatcher() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("perehod-daemon: не удалось запустить диспетчер службы: {error}");
                        eprintln!(
                            "Подсказка: для запуска в консоли используйте perehod-daemon --console."
                        );
                        ExitCode::from(1)
                    }
                }
            }
        }
        Err(error) => {
            eprintln!("perehod-daemon: {error}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
