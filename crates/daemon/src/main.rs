//! Точка входа `perehod-daemon`: служба Windows (без аргументов), консольный
//! режим `--console`, `--version`, `--help`.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

use perehod_common::paths::perehod_program_data_dir;
use perehod_daemon::app::{run_daemon, DaemonHooks, DaemonRunError, ShutdownSignal};
use perehod_daemon::cli::{parse_args, CliCommand, InstallEnginesOptions, USAGE};
use perehod_daemon::feed_cli::{apply_feed, install_feed_engines, rollback_feed};
use perehod_daemon::install_engines::install_engines_from_seed_dir;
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

fn resolve_data_root(data_dir: Option<&PathBuf>) -> PathBuf {
    let base = data_dir
        .cloned()
        .or_else(|| std::env::var_os("ProgramData").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    perehod_program_data_dir(&base)
}

fn run_feed_op(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(message) => {
            if !message.is_empty() {
                println!("{message}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("perehod-daemon: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_install_engines(options: &InstallEnginesOptions) -> ExitCode {
    let data_root = resolve_data_root(options.data_dir.as_ref());
    let seed_dir = options
        .seed_dir
        .clone()
        .unwrap_or_else(|| data_root.join("seed"));
    let mut out = std::io::stdout();
    match install_engines_from_seed_dir(&seed_dir, &data_root, &options.only, &mut out) {
        Ok(outcomes) => {
            let _ = writeln!(
                out,
                "Готово: движков установлено/проверено: {} (каталог {})",
                outcomes.len(),
                data_root.join("engines").display()
            );
            let _ = out.flush();
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "perehod-daemon: установка движков не выполнена: {error}"
            );
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_args(args) {
        Ok(CliCommand::InstallEngines(options)) => run_install_engines(&options),
        Ok(CliCommand::ApplyFeed { path, data_dir }) => {
            let data_root = resolve_data_root(data_dir.as_ref());
            let mut buffer = Vec::new();
            let result = apply_feed(&path, &data_root, &mut buffer)
                .map(|()| String::from_utf8_lossy(&buffer).into_owned());
            run_feed_op(result)
        }
        Ok(CliCommand::RollbackFeed { data_dir }) => {
            let data_root = resolve_data_root(data_dir.as_ref());
            let mut buffer = Vec::new();
            let result = rollback_feed(&data_root, &mut buffer)
                .map(|()| String::from_utf8_lossy(&buffer).into_owned());
            run_feed_op(result)
        }
        Ok(CliCommand::InstallFeedEngines { data_dir }) => {
            let data_root = resolve_data_root(data_dir.as_ref());
            let mut buffer = Vec::new();
            let result = install_feed_engines(&data_root, &mut buffer).map(|count| {
                let mut text = String::from_utf8_lossy(&buffer).into_owned();
                text.push_str(&format!("Движков из feed установлено/проверено: {count}"));
                text
            });
            run_feed_op(result)
        }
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
