//! Точка входа демона (`perehod-daemon` / `perehod.exe --service` / `perehod.exe daemon`).

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

use perehod_common::paths::perehod_program_data_dir;
use perehod_engines::feed::default_feed_public_key;

use crate::app::{run_daemon, DaemonHooks, DaemonRunError, ShutdownSignal};
use crate::cli::{parse_args, CliCommand, InstallEnginesOptions, USAGE};
use crate::feed_cli::{
    apply_feed, apply_profile_pack, install_feed_engines, keygen, rollback_feed,
    rollback_profile_pack, sign_feed,
};
use crate::install_engines::install_engines_from_seed_dir;
use crate::service;

/// Код выхода при попытке запустить второй экземпляр демона.
const EXIT_ALREADY_RUNNING: u8 = 3;

static CONSOLE_SHUTDOWN: OnceLock<ShutdownSignal> = OnceLock::new();
static CONSOLE_CTRL_REGISTRAR: OnceLock<ConsoleCtrlRegistrar> = OnceLock::new();

/// Тип функции регистрации обработчика Ctrl+C/закрытия консоли.
///
/// Регистратор устанавливает системный обработчик, который при событии консоли
/// вызывает [`request_console_shutdown`]. Определяется в бинарном крейте, где
/// допустим `unsafe` (библиотека демона собирается с `forbid(unsafe_code)`).
pub type ConsoleCtrlRegistrar = fn() -> Result<(), String>;

/// Задаёт регистратор обработчика Ctrl+C для консольного режима.
///
/// Вызывается один раз из бинаря до [`run_main`]. Если обработчик не задан,
/// консольный демон работает без перехвата Ctrl+C.
pub fn set_console_ctrl_registrar(registrar: ConsoleCtrlRegistrar) {
    let _ = CONSOLE_CTRL_REGISTRAR.set(registrar);
}

/// Запрашивает штатную остановку консольного демона (вызывается из обработчика Ctrl+C).
pub fn request_console_shutdown() {
    if let Some(signal) = CONSOLE_SHUTDOWN.get() {
        signal.request();
    }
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
                let _ = writeln!(std::io::stdout(), "{message}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "perehod-daemon: {error}");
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

/// Точка входа демона: разбирает аргументы и выполняет выбранный режим.
///
/// Без аргументов запускает службу Windows (через `windows-service`), с
/// `--console` — консольный демон. Вызывается из `perehod-daemon` и из
/// мультиколл-бинаря `perehod.exe` (`--service` и `daemon ...`).
pub fn run_main<I: IntoIterator<Item = OsString>>(args: I) -> ExitCode {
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
        Ok(CliCommand::FeedKeygen { path, force }) => {
            let mut buffer = Vec::new();
            let result = keygen(&path, force, &mut buffer)
                .map(|()| String::from_utf8_lossy(&buffer).into_owned());
            run_feed_op(result)
        }
        Ok(CliCommand::SignFeed {
            payload,
            private_key,
            out,
        }) => {
            let key = match default_feed_public_key() {
                Ok(key) => key,
                Err(error) => {
                    let _ = writeln!(std::io::stderr(), "perehod-daemon: {error}");
                    return ExitCode::from(1);
                }
            };
            let mut stdout = std::io::stdout();
            let mut stderr = std::io::stderr();
            match sign_feed(
                &payload,
                &private_key,
                out.as_deref(),
                &key,
                &mut stdout,
                &mut stderr,
            ) {
                Ok(()) => {
                    let _ = stdout.flush();
                    let _ = stderr.flush();
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    let _ = writeln!(stderr, "perehod-daemon: {error}");
                    let _ = stderr.flush();
                    ExitCode::from(1)
                }
            }
        }
        Ok(CliCommand::ApplyProfilePack { path, data_dir }) => {
            let data_root = resolve_data_root(data_dir.as_ref());
            let mut buffer = Vec::new();
            let result = apply_profile_pack(&path, &data_root, &mut buffer)
                .map(|()| String::from_utf8_lossy(&buffer).into_owned());
            run_feed_op(result)
        }
        Ok(CliCommand::RollbackProfilePack { data_dir }) => {
            let data_root = resolve_data_root(data_dir.as_ref());
            let mut buffer = Vec::new();
            let result = rollback_profile_pack(&data_root, &mut buffer)
                .map(|()| String::from_utf8_lossy(&buffer).into_owned());
            run_feed_op(result)
        }
        Ok(CliCommand::Version) => {
            let _ = writeln!(
                std::io::stdout(),
                "perehod-daemon {}",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Help) => {
            let _ = writeln!(std::io::stdout(), "{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Run(options)) => {
            if options.console {
                let shutdown = ShutdownSignal::new();
                let _ = CONSOLE_SHUTDOWN.set(shutdown.clone());
                if let Some(register) = CONSOLE_CTRL_REGISTRAR.get().copied() {
                    if let Err(error) = register() {
                        let _ = writeln!(
                            std::io::stderr(),
                            "perehod-daemon: не удалось установить обработчик Ctrl+C: {error}"
                        );
                        return ExitCode::from(1);
                    }
                }
                match run_daemon(&options, shutdown, DaemonHooks::default()) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        let _ = writeln!(std::io::stderr(), "perehod-daemon: {error}");
                        ExitCode::from(exit_code_for(&error))
                    }
                }
            } else {
                match service::start_dispatcher() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        let _ = writeln!(
                            std::io::stderr(),
                            "perehod-daemon: не удалось запустить диспетчер службы: {error}"
                        );
                        let _ = writeln!(
                            std::io::stderr(),
                            "Подсказка: для запуска в консоли используйте perehod.exe daemon --console."
                        );
                        ExitCode::from(1)
                    }
                }
            }
        }
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "perehod-daemon: {error}");
            let _ = writeln!(std::io::stderr(), "{USAGE}");
            ExitCode::from(2)
        }
    }
}
