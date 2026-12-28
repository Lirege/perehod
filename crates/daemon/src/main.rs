//! Точка входа `perehod-daemon`: служба Windows (без аргументов), консольный
//! режим `--console`, `--version`, `--help`.

use std::process::ExitCode;

use windows::core::BOOL;
use windows::Win32::System::Console::SetConsoleCtrlHandler;

/// Обработчик Ctrl+C/Ctrl+Break/закрытия консоли: запрашивает graceful shutdown.
///
/// SAFETY: сигнатура соответствует `PHANDLER_ROUTINE`; функция не хранит
/// пользовательских указателей и вызывает только потокобезопасный `ShutdownSignal`.
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    perehod_daemon::entry::request_console_shutdown();
    BOOL(1)
}

fn register_console_handler() -> Result<(), String> {
    // SAFETY: передаём указатель на валидную extern "system" функцию с сигнатурой
    // PHANDLER_ROUTINE; функция не хранит пользовательских указателей.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
        .map_err(|error| error.to_string())
}

fn main() -> ExitCode {
    perehod_daemon::entry::set_console_ctrl_registrar(register_console_handler);
    perehod_daemon::entry::run_main(std::env::args_os().skip(1))
}
