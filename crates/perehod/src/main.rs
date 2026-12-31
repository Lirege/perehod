#![windows_subsystem = "windows"]

//! Единый исполняемый файл Perehod: UI (по умолчанию), UI в трее (`--tray`),
//! служба Windows (`--service`), CLI демона (`daemon ...`), управление (`ctl ...`,
//! сокращения команд), служба Windows (`service ...`) и автозапуск (`autostart ...`).

mod autostart;
mod service;

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::process::ExitCode;

use windows::core::{BOOL, PCWSTR};
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_UNKNOWN, OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    AttachConsole, GetStdHandle, SetConsoleCtrlHandler, SetStdHandle, ATTACH_PARENT_PROCESS,
    STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

/// Код выхода при ошибке разбора аргументов.
const EXIT_USAGE: u8 = 2;

/// Команды `ctl`, которые можно вызывать без префикса `ctl`.
const CTL_SHORTCUTS: &[&str] = &[
    "hello", "status", "mode", "pick", "cancel", "probe", "diagnose", "pause", "diag", "report",
    "telegram", "proxy", "updates", "stop",
];

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    dispatch(args)
}

fn dispatch(args: Vec<OsString>) -> ExitCode {
    let Some(first) = args.first() else {
        return run_ui_mode(Vec::new());
    };
    let first_text = first.to_string_lossy().into_owned();
    match first_text.as_str() {
        "--service" => {
            if args.len() > 1 {
                setup_console();
                let _ = writeln!(
                    std::io::stderr(),
                    "perehod: режим --service не принимает аргументов"
                );
                let _ = writeln!(std::io::stderr(), "{}", help_text());
                flush_stdio();
                return ExitCode::from(EXIT_USAGE);
            }
            // Внутренний режим SCM: без консоли, без вывода и без обработчика Ctrl+C —
            // управление идёт через windows-service (perehod-daemon без аргументов).
            perehod_daemon::entry::run_main(Vec::<OsString>::new())
        }
        "daemon" => {
            setup_console();
            perehod_daemon::entry::set_console_ctrl_registrar(register_console_handler);
            let rest: Vec<OsString> = args.into_iter().skip(1).collect();
            let code = perehod_daemon::entry::run_main(rest);
            flush_stdio();
            code
        }
        "ctl" => {
            setup_console();
            let rest: Vec<OsString> = args.into_iter().skip(1).collect();
            let code = run_ctl(rest);
            flush_stdio();
            ExitCode::from(code)
        }
        "service" => {
            setup_console();
            let rest: Vec<OsString> = args.into_iter().skip(1).collect();
            let code = service::run(&rest);
            flush_stdio();
            ExitCode::from(code)
        }
        "autostart" => {
            setup_console();
            let rest: Vec<OsString> = args.into_iter().skip(1).collect();
            let code = autostart::run(&rest);
            flush_stdio();
            ExitCode::from(code)
        }
        _ if is_ctl_shortcut(&first_text) => {
            setup_console();
            let code = run_ctl(args);
            flush_stdio();
            ExitCode::from(code)
        }
        "--help" | "-h" => {
            setup_console();
            let _ = writeln!(std::io::stdout(), "{}", help_text());
            flush_stdio();
            ExitCode::SUCCESS
        }
        "--version" | "-V" => {
            setup_console();
            let _ = writeln!(std::io::stdout(), "{}", version_text());
            flush_stdio();
            ExitCode::SUCCESS
        }
        _ if is_ui_first_arg(first) => {
            let ui_args: Vec<String> = args
                .into_iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            run_ui_mode(ui_args)
        }
        _ => {
            setup_console();
            let _ = writeln!(
                std::io::stderr(),
                "perehod: неизвестный аргумент: {first_text}"
            );
            let _ = writeln!(std::io::stderr(), "{}", help_text());
            flush_stdio();
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn is_ui_first_arg(arg: &OsStr) -> bool {
    let text = arg.to_string_lossy();
    text == "--tray" || text == "--pipe-name" || text.starts_with("--pipe-name=")
}

fn is_ctl_shortcut(first: &str) -> bool {
    CTL_SHORTCUTS.contains(&first)
}

fn run_ui_mode(args: Vec<String>) -> ExitCode {
    match perehod_ui::runner::run_ui(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Для GUI-subsystem консоли может не быть: пишем без паники.
            let _ = writeln!(
                std::io::stderr(),
                "perehod: не удалось запустить UI: {error:#}"
            );
            ExitCode::from(1)
        }
    }
}

fn run_ctl(args: Vec<OsString>) -> u8 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = perehod_ctl::run(args, &mut out, &mut err);
    let _ = out.flush();
    let _ = err.flush();
    code
}

fn version_text() -> String {
    format!(
        "perehod {} ({})",
        env!("CARGO_PKG_VERSION"),
        perehod_ui::view_model::AUTHOR_CREDIT
    )
}

fn help_text() -> String {
    format!(
        "Perehod {} ({})\n\
         \n\
         Использование:\n\
         \x20 perehod [--tray] [--pipe-name <name>]      запустить UI (по умолчанию — окно)\n\
         \x20 perehod ctl <команда> [аргументы]          управление службой (perehod ctl --help)\n\
         \x20 perehod <ctl-команда> [аргументы]          сокращение для ctl (status, mode, pick, ...)\n\
         \x20 perehod service <status|start|stop|restart> управление службой Windows\n\
         \x20 perehod autostart <status|on|off>          автозапуск UI в трее (HKCU Run)\n\
         \x20 perehod daemon <аргументы>                 CLI демона (perehod daemon --help)\n\
         \x20 perehod --service                          режим службы Windows (запускает SCM)\n\
         \x20 perehod --version | --help\n\
         \n\
         Режимы:\n\
         \x20 (без аргументов)   UI Perehod в обычном окне\n\
         \x20 --tray              UI Perehod скрыто в системном трее (без окна)\n\
         \x20 ctl ...             CLI управления: status, mode, pick, probe, diagnose, telegram, ...\n\
         \x20 service ...         служба Windows perehod-daemon: status, start, stop, restart\n\
         \x20 autostart ...       автозапуск UI: status, on, off\n\
         \x20 <ctl-команда> ...   сокращение для ctl: hello, status, mode, pick, cancel, probe, diagnose, pause, diag, report, telegram, proxy, updates, stop\n\
         \x20 daemon ...          консольный демон (--console), движки, feed\n\
         \x20 --service           внутренний режим службы Windows (для SCM)\n\
         \n\
         Примеры:\n\
         \x20 perehod.exe ctl status --json\n\
         \x20 perehod.exe status --json\n\
         \x20 perehod.exe ctl diagnose youtube\n\
         \x20 perehod.exe diagnose https://example.com/ --json\n\
         \x20 perehod.exe service restart\n\
         \x20 perehod.exe autostart status\n\
         \x20 perehod.exe daemon --install-engines --only zapret",
        env!("CARGO_PKG_VERSION"),
        perehod_ui::view_model::AUTHOR_CREDIT
    )
}

/// Обработчик Ctrl+C/закрытия консоли для `perehod daemon --console`.
///
/// SAFETY: сигнатура соответствует `PHANDLER_ROUTINE`; функция не хранит
/// пользовательских указателей и вызывает только потокобезопасный сигнал остановки.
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

/// Подключает консольный вывод для GUI-subsystem бинаря: при запуске из cmd/PowerShell
/// присоединяется к родительской консоли, а если стандартные дескрипторы не
/// перенаправлены (недействительны/не файл-пайп-консоль) — открывает `CONOUT$`/`CONIN$`
/// и подменяет их через `SetStdHandle` до первого вывода `std::io::stdout()`.
/// Если консоли нет вовсе (запуск из Explorer), выводит в `NUL`, чтобы `println!`
/// не паниковал на невалидном дескрипторе.
fn setup_console() {
    // Запоминаем перенаправленные/унаследованные дескрипторы до AttachConsole.
    let saved_output = usable_std_handle(STD_OUTPUT_HANDLE);
    let saved_error = usable_std_handle(STD_ERROR_HANDLE);
    let saved_input = usable_std_handle(STD_INPUT_HANDLE);
    // SAFETY: вызов WinAPI с корректным аргументом; ошибка (нет родительской
    // консоли или уже подключены) игнорируется.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
    // AttachConsole может заменить стандартные дескрипторы процесса на консольные
    // (перекрывая перенаправленные в файл/пайп) — возвращаем исходные.
    restore_std_handle(STD_OUTPUT_HANDLE, saved_output);
    restore_std_handle(STD_ERROR_HANDLE, saved_error);
    restore_std_handle(STD_INPUT_HANDLE, saved_input);
    ensure_std_handle(STD_OUTPUT_HANDLE, "CONOUT$", "NUL", GENERIC_WRITE.0);
    ensure_std_handle(STD_ERROR_HANDLE, "CONOUT$", "NUL", GENERIC_WRITE.0);
    ensure_std_handle(
        STD_INPUT_HANDLE,
        "CONIN$",
        "NUL",
        GENERIC_READ.0 | GENERIC_WRITE.0,
    );
}

fn usable_std_handle(which: STD_HANDLE) -> Option<HANDLE> {
    // SAFETY: GetStdHandle безопасен для вызова с константой STD_*; возвращённый
    // дескриптор проверяется на valid и допустимый тип файла.
    let handle = unsafe { GetStdHandle(which) }.ok()?;
    if handle.is_invalid() {
        return None;
    }
    // SAFETY: handle получен от GetStdHandle и не является null/INVALID_HANDLE_VALUE.
    if unsafe { GetFileType(handle) } == FILE_TYPE_UNKNOWN {
        return None;
    }
    Some(handle)
}

fn restore_std_handle(which: STD_HANDLE, handle: Option<HANDLE>) {
    if let Some(handle) = handle {
        // SAFETY: handle — ранее действительный стандартный дескриптор процесса;
        // после AttachConsole возвращаем его на место.
        let _ = unsafe { SetStdHandle(which, handle) };
    }
}

fn ensure_std_handle(which: STD_HANDLE, console_name: &str, fallback_name: &str, access: u32) {
    if usable_std_handle(which).is_some() {
        return;
    }
    let handle = open_device(console_name, access).or_else(|| open_device(fallback_name, access));
    let Some(handle) = handle else {
        return;
    };
    // SAFETY: handle открыт CreateFileW; после успешного SetStdHandle дескриптор
    // намеренно не закрывается — стандартный дескриптор живёт до конца процесса.
    let _ = unsafe { SetStdHandle(which, handle) };
}

fn open_device(name: &str, access: u32) -> Option<HANDLE> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: wide — валидная нуль-терминированная строка UTF-16; параметры
    // безопасности и шаблон не нужны (None), открываем существующее устройство.
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()
}

fn flush_stdio() {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
}
