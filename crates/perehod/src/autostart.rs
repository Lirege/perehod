//! Автозапуск UI Perehod в трее (`perehod.exe autostart <status|on|off>`).
//!
//! Значение `Perehod` (REG_SZ) в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
//! содержит команду `"<путь к perehod.exe>" --tray`.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ, REG_VALUE_TYPE,
};

/// Подключ реестра для автозапуска текущего пользователя.
pub(crate) const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Имя значения автозапуска.
pub(crate) const VALUE_NAME: &str = "Perehod";
/// Аргумент скрытого запуска UI в трей.
pub(crate) const TRAY_ARG: &str = "--tray";

/// Текст справки `perehod.exe autostart`.
const USAGE: &str = "Использование: perehod autostart <status|on|off>";

/// Разобранное действие команды `autostart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AutostartAction {
    /// Показать состояние автозапуска.
    Status,
    /// Включить автозапуск для текущего exe.
    On,
    /// Выключить автозапуск.
    Off,
}

/// Разбирает аргументы после `autostart` (без имени программы и слова `autostart`).
pub(crate) fn parse_action(args: &[OsString]) -> Result<AutostartAction, String> {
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
        "status" => Ok(AutostartAction::Status),
        "on" => Ok(AutostartAction::On),
        "off" => Ok(AutostartAction::Off),
        other => Err(format!(
            "неизвестное действие «{other}» (ожидается status, on или off)"
        )),
    }
}

/// Команда автозапуска для указанного пути exe: `"<path>" --tray`.
pub(crate) fn command_for(exe: &Path) -> String {
    format!("\"{}\" {}", exe.display(), TRAY_ARG)
}

/// Сравнивает значения реестра и ожидаемую команду без учёта регистра.
pub(crate) fn commands_match(actual: &str, expected: &str) -> bool {
    actual.trim().to_lowercase() == expected.trim().to_lowercase()
}

/// Извлекает путь к exe из команды автозапуска (в кавычках или до флага).
pub(crate) fn extract_command_path(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let path = rest[..end].trim();
        return (!path.is_empty()).then(|| path.to_owned());
    }
    if let Some((path, _)) = trimmed.split_once(" --") {
        let path = path.trim();
        return (!path.is_empty()).then(|| path.to_owned());
    }
    Some(trimmed.to_owned())
}

/// RAII-обёртка открытого/созданного подключения реестра.
struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: ключ открыт/создан RegOpenKeyExW/RegCreateKeyExW и ещё не закрыт.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_error(code: WIN32_ERROR) -> String {
    format!("ошибка реестра (код {})", code.0)
}

fn out_line(text: impl AsRef<str>) {
    let _ = writeln!(std::io::stdout(), "{}", text.as_ref());
}

fn err_line(text: impl AsRef<str>) {
    let _ = writeln!(std::io::stderr(), "{}", text.as_ref());
}

fn read_command() -> Result<Option<String>, String> {
    let subkey = wide(RUN_KEY);
    let mut raw_key = HKEY::default();
    // SAFETY: HKEY_CURRENT_USER — предопределённый ключ; subkey — строка UTF-16;
    // raw_key — валидный указатель для результата.
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            None,
            KEY_QUERY_VALUE,
            &mut raw_key,
        )
    };
    if result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    let key = RegKey(raw_key);
    let name = wide(VALUE_NAME);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;
    // SAFETY: key — валидный ключ реестра; name — строка UTF-16; запрашиваем размер данных.
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    let mut buffer: Vec<u16> = vec![0; (size as usize).div_ceil(2)];
    let mut data_size = size;
    // SAFETY: buffer имеет достаточный размер (size байт); data_size — валидный указатель.
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(buffer.as_mut_ptr().cast::<u8>()),
            Some(&mut data_size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    buffer.truncate((data_size as usize) / 2);
    while buffer.last() == Some(&0) {
        buffer.pop();
    }
    String::from_utf16(&buffer)
        .map(Some)
        .map_err(|_| "значение автозапуска не является корректной строкой UTF-16".to_owned())
}

fn write_command(command: &str) -> Result<(), String> {
    let subkey = wide(RUN_KEY);
    let mut raw_key = HKEY::default();
    // SAFETY: HKEY_CURRENT_USER — предопределённый ключ; subkey — строка UTF-16;
    // lpclass = NULL; raw_key — валидный указатель для результата.
    let result = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut raw_key,
            None,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    let key = RegKey(raw_key);
    let wide_value: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
    let mut bytes = Vec::with_capacity(wide_value.len() * 2);
    for unit in &wide_value {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let name = wide(VALUE_NAME);
    // SAFETY: key — валидный ключ с KEY_WRITE; name — строка UTF-16; bytes — REG_SZ с нулём.
    let result = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            REG_SZ,
            Some(bytes.as_slice()),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    Ok(())
}

fn delete_command() -> Result<bool, String> {
    let subkey = wide(RUN_KEY);
    let mut raw_key = HKEY::default();
    // SAFETY: HKEY_CURRENT_USER — предопределённый ключ; subkey — строка UTF-16;
    // raw_key — валидный указатель для результата.
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            None,
            KEY_SET_VALUE,
            &mut raw_key,
        )
    };
    if result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND {
        return Ok(false);
    }
    if result != ERROR_SUCCESS {
        return Err(reg_error(result));
    }
    let key = RegKey(raw_key);
    let name = wide(VALUE_NAME);
    // SAFETY: key — валидный ключ с KEY_SET_VALUE; name — строка UTF-16.
    let result = unsafe { RegDeleteValueW(key.0, PCWSTR(name.as_ptr())) };
    if result == ERROR_SUCCESS {
        Ok(true)
    } else if result == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(reg_error(result))
    }
}

/// Выполняет команду `perehod.exe autostart <действие>` и возвращает код выхода.
pub(crate) fn run(args: &[OsString]) -> u8 {
    match parse_action(args) {
        Ok(AutostartAction::Status) => command_status(),
        Ok(AutostartAction::On) => command_on(),
        Ok(AutostartAction::Off) => command_off(),
        Err(message) => {
            err_line(format!("perehod autostart: {message}"));
            err_line(USAGE);
            2
        }
    }
}

fn command_status() -> u8 {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            err_line(format!(
                "perehod autostart: не удалось определить путь exe: {error}"
            ));
            return 1;
        }
    };
    let expected = command_for(&exe);
    match read_command() {
        Ok(None) => {
            out_line("Автозапуск Perehod: выключен");
            0
        }
        Ok(Some(value)) if commands_match(&value, &expected) => {
            out_line(format!("Автозапуск Perehod: включён ({value})"));
            0
        }
        Ok(Some(value)) => {
            let path = extract_command_path(&value).unwrap_or_else(|| value.clone());
            out_line(format!(
                "Автозапуск Perehod: указывает на другой путь: {path}"
            ));
            0
        }
        Err(error) => {
            err_line(format!(
                "perehod autostart: не удалось прочитать автозапуск: {error}"
            ));
            1
        }
    }
}

fn command_on() -> u8 {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            err_line(format!(
                "perehod autostart: не удалось определить путь exe: {error}"
            ));
            return 1;
        }
    };
    let command = command_for(&exe);
    match write_command(&command) {
        Ok(()) => {
            out_line(format!("Автозапуск Perehod включён: {command}"));
            0
        }
        Err(error) => {
            err_line(format!(
                "perehod autostart: не удалось включить автозапуск: {error}"
            ));
            1
        }
    }
}

fn command_off() -> u8 {
    match delete_command() {
        Ok(true) => {
            out_line("Автозапуск Perehod выключен (значение удалено).");
            0
        }
        Ok(false) => {
            out_line("Автозапуск Perehod уже выключен.");
            0
        }
        Err(error) => {
            err_line(format!(
                "perehod autostart: не удалось выключить автозапуск: {error}"
            ));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_autostart_actions() {
        assert_eq!(
            parse_action(&args(&["status"])),
            Ok(AutostartAction::Status)
        );
        assert_eq!(parse_action(&args(&["on"])), Ok(AutostartAction::On));
        assert_eq!(parse_action(&args(&["off"])), Ok(AutostartAction::Off));
    }

    #[test]
    fn rejects_bad_autostart_actions() {
        assert!(parse_action(&[]).is_err());
        assert!(parse_action(&args(&["bogus"])).is_err());
        assert!(parse_action(&args(&["on", "off"])).is_err());
    }

    #[test]
    fn command_quotes_exe_path_and_uses_tray() {
        assert_eq!(
            command_for(Path::new(r"C:\ProgramData\Perehod\bin\perehod.exe")),
            r#""C:\ProgramData\Perehod\bin\perehod.exe" --tray"#
        );
        assert_eq!(
            command_for(Path::new(r"C:\Users\Иван\perehod.exe")),
            r#""C:\Users\Иван\perehod.exe" --tray"#
        );
        assert_eq!(RUN_KEY, r"Software\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(VALUE_NAME, "Perehod");
    }

    #[test]
    fn compares_commands_case_insensitively_and_trims() {
        let expected = r#""C:\ProgramData\Perehod\bin\perehod.exe" --tray"#;
        assert!(commands_match(
            r#"  "c:\programdata\perehod\bin\PERehod.exe" --tray  "#,
            expected
        ));
        assert!(!commands_match(
            r#""C:\Other\perehod.exe" --tray"#,
            expected
        ));
        assert!(!commands_match(
            r#""C:\ProgramData\Perehod\bin\perehod.exe""#,
            expected
        ));
    }

    #[test]
    fn extracts_path_from_quoted_and_unquoted_commands() {
        assert_eq!(
            extract_command_path(r#""C:\ProgramData\Perehod\bin\perehod.exe" --tray"#).as_deref(),
            Some(r"C:\ProgramData\Perehod\bin\perehod.exe")
        );
        assert_eq!(
            extract_command_path(r#""D:\My Apps\perehod.exe" --tray"#).as_deref(),
            Some(r"D:\My Apps\perehod.exe")
        );
        assert_eq!(
            extract_command_path(r"C:\Program Files\perehod.exe --tray").as_deref(),
            Some(r"C:\Program Files\perehod.exe")
        );
        assert_eq!(
            extract_command_path("  C:\\Perehod\\perehod.exe  ").as_deref(),
            Some(r"C:\Perehod\perehod.exe")
        );
        assert_eq!(extract_command_path("   "), None);
        assert_eq!(extract_command_path(r#""unterminated"#), None);
    }
}
