//! Открытие ссылки `tg://...` в Telegram Desktop: проверка обработчика протокола,
//! поиск `Telegram.exe` и запуск через оболочку или процесс.

use std::path::PathBuf;

use crate::settings::{self, RegRoot};
use crate::window_ops::shell_execute;

/// Открывает ссылку `tg://...`: проверяет обработчик протокола `tg://`
/// (HKCU/HKCR `Software\Classes\tg\shell\open\command`), затем открывает через
/// ShellExecuteW; если обработчика нет/он битый — ищет `Telegram.exe` и
/// запускает его с ссылкой.
///
/// Текст ссылки (с секретом) не логируется и не попадает в сообщения об ошибках.
pub(crate) fn open_telegram_link(link: &str) -> Result<(), String> {
    if !link.starts_with("tg://") {
        return Err("некорректная ссылка Telegram".to_owned());
    }
    if telegram_tg_handler_available() && shell_execute("open", link) {
        return Ok(());
    }
    let Some(exe) = find_telegram_exe() else {
        return Err("Telegram не найден или протокол tg:// не зарегистрирован".to_owned());
    };
    std::process::Command::new(&exe)
        .arg(link)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("не удалось запустить Telegram: {err}"))
}

/// Раскрывает `%VAR%` в строке команды Windows; неизвестные переменные оставляет как есть.
fn expand_windows_env(raw: &str, env: impl Fn(&str) -> Option<String>) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            result.push_str(&rest[start..]);
            return result;
        };
        let name = &after[..end];
        match env(name) {
            Some(value) if !name.is_empty() => result.push_str(&value),
            _ => {
                result.push('%');
                result.push_str(name);
                result.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    result.push_str(rest);
    result
}

/// Извлекает путь к exe из команды `tg`-обработчика (например,
/// `"D:\Telegram Desktop\Telegram.exe" -- "%1"`), раскрывая `%LOCALAPPDATA%`.
fn tg_handler_exe(command: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let expanded = expand_windows_env(command.trim(), env);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        // Без кавычек: путь до `.exe` (включая пробелы в пути) или до первого пробела.
        let lower = trimmed.to_ascii_lowercase();
        let cut = if let Some(index) = lower.find(".exe") {
            index + ".exe".len()
        } else {
            trimmed.find(char::is_whitespace).unwrap_or(trimmed.len())
        };
        &trimmed[..cut]
    };
    let exe = exe.trim();
    (!exe.is_empty()).then(|| PathBuf::from(exe))
}

/// Зарегистрирован ли рабочий обработчик `tg://` (exe из команды существует).
fn telegram_tg_handler_available() -> bool {
    let key = r"Software\Classes\tg\shell\open\command";
    for root in [RegRoot::CurrentUser, RegRoot::ClassesRoot] {
        let Some(raw) = settings::reg_read_string(root, key, "") else {
            continue;
        };
        let Some(exe) = tg_handler_exe(&raw, |name| std::env::var(name).ok()) else {
            continue;
        };
        if exe.is_file() {
            return true;
        }
    }
    false
}

/// Убирает `,0`-индекс иконки из значения `DisplayIcon` и лишние кавычки.
fn trim_icon_index(value: &str) -> &str {
    if let Some((prefix, suffix)) = value.rsplit_once(',') {
        let suffix = suffix.trim();
        if !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit()) {
            return prefix.trim();
        }
    }
    value
}

/// Преобразует строку из реестра (`DisplayIcon`, `InstallLocation`, App Paths)
/// в путь к `Telegram.exe`.
fn telegram_candidate_from_value(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_icon = trim_icon_index(trimmed);
    let cleaned = without_icon.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.to_ascii_lowercase().ends_with(".exe") {
        Some(PathBuf::from(cleaned))
    } else {
        Some(PathBuf::from(cleaned).join("Telegram.exe"))
    }
}

/// Типичные пути установки Telegram Desktop по переменным окружения и дискам.
fn telegram_known_paths(env: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for key in ["APPDATA", "LOCALAPPDATA"] {
        if let Some(base) = env(key).filter(|value| !value.trim().is_empty()) {
            paths.push(
                PathBuf::from(base)
                    .join("Telegram Desktop")
                    .join("Telegram.exe"),
            );
        }
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = env(key).filter(|value| !value.trim().is_empty()) {
            paths.push(
                PathBuf::from(base)
                    .join("Telegram Desktop")
                    .join("Telegram.exe"),
            );
        }
    }
    paths.push(PathBuf::from(
        r"C:\Program Files\Telegram Desktop\Telegram.exe",
    ));
    paths.push(PathBuf::from(r"D:\Telegram Desktop\Telegram.exe"));
    paths
}

fn find_telegram_exe() -> Option<PathBuf> {
    let roots = [RegRoot::CurrentUser, RegRoot::LocalMachine];
    // 1. App Paths\Telegram.exe → значение по умолчанию.
    for root in roots {
        let key = r"Software\Microsoft\Windows\CurrentVersion\App Paths\Telegram.exe";
        if let Some(raw) = settings::reg_read_string(root, key, "") {
            if let Some(exe) = telegram_candidate_from_value(&raw) {
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    // 2. Записи об установке в Uninstall (HKCU и HKLM).
    for root in roots {
        let base = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
        for name in settings::reg_enum_subkeys(root, base) {
            let key = format!("{base}\\{name}");
            let display = settings::reg_read_string(root, &key, "DisplayName").unwrap_or_default();
            if !display.to_ascii_lowercase().contains("telegram") {
                continue;
            }
            for value_name in ["DisplayIcon", "InstallLocation"] {
                if let Some(raw) = settings::reg_read_string(root, &key, value_name) {
                    if let Some(exe) = telegram_candidate_from_value(&raw) {
                        if exe.is_file() {
                            return Some(exe);
                        }
                    }
                }
            }
        }
    }
    // 3. Типичные пути установки.
    telegram_known_paths(|key| std::env::var(key).ok())
        .into_iter()
        .find(|path| path.is_file())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_candidate_parsing_handles_quotes_and_icon_index() {
        assert_eq!(
            telegram_candidate_from_value(r#""C:\Program Files\Telegram Desktop\Telegram.exe",0"#),
            Some(PathBuf::from(
                r"C:\Program Files\Telegram Desktop\Telegram.exe"
            ))
        );
        assert_eq!(
            telegram_candidate_from_value(r#""C:\Apps\Telegram\Telegram.exe""#),
            Some(PathBuf::from(r"C:\Apps\Telegram\Telegram.exe"))
        );
        assert_eq!(
            telegram_candidate_from_value(r"C:\Apps\Telegram"),
            Some(PathBuf::from(r"C:\Apps\Telegram\Telegram.exe"))
        );
        assert_eq!(telegram_candidate_from_value("   "), None);
        assert_eq!(trim_icon_index("Telegram.exe, 12"), "Telegram.exe");
        assert_eq!(
            trim_icon_index("C:\\a,b\\Telegram.exe"),
            "C:\\a,b\\Telegram.exe"
        );
    }

    #[test]
    fn telegram_known_paths_include_appdata_and_program_files() {
        let paths = telegram_known_paths(|key| match key {
            "APPDATA" => Some(r"C:\Users\u\AppData\Roaming".to_owned()),
            "LOCALAPPDATA" => Some(r"C:\Users\u\AppData\Local".to_owned()),
            "ProgramFiles" => Some(r"C:\Program Files".to_owned()),
            _ => None,
        });
        assert!(paths.contains(&PathBuf::from(
            r"C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(
            r"C:\Users\u\AppData\Local\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(
            r"C:\Program Files\Telegram Desktop\Telegram.exe"
        )));
        assert!(paths.contains(&PathBuf::from(r"D:\Telegram Desktop\Telegram.exe")));
    }

    #[test]
    fn tg_handler_exe_parses_quoted_and_expanded_commands() {
        let env = |name: &str| match name {
            "LOCALAPPDATA" => Some(r"C:\Users\u\AppData\Local".to_owned()),
            _ => None,
        };
        assert_eq!(
            tg_handler_exe(r#""D:\Telegram Desktop\Telegram.exe" -- "%1""#, env),
            Some(PathBuf::from(r"D:\Telegram Desktop\Telegram.exe"))
        );
        assert_eq!(
            tg_handler_exe(
                r#""%LOCALAPPDATA%\Telegram Desktop\Telegram.exe" -- "%1""#,
                env
            ),
            Some(PathBuf::from(
                r"C:\Users\u\AppData\Local\Telegram Desktop\Telegram.exe"
            ))
        );
        assert_eq!(
            tg_handler_exe(r"C:\Program Files\Telegram\Telegram.exe %1", env),
            Some(PathBuf::from(r"C:\Program Files\Telegram\Telegram.exe"))
        );
        assert_eq!(tg_handler_exe("   ", env), None);
        assert_eq!(tg_handler_exe("\"unterminated", env), None);
        assert_eq!(
            expand_windows_env(r"%UNKNOWN%\x %LOCALAPPDATA%", env),
            r"%UNKNOWN%\x C:\Users\u\AppData\Local"
        );
    }
}
