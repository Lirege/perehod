//! Операции с окном и оболочкой Windows: синхронизация темы, `ShellExecuteW`,
//! открытие папки отчёта.

use eframe::egui;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use std::path::{Path, PathBuf};

use crate::theme::Theme;

/// Сообщает окну выбранную тему, чтобы заголовок окна и системные элементы
/// (например, рамка в Windows) совпадали с темой приложения.
pub(crate) fn sync_native_theme(ctx: &egui::Context, theme: Theme) {
    let system_theme = match theme {
        Theme::Light => egui::SystemTheme::Light,
        Theme::Dark => egui::SystemTheme::Dark,
    };
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(system_theme));
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Открывает цель через оболочку Windows (`ShellExecuteW`); успех — результат > 32.
pub(crate) fn shell_execute(operation: &str, target: &str) -> bool {
    let operation_w = to_wide(operation);
    let target_w = to_wide(target);
    // SAFETY: передаём валидные UTF-16 строки с нулевым терминатором;
    // ShellExecuteW не сохраняет указатели после возврата.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation_w.as_ptr()),
            PCWSTR(target_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    (result.0 as isize) > 32
}

/// Возвращает папку отчёта по пути к файлу отчёта (родительский каталог).
pub(crate) fn report_folder_for(path: &str) -> PathBuf {
    Path::new(path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(path))
}

/// Открывает папку в Проводнике Windows; ошибка — по-русски для тоста.
pub(crate) fn open_folder_in_explorer(folder: &Path) -> Result<(), String> {
    if !folder.is_dir() {
        return Err(format!("папка не найдена: {}", folder.display()));
    }
    if shell_execute("explore", &folder.to_string_lossy()) {
        return Ok(());
    }
    std::process::Command::new("explorer.exe")
        .arg(folder)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("не удалось открыть проводник: {err}"))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_folder_is_parent_of_zip() {
        assert_eq!(
            report_folder_for(r"C:\PD\Perehod\reports\report.zip"),
            PathBuf::from(r"C:\PD\Perehod\reports")
        );
        assert_eq!(report_folder_for("report.zip"), PathBuf::from("report.zip"));
    }
}
