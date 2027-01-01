//! Локальные настройки UI (`%LocalAppData%\Perehod\ui-settings.json`): тема и пр.
//!
//! Здесь же:
//! - определение темы Windows (`AppsUseLightTheme`, ошибка/отсутствие → тёмная);
//! - автозапуск UI при входе в Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
//!   значение `Perehod` = `"<current_exe>" --tray`).
//!
//! Файл настроек читается и пишется атомарно (временный файл в той же папке +
//! `rename`). При отсутствии или повреждении файла используются настройки по
//! умолчанию (тёмная тема), ошибка не ломает запуск приложения.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegQueryInfoKeyW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// Версия схемы файла локальных настроек UI (v2: акцент и онбординг).
pub const UI_SETTINGS_SCHEMA_VERSION: u32 = 2;
/// Версия мастера настройки первого запуска.
pub const ONBOARDING_VERSION: u32 = 1;
/// Имя файла локальных настроек UI в `%LocalAppData%\Perehod`.
pub const UI_SETTINGS_FILE_NAME: &str = "ui-settings.json";
/// Раздел реестра с параметрами оформления Windows.
pub const PERSONALIZE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
/// Значение реестра: светлая ли тема приложений (`1` — светлая, `0` — тёмная).
pub const APPS_USE_LIGHT_THEME_VALUE: &str = "AppsUseLightTheme";
/// Раздел реестра автозапуска текущего пользователя.
pub const AUTOSTART_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Имя значения автозапуска Perehod в разделе `Run`.
pub const AUTOSTART_VALUE_NAME: &str = "Perehod";
/// Аргумент запуска UI сразу в трей (без показа окна).
pub const AUTOSTART_ARG: &str = "--tray";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Режим темы, выбранный пользователем в настройках.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Тёмная тема (по умолчанию — как было в M1–M4).
    #[default]
    Dark,
    /// Светлая тема.
    Light,
    /// Следовать теме Windows.
    System,
}

impl ThemeMode {
    /// Все варианты в порядке отображения в настройках.
    pub const ALL: [ThemeMode; 3] = [ThemeMode::Dark, ThemeMode::Light, ThemeMode::System];

    /// Русская подпись для сегментов/подсказок.
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Dark => "Тёмная",
            Self::Light => "Светлая",
            Self::System => "Системная",
        }
    }

    /// Строковое значение для JSON (`dark` / `light` / `system`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    /// Разбор строкового значения (`dark` / `light` / `system`).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

/// Цветовой акцент интерфейса (M6.1, `ui-settings.json` schema 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accent {
    /// Бирюзовый (по умолчанию, как в M1–M6.0).
    #[default]
    Teal,
    /// Фиолетовый.
    Violet,
    /// Синий.
    Blue,
    /// Янтарный.
    Amber,
}

impl Accent {
    /// Все акценты в порядке отображения в настройках.
    pub const ALL: [Accent; 4] = [Accent::Teal, Accent::Violet, Accent::Blue, Accent::Amber];

    /// Русская подпись для кнопок-чипов.
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Teal => "Бирюзовый",
            Self::Violet => "Фиолетовый",
            Self::Blue => "Синий",
            Self::Amber => "Янтарный",
        }
    }

    /// Строковое значение для JSON (`teal` / `violet` / `blue` / `amber`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Teal => "teal",
            Self::Violet => "violet",
            Self::Blue => "blue",
            Self::Amber => "amber",
        }
    }

    /// Разбор строкового значения.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "teal" => Some(Self::Teal),
            "violet" => Some(Self::Violet),
            "blue" => Some(Self::Blue),
            "amber" => Some(Self::Amber),
            _ => None,
        }
    }
}

/// Локальные настройки UI, хранящиеся в `ui-settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    /// Версия схемы файла (сейчас [`UI_SETTINGS_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Выбранный режим темы.
    pub theme: ThemeMode,
    /// Выбранный цветовой акцент.
    pub accent: Accent,
    /// Версия пройденного мастера настройки ([`ONBOARDING_VERSION`]).
    pub onboarding_version: u32,
    /// Пройден ли мастер настройки (или пропущен).
    pub onboarding_done: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            schema_version: UI_SETTINGS_SCHEMA_VERSION,
            theme: ThemeMode::Dark,
            accent: Accent::Teal,
            onboarding_version: ONBOARDING_VERSION,
            onboarding_done: false,
        }
    }
}

/// Путь к `ui-settings.json` в `<LocalAppData>\Perehod`.
pub fn settings_path_in(local_app_data_base: &Path) -> PathBuf {
    perehod_common::paths::perehod_local_app_data_dir(local_app_data_base)
        .join(UI_SETTINGS_FILE_NAME)
}

/// Путь к локальным настройкам UI по умолчанию (`%LocalAppData%\Perehod\ui-settings.json`).
pub fn default_settings_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    settings_path_in(&base)
}

/// Разбирает JSON настроек; повреждённый или неполный JSON → `None`.
///
/// Миграция: файл schema 1 (или без версии/0) — это существующий пользователь:
/// тема сохраняется, схема поднимается до 2, акцент — `teal` (если не задан),
/// `onboarding_done = true`, `onboarding_version = 1` (мастер не показывается
/// повторно). Новый файл schema 2 читается как есть (отсутствующие поля —
/// значения по умолчанию, `onboarding_done = false`). Неизвестные поля
/// игнорируются serde.
pub fn parse_settings(text: &str) -> Option<UiSettings> {
    let value: serde_json::Value =
        serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    if !value.is_object() {
        return None;
    }
    let raw_schema = value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut settings: UiSettings = serde_json::from_value(value).ok()?;
    settings.schema_version = UI_SETTINGS_SCHEMA_VERSION;
    if raw_schema < u64::from(UI_SETTINGS_SCHEMA_VERSION) {
        // Существующие пользователи schema 1/0: мастер настройки уже не нужен.
        settings.accent = Accent::default();
        settings.onboarding_version = ONBOARDING_VERSION;
        settings.onboarding_done = true;
    } else if settings.onboarding_version == 0 {
        settings.onboarding_version = ONBOARDING_VERSION;
    }
    Some(settings)
}

/// Загружает настройки из файла; при отсутствии/ошибке/повреждении — значения по умолчанию.
pub fn load_settings_from(path: &Path) -> UiSettings {
    let Ok(text) = fs::read_to_string(path) else {
        return UiSettings::default();
    };
    parse_settings(&text).unwrap_or_default()
}

/// Загружает локальные настройки UI по умолчанию.
pub fn load_settings() -> UiSettings {
    load_settings_from(&default_settings_path())
}

/// Атомарно сохраняет настройки в файл (создаёт папку, пишет временный файл и переименовывает).
pub fn save_settings_to(path: &Path, settings: &UiSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "не удалось создать папку настроек {}: {err}",
                parent.display()
            )
        })?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|err| format!("не удалось сериализовать настройки: {err}"))?;
    let contents = format!("{json}\n");
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(UI_SETTINGS_FILE_NAME);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp_name = format!(".{file_name}.{}.{}.tmp", std::process::id(), counter);
    let temp_path = path.with_file_name(temp_name);

    let write_result = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path).map_err(|err| {
            format!(
                "не удалось создать временный файл настроек {}: {err}",
                temp_path.display()
            )
        })?;
        file.write_all(contents.as_bytes())
            .map_err(|err| format!("не удалось записать настройки: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("не удалось сохранить настройки на диск: {err}"))?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|err| {
            format!(
                "не удалось заменить файл настроек {}: {err}",
                path.display()
            )
        })
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

/// Сохраняет локальные настройки UI по умолчанию.
pub fn save_settings(settings: &UiSettings) -> Result<(), String> {
    save_settings_to(&default_settings_path(), settings)
}

/// Имя файла экспорта «Паспорта сети» в `%LocalAppData%\Perehod` (без расширения).
pub const PASSPORT_EXPORT_FILE_STEM: &str = "passport-export";

/// Путь экспорта паспорта в `<LocalAppData>\Perehod\passport-export.<json|txt>`.
pub fn passport_export_path_in(
    local_app_data_base: &Path,
    format: perehod_common::PassportExportFormat,
) -> PathBuf {
    perehod_common::paths::perehod_local_app_data_dir(local_app_data_base).join(format!(
        "{PASSPORT_EXPORT_FILE_STEM}.{}",
        format.extension()
    ))
}

/// Путь экспорта паспорта по умолчанию (`%LocalAppData%\Perehod\passport-export.<ext>`).
pub fn default_passport_export_path(format: perehod_common::PassportExportFormat) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    passport_export_path_in(&base, format)
}

/// Атомарно записывает текст экспорта паспорта (temp + sync_all + rename).
pub fn save_passport_export(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("не удалось создать папку {}: {err}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("passport-export.txt");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp_path = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        counter
    ));
    let write_result = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path).map_err(|err| {
            format!(
                "не удалось создать временный файл {}: {err}",
                temp_path.display()
            )
        })?;
        file.write_all(content.as_bytes())
            .map_err(|err| format!("не удалось записать паспорт: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("не удалось сохранить паспорт на диск: {err}"))?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|err| {
            format!(
                "не удалось сохранить файл паспорта {}: {err}",
                path.display()
            )
        })
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

/// Преобразует значение `AppsUseLightTheme` в тему: `0` → тёмная, иначе светлая,
/// отсутствие значения/ошибка → тёмная.
pub fn theme_from_apps_use_light(value: Option<u32>) -> ThemeMode {
    match value {
        Some(0) => ThemeMode::Dark,
        Some(_) => ThemeMode::Light,
        None => ThemeMode::Dark,
    }
}

/// Текущая тема Windows по `AppsUseLightTheme` (ошибка чтения → тёмная).
pub fn system_theme() -> ThemeMode {
    theme_from_apps_use_light(reg_read_dword(
        HKEY_CURRENT_USER,
        PERSONALIZE_KEY,
        APPS_USE_LIGHT_THEME_VALUE,
    ))
}

/// Каноническое значение автозапуска для указанного exe: `"<путь>" --tray`.
pub fn autostart_command(exe: &Path) -> String {
    let raw = exe.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"').trim();
    format!("\"{trimmed}\" {AUTOSTART_ARG}")
}

/// Извлекает путь к exe из значения реестра `Run` (с кавычками или без них).
pub fn parse_autostart_exe(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let cut = [" --tray", "\t--tray", " -tray", " /tray", " --minimized"]
            .iter()
            .filter_map(|suffix| lower.rfind(suffix))
            .min()
            .unwrap_or(trimmed.len());
        trimmed[..cut].trim()
    };
    let exe = exe.trim();
    (!exe.is_empty()).then(|| exe.to_owned())
}

/// Нормализует значение реестра `Run` к виду `"<exe>" --tray` (без кавычек/лишних
/// пробелов во входном значении). Возвращает `None` для пустого значения.
pub fn normalize_autostart_command(value: &str) -> Option<String> {
    let exe = parse_autostart_exe(value)?;
    Some(format!("\"{exe}\" {AUTOSTART_ARG}"))
}

/// Совпадает ли значение реестра `Run` с автозапуском указанного exe
/// (регистр букв в пути не важен).
pub fn autostart_matches(value: &str, exe: &Path) -> bool {
    normalize_autostart_command(value).is_some_and(|normalized| {
        normalized.to_lowercase() == autostart_command(exe).to_lowercase()
    })
}

/// Состояние автозапуска относительно текущего исполняемого файла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartStatus {
    /// Автозапуск включён и указывает на текущий exe.
    Enabled,
    /// Значение в реестре отсутствует.
    Disabled,
    /// Значение указывает на другую копию/путь (сырое значение реестра).
    Other(String),
}

/// Определяет статус автозапуска по значению реестра и пути к текущему exe.
pub fn autostart_status_for(value: Option<&str>, exe: &Path) -> AutostartStatus {
    match value {
        None => AutostartStatus::Disabled,
        Some(value) if value.trim().is_empty() => AutostartStatus::Disabled,
        Some(value) if autostart_matches(value, exe) => AutostartStatus::Enabled,
        Some(value) => AutostartStatus::Other(value.to_owned()),
    }
}

/// Текущий статус автозапуска Perehod (читает `HKCU\...\Run\Perehod`).
pub fn autostart_status() -> AutostartStatus {
    let value = read_reg_string(HKEY_CURRENT_USER, AUTOSTART_RUN_KEY, AUTOSTART_VALUE_NAME);
    match std::env::current_exe() {
        Ok(exe) => autostart_status_for(value.as_deref(), &exe),
        Err(_) => match value {
            Some(value) if !value.trim().is_empty() => AutostartStatus::Other(value),
            _ => AutostartStatus::Disabled,
        },
    }
}

/// Включён ли автозапуск Perehod для текущего исполняемого файла.
///
/// Значение, указывающее на другой путь, считается невключённым
/// (в настройках показывается предупреждение и переключатель обновит путь).
pub fn autostart_is_enabled() -> bool {
    matches!(autostart_status(), AutostartStatus::Enabled)
}

/// Включает или выключает автозапуск Perehod в трей при входе в Windows.
///
/// Пишет/удаляет значение `Perehod` в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe()
            .map_err(|err| format!("не удалось определить путь к Perehod: {err}"))?;
        let command = autostart_command(&exe);
        reg_write_string(
            HKEY_CURRENT_USER,
            AUTOSTART_RUN_KEY,
            AUTOSTART_VALUE_NAME,
            &command,
        )
    } else {
        reg_delete_value(HKEY_CURRENT_USER, AUTOSTART_RUN_KEY, AUTOSTART_VALUE_NAME)
    }
}

/// Корневой ключ реестра для чтения (настройки, обработчики протоколов, Telegram).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoot {
    /// `HKEY_CURRENT_USER`.
    CurrentUser,
    /// `HKEY_LOCAL_MACHINE`.
    LocalMachine,
    /// `HKEY_CLASSES_ROOT`.
    ClassesRoot,
}

impl RegRoot {
    fn hkey(self) -> HKEY {
        match self {
            Self::CurrentUser => HKEY_CURRENT_USER,
            Self::LocalMachine => HKEY_LOCAL_MACHINE,
            Self::ClassesRoot => HKEY_CLASSES_ROOT,
        }
    }
}

/// Читает строковое значение реестра (`REG_SZ`) из раздела `subkey` (без раскрытия
/// переменных окружения); ошибка/отсутствие → `None`.
pub(crate) fn reg_read_string(root: RegRoot, subkey: &str, value_name: &str) -> Option<String> {
    read_reg_string(root.hkey(), subkey, value_name)
}

/// Перечисляет имена подразделов ключа реестра (пустой список при ошибке).
pub(crate) fn reg_enum_subkeys(root: RegRoot, subkey: &str) -> Vec<String> {
    let subkey_w = to_wide(subkey);
    let mut key = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            root.hkey(),
            PCWSTR(subkey_w.as_ptr()),
            None,
            KEY_READ | KEY_ENUMERATE_SUB_KEYS,
            &mut key,
        )
    };
    if !status.is_ok() {
        return Vec::new();
    }
    let guard = RegKeyGuard(key);
    let mut subkey_count: u32 = 0;
    let mut max_subkey_len: u32 = 0;
    let status = unsafe {
        RegQueryInfoKeyW(
            guard.0,
            None,
            None,
            None,
            Some(&mut subkey_count),
            Some(&mut max_subkey_len),
            None,
            None,
            None,
            None,
            None,
            None,
        )
    };
    if !status.is_ok() || subkey_count == 0 {
        return Vec::new();
    }
    let mut names = Vec::with_capacity(subkey_count as usize);
    let mut buffer = vec![0u16; max_subkey_len as usize + 2];
    for index in 0..subkey_count {
        let mut len = (buffer.len() - 1) as u32;
        let status = unsafe {
            RegEnumKeyExW(
                guard.0,
                index,
                Some(windows::core::PWSTR(buffer.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if status.is_ok() && len > 0 {
            names.push(String::from_utf16_lossy(&buffer[..len as usize]));
        }
    }
    names
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut size: u32 = 0;
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(value_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if !status.is_ok() || size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    let mut buffer_size = size;
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(value_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut buffer_size),
        )
    };
    if !status.is_ok() {
        return None;
    }
    let units = ((buffer_size as usize) / 2).min(buffer.len());
    let end = buffer[..units]
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

fn reg_read_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(value_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    status.is_ok().then_some(value)
}

fn reg_write_string(root: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut key = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
    };
    if !status.is_ok() {
        return Err(format!(
            "не удалось открыть раздел реестра {subkey} (код {})",
            status.0
        ));
    }
    let guard = RegKeyGuard(key);
    let data_w: Vec<u16> = data.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `data_w` жив на время вызова, длина в байтах кратна 2.
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2) };
    let status =
        unsafe { RegSetValueExW(guard.0, PCWSTR(value_w.as_ptr()), None, REG_SZ, Some(bytes)) };
    if !status.is_ok() {
        return Err(format!(
            "не удалось записать значение {value_name} в реестр (код {})",
            status.0
        ));
    }
    Ok(())
}

fn reg_delete_value(root: HKEY, subkey: &str, value_name: &str) -> Result<(), String> {
    let subkey_w = to_wide(subkey);
    let value_w = to_wide(value_name);
    let mut key = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            None,
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if !status.is_ok() {
        return Err(format!(
            "не удалось открыть раздел реестра {subkey} (код {})",
            status.0
        ));
    }
    let guard = RegKeyGuard(key);
    let status = unsafe { RegDeleteValueW(guard.0, PCWSTR(value_w.as_ptr())) };
    if status.is_ok() || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!(
            "не удалось удалить значение {value_name} из реестра (код {})",
            status.0
        ))
    }
}

/// Действие управления службой Windows через elevated-команду `perehod.exe service ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    /// Запустить службу (`service start`).
    Start,
    /// Остановить службу (`service stop`).
    Stop,
    /// Перезапустить службу (`service restart`).
    Restart,
}

impl ServiceAction {
    /// Аргументы команды для `perehod.exe` (запускаются через `ShellExecuteW("runas", ...)`).
    pub fn arg(self) -> &'static str {
        match self {
            Self::Start => "service start",
            Self::Stop => "service stop",
            Self::Restart => "service restart",
        }
    }

    /// Русская подпись действия для уведомлений.
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Start => "запуск службы",
            Self::Stop => "остановка службы",
            Self::Restart => "перезапуск службы",
        }
    }
}

/// Стандартный путь установленного `perehod.exe`.
pub const INSTALLED_PERECHOD_EXE: &str = r"C:\ProgramData\Perehod\bin\perehod.exe";

/// Ищет `perehod.exe` для управления службой:
/// 1) текущий exe, если он уже называется `perehod.exe`;
/// 2) `perehod.exe` рядом с текущим exe (dev-запуск из `perehod-ui.exe`);
/// 3) установленный `C:\ProgramData\Perehod\bin\perehod.exe`.
///
/// Проверка существования вынесена в `exists`, чтобы тестировать без файловой системы.
pub fn resolve_service_exe_from(
    current_exe: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> Result<PathBuf, String> {
    if let Some(current) = current_exe {
        let file_name = current.file_name().and_then(|name| name.to_str());
        if file_name.is_some_and(|name| name.eq_ignore_ascii_case("perehod.exe")) {
            return Ok(current.to_path_buf());
        }
        if let Some(parent) = current.parent() {
            let sibling = parent.join("perehod.exe");
            if exists(&sibling) {
                return Ok(sibling);
            }
        }
    }
    let installed = PathBuf::from(INSTALLED_PERECHOD_EXE);
    if exists(&installed) {
        return Ok(installed);
    }
    Err(
        "Не найден perehod.exe для управления службой. Запустите установленный Perehod (C:\\ProgramData\\Perehod\\bin\\perehod.exe) или установите его заново."
            .to_owned(),
    )
}

/// Ищет `perehod.exe` в реальной файловой системе.
pub fn resolve_service_exe() -> Result<PathBuf, String> {
    let current = std::env::current_exe().ok();
    resolve_service_exe_from(current.as_deref(), |path| path.is_file())
}

/// Понятный текст ошибки по коду возврата `ShellExecuteW` (≤ 32).
pub fn shell_execute_error_message(code: isize) -> String {
    if code == 5 {
        "Действие отменено или нет прав администратора".to_owned()
    } else {
        format!("Не удалось запустить действие: код {code}")
    }
}

/// Запускает exe с аргументами от имени администратора (`ShellExecuteW("runas", ...)`).
///
/// Возвращает `Ok(())`, если оболочка приняла запуск (код > 32); отмена UAC/ошибка
/// преобразуется в понятный текст через [`shell_execute_error_message`].
pub fn shell_execute_runas(exe: &Path, args: &str) -> Result<(), String> {
    let operation_w = to_wide("runas");
    let exe_w = to_wide(&exe.to_string_lossy());
    let args_w = to_wide(args);
    // SAFETY: передаём валидные UTF-16 строки с нулевым терминатором;
    // ShellExecuteW не сохраняет указатели после возврата.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        )
    };
    let code = result.0 as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(shell_execute_error_message(code))
    }
}

/// Выполняет действие со службой Windows через UAC (`perehod.exe service start|stop|restart`).
pub fn control_service(action: ServiceAction) -> Result<(), String> {
    let exe = resolve_service_exe()?;
    shell_execute_runas(&exe, action.arg())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn temp_path(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir()
            .join(format!(
                "perehod-ui-settings-test-{}-{tag}-{n}",
                std::process::id()
            ))
            .join(UI_SETTINGS_FILE_NAME)
    }

    #[test]
    fn theme_mode_serde_is_snake_case_and_default_dark() {
        assert_eq!(ThemeMode::default(), ThemeMode::Dark);
        assert_eq!(serde_json::to_value(ThemeMode::Dark).unwrap(), "dark");
        assert_eq!(serde_json::to_value(ThemeMode::Light).unwrap(), "light");
        assert_eq!(serde_json::to_value(ThemeMode::System).unwrap(), "system");
        for mode in ThemeMode::ALL {
            assert_eq!(ThemeMode::parse(mode.as_str()), Some(mode));
            let json = serde_json::to_string(&mode).unwrap();
            let back: ThemeMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, mode);
        }
        assert_eq!(ThemeMode::parse(" DARK "), Some(ThemeMode::Dark));
        assert_eq!(ThemeMode::parse("neon"), None);
        assert_eq!(ThemeMode::ALL.len(), 3);
    }

    #[test]
    fn accent_serde_is_snake_case_and_default_teal() {
        assert_eq!(Accent::default(), Accent::Teal);
        for accent in Accent::ALL {
            assert_eq!(serde_json::to_value(accent).unwrap(), accent.as_str());
            assert_eq!(Accent::parse(accent.as_str()), Some(accent));
            assert!(!accent.label_ru().is_empty());
        }
        assert_eq!(Accent::parse(" VIOLET "), Some(Accent::Violet));
        assert_eq!(Accent::parse("pink"), None);
        assert_eq!(
            Accent::ALL.iter().map(|a| a.label_ru()).collect::<Vec<_>>(),
            vec!["Бирюзовый", "Фиолетовый", "Синий", "Янтарный"]
        );
    }

    #[test]
    fn settings_json_roundtrip_and_defaults() {
        assert_eq!(UI_SETTINGS_SCHEMA_VERSION, 2);
        let settings = UiSettings {
            schema_version: 2,
            theme: ThemeMode::Light,
            accent: Accent::Violet,
            onboarding_version: 1,
            onboarding_done: true,
        };
        let json = serde_json::to_string(&settings).unwrap();
        assert_eq!(
            json,
            r#"{"schema_version":2,"theme":"light","accent":"violet","onboarding_version":1,"onboarding_done":true}"#
        );
        assert_eq!(parse_settings(&json), Some(settings));

        // Пустой объект (нет версии) — старый/повреждённый файл: миграция как у существующего пользователя.
        let migrated = parse_settings("{}").unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.theme, ThemeMode::Dark);
        assert_eq!(migrated.accent, Accent::Teal);
        assert_eq!(migrated.onboarding_version, 1);
        assert!(migrated.onboarding_done);
        // BOM и мусорные поля не ломают разбор.
        assert_eq!(parse_settings("\u{feff}{\"unknown\":true}"), Some(migrated));
        // Неизвестные поля игнорируются и в schema 2.
        let with_unknown = parse_settings(
            r#"{"schema_version":2,"theme":"dark","accent":"blue","onboarding_done":false,"future":123}"#,
        )
        .unwrap();
        assert_eq!(with_unknown.accent, Accent::Blue);
        assert!(!with_unknown.onboarding_done);
        assert_eq!(with_unknown.onboarding_version, 1);
        // Неизвестная тема/акцент / битый JSON → None (загрузчик подставит дефолт).
        assert_eq!(parse_settings(r#"{"theme":"neon"}"#), None);
        assert_eq!(
            parse_settings(r#"{"schema_version":2,"accent":"pink"}"#),
            None
        );
        assert_eq!(parse_settings("{not json"), None);
        assert_eq!(parse_settings("[]"), None);
    }

    #[test]
    fn schema1_settings_are_migrated_preserving_theme_and_skipping_onboarding() {
        let migrated = parse_settings(r#"{"schema_version":1,"theme":"light"}"#).unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(migrated.theme, ThemeMode::Light);
        assert_eq!(migrated.accent, Accent::Teal);
        assert_eq!(migrated.onboarding_version, 1);
        assert!(migrated.onboarding_done);

        let from_zero = parse_settings(r#"{"schema_version":0,"theme":"system"}"#).unwrap();
        assert_eq!(from_zero.schema_version, 2);
        assert_eq!(from_zero.theme, ThemeMode::System);
        assert_eq!(from_zero.accent, Accent::Teal);
        assert!(from_zero.onboarding_done);

        // Новый файл schema 2 без онбординга → мастер показывается.
        let fresh = parse_settings(r#"{"schema_version":2,"theme":"dark"}"#).unwrap();
        assert_eq!(fresh.schema_version, 2);
        assert_eq!(fresh.accent, Accent::Teal);
        assert_eq!(fresh.onboarding_version, 1);
        assert!(!fresh.onboarding_done);
        // default() тоже новый пользователь (мастер нужен).
        assert!(!UiSettings::default().onboarding_done);
        assert_eq!(UiSettings::default().accent, Accent::Teal);
    }

    #[test]
    fn load_missing_and_corrupt_falls_back_to_dark() {
        let path = temp_path("missing");
        assert_eq!(load_settings_from(&path), UiSettings::default());
        assert_eq!(load_settings_from(&path).theme, ThemeMode::Dark);
        assert!(!load_settings_from(&path).onboarding_done);

        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::write(&path, "{broken").unwrap();
        assert_eq!(load_settings_from(&path), UiSettings::default());
        fs::write(&path, r#"{"schema_version":1,"theme":"light"}"#).unwrap();
        let loaded = load_settings_from(&path);
        assert_eq!(loaded.theme, ThemeMode::Light);
        assert!(loaded.onboarding_done);
        assert_eq!(loaded.schema_version, 2);
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn save_is_atomic_and_roundtrips_utf8() {
        let path = temp_path("roundtrip");
        let parent = path.parent().unwrap().to_path_buf();
        let settings = UiSettings {
            schema_version: UI_SETTINGS_SCHEMA_VERSION,
            theme: ThemeMode::System,
            accent: Accent::Amber,
            onboarding_version: ONBOARDING_VERSION,
            onboarding_done: true,
        };
        save_settings_to(&path, &settings).expect("сохранение настроек");
        assert!(path.exists());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"theme\": \"system\""));
        assert!(text.contains("\"accent\": \"amber\""));
        assert!(text.contains("\"schema_version\": 2"));
        assert!(text.contains("\"onboarding_done\": true"));
        assert_eq!(load_settings_from(&path), settings);

        // Перезапись поверх существующего файла и отсутствие временных хвостов.
        let next = UiSettings {
            schema_version: UI_SETTINGS_SCHEMA_VERSION,
            theme: ThemeMode::Dark,
            accent: Accent::Teal,
            onboarding_version: ONBOARDING_VERSION,
            onboarding_done: false,
        };
        save_settings_to(&path, &next).expect("перезапись настроек");
        assert_eq!(load_settings_from(&path), next);
        let leftovers: Vec<String> = fs::read_dir(&parent)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "временные файлы: {leftovers:?}");
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn settings_path_lives_in_local_app_data_perehod() {
        let path = settings_path_in(Path::new(r"C:\LAD"));
        assert_eq!(path, Path::new(r"C:\LAD\Perehod\ui-settings.json"));
    }

    #[test]
    fn system_theme_value_fallback() {
        assert_eq!(theme_from_apps_use_light(Some(0)), ThemeMode::Dark);
        assert_eq!(theme_from_apps_use_light(Some(1)), ThemeMode::Light);
        assert_eq!(theme_from_apps_use_light(Some(2)), ThemeMode::Light);
        assert_eq!(theme_from_apps_use_light(None), ThemeMode::Dark);
    }

    #[test]
    fn autostart_command_quotes_path_and_adds_tray_flag() {
        let exe = Path::new(r"C:\Program Files\Perehod\perehod.exe");
        assert_eq!(
            autostart_command(exe),
            r#""C:\Program Files\Perehod\perehod.exe" --tray"#
        );
        assert_eq!(AUTOSTART_VALUE_NAME, "Perehod");
        assert_eq!(
            AUTOSTART_RUN_KEY,
            r"Software\Microsoft\Windows\CurrentVersion\Run"
        );
    }

    #[test]
    fn autostart_value_parsing_and_normalization() {
        assert_eq!(
            normalize_autostart_command(r#""C:\path\perehod.exe" --tray"#).as_deref(),
            Some(r#""C:\path\perehod.exe" --tray"#)
        );
        // Значение без кавычек нормализуется в каноническое с кавычками.
        assert_eq!(
            normalize_autostart_command(r"C:\path\perehod.exe --tray").as_deref(),
            Some(r#""C:\path\perehod.exe" --tray"#)
        );
        assert_eq!(
            normalize_autostart_command("  C:\\path\\perehod.exe  ").as_deref(),
            Some(r#""C:\path\perehod.exe" --tray"#)
        );
        assert_eq!(normalize_autostart_command("   "), None);
        assert_eq!(
            parse_autostart_exe(r#""C:\My App\perehod.exe" --tray"#).as_deref(),
            Some(r"C:\My App\perehod.exe")
        );
        assert_eq!(parse_autostart_exe("\"unterminated"), None);
    }

    #[test]
    fn autostart_matches_is_case_insensitive() {
        let exe = Path::new(r"C:\Program Files\Perehod\perehod.exe");
        assert!(autostart_matches(
            r#""c:\program files\perehod\PEREHOD.EXE" --tray"#,
            exe
        ));
        assert!(autostart_matches(
            r"C:\Program Files\Perehod\perehod.exe --tray",
            exe
        ));
        assert!(!autostart_matches(r#""D:\Other\perehod.exe" --tray"#, exe));
        assert!(!autostart_matches("", exe));
        assert!(!autostart_matches("--tray", exe));
    }

    #[test]
    fn autostart_status_detects_other_copy() {
        let exe = Path::new(r"C:\Program Files\Perehod\perehod.exe");
        assert_eq!(autostart_status_for(None, exe), AutostartStatus::Disabled);
        assert_eq!(
            autostart_status_for(Some("   "), exe),
            AutostartStatus::Disabled
        );
        assert_eq!(
            autostart_status_for(
                Some(r#""C:\Program Files\Perehod\perehod.exe" --tray"#),
                exe
            ),
            AutostartStatus::Enabled
        );
        let other = autostart_status_for(Some(r#""D:\Old\perehod.exe" --tray"#), exe);
        assert!(matches!(other, AutostartStatus::Other(ref value) if value.contains(r"D:\Old")));
    }

    #[test]
    fn reg_enum_subkeys_missing_key_is_empty_without_panic() {
        // Читаем заведомо отсутствующий раздел — реальный реестр не изменяется.
        let names = reg_enum_subkeys(
            RegRoot::CurrentUser,
            r"Software\PerehodUiTests\DefinitelyMissingKey",
        );
        assert!(names.is_empty());
    }

    #[test]
    fn service_action_args_and_labels() {
        assert_eq!(ServiceAction::Start.arg(), "service start");
        assert_eq!(ServiceAction::Stop.arg(), "service stop");
        assert_eq!(ServiceAction::Restart.arg(), "service restart");
        assert_eq!(ServiceAction::Start.label_ru(), "запуск службы");
        assert_eq!(ServiceAction::Stop.label_ru(), "остановка службы");
        assert_eq!(ServiceAction::Restart.label_ru(), "перезапуск службы");
    }

    #[test]
    fn shell_execute_error_mapping() {
        assert_eq!(
            shell_execute_error_message(5),
            "Действие отменено или нет прав администратора"
        );
        assert_eq!(
            shell_execute_error_message(2),
            "Не удалось запустить действие: код 2"
        );
        assert_eq!(
            shell_execute_error_message(0),
            "Не удалось запустить действие: код 0"
        );
    }

    #[test]
    fn resolve_service_exe_prefers_current_sibling_then_installed() {
        let installed = Path::new(INSTALLED_PERECHOD_EXE);
        // Текущий exe уже perehod.exe → используем его (регистр имени не важен).
        let current = Path::new(r"C:\ProgramData\Perehod\bin\PEREHOD.EXE");
        assert_eq!(
            resolve_service_exe_from(Some(current), |_| false).unwrap(),
            PathBuf::from(current)
        );

        // Dev-запуск из perehod-ui.exe: сначала соседний perehod.exe.
        let dev = Path::new(r"C:\dev\perehod\target\debug\perehod-ui.exe");
        let sibling = PathBuf::from(r"C:\dev\perehod\target\debug\perehod.exe");
        let found = resolve_service_exe_from(Some(dev), |path| path == sibling).unwrap();
        assert_eq!(found, sibling);

        // Соседнего нет → установленный perehod.exe.
        let found = resolve_service_exe_from(Some(dev), |path| path == installed).unwrap();
        assert_eq!(found, PathBuf::from(INSTALLED_PERECHOD_EXE));

        // Нет ничего → понятная ошибка.
        let err = resolve_service_exe_from(Some(dev), |_| false).unwrap_err();
        assert!(err.contains("perehod.exe"));
        assert!(err.contains(r"C:\ProgramData\Perehod\bin\perehod.exe"));
        let err = resolve_service_exe_from(None, |_| false).unwrap_err();
        assert!(err.contains("perehod.exe"));
    }
}
