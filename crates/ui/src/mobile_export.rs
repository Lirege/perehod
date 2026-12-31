//! Экспорт мобильного профиля `perehod-mobile.json` (Phase 0, «Экспорт для телефона»).
//!
//! Файл содержит секреты подписки (UUID/пароли/ключи): содержимое `config_json`
//! не логируется и не сохраняется в модели UI — только метаданные и путь.
//! Запись атомарная: временный файл в целевом каталоге + `sync_all` + rename.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Имя файла мобильного профиля по умолчанию.
pub const MOBILE_EXPORT_FILENAME: &str = "perehod-mobile.json";
/// Предупреждение о секретах в экспортируемом файле.
pub const MOBILE_EXPORT_WARNING: &str = "Файл содержит секреты подписки (UUID/пароли/ключи). Не пересылайте его третьим лицам. Импортируйте его в приложение sing-box (Android/iOS) как локальный профиль.";
/// Инструкция после сохранения файла.
pub const MOBILE_EXPORT_INSTRUCTION: &str =
    "Импортируйте perehod-mobile.json в sing-box (Android/iOS) как локальный профиль.";

static MOBILE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Каталог «Документы» из `USERPROFILE` (без внешних крейтов).
pub fn documents_dir_from(userprofile: Option<&OsStr>) -> Result<PathBuf, String> {
    let profile = userprofile
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "не удалось определить папку «Документы» (нет USERPROFILE)".to_owned())?;
    Ok(PathBuf::from(profile).join("Documents"))
}

/// Каталог «Документы» текущего пользователя.
pub fn documents_dir() -> Result<PathBuf, String> {
    let profile = std::env::var_os("USERPROFILE");
    documents_dir_from(profile.as_deref())
}

/// Путь экспорта `perehod-mobile.json` в указанном каталоге «Документы».
pub fn mobile_export_path_in(documents_dir: &Path) -> PathBuf {
    documents_dir.join(MOBILE_EXPORT_FILENAME)
}

/// Путь экспорта по умолчанию (`%USERPROFILE%\Documents\perehod-mobile.json`).
pub fn default_mobile_export_path() -> Result<PathBuf, String> {
    Ok(mobile_export_path_in(&documents_dir()?))
}

/// Атомарно записывает мобильный профиль в `path` (создаёт каталог при необходимости).
///
/// Содержимое (`config_json`) содержит секреты — не логируется и не возвращается в ошибках.
pub fn write_mobile_profile(path: &Path, config_json: &str) -> Result<(), String> {
    if config_json.trim().is_empty() {
        return Err("служба вернула пустой профиль для телефона".to_owned());
    }
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| "не удалось определить папку для сохранения профиля".to_owned())?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("не удалось создать папку {}: {err}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(MOBILE_EXPORT_FILENAME);
    let counter = MOBILE_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp_name = format!(".{file_name}.{}.{}.tmp", std::process::id(), counter);
    let temp_path = path.with_file_name(temp_name);
    let contents = if config_json.ends_with('\n') {
        config_json.to_owned()
    } else {
        format!("{config_json}\n")
    };
    let write_result = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path).map_err(|err| {
            format!(
                "не удалось создать временный файл {}: {err}",
                temp_path.display()
            )
        })?;
        file.write_all(contents.as_bytes())
            .map_err(|err| format!("не удалось записать профиль: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("не удалось сохранить профиль на диск: {err}"))?;
        drop(file);
        fs::rename(&temp_path, path)
            .map_err(|err| format!("не удалось заменить файл {}: {err}", path.display()))
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "perehod-ui-mobile-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn documents_dir_resolves_userprofile_and_errors_without_it() {
        let dir = documents_dir_from(Some(OsStr::new(r"C:\Users\Tester"))).unwrap();
        assert_eq!(dir, PathBuf::from(r"C:\Users\Tester").join("Documents"));
        assert_eq!(
            mobile_export_path_in(&dir),
            PathBuf::from(r"C:\Users\Tester")
                .join("Documents")
                .join("perehod-mobile.json")
        );
        assert_eq!(
            mobile_export_path_in(&dir),
            dir.join(MOBILE_EXPORT_FILENAME)
        );
        assert!(documents_dir_from(None).is_err());
        assert!(documents_dir_from(Some(OsStr::new(""))).is_err());
        assert!(MOBILE_EXPORT_WARNING.contains("секреты подписки"));
        assert!(MOBILE_EXPORT_INSTRUCTION.contains("sing-box"));
    }

    #[test]
    fn write_mobile_profile_creates_dir_atomically_and_overwrites() {
        let dir = temp_dir("write");
        let documents = dir.join("Documents");
        let path = mobile_export_path_in(&documents);
        let payload = "{\"outbounds\":[{\"type\":\"vless\",\"uuid\":\"fake-secret\"}]}";
        write_mobile_profile(&path, payload).expect("запись профиля");
        assert!(path.exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{payload}\n"));
        // Временных хвостов не осталось.
        let leftovers: Vec<String> = fs::read_dir(&documents)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "временные файлы: {leftovers:?}");
        // Перезапись поверх существующего файла.
        write_mobile_profile(&path, "{\"new\":true}").expect("перезапись");
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"new\":true}\n");
        // Пустой профиль — ошибка без создания файла.
        let empty = dir.join("empty").join(MOBILE_EXPORT_FILENAME);
        assert!(write_mobile_profile(&empty, "   ").is_err());
        assert!(!empty.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_error_message_does_not_leak_config_contents() {
        // Родительский «каталог» — существующий файл: создать папку нельзя.
        let dir = temp_dir("blocked");
        fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-dir");
        fs::write(&blocker, "x").unwrap();
        let path = blocker.join(MOBILE_EXPORT_FILENAME);
        let secret = "{\"uuid\":\"super-secret-uuid-value\"}";
        let err = write_mobile_profile(&path, secret).unwrap_err();
        assert!(!err.contains("super-secret-uuid-value"));
        assert!(err.contains("не удалось создать папку"));
        let _ = fs::remove_dir_all(&dir);
    }
}
