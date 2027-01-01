//! Загрузка каталога приложений (`seed/app-presets.json`) с fallback на
//! встроенный набор `assets/seed/app-presets.json`.
//!
//! При отсутствии, повреждении или невалидности файла используется встроенный
//! набор с предупреждением в лог (аналогично `scenarios.rs`).

use std::fs;
use std::io;

use perehod_common::{
    seed_app_presets, AppPreset, AppPresetsManifest, DaemonPaths, APP_PRESETS_FILE_NAME,
};

/// Результат загрузки каталога приложений.
#[derive(Debug, Clone)]
pub struct AppPresetsLoad {
    /// Валидные пресеты (из файла или встроенные).
    pub presets: Vec<AppPreset>,
    /// Предупреждения для лога (fallback/повреждённый файл).
    pub notices: Vec<String>,
}

/// Загружает пресеты из `seed_dir()/app-presets.json`.
pub fn load_app_presets(paths: &DaemonPaths) -> AppPresetsLoad {
    let path = paths.seed_dir().join(APP_PRESETS_FILE_NAME);
    match fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<AppPresetsManifest>(&text) {
            Ok(manifest) => match manifest.validate() {
                Ok(()) => AppPresetsLoad {
                    presets: manifest.presets,
                    notices: Vec::new(),
                },
                Err(error) => {
                    let notice = format!(
                        "seed/app-presets.json не прошёл валидацию ({error}) — используются встроенные пресеты"
                    );
                    fallback_load(vec![notice])
                }
            },
            Err(error) => {
                let notice = format!(
                    "seed/app-presets.json повреждён ({error}) — используются встроенные пресеты"
                );
                fallback_load(vec![notice])
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let notice = format!(
                "seed/app-presets.json не найден ({}) — используются встроенные пресеты",
                path.display()
            );
            fallback_load(vec![notice])
        }
        Err(error) => {
            let notice = format!(
                "не удалось прочитать seed/app-presets.json ({}): {error} — используются встроенные пресеты",
                path.display()
            );
            fallback_load(vec![notice])
        }
    }
}

fn fallback_load(mut notices: Vec<String>) -> AppPresetsLoad {
    let presets = seed_app_presets();
    if presets.is_empty() {
        notices.push("встроенные пресеты приложений пусты".to_owned());
    }
    AppPresetsLoad { presets, notices }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-app-presets-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(path.join("Perehod").join("seed")).expect("temp seed dir");
            Self { path }
        }

        fn paths(&self) -> DaemonPaths {
            DaemonPaths::from_bases(&self.path, &self.path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn repo_asset(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/seed")
            .join(name);
        fs::read_to_string(path).expect("asset seed")
    }

    #[test]
    fn missing_file_falls_back_to_builtin_with_notice() {
        let dir = TempDir::new("missing");
        let load = load_app_presets(&dir.paths());
        assert_eq!(load.presets, seed_app_presets());
        assert_eq!(load.notices.len(), 1);
        assert!(load.notices[0].contains("встроенные"));
        assert_eq!(load.presets.len(), 4);
    }

    #[test]
    fn broken_or_invalid_file_falls_back_with_notice() {
        let dir = TempDir::new("broken");
        let paths = dir.paths();
        fs::write(paths.seed_dir().join(APP_PRESETS_FILE_NAME), b"{not json").unwrap();
        let load = load_app_presets(&paths);
        assert_eq!(load.presets, seed_app_presets());
        assert!(load.notices[0].contains("повреждён"));

        let mut value: serde_json::Value =
            serde_json::from_str(&repo_asset("app-presets.json")).unwrap();
        value["presets"][0]["processes"] = serde_json::json!(["bad path.exe"]);
        fs::write(
            paths.seed_dir().join(APP_PRESETS_FILE_NAME),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        let load = load_app_presets(&paths);
        assert_eq!(load.presets, seed_app_presets());
        assert!(load.notices[0].contains("валидацию"));
    }

    #[test]
    fn valid_seed_file_is_loaded_without_notices() {
        let dir = TempDir::new("valid");
        let paths = dir.paths();
        fs::write(
            paths.seed_dir().join(APP_PRESETS_FILE_NAME),
            repo_asset("app-presets.json").as_bytes(),
        )
        .unwrap();
        let load = load_app_presets(&paths);
        assert!(load.notices.is_empty());
        assert_eq!(load.presets, seed_app_presets());
    }
}
