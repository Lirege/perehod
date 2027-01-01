//! Загрузка seed-сценариев (`seed/scenarios.json`) с fallback на встроенный
//! набор из `assets/seed/scenarios.json`.
//!
//! При отсутствии, повреждении или невалидности файла (неизвестный сервис,
//! неверная схема и т.п.) используется встроенный набор, а в [`ScenariosLoad::notices`]
//! добавляется предупреждение для лога.

use std::fs;
use std::io;

use perehod_common::{
    seed_scenarios, AppPreset, DaemonPaths, ScenarioDef, ScenariosManifest, ServiceDef,
    SCENARIOS_SCHEMA_VERSION,
};

/// Результат загрузки сценариев.
#[derive(Debug, Clone)]
pub struct ScenariosLoad {
    /// Валидные сценарии (из файла или встроенные).
    pub scenarios: Vec<ScenarioDef>,
    /// Предупреждения для лога (fallback/повреждённый файл).
    pub notices: Vec<String>,
}

/// Загружает сценарии из `seed_dir()/scenarios.json`.
///
/// Файл валидируется против переданного списка сервисов seed: неизвестный id,
/// protected-сервис в `enabled_services`, дубликаты, неверная схема и т.п. ведут
/// к fallback на встроенный [`seed_scenarios`] с предупреждением.
pub fn load_scenarios(
    paths: &DaemonPaths,
    services: &[ServiceDef],
    presets: &[AppPreset],
) -> ScenariosLoad {
    let path = paths.seed_scenarios_file();
    match fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<ScenariosManifest>(&text) {
            Ok(manifest) => {
                let validation = manifest
                    .validate(services)
                    .and_then(|()| manifest.validate_presets(presets));
                match validation {
                    Ok(()) => ScenariosLoad {
                        scenarios: manifest.scenarios,
                        notices: Vec::new(),
                    },
                    Err(error) => {
                        let notice = format!(
                            "seed/scenarios.json не прошёл валидацию ({error}) — используются встроенные сценарии"
                        );
                        fallback_load(services, presets, vec![notice])
                    }
                }
            }
            Err(error) => {
                let notice = format!(
                    "seed/scenarios.json повреждён ({error}) — используются встроенные сценарии"
                );
                fallback_load(services, presets, vec![notice])
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let notice = format!(
                "seed/scenarios.json не найден ({}) — используются встроенные сценарии",
                path.display()
            );
            fallback_load(services, presets, vec![notice])
        }
        Err(error) => {
            let notice = format!(
                "не удалось прочитать seed/scenarios.json ({}): {error} — используются встроенные сценарии",
                path.display()
            );
            fallback_load(services, presets, vec![notice])
        }
    }
}

fn fallback_load(
    services: &[ServiceDef],
    presets: &[AppPreset],
    mut notices: Vec<String>,
) -> ScenariosLoad {
    let scenarios = seed_scenarios();
    let manifest = ScenariosManifest {
        schema_version: SCENARIOS_SCHEMA_VERSION,
        scenarios: scenarios.clone(),
    };
    if let Err(error) = manifest
        .validate(services)
        .and_then(|()| manifest.validate_presets(presets))
    {
        notices.push(format!("встроенные сценарии не прошли валидацию: {error}"));
    }
    ScenariosLoad { scenarios, notices }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{seed_services, DaemonPaths};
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
                "perehod-daemon-scenarios-{tag}-{}-{n}",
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
        let load = load_scenarios(
            &dir.paths(),
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert_eq!(load.scenarios, seed_scenarios());
        assert_eq!(load.scenarios.len(), 6);
        assert_eq!(load.notices.len(), 1);
        assert!(load.notices[0].contains("встроенные"));
        let direct = load
            .scenarios
            .iter()
            .find(|scenario| scenario.id == "direct")
            .expect("direct");
        assert!(direct.is_direct);
        assert_eq!(direct.mode, perehod_common::Mode::Off);
    }

    #[test]
    fn broken_or_invalid_file_falls_back_with_notice() {
        let dir = TempDir::new("broken");
        let paths = dir.paths();
        fs::write(paths.seed_scenarios_file(), b"{not json").unwrap();
        let load = load_scenarios(
            &paths,
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert_eq!(load.scenarios, seed_scenarios());
        assert!(load.notices[0].contains("повреждён"));

        let mut value: serde_json::Value =
            serde_json::from_str(&repo_asset("scenarios.json")).unwrap();
        value["scenarios"][0]["enabled_services"] = serde_json::json!(["no-such-service"]);
        fs::write(
            paths.seed_scenarios_file(),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        let load = load_scenarios(
            &paths,
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert_eq!(load.scenarios, seed_scenarios());
        assert!(load.notices[0].contains("валидацию"));

        // Неизвестный пресет приложений в сценарии — тоже fallback.
        let mut bad_preset: serde_json::Value =
            serde_json::from_str(&repo_asset("scenarios.json")).unwrap();
        bad_preset["scenarios"][1]["app_filter"]["preset"] = serde_json::json!("nope");
        fs::write(
            paths.seed_scenarios_file(),
            serde_json::to_vec(&bad_preset).unwrap(),
        )
        .unwrap();
        let load = load_scenarios(
            &paths,
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert_eq!(load.scenarios, seed_scenarios());
        assert!(load.notices[0].contains("пресет"));
    }

    #[test]
    fn valid_seed_file_is_loaded_without_notices() {
        let dir = TempDir::new("valid");
        let paths = dir.paths();
        fs::write(
            paths.seed_scenarios_file(),
            repo_asset("scenarios.json").as_bytes(),
        )
        .unwrap();
        let load = load_scenarios(
            &paths,
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert!(load.notices.is_empty());
        assert_eq!(load.scenarios, seed_scenarios());
        let names: Vec<&str> = load.scenarios.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Авто", "Игры", "Стриминг", "Telegram", "Работа", "Напрямую"]
        );
    }

    #[test]
    fn custom_seed_scenarios_are_loaded() {
        let dir = TempDir::new("custom");
        let paths = dir.paths();
        let custom = r#"{
            "schema_version": 1,
            "scenarios": [
                {
                    "id": "auto",
                    "name": "Авто",
                    "description": "Свои сценарии",
                    "mode": "auto",
                    "enabled_services": ["youtube"],
                    "telegram_enabled": false,
                    "quic_policy": "block_udp443",
                    "is_direct": false,
                    "notes": ["Проверка"]
                },
                {
                    "id": "direct",
                    "name": "Напрямую",
                    "description": "Прямой интернет",
                    "mode": "off",
                    "enabled_services": [],
                    "telegram_enabled": false,
                    "quic_policy": "fake",
                    "is_direct": true
                }
            ]
        }"#;
        fs::write(paths.seed_scenarios_file(), custom).unwrap();
        let load = load_scenarios(
            &paths,
            &seed_services(),
            &perehod_common::seed_app_presets(),
        );
        assert!(load.notices.is_empty());
        assert_eq!(load.scenarios.len(), 2);
        assert_eq!(
            load.scenarios[0].quic_policy,
            perehod_common::QuicPolicy::BlockUdp443
        );
        assert_eq!(load.scenarios[0].notes, vec!["Проверка".to_owned()]);
        assert!(load.scenarios[1].is_direct);
    }
}
