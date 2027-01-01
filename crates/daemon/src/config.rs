//! Хранилище `config.json`/`state.json` в `%ProgramData%\Perehod\` (или dev-override).
//!
//! Загрузка устойчива к отсутствию и повреждению файлов: при ошибке используются
//! значения по умолчанию, а в [`ConfigLoad::notices`]/[`StateLoad::notices`]
//! добавляется предупреждение (вызывающий код пишет его в лог). Запись —
//! атомарная: временный файл в том же каталоге + `sync_all` + `rename`.
//! Неизвестные поля `config.json` сохраняются при перезаписи (кроме известных
//! схеме); сервисное поле `log_level` читается демоном как расширение.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use perehod_common::paths::{DaemonPaths, LOCAL_APP_DATA_ENV, PROGRAM_DATA_ENV};
use perehod_common::{Config, State, CONFIG_VERSION, STATE_VERSION};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::cli::RunOptions;

/// Необязательный ключ `config.json` с уровнем логирования (расширение демона).
pub const LOG_LEVEL_KEY: &str = "log_level";

/// Известные ключи схемы `config.json` (версия 1).
const KNOWN_CONFIG_KEYS: &[&str] = &[
    "config_version",
    "mode",
    "services",
    "quic_policy",
    "paused_until",
    "telegram",
    "subscription",
    "autostart_ui",
    "dev",
    "scenario",
    "previous_scenario",
    "dns_guard",
    "ipv6_policy",
    "app_filter",
];

/// Известные ключи схемы `state.json` (версия 1).
const KNOWN_STATE_KEYS: &[&str] = &[
    "state_version",
    "last_mode",
    "network",
    "subscription",
    "telegram",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка чтения/записи `config.json`/`state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки без секретов.
        reason: String,
    },
    /// Ошибка сериализации JSON.
    #[error("ошибка сериализации JSON: {0}")]
    Json(String),
}

/// Результат загрузки `config.json`.
#[derive(Debug, Clone)]
pub struct ConfigLoad {
    /// Загруженная конфигурация (или значения по умолчанию).
    pub config: Config,
    /// Неизвестные поля верхнего уровня (и `log_level`), сохраняемые при записи.
    pub extras: Map<String, Value>,
    /// Уровень логирования из `config.json` (`log_level`), если задан.
    pub log_level: Option<String>,
    /// Предупреждения для лога (повреждённый файл, неизвестные поля, версия).
    pub notices: Vec<String>,
}

/// Результат загрузки `state.json`.
#[derive(Debug, Clone)]
pub struct StateLoad {
    /// Загруженное состояние (или значения по умолчанию).
    pub state: State,
    /// Предупреждения для лога.
    pub notices: Vec<String>,
}

/// Хранилище конфигурации и состояния демона.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    paths: DaemonPaths,
}

impl ConfigStore {
    /// Создаёт хранилище для путей службы.
    pub fn new(paths: DaemonPaths) -> Self {
        Self { paths }
    }

    /// Пути службы.
    pub fn paths(&self) -> &DaemonPaths {
        &self.paths
    }

    /// Быстро читает `log_level` из `config.json` без логирования (для ранней
    /// инициализации логгера). При любой ошибке возвращает `None`.
    pub fn peek_log_level(&self) -> Option<String> {
        let text = fs::read_to_string(self.paths.config_file()).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        value
            .get(LOG_LEVEL_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// Загружает `config.json` с дефолтами при отсутствии/повреждении.
    pub fn load_config(&self) -> ConfigLoad {
        let path = self.paths.config_file();
        let mut notices = Vec::new();
        let fallback = |notices: Vec<String>,
                        extras: Map<String, Value>,
                        log_level: Option<String>| ConfigLoad {
            config: Config::default(),
            extras,
            log_level,
            notices,
        };

        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return fallback(Vec::new(), Map::new(), None);
            }
            Err(error) => {
                notices.push(format!(
                    "не удалось прочитать config.json ({}): {error} — используются настройки по умолчанию",
                    path.display()
                ));
                return fallback(notices, Map::new(), None);
            }
        };
        let value: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                notices.push(format!(
                    "config.json повреждён ({error}) — используются настройки по умолчанию"
                ));
                return fallback(notices, Map::new(), None);
            }
        };
        let Some(object) = value.as_object() else {
            notices.push(
                "config.json не является JSON-объектом — используются настройки по умолчанию"
                    .to_owned(),
            );
            return fallback(notices, Map::new(), None);
        };

        let mut extras = Map::new();
        for (key, item) in object {
            if !KNOWN_CONFIG_KEYS.contains(&key.as_str()) && key != LOG_LEVEL_KEY {
                extras.insert(key.clone(), item.clone());
            }
        }
        if !extras.is_empty() {
            let names: Vec<&str> = extras.keys().map(String::as_str).collect();
            notices.push(format!(
                "config.json: неизвестные поля проигнорированы (сохранены при записи): {}",
                names.join(", ")
            ));
        }
        let log_level = object
            .get(LOG_LEVEL_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(level) = &log_level {
            extras.insert(LOG_LEVEL_KEY.to_owned(), Value::String(level.clone()));
        }

        if let Some(version) = object.get("config_version").and_then(Value::as_u64) {
            if version != u64::from(CONFIG_VERSION) {
                notices.push(format!(
                    "config.json: неподдерживаемая версия config_version={version} (ожидается {CONFIG_VERSION}) — используются настройки по умолчанию"
                ));
                return fallback(notices, extras, log_level);
            }
        }

        match serde_json::from_value::<Config>(value) {
            Ok(config) => ConfigLoad {
                config,
                extras,
                log_level,
                notices,
            },
            Err(error) => {
                notices.push(format!(
                    "config.json некорректен ({error}) — используются настройки по умолчанию"
                ));
                fallback(notices, extras, log_level)
            }
        }
    }

    /// Атомарно сохраняет `config.json`, сохраняя неизвестные поля `extras`.
    pub fn save_config(
        &self,
        config: &Config,
        extras: &Map<String, Value>,
    ) -> Result<(), ConfigError> {
        let mut value =
            serde_json::to_value(config).map_err(|error| ConfigError::Json(error.to_string()))?;
        if let Value::Object(object) = &mut value {
            for (key, item) in extras {
                if !object.contains_key(key) {
                    object.insert(key.clone(), item.clone());
                }
            }
        }
        write_json_atomic(&self.paths.config_file(), &value)
    }

    /// Загружает `state.json` с дефолтами при отсутствии/повреждении.
    pub fn load_state(&self) -> StateLoad {
        let path = self.paths.state_file();
        let mut notices = Vec::new();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return StateLoad {
                    state: State::default(),
                    notices,
                };
            }
            Err(error) => {
                notices.push(format!(
                    "не удалось прочитать state.json ({}): {error} — используется состояние по умолчанию",
                    path.display()
                ));
                return StateLoad {
                    state: State::default(),
                    notices,
                };
            }
        };
        let value: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                notices.push(format!(
                    "state.json повреждён ({error}) — используется состояние по умолчанию"
                ));
                return StateLoad {
                    state: State::default(),
                    notices,
                };
            }
        };
        let Some(object) = value.as_object() else {
            notices.push(
                "state.json не является JSON-объектом — используется состояние по умолчанию"
                    .to_owned(),
            );
            return StateLoad {
                state: State::default(),
                notices,
            };
        };
        let unknown: Vec<&str> = object
            .keys()
            .map(String::as_str)
            .filter(|key| !KNOWN_STATE_KEYS.contains(key))
            .collect();
        if !unknown.is_empty() {
            notices.push(format!(
                "state.json: неизвестные поля проигнорированы: {}",
                unknown.join(", ")
            ));
        }
        if let Some(version) = object.get("state_version").and_then(Value::as_u64) {
            if version != u64::from(STATE_VERSION) {
                notices.push(format!(
                    "state.json: неподдерживаемая версия state_version={version} (ожидается {STATE_VERSION}) — используется состояние по умолчанию"
                ));
                return StateLoad {
                    state: State::default(),
                    notices,
                };
            }
        }
        match serde_json::from_value::<State>(value) {
            Ok(mut state) => {
                if state.network.migrate_history() {
                    notices.push(
                        "state.json: история стратегий сброшена после обновления проб (bad_strategies очищены)"
                            .to_owned(),
                    );
                }
                StateLoad { state, notices }
            }
            Err(error) => {
                notices.push(format!(
                    "state.json некорректен ({error}) — используется состояние по умолчанию"
                ));
                StateLoad {
                    state: State::default(),
                    notices,
                }
            }
        }
    }

    /// Атомарно сохраняет `state.json`.
    pub fn save_state(&self, state: &State) -> Result<(), ConfigError> {
        let value =
            serde_json::to_value(state).map_err(|error| ConfigError::Json(error.to_string()))?;
        write_json_atomic(&self.paths.state_file(), &value)
    }
}

/// Вычисляет пути службы с учётом dev-override из [`RunOptions`].
///
/// `--data-dir` заменяет базовый каталог `%ProgramData%` (данные службы будут в
/// `<data-dir>\Perehod`), `--local-data-dir` — базовый `%LocalAppData%`.
pub fn resolve_paths(options: &RunOptions) -> DaemonPaths {
    resolve_paths_with(
        options.data_dir.as_deref(),
        options.local_data_dir.as_deref(),
    )
}

/// То же, что [`resolve_paths`], с явными базовыми каталогами (для тестов).
pub fn resolve_paths_with(data_dir: Option<&Path>, local_data_dir: Option<&Path>) -> DaemonPaths {
    let program_base = match data_dir {
        Some(path) => path.to_path_buf(),
        None => default_program_data_base(),
    };
    let local_base = match local_data_dir {
        Some(path) => path.to_path_buf(),
        None => default_local_app_data_base(&program_base),
    };
    DaemonPaths::from_bases(&program_base, &local_base)
}

fn default_program_data_base() -> PathBuf {
    std::env::var_os(PROGRAM_DATA_ENV)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn default_local_app_data_base(program_data_base: &Path) -> PathBuf {
    if let Some(value) = std::env::var_os(LOCAL_APP_DATA_ENV) {
        let path = PathBuf::from(value);
        if !path.as_os_str().is_empty() {
            return path;
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let path = PathBuf::from(profile);
        if !path.as_os_str().is_empty() {
            return path.join("AppData").join("Local");
        }
    }
    program_data_base.join("LocalAppData")
}

fn write_json_atomic(path: &Path, value: &Value) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| ConfigError::Io {
            path: parent.display().to_string(),
            reason: error.to_string(),
        })?;
    }
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|error| ConfigError::Json(error.to_string()))?;
    bytes.push(b'\n');
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path =
        path.with_file_name(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
    let result = (|| -> Result<(), ConfigError> {
        let mut file = File::create(&temp_path).map_err(|error| ConfigError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        file.write_all(&bytes).map_err(|error| ConfigError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        file.sync_all().map_err(|error| ConfigError::Io {
            path: temp_path.display().to_string(),
            reason: error.to_string(),
        })?;
        drop(file);
        // На Windows `std::fs::rename` использует MoveFileExW с заменой существующего файла.
        fs::rename(&temp_path, path).map_err(|error| ConfigError::Io {
            path: path.display().to_string(),
            reason: error.to_string(),
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::state::{Mode, ServiceConfig, ServiceRoute};
    use std::sync::atomic::AtomicU64;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-cfg-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(path.join("Perehod")).expect("temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn store(dir: &TempDir) -> ConfigStore {
        ConfigStore::new(resolve_paths_with(Some(&dir.path), Some(&dir.path)))
    }

    #[test]
    fn resolve_paths_uses_override_bases() {
        let paths = resolve_paths_with(Some(Path::new(r"C:\pd")), Some(Path::new(r"C:\lad")));
        assert_eq!(paths.program_data(), Path::new(r"C:\pd\Perehod"));
        assert_eq!(paths.config_file(), Path::new(r"C:\pd\Perehod\config.json"));
        assert_eq!(paths.local_app_data(), Path::new(r"C:\lad\Perehod"));
    }

    #[test]
    fn missing_files_give_defaults_without_notices() {
        let dir = TempDir::new("missing");
        let store = store(&dir);
        let config = store.load_config();
        assert_eq!(config.config, Config::default());
        assert!(config.notices.is_empty());
        assert_eq!(config.extras.len(), 0);
        assert_eq!(config.log_level, None);
        let state = store.load_state();
        assert_eq!(state.state, State::default());
        assert!(state.notices.is_empty());
    }

    #[test]
    fn corrupt_files_fall_back_to_defaults_with_notice() {
        let dir = TempDir::new("corrupt");
        let store = store(&dir);
        fs::write(store.paths().config_file(), b"{not json").unwrap();
        fs::write(store.paths().state_file(), b"[]").unwrap();
        let config = store.load_config();
        assert_eq!(config.config, Config::default());
        assert_eq!(config.notices.len(), 1);
        let state = store.load_state();
        assert_eq!(state.state, State::default());
        assert_eq!(state.notices.len(), 1);
    }

    #[test]
    fn unsupported_versions_fall_back_to_defaults() {
        let dir = TempDir::new("version");
        let store = store(&dir);
        fs::write(
            store.paths().config_file(),
            br#"{"config_version": 2, "mode": "dpi"}"#,
        )
        .unwrap();
        fs::write(
            store.paths().state_file(),
            br#"{"state_version": 7, "last_mode": "dpi"}"#,
        )
        .unwrap();
        let config = store.load_config();
        assert_eq!(config.config, Config::default());
        assert!(config
            .notices
            .iter()
            .any(|n| n.contains("config_version=2")));
        let state = store.load_state();
        assert_eq!(state.state, State::default());
        assert!(state.notices.iter().any(|n| n.contains("state_version=7")));
    }

    #[test]
    fn save_and_load_roundtrip_preserves_extras_and_is_atomic() {
        let dir = TempDir::new("roundtrip");
        let store = store(&dir);
        let mut config = Config {
            mode: Mode::Dpi,
            ..Config::default()
        };
        config.services.insert(
            "youtube".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Auto,
            },
        );
        let mut extras = Map::new();
        extras.insert(LOG_LEVEL_KEY.to_owned(), Value::String("debug".to_owned()));
        extras.insert("future_field".to_owned(), Value::String("keep".to_owned()));
        store.save_config(&config, &extras).expect("save config");
        // Перезапись существующего файла (атомарная замена) не падает.
        config.mode = Mode::Off;
        store
            .save_config(&config, &extras)
            .expect("overwrite config");

        let loaded = store.load_config();
        assert_eq!(loaded.config, config);
        assert_eq!(loaded.log_level.as_deref(), Some("debug"));
        assert_eq!(
            loaded.extras.get("future_field").and_then(Value::as_str),
            Some("keep")
        );
        assert!(loaded.notices.iter().any(|n| n.contains("future_field")));

        // Временных файлов не осталось.
        let names: Vec<String> = fs::read_dir(dir.path.join("Perehod"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["config.json".to_owned()]);

        let mut state = State {
            last_mode: Mode::Dpi,
            ..State::default()
        };
        state.network.fingerprint = "route:x|dns:1.1.1.1".to_owned();
        state
            .network
            .history
            .entry("youtube".to_owned())
            .or_default()
            .best_strategy = Some("general".to_owned());
        store.save_state(&state).expect("save state");
        let loaded_state = store.load_state();
        assert_eq!(loaded_state.state, state);
        assert!(loaded_state.notices.is_empty());

        // Файлы не содержат секретов/неизвестных сервисных ключей.
        let raw = fs::read_to_string(store.paths().config_file()).unwrap();
        assert!(raw.contains("\"future_field\""));
        assert!(raw.contains("\"log_level\": \"debug\""));
        assert!(!raw.to_lowercase().contains("password"));
        assert!(!raw.to_lowercase().contains("secret"));
    }

    #[test]
    fn partial_config_and_unknown_fields() {
        let dir = TempDir::new("partial");
        let store = store(&dir);
        fs::write(
            store.paths().config_file(),
            br#"{"mode": "dpi", "log_level": "warn", "custom": {"a": 1}}"#,
        )
        .unwrap();
        let loaded = store.load_config();
        assert_eq!(loaded.config.mode, Mode::Dpi);
        assert_eq!(loaded.config.config_version, CONFIG_VERSION);
        assert_eq!(loaded.log_level.as_deref(), Some("warn"));
        assert_eq!(store.peek_log_level().as_deref(), Some("warn"));
        assert!(loaded.notices.iter().any(|n| n.contains("custom")));
        assert!(loaded.notices.iter().all(|n| !n.contains("log_level")));
    }

    #[test]
    fn dns_guard_is_known_key_and_roundtrips() {
        let dir = TempDir::new("dns-guard");
        let store = store(&dir);
        let mut config = Config::default();
        config.dns_guard.enabled = true;
        config.dns_guard.upstreams = vec!["cloudflare".to_owned()];
        config.dns_guard.prefer_ipv4_domains = vec!["youtube.com".to_owned()];
        config.dns_guard.listen_port = 5353;
        store
            .save_config(&config, &Map::new())
            .expect("save config");
        let loaded = store.load_config();
        assert_eq!(loaded.config, config);
        assert!(
            !loaded.extras.contains_key("dns_guard"),
            "dns_guard не должен попадать в extras: {:?}",
            loaded.extras
        );
        assert!(loaded.notices.iter().all(|n| !n.contains("dns_guard")));
        // Старый config без dns_guard читается с дефолтами без предупреждений.
        fs::write(store.paths().config_file(), br#"{"mode":"dpi"}"#).unwrap();
        let old = store.load_config();
        assert_eq!(
            old.config.dns_guard,
            perehod_common::DnsGuardConfig::default()
        );
        assert!(!old.config.dns_guard.enabled);
        assert!(old.notices.is_empty(), "{:?}", old.notices);
    }

    #[test]
    fn ipv6_policy_is_known_key_and_roundtrips() {
        let dir = TempDir::new("ipv6-policy");
        let store = store(&dir);
        let mut config = Config::default();
        config.ipv6_policy.mode = perehod_common::Ipv6Mode::PreferIpv4;
        config.ipv6_policy.domains = vec!["youtube.com".to_owned()];
        config.ipv6_policy.auto_on_broken = false;
        store
            .save_config(&config, &Map::new())
            .expect("save config");
        let loaded = store.load_config();
        assert_eq!(loaded.config, config);
        assert!(
            !loaded.extras.contains_key("ipv6_policy"),
            "ipv6_policy не должен попадать в extras: {:?}",
            loaded.extras
        );
        assert!(loaded.notices.iter().all(|n| !n.contains("ipv6_policy")));
        // Старый config без ipv6_policy читается с дефолтом auto без предупреждений.
        fs::write(store.paths().config_file(), br#"{"mode":"dpi"}"#).unwrap();
        let old = store.load_config();
        assert_eq!(
            old.config.ipv6_policy,
            perehod_common::Ipv6PolicyConfig::default()
        );
        assert_eq!(old.config.ipv6_policy.mode, perehod_common::Ipv6Mode::Auto);
        assert!(old.notices.is_empty(), "{:?}", old.notices);
    }

    #[test]
    fn invalid_field_types_fall_back_to_defaults() {
        let dir = TempDir::new("badtype");
        let store = store(&dir);
        fs::write(store.paths().config_file(), br#"{"mode": "warp"}"#).unwrap();
        let loaded = store.load_config();
        assert_eq!(loaded.config, Config::default());
        assert!(!loaded.notices.is_empty());
    }
}
