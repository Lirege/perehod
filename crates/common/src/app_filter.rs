//! Per-app фильтр DPI (`app_filter`): режим, список процессов, пресеты
//! приложений (`assets/seed/app-presets.json`) и IPC-модели.
//!
//! Компилятор winws2 уже умеет `--applist`/`--filter-applist`/`--filter-app-status`
//! (схема v2 профиля), но применим только на winws2 ≥ 1.0.9 (спайк S7).
//! Здесь — чистые модели конфигурации/пресетов и валидация имён процессов
//! (`[A-Za-z0-9._-]+\\.exe`, без путей и пробелов, лимит 100).

use serde::{Deserialize, Serialize};

use crate::profile::AppFilter;

/// Имя seed-файла каталога приложений.
pub const APP_PRESETS_FILE_NAME: &str = "app-presets.json";
/// Версия схемы `app-presets.json`.
pub const APP_PRESETS_SCHEMA_VERSION: u32 = 1;
/// Максимальное число имён процессов в фильтре приложений.
pub const APP_FILTER_MAX_PROCESSES: usize = 100;
/// Встроенный seed `assets/seed/app-presets.json` (fallback при отсутствии файла).
pub const SEED_APP_PRESETS_JSON: &str = include_str!("../../../assets/seed/app-presets.json");

/// Режим фильтра приложений: исключить перечисленные процессы из DPI или
/// применять обход только к ним.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppFilterMode {
    /// Перечисленные процессы исключаются из обхода DPI.
    #[default]
    Exclude,
    /// Обход применяется только к перечисленным процессам.
    Only,
}

impl AppFilterMode {
    /// Строковое имя режима (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exclude => "exclude",
            Self::Only => "only",
        }
    }

    /// Разбирает режим из строки (`exclude`/`only`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "exclude" => Some(Self::Exclude),
            "only" => Some(Self::Only),
            _ => None,
        }
    }
}

/// Настройки фильтра приложений в `config.json` (`app_filter`, аддитивно).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppFilterConfig {
    /// Включён ли фильтр приложений (по умолчанию выключен).
    pub enabled: bool,
    /// Режим (`exclude` по умолчанию).
    pub mode: AppFilterMode,
    /// Имена процессов EXE (нормализуются в нижний регистр валидатором).
    pub processes: Vec<String>,
}

impl Default for AppFilterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AppFilterMode::Exclude,
            processes: Vec::new(),
        }
    }
}

impl AppFilterConfig {
    /// Активен ли фильтр (включён и есть хотя бы один процесс).
    pub fn is_active(&self) -> bool {
        self.enabled && !self.processes.is_empty()
    }

    /// Преобразует конфиг в фильтр профиля winws2 (схема v2).
    ///
    /// Для `only` неизвестные процессы поглощаются пустым профилем
    /// (`unknown=skip`); для `exclude` неизвестные идут по обычным правилам
    /// (`unknown=bypass`, не задаётся). Возвращает `None`, если фильтр выключен
    /// или список процессов пуст.
    pub fn to_profile_app_filter(&self) -> Option<AppFilter> {
        if !self.is_active() {
            return None;
        }
        let mut processes: Vec<String> = Vec::new();
        for raw in &self.processes {
            let lower = raw.to_ascii_lowercase();
            if !lower.is_empty() && !processes.contains(&lower) {
                processes.push(lower);
            }
        }
        if processes.is_empty() {
            return None;
        }
        Some(AppFilter {
            mode: self.mode.as_str().to_owned(),
            processes,
            unknown: match self.mode {
                AppFilterMode::Exclude => None,
                AppFilterMode::Only => Some("skip".to_owned()),
            },
        })
    }
}

/// Пресет приложений (категория процессов) из `assets/seed/app-presets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPreset {
    /// Идентификатор `[a-z0-9-]+`, уникален.
    pub id: String,
    /// Человекочитаемое название (русское).
    pub name: String,
    /// Имена процессов EXE (нижний регистр, без путей).
    #[serde(default)]
    pub processes: Vec<String>,
}

impl AppPreset {
    /// Проверяет id/название/процессы пресета.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_preset_id(&self.id) {
            return Err(format!(
                "некорректный id пресета приложений «{}» (ожидается [a-z0-9-]+)",
                self.id
            ));
        }
        if self.name.trim().is_empty() {
            return Err(format!("пустое название пресета приложений «{}»", self.id));
        }
        normalize_app_processes(&self.processes)
            .map_err(|error| format!("пресет «{}»: {error}", self.id))?;
        Ok(())
    }

    /// Безопасное представление для IPC/UI.
    pub fn view(&self) -> AppFilterPresetView {
        AppFilterPresetView {
            id: self.id.clone(),
            name: self.name.clone(),
            processes: self.processes.clone(),
        }
    }
}

/// Контейнер seed-файла `app-presets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPresetsManifest {
    /// Версия схемы (1).
    #[serde(default = "default_presets_schema_version")]
    pub schema_version: u32,
    /// Список пресетов.
    #[serde(default)]
    pub presets: Vec<AppPreset>,
}

fn default_presets_schema_version() -> u32 {
    APP_PRESETS_SCHEMA_VERSION
}

impl Default for AppPresetsManifest {
    fn default() -> Self {
        Self {
            schema_version: APP_PRESETS_SCHEMA_VERSION,
            presets: Vec::new(),
        }
    }
}

impl AppPresetsManifest {
    /// Проверяет версию схемы, уникальность id и каждый пресет.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != APP_PRESETS_SCHEMA_VERSION {
            return Err(format!(
                "неподдерживаемая версия схемы app-presets: {} (ожидается {})",
                self.schema_version, APP_PRESETS_SCHEMA_VERSION
            ));
        }
        if self.presets.is_empty() {
            return Err("список пресетов приложений пуст".to_owned());
        }
        let mut seen = std::collections::HashSet::new();
        for preset in &self.presets {
            if !seen.insert(preset.id.as_str()) {
                return Err(format!(
                    "дублирующийся id пресета приложений «{}»",
                    preset.id
                ));
            }
            preset.validate()?;
        }
        Ok(())
    }
}

/// Встроенный набор пресетов приложений (fallback при отсутствии файла).
pub fn seed_app_presets() -> Vec<AppPreset> {
    serde_json::from_str::<AppPresetsManifest>(SEED_APP_PRESETS_JSON)
        .map(|manifest| manifest.presets)
        .unwrap_or_default()
}

/// Проверяет идентификатор пресета/сценария (`[a-z0-9-]+`, непустой).
pub fn is_valid_preset_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Проверяет имя процесса: `[A-Za-z0-9._-]{1,64}\.exe` (без путей/пробелов/`:`).
pub fn validate_process_name(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("пустое имя");
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err("пути и разделители запрещены");
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("пробелы и управляющие символы запрещены");
    }
    let lower = raw.to_ascii_lowercase();
    let Some(base) = lower.strip_suffix(".exe") else {
        return Err("требуется расширение .exe");
    };
    if base.is_empty() {
        return Err("пустое имя перед .exe");
    }
    if base.len() > 64 {
        return Err("имя до .exe длиннее 64 символов");
    }
    if base.contains("..") {
        return Err("«..» в имени запрещено");
    }
    if !base
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("допустимы только символы [A-Za-z0-9._-]");
    }
    Ok(())
}

/// Валидирует и нормализует список процессов: нижний регистр, дедупликация,
/// лимит [`APP_FILTER_MAX_PROCESSES`].
pub fn normalize_app_processes(input: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in input {
        validate_process_name(raw)
            .map_err(|reason| format!("недопустимое имя процесса «{raw}»: {reason}"))?;
        let lower = raw.to_ascii_lowercase();
        if !out.contains(&lower) {
            out.push(lower);
        }
    }
    if out.len() > APP_FILTER_MAX_PROCESSES {
        return Err(format!(
            "слишком много процессов: {} (лимит {})",
            out.len(),
            APP_FILTER_MAX_PROCESSES
        ));
    }
    Ok(out)
}

/// Проверяет и нормализует конфиг `app_filter` (включённый фильтр требует
/// непустой список процессов).
pub fn validate_app_filter_config(cfg: &AppFilterConfig) -> Result<AppFilterConfig, String> {
    let processes = normalize_app_processes(&cfg.processes)?;
    if cfg.enabled && processes.is_empty() {
        return Err("выберите хотя бы один процесс для фильтра приложений".to_owned());
    }
    Ok(AppFilterConfig {
        enabled: cfg.enabled,
        mode: cfg.mode,
        processes,
    })
}

/// Пресет в представлении IPC/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFilterPresetView {
    /// Идентификатор пресета.
    pub id: String,
    /// Название пресета.
    pub name: String,
    /// Процессы пресета.
    pub processes: Vec<String>,
}

/// Результат `app_filter.status` (и вложенный статус `app_filter.set`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFilterStatusResult {
    /// Поддерживает ли установленный winws2 фильтр приложений (проба `--help`).
    pub supported: bool,
    /// Версия установленного winws2 (если определена).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    /// Включён ли фильтр в `config.json`.
    pub enabled: bool,
    /// Текущий режим.
    pub mode: AppFilterMode,
    /// Текущий список процессов.
    pub processes: Vec<String>,
    /// Доступные пресеты приложений.
    pub presets: Vec<AppFilterPresetView>,
}

/// Параметры `app_filter.set` (все поля опциональны, частичное обновление).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppFilterSetParams {
    /// Новое значение `enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Новый режим.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AppFilterMode>,
    /// Новый список процессов (заменяет текущий).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<Vec<String>>,
    /// Идентификатор пресета (заменяет список процессов процессами пресета).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
}

/// Результат `app_filter.set` (`{status}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFilterSetResult {
    /// Актуальный статус фильтра приложений после изменения.
    pub status: AppFilterStatusResult,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_defaults_and_serde_are_backward_compatible() {
        let cfg = AppFilterConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.mode, AppFilterMode::Exclude);
        assert!(cfg.processes.is_empty());
        let from_empty: AppFilterConfig = serde_json::from_value(json!({})).unwrap();
        assert_eq!(from_empty, cfg);
        let parsed: AppFilterConfig = serde_json::from_value(json!({
            "enabled": true,
            "mode": "only",
            "processes": ["Firefox.EXE"]
        }))
        .unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.mode, AppFilterMode::Only);
        assert_eq!(
            serde_json::to_value(&parsed).unwrap()["mode"],
            json!("only")
        );
    }

    #[test]
    fn process_name_validation_matches_compiler_rules() {
        for good in [
            "curl.exe",
            "CURL.EXE",
            "Telegram.exe",
            "a-b_c.1.exe",
            "fortniteclient-win64-shipping.exe",
        ] {
            assert!(validate_process_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "curl",
            "curl.exe ",
            "cu rl.exe",
            "C:\\Windows\\System32\\curl.exe",
            "cu/rl.exe",
            "foo:bar.exe",
            ".exe",
            "a..b.exe",
            "curl.exe\n",
        ] {
            assert!(validate_process_name(bad).is_err(), "{bad}");
        }
        let long = format!("{}.exe", "a".repeat(65));
        assert!(validate_process_name(&long).is_err());
    }

    #[test]
    fn normalize_dedups_lowercases_and_enforces_limit() {
        let normalized = normalize_app_processes(&[
            "Firefox.EXE".to_owned(),
            "firefox.exe".to_owned(),
            "curl.exe".to_owned(),
        ])
        .unwrap();
        assert_eq!(normalized, vec!["firefox.exe", "curl.exe"]);

        let mut many: Vec<String> = (0..=APP_FILTER_MAX_PROCESSES)
            .map(|i| format!("p{i}.exe"))
            .collect();
        assert!(normalize_app_processes(&many).is_err());
        many.truncate(APP_FILTER_MAX_PROCESSES);
        assert_eq!(
            normalize_app_processes(&many).unwrap().len(),
            APP_FILTER_MAX_PROCESSES
        );

        let bad = normalize_app_processes(&["curl".to_owned()]).unwrap_err();
        assert!(bad.contains("curl"), "{bad}");
        assert!(bad.contains(".exe"), "{bad}");
    }

    #[test]
    fn config_to_profile_filter_exclude_and_only() {
        let excl = AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["CS2.EXE".to_owned(), "cs2.exe".to_owned()],
        };
        let app = excl.to_profile_app_filter().unwrap();
        assert_eq!(app.mode, "exclude");
        assert_eq!(app.processes, vec!["cs2.exe"]);
        assert_eq!(app.unknown, None);

        let only = AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Only,
            processes: vec!["Firefox.exe".to_owned()],
        };
        let app = only.to_profile_app_filter().unwrap();
        assert_eq!(app.mode, "only");
        assert_eq!(app.processes, vec!["firefox.exe"]);
        assert_eq!(app.unknown.as_deref(), Some("skip"));

        let disabled = AppFilterConfig {
            enabled: false,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".to_owned()],
        };
        assert!(disabled.to_profile_app_filter().is_none());
        let empty = AppFilterConfig {
            enabled: true,
            ..AppFilterConfig::default()
        };
        assert!(empty.to_profile_app_filter().is_none());
    }

    #[test]
    fn validate_config_requires_processes_when_enabled() {
        let err = validate_app_filter_config(&AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Only,
            processes: Vec::new(),
        })
        .unwrap_err();
        assert!(err.contains("процесс"), "{err}");

        let ok = validate_app_filter_config(&AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["CS2.exe".to_owned(), "cs2.exe".to_owned()],
        })
        .unwrap();
        assert_eq!(ok.processes, vec!["cs2.exe"]);
    }

    #[test]
    fn seed_presets_are_valid_and_contain_games_browsers_telegram_custom() {
        let manifest: AppPresetsManifest = serde_json::from_str(SEED_APP_PRESETS_JSON).unwrap();
        manifest.validate().unwrap();
        let ids: Vec<&str> = manifest.presets.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["games", "browsers", "telegram", "custom"]);
        assert_eq!(seed_app_presets(), manifest.presets);
        let games = manifest.presets.iter().find(|p| p.id == "games").unwrap();
        for expected in ["cs2.exe", "dota2.exe", "valorant.exe", "gta5.exe"] {
            assert!(games.processes.contains(&expected.to_owned()), "{expected}");
        }
        assert!(games.processes.len() >= 10);
        for preset in &manifest.presets {
            for process in &preset.processes {
                assert_eq!(*process, process.to_ascii_lowercase(), "{process}");
            }
        }
        assert!(manifest.presets.iter().any(|p| p.id == "custom"));
        assert!(manifest.presets.iter().any(|p| p.id == "browsers"));
        assert!(manifest.presets.iter().any(|p| p.id == "telegram"));
    }

    #[test]
    fn manifest_validation_rejects_bad_schema_duplicates_and_names() {
        let mut manifest = AppPresetsManifest {
            schema_version: 2,
            presets: vec![AppPreset {
                id: "games".to_owned(),
                name: "Игры".to_owned(),
                processes: vec!["cs2.exe".to_owned()],
            }],
        };
        assert!(manifest.validate().is_err());
        manifest.schema_version = 1;
        manifest.validate().unwrap();
        manifest.presets.push(manifest.presets[0].clone());
        assert!(manifest.validate().unwrap_err().contains("дублир"));
        let mut bad_name = AppPresetsManifest {
            schema_version: 1,
            presets: vec![AppPreset {
                id: "games".to_owned(),
                name: "Игры".to_owned(),
                processes: vec!["C:/game.exe".to_owned()],
            }],
        };
        assert!(bad_name.validate().is_err());
        bad_name.presets[0].processes = vec!["cs2.exe".to_owned()];
        bad_name.presets[0].id = "Bad ID".to_owned();
        assert!(bad_name.validate().is_err());
        let empty = AppPresetsManifest::default();
        assert!(empty.validate().is_err());
    }

    #[test]
    fn ipc_types_roundtrip() {
        let status = AppFilterStatusResult {
            supported: true,
            engine_version: Some("1.0.9".to_owned()),
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".to_owned()],
            presets: vec![AppFilterPresetView {
                id: "games".to_owned(),
                name: "Игры".to_owned(),
                processes: vec!["cs2.exe".to_owned()],
            }],
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["supported"], json!(true));
        assert_eq!(value["mode"], json!("exclude"));
        assert_eq!(value["presets"][0]["id"], json!("games"));
        let back: AppFilterStatusResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, status);
        let without_version = AppFilterStatusResult {
            engine_version: None,
            ..status.clone()
        };
        assert!(serde_json::to_value(&without_version)
            .unwrap()
            .get("engine_version")
            .is_none());

        let params: AppFilterSetParams = serde_json::from_value(json!({
            "enabled": true,
            "preset_id": "games"
        }))
        .unwrap();
        assert_eq!(crate::ipc::methods::APP_FILTER_STATUS, "app_filter.status");
        assert_eq!(crate::ipc::methods::APP_FILTER_SET, "app_filter.set");
        assert_eq!(params.enabled, Some(true));
        assert_eq!(params.preset_id.as_deref(), Some("games"));
        assert!(params.mode.is_none());
        assert!(params.processes.is_none());
        let set_result = AppFilterSetResult {
            status: status.clone(),
        };
        let back: AppFilterSetResult =
            serde_json::from_value(serde_json::to_value(&set_result).unwrap()).unwrap();
        assert_eq!(back, set_result);
    }
}
