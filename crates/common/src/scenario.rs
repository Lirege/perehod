//! Сценарии (пресеты) Perehod: seed `scenarios.json`, модели IPC и чистые
//! функции предпросмотра/применения к конфигурации.
//!
//! Сценарий задаёт режим, набор включённых не-protected сервисов, Telegram-мост
//! и политику QUIC. Protected-сервисы сценарий не трогает (они всегда идут
//! напрямую), а «свои сайты», подписка и секреты не меняются.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::app_filter::{
    is_valid_preset_id, normalize_app_processes, validate_app_filter_config, AppFilterConfig,
    AppFilterMode, AppPreset,
};
use crate::service::{is_valid_service_id, ServiceDef};
use crate::state::{Config, Mode, QuicPolicy, ServiceConfig, ServiceRoute};

/// Имя файла seed-сценариев.
pub const SCENARIOS_FILE_NAME: &str = "scenarios.json";
/// Версия схемы seed `scenarios.json`.
pub const SCENARIOS_SCHEMA_VERSION: u32 = 1;
/// Идентификатор сценария по умолчанию (`auto`).
pub const DEFAULT_SCENARIO_ID: &str = "auto";
/// Идентификатор прямого сценария (`direct`).
pub const DIRECT_SCENARIO_ID: &str = "direct";
/// Примечание о сохранности пользовательских данных в предпросмотре.
pub const SCENARIO_PRESERVED_NOTE: &str = "Ваши сайты, подписка и секреты не изменятся.";
/// Встроенный seed `assets/seed/scenarios.json` (fallback при отсутствии файла).
pub const SEED_SCENARIOS_JSON: &str = include_str!("../../../assets/seed/scenarios.json");

/// Значение сценария по умолчанию для serde (`auto`).
pub fn default_scenario_id() -> String {
    DEFAULT_SCENARIO_ID.to_owned()
}

fn default_scenarios_schema_version() -> u32 {
    SCENARIOS_SCHEMA_VERSION
}

/// Ошибка валидации seed-сценариев (`scenarios.json`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ScenarioValidationError {
    /// Неподдерживаемая версия схемы.
    #[error("Неподдерживаемая версия схемы сценариев: {version}")]
    UnsupportedSchemaVersion {
        /// Версия из файла.
        version: u32,
    },
    /// Список сценариев пуст.
    #[error("Список сценариев пуст")]
    EmptyScenarios,
    /// Некорректный идентификатор сценария.
    #[error("Некорректный id сценария: {0}")]
    InvalidId(String),
    /// Дублирующийся идентификатор сценария.
    #[error("Дублирующийся id сценария: {0}")]
    DuplicateId(String),
    /// Пустое название сценария.
    #[error("Пустое название сценария (id={0})")]
    EmptyName(String),
    /// Пустое описание сценария.
    #[error("Пустое описание сценария (id={0})")]
    EmptyDescription(String),
    /// Недопустимый режим для сценария (разрешены `auto` и `off`).
    #[error("Недопустимый режим сценария {id}: {mode} (ожидается auto или off)")]
    InvalidMode {
        /// Идентификатор сценария.
        id: String,
        /// Режим из файла.
        mode: String,
    },
    /// Прямой сценарий обязан иметь режим `off`.
    #[error("Сценарий «Напрямую» ({0}) должен иметь mode=off")]
    DirectRequiresOffMode(String),
    /// Прямой сценарий не может включать сервисы.
    #[error("Сценарий «Напрямую» ({0}) не может включать сервисы")]
    DirectWithServices(String),
    /// Прямой сценарий не может включать Telegram-мост.
    #[error("Сценарий «Напрямую» ({0}) не может включать Telegram")]
    DirectWithTelegram(String),
    /// Обычный сценарий обязан иметь режим `auto`.
    #[error("Сценарий {id} должен иметь mode=auto, указано {mode}")]
    NonDirectRequiresAuto {
        /// Идентификатор сценария.
        id: String,
        /// Режим из файла.
        mode: String,
    },
    /// Неизвестный сервис в `enabled_services`.
    #[error("Сценарий {scenario} ссылается на неизвестный сервис «{service}»")]
    UnknownService {
        /// Идентификатор сценария.
        scenario: String,
        /// Неизвестный сервис.
        service: String,
    },
    /// Protected-сервис указан в `enabled_services` (он всегда включён и напрямую).
    #[error("Сценарий {scenario} не может включать protected-сервис «{service}»")]
    ProtectedService {
        /// Идентификатор сценария.
        scenario: String,
        /// Protected-сервис.
        service: String,
    },
    /// Сервис указан в `enabled_services` несколько раз.
    #[error("Сценарий {scenario} повторяет сервис «{service}»")]
    DuplicateService {
        /// Идентификатор сценария.
        scenario: String,
        /// Повторяющийся сервис.
        service: String,
    },
    /// Некорректный фильтр приложений сценария.
    #[error("Некорректный фильтр приложений сценария: {0}")]
    InvalidAppFilter(String),
}

/// Описание сценария из seed `scenarios.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioDef {
    /// Идентификатор `[a-z0-9-]+`, уникален.
    pub id: String,
    /// Человекочитаемое название (русское).
    pub name: String,
    /// Короткое описание для UI.
    #[serde(default)]
    pub description: String,
    /// Режим сценария (`auto` или `off`).
    pub mode: Mode,
    /// Включённые сервисы сверх protected.
    #[serde(default)]
    pub enabled_services: Vec<String>,
    /// Включать ли Telegram-мост.
    #[serde(default)]
    pub telegram_enabled: bool,
    /// Политика QUIC.
    #[serde(default)]
    pub quic_policy: QuicPolicy,
    /// Признак сценария «Напрямую» (обход остановлен).
    #[serde(default)]
    pub is_direct: bool,
    /// Короткие примечания для UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Рекомендации/подсказки для UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommendations: Vec<String>,
    /// Фильтр приложений сценария (M6.2; например, «Игры» — exclude игровых
    /// процессов). Если не задан, сценарий выключает фильтр при применении.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<ScenarioAppFilter>,
}

/// Фильтр приложений, заданный сценарием: пресет из `app-presets.json`
/// (например, `games`) и/или дополнительные процессы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioAppFilter {
    /// Включать ли фильтр при применении сценария.
    #[serde(default)]
    pub enabled: bool,
    /// Режим фильтра (`exclude`/`only`).
    #[serde(default)]
    pub mode: AppFilterMode,
    /// Идентификатор пресета из `app-presets.json` (опционально).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Дополнительные процессы сверх пресета.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<String>,
}

impl ScenarioAppFilter {
    /// Структурная проверка (без проверки существования пресета).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(preset) = &self.preset {
            if !is_valid_preset_id(preset) {
                return Err(format!(
                    "некорректный id пресета приложений «{preset}» (ожидается [a-z0-9-]+)"
                ));
            }
        }
        normalize_app_processes(&self.processes)?;
        if self.enabled && self.preset.is_none() && self.processes.is_empty() {
            return Err(
                "включённый фильтр приложений сценария требует пресет или процессы".to_owned(),
            );
        }
        Ok(())
    }

    /// Проверяет, что указанный пресет существует в каталоге.
    pub fn validate_presets(&self, presets: &[AppPreset]) -> Result<(), String> {
        if let Some(preset) = &self.preset {
            if !presets.iter().any(|item| item.id == *preset) {
                return Err(format!("пресет приложений «{preset}» не найден"));
            }
        }
        Ok(())
    }

    /// Разрешает сценарий в конфиг `app_filter` (пресет + доп. процессы).
    pub fn resolve(&self, presets: &[AppPreset]) -> Result<AppFilterConfig, String> {
        let mut processes: Vec<String> = Vec::new();
        if let Some(preset_id) = &self.preset {
            let Some(preset) = presets.iter().find(|item| item.id == *preset_id) else {
                return Err(format!("пресет приложений «{preset_id}» не найден"));
            };
            processes.extend(preset.processes.iter().cloned());
        }
        processes.extend(self.processes.iter().cloned());
        validate_app_filter_config(&AppFilterConfig {
            enabled: self.enabled,
            mode: self.mode,
            processes,
        })
    }
}

impl ScenarioDef {
    /// Проверяет поля сценария и ссылки на сервисы.
    pub fn validate(&self, services: &[ServiceDef]) -> Result<(), ScenarioValidationError> {
        if !is_valid_service_id(&self.id) {
            return Err(ScenarioValidationError::InvalidId(self.id.clone()));
        }
        if self.name.trim().is_empty() {
            return Err(ScenarioValidationError::EmptyName(self.id.clone()));
        }
        if self.description.trim().is_empty() {
            return Err(ScenarioValidationError::EmptyDescription(self.id.clone()));
        }
        if self.is_direct {
            if self.mode != Mode::Off {
                return Err(ScenarioValidationError::DirectRequiresOffMode(
                    self.id.clone(),
                ));
            }
            if !self.enabled_services.is_empty() {
                return Err(ScenarioValidationError::DirectWithServices(self.id.clone()));
            }
            if self.telegram_enabled {
                return Err(ScenarioValidationError::DirectWithTelegram(self.id.clone()));
            }
        } else if self.mode != Mode::Auto {
            return Err(ScenarioValidationError::NonDirectRequiresAuto {
                id: self.id.clone(),
                mode: self.mode.as_str().to_owned(),
            });
        }
        if let Some(app_filter) = &self.app_filter {
            app_filter
                .validate()
                .map_err(ScenarioValidationError::InvalidAppFilter)?;
        }
        let mut seen = HashSet::new();
        for service_id in &self.enabled_services {
            if !seen.insert(service_id.as_str()) {
                return Err(ScenarioValidationError::DuplicateService {
                    scenario: self.id.clone(),
                    service: service_id.clone(),
                });
            }
            let Some(service) = services.iter().find(|service| service.id == *service_id) else {
                return Err(ScenarioValidationError::UnknownService {
                    scenario: self.id.clone(),
                    service: service_id.clone(),
                });
            };
            if service.policy.protected {
                return Err(ScenarioValidationError::ProtectedService {
                    scenario: self.id.clone(),
                    service: service_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Безопасное представление для IPC/UI.
    pub fn view(&self) -> ScenarioView {
        ScenarioView {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            mode: self.mode,
            enabled_services: self.enabled_services.clone(),
            telegram_enabled: self.telegram_enabled,
            quic_policy: self.quic_policy,
            is_direct: self.is_direct,
            notes: self.notes.clone(),
            recommendations: self.recommendations.clone(),
        }
    }
}

/// Контейнер seed-файла `scenarios.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenariosManifest {
    /// Версия схемы (1).
    #[serde(default = "default_scenarios_schema_version")]
    pub schema_version: u32,
    /// Список сценариев.
    #[serde(default)]
    pub scenarios: Vec<ScenarioDef>,
}

impl Default for ScenariosManifest {
    fn default() -> Self {
        Self {
            schema_version: SCENARIOS_SCHEMA_VERSION,
            scenarios: Vec::new(),
        }
    }
}

impl ScenariosManifest {
    /// Проверяет версию схемы, уникальность id и каждый сценарий.
    pub fn validate(&self, services: &[ServiceDef]) -> Result<(), ScenarioValidationError> {
        if self.schema_version != SCENARIOS_SCHEMA_VERSION {
            return Err(ScenarioValidationError::UnsupportedSchemaVersion {
                version: self.schema_version,
            });
        }
        if self.scenarios.is_empty() {
            return Err(ScenarioValidationError::EmptyScenarios);
        }
        let mut ids = HashSet::new();
        for scenario in &self.scenarios {
            if !ids.insert(scenario.id.as_str()) {
                return Err(ScenarioValidationError::DuplicateId(scenario.id.clone()));
            }
            scenario.validate(services)?;
        }
        Ok(())
    }

    /// Проверяет, что пресеты приложений, используемые сценариями, есть в каталоге.
    pub fn validate_presets(&self, presets: &[AppPreset]) -> Result<(), ScenarioValidationError> {
        for scenario in &self.scenarios {
            if let Some(app_filter) = &scenario.app_filter {
                app_filter
                    .validate_presets(presets)
                    .map_err(ScenarioValidationError::InvalidAppFilter)?;
            }
        }
        Ok(())
    }
}

/// Встроенный набор сценариев (fallback при отсутствии/повреждении файла).
pub fn seed_scenarios() -> Vec<ScenarioDef> {
    serde_json::from_str::<ScenariosManifest>(SEED_SCENARIOS_JSON)
        .map(|manifest| manifest.scenarios)
        .unwrap_or_default()
}

/// Сценарий в представлении IPC/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioView {
    /// Идентификатор сценария.
    pub id: String,
    /// Название.
    pub name: String,
    /// Короткое описание.
    pub description: String,
    /// Режим сценария (`auto`/`off`).
    pub mode: Mode,
    /// Включённые сервисы сверх protected.
    pub enabled_services: Vec<String>,
    /// Включать ли Telegram-мост.
    pub telegram_enabled: bool,
    /// Политика QUIC.
    pub quic_policy: QuicPolicy,
    /// Признак сценария «Напрямую».
    pub is_direct: bool,
    /// Примечания для UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Рекомендации для UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommendations: Vec<String>,
}

/// Изменение режима в предпросмотре (`{from, to}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeChange {
    /// Текущий режим.
    pub from: Mode,
    /// Режим после применения.
    pub to: Mode,
}

/// Изменение политики QUIC в предпросмотре (`{from, to}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicPolicyChange {
    /// Текущая политика.
    pub from: QuicPolicy,
    /// Политика после применения.
    pub to: QuicPolicy,
}

/// Изменение активного сценария в предпросмотре (`{from, to}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioChange {
    /// Текущий сценарий.
    pub from: String,
    /// Сценарий после применения.
    pub to: String,
}

/// Изменение фильтра приложений в предпросмотре сценария.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFilterChange {
    /// Текущий фильтр приложений.
    pub from: AppFilterConfig,
    /// Фильтр приложений после применения сценария.
    pub to: AppFilterConfig,
}

/// Предпросмотр изменений сценария (без мутации состояния).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioPreview {
    /// Выбранный сценарий.
    pub scenario: ScenarioView,
    /// Изменение режима, если отличается.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_change: Option<ModeChange>,
    /// Сервисы, которые станут включёнными (не-protected).
    #[serde(default)]
    pub services_enable: Vec<String>,
    /// Сервисы, которые станут выключенными (не-protected).
    #[serde(default)]
    pub services_disable: Vec<String>,
    /// Новое значение `telegram.enabled`, если изменится.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_enabled_change: Option<bool>,
    /// Изменение политики QUIC, если отличается.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_policy_change: Option<QuicPolicyChange>,
    /// Изменение активного сценария, если отличается.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_change: Option<ScenarioChange>,
    /// Изменение фильтра приложений (`app_filter`), если отличается.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_filter_change: Option<AppFilterChange>,
    /// Напоминание, что пользовательские данные не меняются.
    pub preserved_note: String,
    /// Примечания сценария.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Рекомендации сценария.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommendations: Vec<String>,
}

/// Параметры `scenarios.preview`/`scenarios.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioIdParams {
    /// Идентификатор сценария.
    pub id: String,
}

/// Результат `scenarios.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenariosListResult {
    /// Все сценарии из seed.
    pub scenarios: Vec<ScenarioView>,
    /// Текущий сценарий (`config.scenario`).
    pub current: String,
    /// Предыдущий сценарий перед «Напрямую» (если есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
}

/// Результат `scenarios.preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioPreviewResult {
    /// Предпросмотр изменений.
    pub preview: ScenarioPreview,
}

/// Результат `scenarios.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioApplyResult {
    /// Текущий (применённый) сценарий.
    pub current: String,
    /// Предыдущий сценарий (для «Вернуть …» после «Напрямую»).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// Изменились ли настройки при применении.
    pub changed: bool,
    /// Предпросмотр изменений (относительно состояния до применения).
    pub preview: ScenarioPreview,
}

/// Эффективная конфигурация сервиса (из `config.json` или дефолтов seed).
pub fn effective_service_config(config: &Config, service: &ServiceDef) -> ServiceConfig {
    config
        .services
        .get(&service.id)
        .cloned()
        .unwrap_or(ServiceConfig {
            enabled: service.enabled_default,
            route: ServiceRoute::Auto,
        })
}

/// Строит предпросмотр применения сценария без изменения состояния.
///
/// Protected-сервисы в `services_enable`/`services_disable` не попадают.
pub fn build_scenario_preview(
    def: &ScenarioDef,
    current_config: &Config,
    services: &[ServiceDef],
    presets: &[AppPreset],
) -> ScenarioPreview {
    let mut services_enable = Vec::new();
    let mut services_disable = Vec::new();
    for service in services {
        if service.policy.protected {
            continue;
        }
        let current_enabled = effective_service_config(current_config, service).enabled;
        let target_enabled = def
            .enabled_services
            .iter()
            .any(|service_id| service_id == &service.id);
        if target_enabled && !current_enabled {
            services_enable.push(service.id.clone());
        } else if !target_enabled && current_enabled {
            services_disable.push(service.id.clone());
        }
    }
    let mode_change = (current_config.mode != def.mode).then_some(ModeChange {
        from: current_config.mode,
        to: def.mode,
    });
    let telegram_enabled_change =
        (current_config.telegram.enabled != def.telegram_enabled).then_some(def.telegram_enabled);
    let quic_policy_change =
        (current_config.quic_policy != def.quic_policy).then_some(QuicPolicyChange {
            from: current_config.quic_policy,
            to: def.quic_policy,
        });
    let scenario_change = (current_config.scenario != def.id).then(|| ScenarioChange {
        from: current_config.scenario.clone(),
        to: def.id.clone(),
    });
    let target_app_filter = target_app_filter_config(def, presets);
    let app_filter_change =
        (current_config.app_filter != target_app_filter).then(|| AppFilterChange {
            from: current_config.app_filter.clone(),
            to: target_app_filter,
        });
    ScenarioPreview {
        scenario: def.view(),
        mode_change,
        services_enable,
        services_disable,
        telegram_enabled_change,
        quic_policy_change,
        scenario_change,
        app_filter_change,
        preserved_note: SCENARIO_PRESERVED_NOTE.to_owned(),
        notes: def.notes.clone(),
        recommendations: def.recommendations.clone(),
    }
}

/// Целевой конфиг `app_filter` сценария (без побочных эффектов).
fn target_app_filter_config(def: &ScenarioDef, presets: &[AppPreset]) -> AppFilterConfig {
    match &def.app_filter {
        Some(app) => app.resolve(presets).unwrap_or_default(),
        None => AppFilterConfig::default(),
    }
}

/// Применяет сценарий к копии конфигурации (чистая функция, без I/O).
///
/// Правила:
/// - все не-protected сервисы получают `enabled` по списку сценария; включённые —
///   `route=auto`, выключенные сохраняют маршрут;
/// - protected-сервисы не меняются;
/// - `scenario`/`previous_scenario`: «Напрямую» запоминает прошлый сценарий
///   (если текущий не `direct`), обычный сценарий очищает `previous_scenario`;
/// - `mode`, `quic_policy`, `telegram.enabled` (порт и секреты не трогаются)
///   берутся из сценария; остальные поля конфигурации сохраняются.
pub fn apply_scenario_to_config(
    def: &ScenarioDef,
    current: &Config,
    services: &[ServiceDef],
    presets: &[AppPreset],
) -> Config {
    let mut next = current.clone();
    if def.is_direct {
        let current_id = if current.scenario.trim().is_empty() {
            DEFAULT_SCENARIO_ID
        } else {
            current.scenario.as_str()
        };
        if current_id != DIRECT_SCENARIO_ID {
            next.previous_scenario = Some(current_id.to_owned());
        } else {
            next.previous_scenario = current.previous_scenario.clone();
        }
        next.scenario = DIRECT_SCENARIO_ID.to_owned();
    } else {
        next.scenario = def.id.clone();
        next.previous_scenario = None;
    }
    next.mode = def.mode;
    next.quic_policy = def.quic_policy;
    next.telegram.enabled = def.telegram_enabled;
    next.app_filter = target_app_filter_config(def, presets);
    for service in services {
        if service.policy.protected {
            continue;
        }
        let old_effective = effective_service_config(current, service);
        let enabled = def
            .enabled_services
            .iter()
            .any(|service_id| service_id == &service.id);
        let route = if enabled {
            ServiceRoute::Auto
        } else {
            old_effective.route
        };
        next.services
            .insert(service.id.clone(), ServiceConfig { enabled, route });
    }
    next
}

/// Есть ли значимые (эффективные) отличия конфигурации после применения сценария.
///
/// Сравниваются поля сценария/режима/QUIC/Telegram и эффективные настройки
/// не-protected сервисов (а не наличие явных записей в `services`).
pub fn scenario_changes_effective_config(
    current: &Config,
    next: &Config,
    services: &[ServiceDef],
) -> bool {
    if current.scenario != next.scenario
        || current.previous_scenario != next.previous_scenario
        || current.mode != next.mode
        || current.quic_policy != next.quic_policy
        || current.telegram.enabled != next.telegram.enabled
        || current.app_filter != next.app_filter
    {
        return true;
    }
    services_differ(current, next, services)
}

/// Меняются ли эффективные настройки не-protected сервисов между конфигами.
pub fn scenario_services_differ(current: &Config, next: &Config, services: &[ServiceDef]) -> bool {
    services_differ(current, next, services)
}

fn services_differ(current: &Config, next: &Config, services: &[ServiceDef]) -> bool {
    services.iter().any(|service| {
        !service.policy.protected
            && effective_service_config(current, service) != effective_service_config(next, service)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed_services;
    use serde_json::{json, Value};

    fn manifest() -> ScenariosManifest {
        serde_json::from_str(SEED_SCENARIOS_JSON).expect("встроенный scenarios.json валиден")
    }

    fn scenario_by_id<'a>(manifest: &'a ScenariosManifest, id: &str) -> &'a ScenarioDef {
        manifest
            .scenarios
            .iter()
            .find(|scenario| scenario.id == id)
            .unwrap_or_else(|| panic!("сценарий {id}"))
    }

    fn presets() -> Vec<AppPreset> {
        crate::seed_app_presets()
    }

    #[test]
    fn seed_scenarios_match_table_and_validate_against_services() {
        let manifest = manifest();
        assert_eq!(manifest.schema_version, SCENARIOS_SCHEMA_VERSION);
        manifest
            .validate(&seed_services())
            .expect("seed-сценарии валидны");
        let ids: Vec<&str> = manifest
            .scenarios
            .iter()
            .map(|scenario| scenario.id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec!["auto", "games", "streaming", "telegram", "work", "direct"]
        );
        let names: Vec<&str> = manifest
            .scenarios
            .iter()
            .map(|scenario| scenario.name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["Авто", "Игры", "Стриминг", "Telegram", "Работа", "Напрямую"]
        );

        let auto = scenario_by_id(&manifest, "auto");
        assert_eq!(auto.mode, Mode::Auto);
        assert_eq!(auto.enabled_services, vec!["youtube", "discord"]);
        assert!(auto.telegram_enabled);
        assert_eq!(auto.quic_policy, QuicPolicy::Fake);
        assert!(!auto.is_direct);

        let games = scenario_by_id(&manifest, "games");
        assert_eq!(games.mode, Mode::Auto);
        assert_eq!(games.enabled_services, vec!["discord"]);
        assert!(!games.telegram_enabled);
        assert_eq!(games.quic_policy, QuicPolicy::Fake);
        assert!(games.notes.iter().any(|note| note.contains("античит")));
        assert!(games
            .notes
            .iter()
            .any(|note| note.contains("QoS") && note.contains("не предлагается")));
        let games_filter = games.app_filter.as_ref().expect("app_filter Игр");
        assert!(games_filter.enabled);
        assert_eq!(games_filter.mode, AppFilterMode::Exclude);
        assert_eq!(games_filter.preset.as_deref(), Some("games"));
        manifest.validate_presets(&presets()).unwrap();
        for scenario in &manifest.scenarios {
            if scenario.id != "games" {
                assert!(scenario.app_filter.is_none(), "{}", scenario.id);
            }
        }

        let streaming = scenario_by_id(&manifest, "streaming");
        assert_eq!(streaming.mode, Mode::Auto);
        assert_eq!(
            streaming.enabled_services,
            vec!["youtube", "twitch", "spotify"]
        );
        assert!(!streaming.telegram_enabled);
        assert_eq!(streaming.quic_policy, QuicPolicy::Fake);
        assert!(streaming
            .recommendations
            .iter()
            .any(|note| note.contains("block_udp443") || note.contains("UDP/443")));

        let telegram = scenario_by_id(&manifest, "telegram");
        assert_eq!(telegram.mode, Mode::Auto);
        assert_eq!(telegram.enabled_services, vec!["telegram"]);
        assert!(telegram.telegram_enabled);
        assert_eq!(telegram.quic_policy, QuicPolicy::Fake);

        let work = scenario_by_id(&manifest, "work");
        assert_eq!(work.mode, Mode::Auto);
        assert_eq!(
            work.enabled_services,
            vec!["openai", "anthropic", "linkedin"]
        );
        assert!(!work.telegram_enabled);
        assert_eq!(work.quic_policy, QuicPolicy::Fake);
        assert!(work
            .recommendations
            .iter()
            .any(|note| note.contains("DNS") && note.contains("IPv6")));

        let direct = scenario_by_id(&manifest, "direct");
        assert_eq!(direct.mode, Mode::Off);
        assert!(direct.enabled_services.is_empty());
        assert!(!direct.telegram_enabled);
        assert_eq!(direct.quic_policy, QuicPolicy::Fake);
        assert!(direct.is_direct);

        // Все сервисы сценариев существуют в seed; каталожные «лишние» не включены.
        let services = seed_services();
        for scenario in &manifest.scenarios {
            for id in &scenario.enabled_services {
                let service = services
                    .iter()
                    .find(|service| service.id == *id)
                    .unwrap_or_else(|| panic!("сервис {id} из сценария {}", scenario.id));
                assert!(!service.policy.protected);
            }
            for excluded in ["instagram", "facebook", "whatsapp", "x", "reddit", "proton"] {
                assert!(!scenario.enabled_services.iter().any(|id| id == excluded));
            }
        }
        // Встроенный fallback совпадает с файлом.
        assert_eq!(seed_scenarios(), manifest.scenarios);
    }

    #[test]
    fn validation_rejects_bad_scenarios() {
        let services = seed_services();

        let mut bad_schema = manifest();
        bad_schema.schema_version = 2;
        assert!(matches!(
            bad_schema.validate(&services),
            Err(ScenarioValidationError::UnsupportedSchemaVersion { version: 2 })
        ));

        let mut empty = manifest();
        empty.scenarios.clear();
        assert_eq!(
            empty.validate(&services),
            Err(ScenarioValidationError::EmptyScenarios)
        );

        let mut duplicate = manifest();
        duplicate.scenarios.push(duplicate.scenarios[0].clone());
        assert!(matches!(
            duplicate.validate(&services),
            Err(ScenarioValidationError::DuplicateId(id)) if id == "auto"
        ));

        let mut unknown = manifest();
        unknown.scenarios[0]
            .enabled_services
            .push("unknown-service".to_owned());
        assert!(matches!(
            unknown.validate(&services),
            Err(ScenarioValidationError::UnknownService { .. })
        ));

        let mut protected = manifest();
        protected.scenarios[0]
            .enabled_services
            .push("github".to_owned());
        assert!(matches!(
            protected.validate(&services),
            Err(ScenarioValidationError::ProtectedService { .. })
        ));

        let mut duplicate_service = manifest();
        duplicate_service.scenarios[0]
            .enabled_services
            .push("youtube".to_owned());
        assert!(matches!(
            duplicate_service.validate(&services),
            Err(ScenarioValidationError::DuplicateService { .. })
        ));

        let mut direct_with_services = manifest();
        let direct = direct_with_services
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "direct")
            .unwrap();
        direct.enabled_services.push("youtube".to_owned());
        assert!(matches!(
            direct_with_services.validate(&services),
            Err(ScenarioValidationError::DirectWithServices(_))
        ));

        let mut direct_telegram = manifest();
        let direct = direct_telegram
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "direct")
            .unwrap();
        direct.telegram_enabled = true;
        assert!(matches!(
            direct_telegram.validate(&services),
            Err(ScenarioValidationError::DirectWithTelegram(_))
        ));

        let mut direct_mode = manifest();
        let direct = direct_mode
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "direct")
            .unwrap();
        direct.mode = Mode::Auto;
        assert!(matches!(
            direct_mode.validate(&services),
            Err(ScenarioValidationError::DirectRequiresOffMode(_))
        ));

        let mut auto_off = manifest();
        auto_off.scenarios[0].mode = Mode::Off;
        assert!(matches!(
            auto_off.validate(&services),
            Err(ScenarioValidationError::NonDirectRequiresAuto { .. })
        ));

        let mut auto_dpi = manifest();
        auto_dpi.scenarios[0].mode = Mode::Dpi;
        assert!(matches!(
            auto_dpi.validate(&services),
            Err(ScenarioValidationError::NonDirectRequiresAuto { .. })
        ));

        let mut bad_id = manifest();
        bad_id.scenarios[0].id = "Bad ID".to_owned();
        assert!(matches!(
            bad_id.validate(&services),
            Err(ScenarioValidationError::InvalidId(_))
        ));

        let mut empty_name = manifest();
        empty_name.scenarios[0].name = "  ".to_owned();
        assert!(matches!(
            empty_name.validate(&services),
            Err(ScenarioValidationError::EmptyName(_))
        ));

        let mut empty_desc = manifest();
        empty_desc.scenarios[0].description.clear();
        assert!(matches!(
            empty_desc.validate(&services),
            Err(ScenarioValidationError::EmptyDescription(_))
        ));

        let mut bad_filter = manifest();
        let games = bad_filter
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "games")
            .unwrap();
        games.app_filter = Some(ScenarioAppFilter {
            enabled: true,
            mode: AppFilterMode::Exclude,
            preset: None,
            processes: vec!["curl".to_owned()],
        });
        let err = bad_filter.validate(&services).unwrap_err();
        assert!(matches!(err, ScenarioValidationError::InvalidAppFilter(_)));
        assert!(err.to_string().contains("curl"));

        let mut empty_filter = manifest();
        let games = empty_filter
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "games")
            .unwrap();
        games.app_filter = Some(ScenarioAppFilter {
            enabled: true,
            mode: AppFilterMode::Only,
            preset: None,
            processes: Vec::new(),
        });
        assert!(matches!(
            empty_filter.validate(&services),
            Err(ScenarioValidationError::InvalidAppFilter(_))
        ));

        let mut unknown_preset = manifest();
        let games = unknown_preset
            .scenarios
            .iter_mut()
            .find(|scenario| scenario.id == "games")
            .unwrap();
        games.app_filter = Some(ScenarioAppFilter {
            enabled: true,
            mode: AppFilterMode::Exclude,
            preset: Some("nope".to_owned()),
            processes: Vec::new(),
        });
        unknown_preset.validate(&services).unwrap();
        let err = unknown_preset.validate_presets(&presets()).unwrap_err();
        assert!(err.to_string().contains("nope"));

        // resolve: пресет + дополнительные процессы, нормализация регистра.
        let resolved = ScenarioAppFilter {
            enabled: true,
            mode: AppFilterMode::Only,
            preset: Some("browsers".to_owned()),
            processes: vec!["Telegram.EXE".to_owned()],
        }
        .resolve(&presets())
        .unwrap();
        assert!(resolved.enabled);
        assert_eq!(resolved.mode, AppFilterMode::Only);
        assert!(resolved.processes.contains(&"firefox.exe".to_owned()));
        assert!(resolved.processes.contains(&"telegram.exe".to_owned()));
    }

    #[test]
    fn preview_reports_changes_without_mutating_and_never_disables_protected() {
        let manifest = manifest();
        let services = seed_services();
        let config = Config::default();
        let before = config.clone();

        let prs = presets();
        let preview_auto =
            build_scenario_preview(scenario_by_id(&manifest, "auto"), &config, &services, &prs);
        assert!(preview_auto.scenario_change.is_none());
        assert!(preview_auto.mode_change.is_none());
        assert!(preview_auto.telegram_enabled_change.is_none());
        assert!(preview_auto.quic_policy_change.is_none());
        assert!(preview_auto.services_enable.is_empty());
        assert!(preview_auto.services_disable.is_empty());
        assert_eq!(preview_auto.preserved_note, SCENARIO_PRESERVED_NOTE);

        let preview_streaming = build_scenario_preview(
            scenario_by_id(&manifest, "streaming"),
            &config,
            &services,
            &prs,
        );
        assert_eq!(
            preview_streaming.scenario_change,
            Some(ScenarioChange {
                from: "auto".to_owned(),
                to: "streaming".to_owned(),
            })
        );
        assert_eq!(preview_streaming.services_enable, vec!["spotify", "twitch"]);
        assert_eq!(preview_streaming.services_disable, vec!["discord"]);
        assert_eq!(preview_streaming.telegram_enabled_change, Some(false));
        assert!(preview_streaming.mode_change.is_none());
        assert!(preview_streaming.quic_policy_change.is_none());
        assert!(!preview_streaming.notes.is_empty());
        assert!(!preview_streaming.recommendations.is_empty());

        let preview_direct = build_scenario_preview(
            scenario_by_id(&manifest, "direct"),
            &config,
            &services,
            &prs,
        );
        assert_eq!(
            preview_direct.mode_change,
            Some(ModeChange {
                from: Mode::Auto,
                to: Mode::Off,
            })
        );
        assert_eq!(
            preview_direct.scenario_change,
            Some(ScenarioChange {
                from: "auto".to_owned(),
                to: "direct".to_owned(),
            })
        );
        assert_eq!(preview_direct.services_disable, vec!["youtube", "discord"]);
        assert!(preview_direct.services_enable.is_empty());
        assert_eq!(preview_direct.telegram_enabled_change, Some(false));
        // Protected-сервисы не в списке отключения.
        for protected in ["opencode", "github", "yandex", "gosuslugi", "steam"] {
            assert!(!preview_direct
                .services_disable
                .iter()
                .any(|id| id == protected));
            assert!(!preview_direct
                .services_enable
                .iter()
                .any(|id| id == protected));
        }
        assert_eq!(config, before, "preview не мутирует конфиг");

        // QUIC-политика в preview отражается как изменение.
        let mut block_config = config.clone();
        block_config.quic_policy = QuicPolicy::BlockUdp443;
        block_config.mode = Mode::Dpi;
        let preview_games = build_scenario_preview(
            scenario_by_id(&manifest, "games"),
            &block_config,
            &services,
            &prs,
        );
        let app_change = preview_games
            .app_filter_change
            .as_ref()
            .expect("Игры включают фильтр приложений");
        assert!(!app_change.from.enabled);
        assert!(app_change.to.enabled);
        assert_eq!(app_change.to.mode, AppFilterMode::Exclude);
        assert!(app_change.to.processes.contains(&"cs2.exe".to_owned()));
        assert!(preview_auto.app_filter_change.is_none());
        assert_eq!(
            preview_games.quic_policy_change,
            Some(QuicPolicyChange {
                from: QuicPolicy::BlockUdp443,
                to: QuicPolicy::Fake,
            })
        );
        assert_eq!(
            preview_games.mode_change,
            Some(ModeChange {
                from: Mode::Dpi,
                to: Mode::Auto,
            })
        );
        assert_eq!(preview_games.services_disable, vec!["youtube"]);
        assert!(preview_games.services_enable.is_empty());
    }

    #[test]
    fn apply_config_rules_for_direct_previous_and_protected() {
        let manifest = manifest();
        let services = seed_services();
        let mut current = Config::default();
        current.services.insert(
            "opencode".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Direct,
            },
        );
        current.services.insert(
            "github".to_owned(),
            ServiceConfig {
                enabled: false,
                route: ServiceRoute::Auto,
            },
        );
        current.subscription.configured = true;
        current.subscription.display_name = Some("Подписка".to_owned());
        current.telegram.port = 2443;

        let prs = presets();
        let streaming = apply_scenario_to_config(
            scenario_by_id(&manifest, "streaming"),
            &current,
            &services,
            &prs,
        );
        assert_eq!(streaming.scenario, "streaming");
        assert_eq!(streaming.previous_scenario, None);
        assert_eq!(streaming.mode, Mode::Auto);
        assert!(!streaming.telegram.enabled);
        assert_eq!(streaming.telegram.port, 2443);
        assert_eq!(streaming.quic_policy, QuicPolicy::Fake);
        for id in ["youtube", "twitch", "spotify"] {
            let cfg = &streaming.services[id];
            assert!(cfg.enabled, "{id}");
            assert_eq!(cfg.route, ServiceRoute::Auto, "{id}");
        }
        for service in services.iter().filter(|s| !s.policy.protected) {
            if !["youtube", "twitch", "spotify"].contains(&service.id.as_str()) {
                assert!(!streaming.services[&service.id].enabled, "{}", service.id);
            }
        }
        // Protected не меняются.
        assert_eq!(streaming.services["opencode"], current.services["opencode"]);
        assert_eq!(streaming.services["github"], current.services["github"]);
        assert_eq!(streaming.subscription, current.subscription);
        assert!(scenario_changes_effective_config(
            &current, &streaming, &services
        ));
        assert!(scenario_services_differ(&current, &streaming, &services));

        // Повторное применение того же сценария — без изменений.
        let again = apply_scenario_to_config(
            scenario_by_id(&manifest, "streaming"),
            &streaming,
            &services,
            &prs,
        );
        assert_eq!(again, streaming);
        assert!(!scenario_changes_effective_config(
            &streaming, &again, &services
        ));

        // Стриминг → Напрямую: previous=streaming, mode=off, сервисы выключены.
        let direct = apply_scenario_to_config(
            scenario_by_id(&manifest, "direct"),
            &streaming,
            &services,
            &prs,
        );
        assert_eq!(direct.scenario, "direct");
        assert_eq!(direct.previous_scenario.as_deref(), Some("streaming"));
        assert_eq!(direct.mode, Mode::Off);
        assert!(!direct.telegram.enabled);
        for service in services.iter().filter(|s| !s.policy.protected) {
            assert!(!direct.services[&service.id].enabled, "{}", service.id);
        }
        assert_eq!(direct.services["opencode"], current.services["opencode"]);
        assert_eq!(direct.services["github"], current.services["github"]);

        // Повторное «Напрямую» сохраняет previous, не перезаписывая на direct.
        let direct_again = apply_scenario_to_config(
            scenario_by_id(&manifest, "direct"),
            &direct,
            &services,
            &prs,
        );
        assert_eq!(direct_again.scenario, "direct");
        assert_eq!(direct_again.previous_scenario.as_deref(), Some("streaming"));
        assert_eq!(direct_again, direct);

        // Возврат (direct → streaming через apply previous): previous очищается.
        let back = apply_scenario_to_config(
            scenario_by_id(&manifest, "streaming"),
            &direct,
            &services,
            &prs,
        );
        assert_eq!(back.scenario, "streaming");
        assert_eq!(back.previous_scenario, None);
        assert_eq!(back.mode, Mode::Auto);

        // Ручной маршрут выключенного сервиса сохраняется при его отключении.
        let mut manual = streaming.clone();
        manual.services.insert(
            "instagram".to_owned(),
            ServiceConfig {
                enabled: true,
                route: ServiceRoute::Vpn,
            },
        );
        let games =
            apply_scenario_to_config(scenario_by_id(&manifest, "games"), &manual, &services, &prs);
        assert!(!games.services["instagram"].enabled);
        assert_eq!(games.services["instagram"].route, ServiceRoute::Vpn);
        assert!(games.services["discord"].enabled);
        assert!(!games.services["youtube"].enabled);
        // «Игры» включают app_filter exclude по пресету games.
        assert!(games.app_filter.enabled);
        assert_eq!(games.app_filter.mode, AppFilterMode::Exclude);
        assert!(games.app_filter.processes.contains(&"cs2.exe".to_owned()));
        assert!(scenario_changes_effective_config(
            &manual, &games, &services
        ));
        // Следующий сценарий (например, «Авто») выключает фильтр.
        let auto =
            apply_scenario_to_config(scenario_by_id(&manifest, "auto"), &games, &services, &prs);
        assert_eq!(auto.app_filter, AppFilterConfig::default());
        assert!(!auto.app_filter.enabled);
        assert!(scenario_changes_effective_config(&games, &auto, &services));
        // Повторное «Игры» идемпотентно.
        let games_again =
            apply_scenario_to_config(scenario_by_id(&manifest, "games"), &games, &services, &prs);
        assert_eq!(games_again, games);
        assert!(!scenario_changes_effective_config(
            &games,
            &games_again,
            &services
        ));
    }

    #[test]
    fn ipc_types_serde_shapes() {
        let preview = ScenarioPreview {
            scenario: ScenarioView {
                id: "auto".to_owned(),
                name: "Авто".to_owned(),
                description: "Описание".to_owned(),
                mode: Mode::Auto,
                enabled_services: vec!["youtube".to_owned()],
                telegram_enabled: true,
                quic_policy: QuicPolicy::Fake,
                is_direct: false,
                notes: vec!["Заметка".to_owned()],
                recommendations: vec![],
            },
            mode_change: None,
            services_enable: vec!["discord".to_owned()],
            services_disable: vec![],
            telegram_enabled_change: Some(true),
            quic_policy_change: Some(QuicPolicyChange {
                from: QuicPolicy::BlockUdp443,
                to: QuicPolicy::Fake,
            }),
            scenario_change: Some(ScenarioChange {
                from: "games".to_owned(),
                to: "auto".to_owned(),
            }),
            app_filter_change: Some(AppFilterChange {
                from: AppFilterConfig {
                    enabled: true,
                    mode: AppFilterMode::Exclude,
                    processes: vec!["cs2.exe".to_owned()],
                },
                to: AppFilterConfig::default(),
            }),
            preserved_note: SCENARIO_PRESERVED_NOTE.to_owned(),
            notes: vec!["Заметка".to_owned()],
            recommendations: vec![],
        };
        let value = serde_json::to_value(&preview).unwrap();
        assert_eq!(value["mode_change"], Value::Null);
        assert_eq!(value["scenario"]["id"], json!("auto"));
        assert_eq!(value["services_enable"], json!(["discord"]));
        assert_eq!(value["telegram_enabled_change"], json!(true));
        assert_eq!(value["quic_policy_change"]["from"], json!("block_udp443"));
        assert_eq!(value["scenario_change"]["to"], json!("auto"));
        assert_eq!(value["app_filter_change"]["to"]["enabled"], json!(false));
        assert_eq!(
            value["app_filter_change"]["from"]["processes"],
            json!(["cs2.exe"])
        );
        assert_eq!(value["preserved_note"], json!(SCENARIO_PRESERVED_NOTE));
        let back: ScenarioPreview = serde_json::from_value(value).unwrap();
        assert_eq!(back, preview);

        let list = ScenariosListResult {
            scenarios: vec![preview.scenario.clone()],
            current: "auto".to_owned(),
            previous: None,
        };
        let value = serde_json::to_value(&list).unwrap();
        assert!(value.get("previous").is_none());
        let back: ScenariosListResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, list);

        let apply_result = ScenarioApplyResult {
            current: "direct".to_owned(),
            previous: Some("auto".to_owned()),
            changed: true,
            preview,
        };
        let value = serde_json::to_value(&apply_result).unwrap();
        assert_eq!(value["previous"], json!("auto"));
        let back: ScenarioApplyResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, apply_result);

        let params = ScenarioIdParams {
            id: "games".to_owned(),
        };
        assert_eq!(serde_json::to_value(params).unwrap(), json!({"id":"games"}));
    }
}
