//! Модель рецепта композиции стратегии (`StrategyRecipe`) для «Конструктора
//! стратегий» (M6.2).
//!
//! Рецепт описывает, какие фрагменты правил (`assets/seed/fragments/*.json`)
//! собрать для каждого целевого сервиса. Сама сборка, дедупликация/разрешение
//! конфликтов фильтров и валидация результата живут в `perehod-core`
//! (`core::strategy`); здесь только сериализуемая модель и детерминированный
//! идентификатор композиции `composed-<hash8>`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fragment::FragmentPriority;

/// Версия схемы рецепта композиции.
pub const RECIPE_SCHEMA_VERSION: u32 = 2;

/// Максимальное число сервисов (целей) в одном рецепте.
pub const MAX_RECIPE_SERVICES: usize = 32;

/// Максимальное число ссылок на фрагменты в одном рецепте (до дедупликации).
pub const MAX_RECIPE_REFS: usize = 64;

/// Максимальное число уникальных фрагментов в одной композиции.
pub const MAX_COMPOSE_FRAGMENTS: usize = 32;

/// Максимальная длина явного `id` рецепта/композиции (символов).
pub const MAX_RECIPE_ID_CHARS: usize = 64;

/// Переопределения параметров фрагмента в конкретном рецепте.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentRefOverrides {
    /// Приоритет фрагмента в этой композиции (если задан — заменяет
    /// `FragmentDef::priority` при сортировке и разрешении конфликтов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<FragmentPriority>,
}

/// Ссылка на фрагмент в рецепте (для конкретного сервиса).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentRef {
    /// Идентификатор фрагмента из библиотеки (`assets/seed/fragments`).
    pub fragment_id: String,
    /// Необязательные переопределения параметров фрагмента.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overrides: Option<FragmentRefOverrides>,
}

impl FragmentRef {
    /// Ссылка на фрагмент без переопределений.
    pub fn new(fragment_id: impl Into<String>) -> Self {
        Self {
            fragment_id: fragment_id.into(),
            overrides: None,
        }
    }

    /// Ссылка на фрагмент с переопределением приоритета.
    pub fn with_priority(fragment_id: impl Into<String>, priority: FragmentPriority) -> Self {
        Self {
            fragment_id: fragment_id.into(),
            overrides: Some(FragmentRefOverrides {
                priority: Some(priority),
            }),
        }
    }

    /// Эффективный приоритет ссылки с учётом переопределения.
    pub fn effective_priority(&self, fallback: FragmentPriority) -> FragmentPriority {
        self.overrides
            .as_ref()
            .and_then(|overrides| overrides.priority)
            .unwrap_or(fallback)
    }
}

/// Рецепт композиции стратегии: для каждого сервиса — упорядоченный список
/// фрагментов. Ключи `per_service` хранятся в `BTreeMap`, поэтому сериализация и
/// обход детерминированы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyRecipe {
    /// Версия схемы рецепта (должна быть [`RECIPE_SCHEMA_VERSION`]).
    #[serde(default = "default_recipe_schema_version")]
    pub schema_version: u32,
    /// Явный идентификатор композиции; если не задан — вычисляется
    /// детерминированно как `composed-<hash8>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Человекочитаемое название композиции (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Фрагменты по целевым сервисам (`youtube`, `discord`, `twitch`, `general`, …).
    #[serde(default)]
    pub per_service: BTreeMap<String, Vec<FragmentRef>>,
}

/// Версия схемы рецепта по умолчанию.
pub fn default_recipe_schema_version() -> u32 {
    RECIPE_SCHEMA_VERSION
}

/// Проверяет допустимость идентификатора композиции: `[a-z0-9-]{1,64}`.
pub fn is_valid_recipe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RECIPE_ID_CHARS
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl StrategyRecipe {
    /// Пустой рецепт со схемой [`RECIPE_SCHEMA_VERSION`].
    pub fn new() -> Self {
        Self {
            schema_version: RECIPE_SCHEMA_VERSION,
            id: None,
            name: None,
            per_service: BTreeMap::new(),
        }
    }

    /// Рецепт из карты «сервис → ссылки на фрагменты».
    pub fn from_per_service(per_service: BTreeMap<String, Vec<FragmentRef>>) -> Self {
        Self {
            schema_version: RECIPE_SCHEMA_VERSION,
            id: None,
            name: None,
            per_service,
        }
    }

    /// Число ссылок на фрагменты во всём рецепте.
    pub fn ref_count(&self) -> usize {
        self.per_service.values().map(Vec::len).sum()
    }

    /// Канонический детерминированный идентификатор `composed-<hash8>` по
    /// результату композиции: целевым сервисам (отсортированы `BTreeMap`) и
    /// списку реально использованных фрагментов в порядке приоритета/`id`.
    ///
    /// Не зависит от порядка ссылок в рецепте, порядка сервисов при добавлении
    /// или порядка фрагментов в библиотеке: одинаковый итоговый профиль даёт
    /// одинаковый `id`.
    pub fn deterministic_id(&self, fragment_ids: &[String]) -> String {
        let mut canonical = String::new();
        canonical.push_str("perehod-recipe-v");
        canonical.push_str(&self.schema_version.to_string());
        canonical.push('\n');
        for service in self.per_service.keys() {
            canonical.push_str(service);
            canonical.push('\n');
        }
        canonical.push_str("used:");
        canonical.push_str(&fragment_ids.join(","));
        let digest = Sha256::digest(canonical.as_bytes());
        let encoded = hex::encode(digest);
        format!("composed-{}", &encoded[..8])
    }

    /// Итоговый идентификатор композиции: явный `id` (если задан и валиден) либо
    /// детерминированный `composed-<hash8>`.
    pub fn resolved_id(&self, fragment_ids: &[String]) -> Option<String> {
        match &self.id {
            Some(id) => is_valid_recipe_id(id).then(|| id.clone()),
            None => Some(self.deterministic_id(fragment_ids)),
        }
    }
}

impl Default for StrategyRecipe {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recipe_serde_roundtrip_and_defaults() {
        let recipe = StrategyRecipe {
            id: None,
            name: Some("YouTube + Discord".to_owned()),
            per_service: BTreeMap::from([
                (
                    "youtube".to_owned(),
                    vec![
                        FragmentRef::new("youtube-tls-zero-multidisorder"),
                        FragmentRef::with_priority(
                            "general-tls-fake-tls-alt3",
                            FragmentPriority::Low,
                        ),
                    ],
                ),
                (
                    "discord".to_owned(),
                    vec![FragmentRef::new("discord-media-fake-tls")],
                ),
            ]),
            ..StrategyRecipe::new()
        };
        let value = serde_json::to_value(&recipe).unwrap();
        assert_eq!(value["schema_version"], json!(RECIPE_SCHEMA_VERSION));
        assert_eq!(value["name"], json!("YouTube + Discord"));
        assert_eq!(
            value["per_service"]["youtube"][1]["overrides"]["priority"],
            json!("low")
        );
        let back: StrategyRecipe = serde_json::from_value(value).unwrap();
        assert_eq!(back, recipe);
        // Минимальный JSON без необязательных полей читается.
        let minimal: StrategyRecipe =
            serde_json::from_str(r#"{"per_service":{"youtube":[{"fragment_id":"f"}]}}"#).unwrap();
        assert_eq!(minimal.schema_version, RECIPE_SCHEMA_VERSION);
        assert_eq!(minimal.id, None);
        assert_eq!(minimal.name, None);
        assert_eq!(minimal.ref_count(), 1);
        // Неизвестные поля запрещены.
        assert!(serde_json::from_str::<StrategyRecipe>(r#"{"unknown":1}"#).is_err());
    }

    #[test]
    fn deterministic_id_stable_and_sensitive() {
        let mut per_service = BTreeMap::new();
        per_service.insert(
            "youtube".to_owned(),
            vec![FragmentRef::new("frag-b"), FragmentRef::new("frag-a")],
        );
        let recipe = StrategyRecipe::from_per_service(per_service);
        let used = vec!["frag-a".to_owned(), "frag-b".to_owned()];
        let id = recipe.deterministic_id(&used);
        assert!(id.starts_with("composed-"));
        assert_eq!(id.len(), "composed-".len() + 8);
        assert!(is_valid_recipe_id(&id));
        assert_eq!(id, recipe.deterministic_id(&used));

        // Другой итоговый состав фрагментов/сервисов → другой id.
        assert_ne!(id, recipe.deterministic_id(&["frag-a".to_owned()]));
        // Порядок ссылок в рецепте не влияет на id (важен итоговый состав).
        let mut reversed = recipe.clone();
        reversed.per_service.get_mut("youtube").unwrap().reverse();
        assert_eq!(id, reversed.deterministic_id(&used));
        let mut other_service = recipe.clone();
        other_service
            .per_service
            .insert("discord".to_owned(), vec![FragmentRef::new("frag-c")]);
        assert_ne!(id, other_service.deterministic_id(&used));
        // Явный id имеет приоритет; невалидный id отклоняется.
        let mut explicit = recipe.clone();
        explicit.id = Some("my-recipe".to_owned());
        assert_eq!(explicit.resolved_id(&used).as_deref(), Some("my-recipe"));
        assert!(!is_valid_recipe_id("Bad ID"));
        assert!(!is_valid_recipe_id(""));
        assert!(!is_valid_recipe_id(&"a".repeat(MAX_RECIPE_ID_CHARS + 1)));
    }
}
