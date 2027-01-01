//! Модель фрагмента правил (`assets/seed/fragments/<id>.json`, схема v2).
//!
//! Фрагмент — переиспользуемый кубик для «Конструктора стратегий» (M6.2):
//! метаданные (название, описание, происхождение, приоритет, теги) и один или
//! несколько фильтров в формате [`FilterSpec`] (тот же формат, что и в
//! [`StrategyProfile`] v2, включая `l3`). Загрузка и валидация фрагментов
//! живут в `perehod-core` (`core::fragments`).

use serde::{Deserialize, Serialize};

use crate::profile::FilterSpec;

/// Версия схемы фрагмента.
pub const FRAGMENT_SCHEMA_VERSION: u32 = 2;

/// Максимальное число фрагментов в библиотеке/каталоге.
pub const MAX_FRAGMENTS: usize = 128;

/// Максимальное число тегов одного фрагмента.
pub const MAX_FRAGMENT_TAGS: usize = 16;

/// Максимальная длина тега (символов).
pub const MAX_FRAGMENT_TAG_CHARS: usize = 32;

/// Максимальная длина заголовка фрагмента (символов).
pub const MAX_FRAGMENT_TITLE_CHARS: usize = 200;

/// Максимальная длина описания фрагмента (символов).
pub const MAX_FRAGMENT_DESCRIPTION_CHARS: usize = 1000;

/// Максимальная длина `provenance` (символов).
pub const MAX_FRAGMENT_PROVENANCE_CHARS: usize = 300;

/// Максимальное число фильтров в одном фрагменте.
pub const MAX_FRAGMENT_FILTERS: usize = 8;

/// Приоритет фрагмента в композиции (больше — раньше).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FragmentPriority {
    /// Высокий приоритет (проверенные правила-победители).
    High,
    /// Обычный приоритет.
    Normal,
    /// Низкий приоритет (опциональные/экспериментальные кандидаты).
    Low,
}

impl FragmentPriority {
    /// Строковое имя приоритета (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }
}

/// Фрагмент правил (`assets/seed/fragments/<id>.json`).
///
/// Поля `title`/`description` — по-русски, `provenance` — источник и версия
/// (например, `seed:general-mixed (Flowseal zapret 2.0.0)`). `filters` —
/// фильтры в формате [`FilterSpec`] схемы v2; из них `perehod-core` собирает
/// синтетический [`crate::profile::StrategyProfile`] и валидирует тем же
/// валидатором, что и обычные профили (без `raw_args`, `ipset` и protected).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentDef {
    /// Версия схемы фрагмента (должна быть [`FRAGMENT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Идентификатор фрагмента (`[a-z0-9-]+`, равен имени файла без `.json`).
    pub id: String,
    /// Русский заголовок.
    pub title: String,
    /// Русское описание правила.
    pub description: String,
    /// Происхождение: источник/профиль/версия движка.
    pub provenance: String,
    /// Приоритет в композиции.
    pub priority: FragmentPriority,
    /// Теги (`youtube`, `discord`, `general`, `quic`, `tls`, `voice`, ...).
    pub tags: Vec<String>,
    /// Сервисы, к которым применим фрагмент (id сервисов + `general`).
    pub for_services: Vec<String>,
    /// Фильтры фрагмента (формат `FilterSpec`).
    pub filters: Vec<FilterSpec>,
    /// Дополнительные заметки (опционально).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Экспериментальный IPv6-фрагмент (`l3: "ipv6"`): не включается в
    /// микроподбор по умолчанию, пока в сети не подтверждён рабочий IPv6
    /// (`ipv6_working == Some(true)`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub experimental_ipv6: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fragment_priority_names() {
        assert_eq!(FragmentPriority::High.as_str(), "high");
        assert_eq!(FragmentPriority::Normal.as_str(), "normal");
        assert_eq!(FragmentPriority::Low.as_str(), "low");
        assert_eq!(
            serde_json::to_value(FragmentPriority::Low).unwrap(),
            json!("low")
        );
    }

    #[test]
    fn fragment_def_rejects_unknown_fields() {
        let value = json!({
            "schema_version": 2,
            "id": "x",
            "title": "Тест",
            "description": "Описание",
            "provenance": "test",
            "priority": "normal",
            "tags": ["general"],
            "for_services": ["general"],
            "filters": [],
            "raw_args": ["--wf-tcp-out=443"]
        });
        assert!(serde_json::from_value::<FragmentDef>(value).is_err());

        // experimental_ipv6 аддитивно: старые JSON читаются как false, поле
        // опускается при сериализации, если false.
        let mut valid = json!({
            "schema_version": 2,
            "id": "x",
            "title": "Тест",
            "description": "Описание",
            "provenance": "test",
            "priority": "normal",
            "tags": ["general"],
            "for_services": ["general"],
            "filters": []
        });
        let parsed: FragmentDef = serde_json::from_value(valid.clone()).unwrap();
        assert!(!parsed.experimental_ipv6);
        assert!(serde_json::to_value(&parsed)
            .unwrap()
            .get("experimental_ipv6")
            .is_none());
        valid["experimental_ipv6"] = json!(true);
        let parsed: FragmentDef = serde_json::from_value(valid).unwrap();
        assert!(parsed.experimental_ipv6);
        assert_eq!(
            serde_json::to_value(&parsed).unwrap()["experimental_ipv6"],
            json!(true)
        );
    }
}
