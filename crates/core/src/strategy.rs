//! «Конструктор стратегий» (M6.2): сборка [`StrategyProfile`] из рецепта
//! фрагментов (`assets/seed/fragments/*.json`), микро-подбор кандидатов-
//! композиций и проверка результата тем же валидатором/компилятором, что и
//! обычные профили.
//!
//! Правила композиции:
//! - фрагменты группируются по сервисам из `per_service`; для каждого сервиса
//!   проверяется применимость (`for_services`/`tags`, для сервисов без своих
//!   фрагментов допускается общий `general`);
//! - порядок правил детерминирован: приоритет (`high` → `normal` → `low`),
//!   затем `id` фрагмента, затем порядок фильтров во фрагменте; `v6`-фильтры
//!   компилируются раньше `any`/`ipv4` самим компилятором `winws2`;
//! - идентичные фильтры дедуплицируются, конфликты (одинаковый фильтр без
//!   `desync`) разрешаются в пользу более высокого приоритета/порядка с
//!   предупреждением;
//! - лимиты: ≤ [`PROFILE_MAX_FILTERS`] фильтров, ≤ [`MAX_COMPOSE_FRAGMENTS`]
//!   уникальных фрагментов, ≤ [`MAX_RECIPE_SERVICES`] сервисов;
//! - `raw_args`/`ipset`/protected-домены и списки проверяются
//!   [`validate_fragment`] и [`crate::dpi::validate`]; при ошибке вызывающий
//!   обязан откатиться на монолитный seed-профиль.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use perehod_common::{
    seed_services, CaptureSpec, FilterL7, FilterSpec, FragmentDef, FragmentPriority, FragmentRef,
    FragmentRefOverrides, Protocol, StrategyProfile, StrategyRecipe, MAX_COMPOSE_FRAGMENTS,
    MAX_RECIPE_REFS, MAX_RECIPE_SERVICES, PROFILE_MAX_FILTERS, RECIPE_SCHEMA_VERSION,
};
use thiserror::Error;

use crate::dpi::{
    canonical_ports, compile, validate, CompiledCommand, ProfileError, ValidationContext,
};
use crate::fragments::validate_fragment;

/// Представительный корень движка для предпросмотра argv композиции
/// (совпадает с корнем, который использует валидатор для оценки длины argv).
pub const PREVIEW_ENGINE_ROOT: &str = r"C:\ProgramData\Perehod\engines\zapret\2.0.0";

/// Политика при отсутствии фрагментов для сервиса в рецепте.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingServicePolicy {
    /// Ошибка композиции (по умолчанию: сервис без правил не покрыт).
    #[default]
    Error,
    /// Предупреждение; сервис пропускается (если остались фильтры других сервисов).
    Warn,
}

/// Контекст композиции: валидация (списки движка и protected-домены), допустимые
/// сервисы и политика пустых сервисов.
#[derive(Debug, Clone)]
pub struct ComposeContext {
    /// Контекст валидации `core::dpi` (существующие списки движка и protected).
    pub validation: ValidationContext<'static>,
    /// Разрешённые целевые сервисы (не-protected seed-сервисы + `general`).
    pub allowed_services: BTreeSet<String>,
    /// Политика при отсутствии фрагментов для сервиса.
    pub missing_service_policy: MissingServicePolicy,
    /// Разрешены ли экспериментальные IPv6-фрагменты в микроподборе
    /// (`experimental_ipv6 = true`): только при подтверждённом рабочем IPv6
    /// (`ipv6_working == Some(true)`); по умолчанию `false`.
    pub allow_experimental_ipv6: bool,
}

impl ComposeContext {
    /// Контекст по умолчанию: допустимы все не-protected seed-сервисы и
    /// `general`, пустой сервис — ошибка.
    pub fn new(validation: ValidationContext<'static>) -> Self {
        Self {
            validation,
            allowed_services: default_allowed_services(),
            missing_service_policy: MissingServicePolicy::Error,
            allow_experimental_ipv6: false,
        }
    }

    /// Разрешает или запрещает экспериментальные IPv6-фрагменты в микроподборе.
    pub fn with_experimental_ipv6(mut self, allow: bool) -> Self {
        self.allow_experimental_ipv6 = allow;
        self
    }

    /// Заменяет множество допустимых целевых сервисов.
    pub fn with_allowed_services(mut self, services: impl IntoIterator<Item = String>) -> Self {
        self.allowed_services = services.into_iter().collect();
        self
    }

    /// Задаёт политику при отсутствии фрагментов для сервиса.
    pub fn with_missing_service_policy(mut self, policy: MissingServicePolicy) -> Self {
        self.missing_service_policy = policy;
        self
    }
}

fn default_allowed_services() -> BTreeSet<String> {
    let mut allowed: BTreeSet<String> = seed_services()
        .into_iter()
        .filter(|service| !service.policy.protected)
        .map(|service| service.id)
        .collect();
    allowed.insert("general".to_owned());
    allowed
}

/// Ошибки сборки композиции; `Display` — по-русски.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComposeError {
    /// В рецепте нет ни одного сервиса.
    #[error("рецепт композиции пуст: не задан ни один сервис")]
    EmptyRecipe,
    /// Неподдерживаемая версия схемы рецепта.
    #[error(
        "неподдерживаемая версия схемы рецепта «{version}»: ожидается {RECIPE_SCHEMA_VERSION}"
    )]
    UnsupportedSchema {
        /// Версия из рецепта.
        version: u32,
    },
    /// Некорректный явный `id` рецепта.
    #[error("некорректный id рецепта «{id}»: допустимы только [a-z0-9-]{{1,64}}")]
    InvalidRecipeId {
        /// Некорректный идентификатор.
        id: String,
    },
    /// Слишком много сервисов в рецепте.
    #[error("слишком много сервисов в рецепте: {count} (лимит {max})")]
    TooManyServices {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Слишком много ссылок на фрагменты в рецепте.
    #[error("слишком много ссылок на фрагменты в рецепте: {count} (лимит {max})")]
    TooManyRefs {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Слишком много уникальных фрагментов в композиции.
    #[error("слишком много уникальных фрагментов в композиции: {count} (лимит {max})")]
    TooManyFragments {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Сервис защищён (protected) — DPI для него запрещён.
    #[error("сервис «{service}» защищён (protected): DPI-композиция для него запрещена")]
    ProtectedService {
        /// Идентификатор сервиса.
        service: String,
    },
    /// Неизвестный сервис в рецепте.
    #[error("неизвестный сервис в рецепте: «{service}»")]
    UnknownService {
        /// Идентификатор сервиса.
        service: String,
    },
    /// Для сервиса не задано ни одного фрагмента.
    #[error("сервис «{service}» не содержит фрагментов")]
    MissingFragmentsForService {
        /// Идентификатор сервиса.
        service: String,
    },
    /// Фрагмент не найден в библиотеке.
    #[error("фрагмент «{fragment_id}» не найден в библиотеке (сервис «{service}»)")]
    UnknownFragment {
        /// Идентификатор сервиса.
        service: String,
        /// Идентификатор фрагмента.
        fragment_id: String,
    },
    /// Фрагмент не прошёл валидацию (в т.ч. ipset/protected/неизвестный blob).
    #[error("фрагмент «{fragment_id}» невалиден: {reason}")]
    InvalidFragment {
        /// Идентификатор фрагмента.
        fragment_id: String,
        /// Причина отказа по-русски.
        reason: String,
    },
    /// Собранная композиция не содержит ни одного фильтра.
    #[error("композиция не содержит ни одного фильтра")]
    NoFilters,
    /// Слишком много фильтров в собранной композиции.
    #[error("слишком много фильтров в композиции: {count} (лимит {max})")]
    TooManyFilters {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Собранный профиль не прошёл валидатор/компилятор `core::dpi`.
    #[error("собранный профиль не прошёл валидацию: {0}")]
    Profile(#[from] ProfileError),
    /// Библиотека фрагментов/контекст композиции не настроены.
    #[error("библиотека фрагментов не настроена")]
    FragmentsUnavailable,
}

/// Результат сборки рецепта: валидный профиль, состав фрагментов и предупреждения.
#[derive(Debug, Clone, PartialEq)]
pub struct ComposedStrategy {
    /// Собранный и провалидированный профиль стратегии.
    pub profile: StrategyProfile,
    /// Уникальные фрагменты, реально вошедшие в профиль (provenance) в
    /// детерминированном порядке приоритета/`id`.
    pub fragment_ids: Vec<String>,
    /// Предупреждения композиции (конфликты фильтров, неприменимость, пустые сервисы).
    pub warnings: Vec<String>,
}

/// Кандидат-композиция микро-подбора: рецепт и его собранный профиль.
#[derive(Debug, Clone, PartialEq)]
pub struct ComposedCandidate {
    /// Нормализованный рецепт (с явным `id`, равным `profile.id`).
    pub recipe: StrategyRecipe,
    /// Собранный и провалидированный профиль.
    pub profile: StrategyProfile,
    /// Уникальные использованные фрагменты (provenance).
    pub fragment_ids: Vec<String>,
    /// Предупреждения композиции.
    pub warnings: Vec<String>,
}

/// Ключ семантической идентичности фильтра (всё, кроме `desync`).
///
/// Два фильтра с одинаковым ключом и одинаковым `desync` — дубликат (второй
/// отбрасывается без предупреждения); с разным `desync` — конфликт (остаётся
/// более приоритетный/ранний, добавляется предупреждение).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FilterIdentity {
    proto: u8,
    ports: Vec<(u16, u16)>,
    l3: String,
    hostlist: Option<Vec<String>>,
    hostlist_domains: Option<Vec<String>>,
    hostlist_exclude: Option<Vec<String>>,
    filter_l7: Option<Vec<String>>,
    payload: Vec<String>,
    out_range: Option<String>,
    in_range: Option<String>,
}

impl FilterIdentity {
    fn from_filter(filter: &FilterSpec) -> Self {
        Self {
            proto: match filter.proto {
                Protocol::Tcp => 0,
                Protocol::Udp => 1,
            },
            ports: canonical_ports(&filter.ports)
                .into_iter()
                .map(|port| port.bounds())
                .collect(),
            l3: normalize_l3(filter.l3.as_deref()),
            hostlist: normalize_opt_list(filter.hostlist.as_ref()),
            hostlist_domains: normalize_opt_list(filter.hostlist_domains.as_ref()),
            hostlist_exclude: normalize_opt_list(filter.hostlist_exclude.as_ref()),
            filter_l7: filter.filter_l7.as_ref().map(|values| {
                let mut names: Vec<String> = values
                    .iter()
                    .map(|value| l7_name(*value).to_owned())
                    .collect();
                names.sort();
                names
            }),
            payload: filter
                .payload
                .iter()
                .map(|value| value.as_str().to_owned())
                .collect(),
            out_range: filter.out_range.clone(),
            in_range: filter.in_range.clone(),
        }
    }

    fn scope_description(&self) -> String {
        let proto = if self.proto == 0 { "tcp" } else { "udp" };
        let ports = if self.ports.is_empty() {
            "?".to_owned()
        } else {
            self.ports
                .iter()
                .map(|(lo, hi)| {
                    if lo == hi {
                        lo.to_string()
                    } else {
                        format!("{lo}-{hi}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        format!("{proto}/{ports}/l3={}", self.l3)
    }
}

fn l7_name(value: FilterL7) -> &'static str {
    value.as_str()
}

fn normalize_l3(value: Option<&str>) -> String {
    match value {
        None | Some("any") => "any".to_owned(),
        Some(other) => other.to_owned(),
    }
}

fn normalize_opt_list(value: Option<&Vec<String>>) -> Option<Vec<String>> {
    value.map(|items| {
        let mut normalized = items.clone();
        normalized.sort();
        normalized.dedup();
        normalized
    })
}

fn priority_rank(priority: FragmentPriority) -> u8 {
    match priority {
        FragmentPriority::High => 0,
        FragmentPriority::Normal => 1,
        FragmentPriority::Low => 2,
    }
}

fn fragment_applies_to_service(fragment: &FragmentDef, service: &str) -> bool {
    fragment.for_services.iter().any(|item| item == service)
        || fragment.tags.iter().any(|tag| tag == service)
        // Общие правила (тег `general`) применимы к любому целевому сервису.
        || fragment.tags.iter().any(|tag| tag == "general")
}

fn fragment_is_general(fragment: &FragmentDef) -> bool {
    fragment.for_services.iter().any(|item| item == "general")
        || fragment.tags.iter().any(|tag| tag == "general")
}

fn validate_recipe_header(recipe: &StrategyRecipe) -> Result<(), ComposeError> {
    if recipe.schema_version != RECIPE_SCHEMA_VERSION {
        return Err(ComposeError::UnsupportedSchema {
            version: recipe.schema_version,
        });
    }
    if let Some(id) = &recipe.id {
        if !perehod_common::is_valid_recipe_id(id) {
            return Err(ComposeError::InvalidRecipeId { id: id.clone() });
        }
    }
    if recipe.per_service.is_empty() {
        return Err(ComposeError::EmptyRecipe);
    }
    if recipe.per_service.len() > MAX_RECIPE_SERVICES {
        return Err(ComposeError::TooManyServices {
            count: recipe.per_service.len(),
            max: MAX_RECIPE_SERVICES,
        });
    }
    let refs = recipe.ref_count();
    if refs > MAX_RECIPE_REFS {
        return Err(ComposeError::TooManyRefs {
            count: refs,
            max: MAX_RECIPE_REFS,
        });
    }
    Ok(())
}

fn validate_recipe_service(service: &str, ctx: &ComposeContext) -> Result<(), ComposeError> {
    let is_protected = seed_services()
        .iter()
        .any(|item| item.id == service && item.policy.protected);
    if is_protected {
        return Err(ComposeError::ProtectedService {
            service: service.to_owned(),
        });
    }
    if service != "general" && !ctx.allowed_services.contains(service) {
        return Err(ComposeError::UnknownService {
            service: service.to_owned(),
        });
    }
    Ok(())
}

struct CandidateRule {
    priority_rank: u8,
    fragment_id: String,
    filter_index: usize,
    service_index: usize,
    ref_index: usize,
    service: String,
    filter: FilterSpec,
}

/// Собирает [`StrategyProfile`] из рецепта и библиотеки фрагментов.
///
/// Возвращает ошибку (в т.ч. при невалидном фрагменте/профиле, превышении
/// лимитов, protected-сервисе) — вызывающий откатывается на монолитный профиль.
pub fn compose_recipe(
    recipe: &StrategyRecipe,
    fragments: &[FragmentDef],
    ctx: &ComposeContext,
) -> Result<ComposedStrategy, ComposeError> {
    validate_recipe_header(recipe)?;
    let fragments_by_id: BTreeMap<&str, &FragmentDef> = fragments
        .iter()
        .map(|fragment| (fragment.id.as_str(), fragment))
        .collect();
    let mut warnings: Vec<String> = Vec::new();
    let mut rules: Vec<CandidateRule> = Vec::new();
    let mut unique_fragments: BTreeSet<String> = BTreeSet::new();
    let mut validated_fragments: BTreeSet<String> = BTreeSet::new();
    let mut included_services: Vec<String> = Vec::new();

    for (service_index, (service, refs)) in recipe.per_service.iter().enumerate() {
        validate_recipe_service(service, ctx)?;
        if refs.is_empty() {
            match ctx.missing_service_policy {
                MissingServicePolicy::Error => {
                    return Err(ComposeError::MissingFragmentsForService {
                        service: service.clone(),
                    });
                }
                MissingServicePolicy::Warn => {
                    warnings.push(format!(
                        "сервис «{service}» не содержит фрагментов — пропущен"
                    ));
                    continue;
                }
            }
        }
        included_services.push(service.clone());
        for (ref_index, item) in refs.iter().enumerate() {
            let Some(fragment) = fragments_by_id.get(item.fragment_id.as_str()).copied() else {
                return Err(ComposeError::UnknownFragment {
                    service: service.clone(),
                    fragment_id: item.fragment_id.clone(),
                });
            };
            if validated_fragments.insert(fragment.id.clone()) {
                validate_fragment(fragment, &ctx.validation).map_err(|error| {
                    ComposeError::InvalidFragment {
                        fragment_id: fragment.id.clone(),
                        reason: error.to_string(),
                    }
                })?;
            }
            unique_fragments.insert(fragment.id.clone());
            if unique_fragments.len() > MAX_COMPOSE_FRAGMENTS {
                return Err(ComposeError::TooManyFragments {
                    count: unique_fragments.len(),
                    max: MAX_COMPOSE_FRAGMENTS,
                });
            }
            if service != "general" && !fragment_applies_to_service(fragment, service) {
                warnings.push(format!(
                    "фрагмент «{}» не заявлен для сервиса «{service}» (for_services/tags) — включён по рецепту",
                    fragment.id
                ));
            }
            let effective_priority = item.effective_priority(fragment.priority);
            let rank = priority_rank(effective_priority);
            for (filter_index, filter) in fragment.filters.iter().enumerate() {
                rules.push(CandidateRule {
                    priority_rank: rank,
                    fragment_id: fragment.id.clone(),
                    filter_index,
                    service_index,
                    ref_index,
                    service: service.clone(),
                    filter: filter.clone(),
                });
            }
        }
    }

    if rules.is_empty() {
        return Err(ComposeError::NoFilters);
    }

    // Детерминированный порядок: приоритет → id фрагмента → порядок фильтра → порядок рецепта.
    rules.sort_by(|left, right| {
        left.priority_rank
            .cmp(&right.priority_rank)
            .then_with(|| left.fragment_id.cmp(&right.fragment_id))
            .then_with(|| left.filter_index.cmp(&right.filter_index))
            .then_with(|| left.service_index.cmp(&right.service_index))
            .then_with(|| left.ref_index.cmp(&right.ref_index))
    });

    let mut kept: Vec<(FilterIdentity, FilterSpec, String)> = Vec::new();
    let mut by_identity: BTreeMap<FilterIdentity, usize> = BTreeMap::new();
    let mut used_fragment_ids: Vec<String> = Vec::new();
    for rule in rules {
        let identity = FilterIdentity::from_filter(&rule.filter);
        if let Some(&position) = by_identity.get(&identity) {
            let (_, existing, existing_fragment) = &kept[position];
            if existing == &rule.filter {
                // Идентичное правило уже есть — дубликат не добавляем.
                continue;
            }
            warnings.push(format!(
                "конфликт фильтров {}: оставлен фрагмент «{}», отброшен «{}» (сервис «{}»)",
                identity.scope_description(),
                existing_fragment,
                rule.fragment_id,
                rule.service
            ));
            continue;
        }
        if !used_fragment_ids.contains(&rule.fragment_id) {
            used_fragment_ids.push(rule.fragment_id.clone());
        }
        by_identity.insert(identity.clone(), kept.len());
        kept.push((identity, rule.filter, rule.fragment_id));
    }

    if kept.is_empty() {
        return Err(ComposeError::NoFilters);
    }
    if kept.len() > PROFILE_MAX_FILTERS {
        return Err(ComposeError::TooManyFilters {
            count: kept.len(),
            max: PROFILE_MAX_FILTERS,
        });
    }

    let filters: Vec<FilterSpec> = kept.into_iter().map(|(_, filter, _)| filter).collect();
    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();
    for filter in &filters {
        match filter.proto {
            Protocol::Tcp => tcp_ports.extend(filter.ports.iter().copied()),
            Protocol::Udp => udp_ports.extend(filter.ports.iter().copied()),
        }
    }
    let services = included_services;
    let id =
        recipe
            .resolved_id(&used_fragment_ids)
            .ok_or_else(|| ComposeError::InvalidRecipeId {
                id: recipe.id.clone().unwrap_or_default(),
            })?;
    let title = recipe
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Композиция: {}", services.join(", ")));
    let profile = StrategyProfile {
        id,
        engine: "winws2".to_owned(),
        title,
        for_services: services,
        isp_hints: Vec::new(),
        capture: CaptureSpec {
            tcp_out: canonical_ports(&tcp_ports),
            udp_out: canonical_ports(&udp_ports),
        },
        filters,
        raw_args: None,
        schema_version: 2,
        app_filter: None,
    };
    validate(&profile, &ctx.validation)?;

    Ok(ComposedStrategy {
        profile,
        fragment_ids: used_fragment_ids,
        warnings,
    })
}

/// Собирает профиль рецепта в предпросмотре (argv с представительным корнем
/// движка [`PREVIEW_ENGINE_ROOT`]).
pub fn preview_argv(
    profile: &StrategyProfile,
    validation: &ValidationContext<'_>,
) -> Result<Vec<String>, ProfileError> {
    let command: CompiledCommand =
        compile(profile, Path::new(PREVIEW_ENGINE_ROOT), Some(validation))?;
    Ok(command.args)
}

fn group_key_for_fragment(fragment: &FragmentDef) -> String {
    let mut parts: Vec<String> = fragment
        .filters
        .iter()
        .map(|filter| {
            let identity = FilterIdentity::from_filter(filter);
            // Для группировки базового набора не учитываем payload/desync/out/in:
            // один слот = одна область фильтра (proto/ports/l3/hostlist/l7).
            format!(
                "{}|{:?}|{}|{:?}|{:?}|{:?}|{:?}",
                identity.proto,
                identity.ports,
                identity.l3,
                identity.hostlist,
                identity.hostlist_domains,
                identity.hostlist_exclude,
                identity.filter_l7
            )
        })
        .collect();
    parts.sort();
    parts.join(";")
}

fn applicable_for_service<'a>(
    fragments: &'a [FragmentDef],
    service: &str,
    bad: Option<&BTreeSet<String>>,
    ctx: &ComposeContext,
) -> Vec<&'a FragmentDef> {
    let valid: Vec<&FragmentDef> = fragments
        .iter()
        .filter(|fragment| validate_fragment(fragment, &ctx.validation).is_ok())
        .filter(|fragment| ctx.allow_experimental_ipv6 || !fragment.experimental_ipv6)
        .filter(|fragment| bad.map(|bad| !bad.contains(&fragment.id)).unwrap_or(true))
        .collect();
    let direct: Vec<&FragmentDef> = valid
        .iter()
        .copied()
        .filter(|fragment| fragment_applies_to_service(fragment, service))
        .collect();
    if !direct.is_empty() {
        return direct;
    }
    if service != "general" {
        return valid
            .into_iter()
            .filter(|fragment| fragment_is_general(fragment))
            .collect();
    }
    direct
}

/// Выбранные фрагменты по сервисам: сервис → (группа области фильтра → fragment id).
type ServiceSelection = BTreeMap<String, BTreeMap<String, String>>;

/// Слоты low-замен: `group_key||baseline_id` → лучший low-фрагмент.
type ReplacementSlots = BTreeMap<String, String>;

fn best_by_priority<'a>(items: &[&'a FragmentDef]) -> Option<&'a FragmentDef> {
    items.iter().copied().min_by(|left, right| {
        priority_rank(left.priority)
            .cmp(&priority_rank(right.priority))
            .then_with(|| left.id.cmp(&right.id))
    })
}

fn build_baseline_selection(
    targets: &[String],
    fragments: &[FragmentDef],
    ctx: &ComposeContext,
    bad: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> Option<(ServiceSelection, ReplacementSlots)> {
    let mut selection: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    // Слоты для low-замен: ключ `group_key||baseline_id` → лучший low-фрагмент.
    let mut slots: BTreeMap<String, String> = BTreeMap::new();
    for service in targets {
        let bad_for_service = bad.and_then(|map| map.get(service));
        let applicable = applicable_for_service(fragments, service, bad_for_service, ctx);
        if applicable.is_empty() {
            return None;
        }
        let mut groups: BTreeMap<String, Vec<&FragmentDef>> = BTreeMap::new();
        for fragment in applicable {
            groups
                .entry(group_key_for_fragment(fragment))
                .or_default()
                .push(fragment);
        }
        let mut chosen: BTreeMap<String, String> = BTreeMap::new();
        for (group_key, group_fragments) in groups {
            let non_low: Vec<&FragmentDef> = group_fragments
                .iter()
                .copied()
                .filter(|fragment| fragment.priority != FragmentPriority::Low)
                .collect();
            // Базовый набор — только high/normal; low-фрагменты попадают в
            // кандидатов как варианты замены, а не в baseline.
            let Some(best) = best_by_priority(&non_low) else {
                continue;
            };
            let low_alternatives: Vec<&FragmentDef> = group_fragments
                .iter()
                .copied()
                .filter(|fragment| fragment.priority == FragmentPriority::Low)
                .collect();
            if let Some(low) = best_by_priority(&low_alternatives) {
                if low.id != best.id {
                    let slot_key = format!("{group_key}||{}", best.id);
                    slots.entry(slot_key).or_insert_with(|| low.id.clone());
                }
            }
            chosen.insert(group_key, best.id.clone());
        }
        if chosen.is_empty() {
            return None;
        }
        selection.insert(service.clone(), chosen);
    }
    if selection.is_empty() {
        return None;
    }
    Some((selection, slots))
}

fn selection_to_per_service(
    selection: &ServiceSelection,
    fragments_by_id: &BTreeMap<&str, &FragmentDef>,
) -> BTreeMap<String, Vec<FragmentRef>> {
    let mut per_service = BTreeMap::new();
    for (service, groups) in selection {
        let mut ids: Vec<&str> = groups.values().map(String::as_str).collect();
        ids.sort_by(|left, right| {
            let left_rank = fragments_by_id
                .get(left)
                .map(|fragment| priority_rank(fragment.priority))
                .unwrap_or(u8::MAX);
            let right_rank = fragments_by_id
                .get(right)
                .map(|fragment| priority_rank(fragment.priority))
                .unwrap_or(u8::MAX);
            left_rank.cmp(&right_rank).then_with(|| left.cmp(right))
        });
        ids.dedup();
        per_service.insert(
            service.clone(),
            ids.into_iter().map(FragmentRef::new).collect(),
        );
    }
    per_service
}

fn apply_slot_replacement(
    selection: &ServiceSelection,
    slot_key: &str,
    low_id: &str,
) -> ServiceSelection {
    let (group_key, baseline_id) = match slot_key.split_once("||") {
        Some(parts) => parts,
        None => return selection.clone(),
    };
    let mut replaced = selection.clone();
    for groups in replaced.values_mut() {
        if let Some(current) = groups.get_mut(group_key) {
            if current == baseline_id {
                *current = low_id.to_owned();
            }
        }
    }
    replaced
}

fn push_candidate(
    results: &mut Vec<ComposedCandidate>,
    seen_ids: &mut BTreeSet<String>,
    selection: &ServiceSelection,
    fragments_by_id: &BTreeMap<&str, &FragmentDef>,
    fragments: &[FragmentDef],
    ctx: &ComposeContext,
) {
    let per_service = selection_to_per_service(selection, fragments_by_id);
    let recipe = StrategyRecipe::from_per_service(per_service);
    let Ok(composed) = compose_recipe(&recipe, fragments, ctx) else {
        return;
    };
    if !seen_ids.insert(composed.profile.id.clone()) {
        return;
    }
    let mut normalized = recipe;
    normalized.id = Some(composed.profile.id.clone());
    results.push(ComposedCandidate {
        recipe: normalized,
        profile: composed.profile,
        fragment_ids: composed.fragment_ids,
        warnings: composed.warnings,
    });
}

/// Строит 1–3 детерминированных кандидата-композиции для целевых сервисов:
/// базовый набор `high`/`normal` фрагментов по каждому сервису и до двух
/// вариантов с заменой слота на `low`-приоритетный фрагмент.
///
/// Фрагменты, не прошедшие валидацию, и фрагменты из `bad_fragments` для
/// сервиса пропускаются. Если для какого-либо целевого сервиса нет подходящих
/// фрагментов (даже `general`), кандидаты не строятся — вызывающий откатывается
/// на seed-профили.
pub fn compose_candidates(
    targets: &[String],
    fragments: &[FragmentDef],
    ctx: &ComposeContext,
    bad_fragments: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> Vec<ComposedCandidate> {
    let unique_targets: Vec<String> = {
        let mut seen = BTreeSet::new();
        targets
            .iter()
            .filter(|target| seen.insert((*target).clone()))
            .cloned()
            .collect()
    };
    if unique_targets.is_empty() {
        return Vec::new();
    }
    let Some((baseline_selection, slots)) =
        build_baseline_selection(&unique_targets, fragments, ctx, bad_fragments)
    else {
        return Vec::new();
    };
    let fragments_by_id: BTreeMap<&str, &FragmentDef> = fragments
        .iter()
        .map(|fragment| (fragment.id.as_str(), fragment))
        .collect();
    let mut results: Vec<ComposedCandidate> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    push_candidate(
        &mut results,
        &mut seen_ids,
        &baseline_selection,
        &fragments_by_id,
        fragments,
        ctx,
    );
    if results.is_empty() {
        return Vec::new();
    }
    for (slot_key, low_id) in slots.iter().take(2) {
        if results.len() >= 3 {
            break;
        }
        let variant = apply_slot_replacement(&baseline_selection, slot_key, low_id);
        if variant == baseline_selection {
            continue;
        }
        push_candidate(
            &mut results,
            &mut seen_ids,
            &variant,
            &fragments_by_id,
            fragments,
            ctx,
        );
    }
    results
}

/// Строит рецепт с переопределениями приоритетов (для отладочных/UI-сценариев).
pub fn recipe_with_priority(
    per_service: BTreeMap<String, Vec<FragmentRef>>,
    service: &str,
    fragment_id: &str,
    priority: FragmentPriority,
) -> StrategyRecipe {
    let mut recipe = StrategyRecipe::new();
    recipe.per_service = per_service;
    if let Some(refs) = recipe.per_service.get_mut(service) {
        for item in refs.iter_mut() {
            if item.fragment_id == fragment_id {
                item.overrides = Some(FragmentRefOverrides {
                    priority: Some(priority),
                });
            }
        }
    }
    recipe
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragments::seed_fragments;
    use perehod_common::{DesyncStep, OptsMap, PayloadType, PortSpec};
    use serde_json::Value;

    fn minimal_ctx() -> ComposeContext {
        let mut available = BTreeSet::new();
        available.insert("lists/list-general.txt".to_owned());
        available.insert("lists/list-google.txt".to_owned());
        available.insert("lists/list-exclude.txt".to_owned());
        let mut list_contents = BTreeMap::new();
        list_contents.insert(
            "lists/list-general.txt".to_owned(),
            vec!["example.com".to_owned()],
        );
        let ctx = ValidationContext {
            available_lists: available,
            list_contents,
            protected_domains: crate::dpi::PROTECTED_DOMAINS,
        };
        ComposeContext::new(ctx)
    }

    fn fragment_with(
        id: &str,
        priority: FragmentPriority,
        l3: Option<&str>,
        desync_type: &str,
    ) -> FragmentDef {
        let mut opts = OptsMap::new();
        opts.insert("blob", Value::String("tls_google".to_owned()));
        FragmentDef {
            schema_version: perehod_common::FRAGMENT_SCHEMA_VERSION,
            id: id.to_owned(),
            title: "Тест".to_owned(),
            description: "Тест".to_owned(),
            provenance: "unit-test".to_owned(),
            priority,
            tags: vec!["youtube".to_owned()],
            for_services: vec!["youtube".to_owned()],
            filters: vec![FilterSpec {
                proto: Protocol::Tcp,
                ports: vec![PortSpec::Port(443)],
                hostlist: Some(vec!["lists/list-google.txt".to_owned()]),
                hostlist_domains: None,
                hostlist_exclude: Some(vec!["lists/list-exclude.txt".to_owned()]),
                filter_l7: None,
                ipset: None,
                payload: vec![PayloadType::TlsClientHello],
                out_range: None,
                in_range: None,
                desync: vec![DesyncStep {
                    r#type: desync_type.to_owned(),
                    payload: None,
                    out_range: None,
                    in_range: None,
                    opts,
                }],
                l3: l3.map(str::to_owned),
            }],
            notes: None,
            experimental_ipv6: false,
        }
    }

    #[test]
    fn compose_minimal_recipe_with_priority_conflict() {
        let ctx = minimal_ctx();
        let fragments = vec![
            fragment_with("low-rule", FragmentPriority::Low, None, "multisplit"),
            fragment_with("high-rule", FragmentPriority::High, None, "fake"),
        ];
        let recipe = StrategyRecipe::from_per_service(BTreeMap::from([(
            "youtube".to_owned(),
            vec![FragmentRef::new("low-rule"), FragmentRef::new("high-rule")],
        )]));
        let composed = compose_recipe(&recipe, &fragments, &ctx).expect("композиция");
        assert_eq!(composed.profile.filters.len(), 1);
        assert_eq!(composed.profile.filters[0].desync[0].r#type, "fake");
        assert_eq!(composed.fragment_ids, vec!["high-rule".to_owned()]);
        assert!(composed
            .warnings
            .iter()
            .any(|warning| warning.contains("конфликт") && warning.contains("low-rule")));
    }

    #[test]
    fn seed_fragments_candidates_build() {
        let fragments = seed_fragments().expect("seed");
        let mut available = BTreeSet::new();
        for path in [
            "lists/list-general.txt",
            "lists/list-general-user.txt",
            "lists/list-google.txt",
            "lists/list-exclude.txt",
        ] {
            available.insert(path.to_owned());
        }
        let ctx = ComposeContext::new(ValidationContext {
            available_lists: available,
            list_contents: BTreeMap::new(),
            protected_domains: crate::dpi::PROTECTED_DOMAINS,
        });
        let targets = vec!["youtube".to_owned(), "discord".to_owned()];
        let candidates = compose_candidates(&targets, &fragments, &ctx, None);
        assert!(!candidates.is_empty());
        assert!(candidates.len() <= 3);
        for candidate in &candidates {
            assert!(candidate.profile.id.starts_with("composed-"));
            assert!(candidate.profile.filters.len() <= PROFILE_MAX_FILTERS);
        }
    }

    #[test]
    fn experimental_ipv6_fragments_are_skipped_until_ipv6_confirmed() {
        let mut ctx = minimal_ctx();
        let mut experimental = fragment_with(
            "youtube-v6-exp",
            FragmentPriority::High,
            Some("ipv6"),
            "multidisorder",
        );
        experimental.experimental_ipv6 = true;
        let normal = fragment_with("youtube-any", FragmentPriority::High, None, "fake");
        let fragments = vec![normal, experimental];
        let targets = vec!["youtube".to_owned()];
        let candidates = compose_candidates(&targets, &fragments, &ctx, None);
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|candidate| !candidate
            .fragment_ids
            .iter()
            .any(|id| id == "youtube-v6-exp")));
        // При подтверждённом рабочем IPv6 экспериментальный v6-фрагмент
        // попадает в базовый набор (отдельная группа фильтра l3=ipv6).
        ctx.allow_experimental_ipv6 = true;
        let candidates = compose_candidates(&targets, &fragments, &ctx, None);
        assert!(candidates.iter().any(|candidate| candidate
            .fragment_ids
            .iter()
            .any(|id| id == "youtube-v6-exp")));
    }
}
