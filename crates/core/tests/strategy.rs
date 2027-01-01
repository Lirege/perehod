//! Интеграционные тесты конструктора стратегий (M6.2, T6.2.3):
//! композиция фрагментов, конфликты/лимиты/валидация, детерминизм и
//! микро-подбор кандидатов.

mod support;

use std::collections::BTreeMap;

use perehod_common::{
    DesyncStep, FilterSpec, FragmentDef, FragmentPriority, FragmentRef, OptsMap, PayloadType,
    PortSpec, Protocol, StrategyRecipe, FRAGMENT_SCHEMA_VERSION,
};
use perehod_core::dpi::{compile, validate};
use perehod_core::fragments::seed_fragments;
use perehod_core::strategy::{
    compose_candidates, compose_recipe, ComposeContext, ComposeError, MissingServicePolicy,
};
use serde_json::{json, Value};
use support::{engine_root, seeds_ctx};

fn ctx() -> ComposeContext {
    ComposeContext::new(seeds_ctx())
}

fn fake_desync(blob: &str, repeats: i64) -> Vec<DesyncStep> {
    let mut opts = OptsMap::new();
    opts.insert("blob", Value::String(blob.to_owned()));
    opts.insert("repeats", Value::from(repeats));
    vec![DesyncStep {
        r#type: "fake".to_owned(),
        payload: None,
        out_range: None,
        in_range: None,
        opts,
    }]
}

fn filter_with_domain(domain: &str, blob: &str, repeats: i64, l3: Option<&str>) -> FilterSpec {
    FilterSpec {
        proto: Protocol::Tcp,
        ports: vec![PortSpec::Port(443)],
        hostlist: None,
        hostlist_domains: Some(vec![domain.to_owned()]),
        hostlist_exclude: Some(vec!["lists/list-exclude.txt".to_owned()]),
        filter_l7: None,
        ipset: None,
        payload: vec![PayloadType::TlsClientHello],
        out_range: None,
        in_range: None,
        desync: fake_desync(blob, repeats),
        l3: l3.map(str::to_owned),
    }
}

fn fragment_with_filters(
    id: &str,
    priority: FragmentPriority,
    service: &str,
    filters: Vec<FilterSpec>,
) -> FragmentDef {
    FragmentDef {
        schema_version: FRAGMENT_SCHEMA_VERSION,
        id: id.to_owned(),
        title: "Тестовый фрагмент".to_owned(),
        description: "Описание тестового фрагмента".to_owned(),
        provenance: "unit-test".to_owned(),
        priority,
        tags: vec![service.to_owned()],
        for_services: vec![service.to_owned()],
        filters,
        notes: None,
        experimental_ipv6: false,
    }
}

fn recipe_for(service: &str, fragment_ids: &[&str]) -> StrategyRecipe {
    StrategyRecipe::from_per_service(BTreeMap::from([(
        service.to_owned(),
        fragment_ids
            .iter()
            .map(|id| FragmentRef::new(*id))
            .collect(),
    )]))
}

#[test]
fn compose_seed_fragments_for_youtube_discord_twitch() {
    let fragments = seed_fragments().expect("seed-фрагменты");
    let recipe = StrategyRecipe::from_per_service(BTreeMap::from([
        (
            "youtube".to_owned(),
            vec![
                FragmentRef::new("general-tls-fake-tls-alt3"),
                FragmentRef::new("youtube-tls-zero-multidisorder"),
            ],
        ),
        (
            "discord".to_owned(),
            vec![
                FragmentRef::new("general-tls-fake-tls-alt3"),
                FragmentRef::new("discord-media-fake-tls"),
            ],
        ),
        (
            "twitch".to_owned(),
            vec![FragmentRef::new("general-tls-fake-tls-alt3")],
        ),
    ]));
    let composed = compose_recipe(&recipe, &fragments, &ctx()).expect("композиция");
    // Общий фильтр general-tls-fake-tls-alt3 не дублируется между сервисами.
    assert_eq!(composed.profile.filters.len(), 3);
    assert_eq!(
        composed.profile.for_services,
        vec![
            "discord".to_owned(),
            "twitch".to_owned(),
            "youtube".to_owned()
        ]
    );
    assert_eq!(composed.profile.engine, "winws2");
    assert_eq!(composed.profile.schema_version, 2);
    assert!(composed.profile.raw_args.is_none());
    assert!(composed.warnings.is_empty(), "{:?}", composed.warnings);
    // Provenance в детерминированном порядке: приоритет (high), затем id.
    assert_eq!(
        composed.fragment_ids,
        vec![
            "discord-media-fake-tls".to_owned(),
            "general-tls-fake-tls-alt3".to_owned(),
            "youtube-tls-zero-multidisorder".to_owned(),
        ]
    );
    // Идентификатор детерминирован и валиден.
    assert!(composed.profile.id.starts_with("composed-"));
    assert_eq!(composed.profile.id.len(), "composed-".len() + 8);
    let again = compose_recipe(&recipe, &fragments, &ctx()).expect("повторная композиция");
    assert_eq!(again, composed);

    // Профиль валиден и компилируется в argv с правилами всех сервисов.
    let ctx = seeds_ctx();
    validate(&composed.profile, &ctx).expect("валидация профиля");
    let command = compile(&composed.profile, &engine_root(), Some(&ctx)).expect("компиляция");
    let joined = command.args.join(" ");
    assert!(joined.contains("--hostlist-domains=discord.media"));
    assert!(joined.contains("list-google.txt"));
    assert!(joined.contains("list-general.txt"));
    assert!(!joined.contains("--wf-l3"));
    assert!(!joined.contains("--ipset"));
    assert_eq!(command.args.last().map(String::as_str), Some("--new"));
}

#[test]
fn v6_filter_compiles_before_any_even_with_lower_priority() {
    let fragments = vec![
        fragment_with_filters(
            "any-high",
            FragmentPriority::High,
            "youtube",
            vec![filter_with_domain("example.com", "tls_google", 5, None)],
        ),
        fragment_with_filters(
            "v6-low",
            FragmentPriority::Low,
            "youtube",
            vec![filter_with_domain(
                "example.org",
                "tls_google",
                5,
                Some("ipv6"),
            )],
        ),
    ];
    let recipe = recipe_for("youtube", &["v6-low", "any-high"]);
    let composed = compose_recipe(&recipe, &fragments, &ctx()).expect("композиция");
    assert_eq!(composed.profile.filters.len(), 2);
    // Порядок в профиле: high раньше low.
    assert!(composed.profile.filters[0].l3.is_none());
    assert_eq!(composed.profile.filters[1].l3.as_deref(), Some("ipv6"));
    let ctx = seeds_ctx();
    let command = compile(&composed.profile, &engine_root(), Some(&ctx)).expect("компиляция");
    let names: Vec<usize> = command
        .args
        .iter()
        .enumerate()
        .filter(|(_, arg)| arg.starts_with("--name="))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(names.len(), 2);
    // Компилятор ставит v6-фильтр первым (между первым и вторым --name).
    let first_filter = &command.args[names[0]..names[1]];
    assert!(
        first_filter.iter().any(|arg| arg == "--filter-l3=ipv6"),
        "v6-фильтр должен компилироваться раньше any: {:?}",
        command.args
    );
}

#[test]
fn conflict_chooses_higher_priority_with_warning_and_identical_is_deduped() {
    let fragments = vec![
        fragment_with_filters(
            "a-low",
            FragmentPriority::Low,
            "youtube",
            vec![filter_with_domain("example.com", "tls_google2", 5, None)],
        ),
        fragment_with_filters(
            "b-high",
            FragmentPriority::High,
            "youtube",
            vec![filter_with_domain("example.com", "tls_google", 5, None)],
        ),
        fragment_with_filters(
            "dup-one",
            FragmentPriority::Normal,
            "youtube",
            vec![filter_with_domain("example.org", "zero4", 6, None)],
        ),
        fragment_with_filters(
            "dup-two",
            FragmentPriority::Normal,
            "youtube",
            vec![filter_with_domain("example.org", "zero4", 6, None)],
        ),
    ];
    // Конфликт: одинаковый фильтр (tcp/443/domain example.com), разный desync.
    let recipe = recipe_for("youtube", &["a-low", "b-high"]);
    let composed = compose_recipe(&recipe, &fragments, &ctx()).expect("композиция");
    assert_eq!(composed.profile.filters.len(), 1);
    let opts = composed.profile.filters[0].desync[0].opts.get("blob");
    assert_eq!(opts, Some(&json!("tls_google")));
    assert_eq!(composed.fragment_ids, vec!["b-high".to_owned()]);
    assert!(
        composed
            .warnings
            .iter()
            .any(|warning| warning.contains("конфликт") && warning.contains("a-low")),
        "{:?}",
        composed.warnings
    );
    // Детерминизм при обратном порядке ссылок рецепта.
    let reversed = recipe_for("youtube", &["b-high", "a-low"]);
    let composed_rev = compose_recipe(&reversed, &fragments, &ctx()).expect("композиция");
    assert_eq!(composed_rev.profile.filters, composed.profile.filters);
    assert_eq!(composed_rev.profile.id, composed.profile.id);

    // Идентичные правила дедуплицируются без предупреждения о конфликте.
    let dup_recipe = recipe_for("youtube", &["dup-one", "dup-two"]);
    let dup = compose_recipe(&dup_recipe, &fragments, &ctx()).expect("дедуп");
    assert_eq!(dup.profile.filters.len(), 1);
    assert_eq!(dup.fragment_ids, vec!["dup-one".to_owned()]);
    assert!(dup
        .warnings
        .iter()
        .all(|warning| !warning.contains("конфликт")));
}

#[test]
fn limits_reject_too_many_fragments_filters_and_refs() {
    // 33 уникальных фрагмента > MAX_COMPOSE_FRAGMENTS (32).
    let mut many_fragments = Vec::new();
    for index in 0..33 {
        let domain = format!("example{index}.com");
        many_fragments.push(fragment_with_filters(
            &format!("frag-{index:02}"),
            FragmentPriority::Normal,
            "youtube",
            vec![filter_with_domain(&domain, "tls_google", 5, None)],
        ));
    }
    let refs: Vec<FragmentRef> = (0..33)
        .map(|index| FragmentRef::new(format!("frag-{index:02}")))
        .collect();
    let recipe = StrategyRecipe::from_per_service(BTreeMap::from([("youtube".to_owned(), refs)]));
    let err = compose_recipe(&recipe, &many_fragments, &ctx()).unwrap_err();
    assert!(
        matches!(err, ComposeError::TooManyFragments { count: 33, max: 32 }),
        "{err}"
    );

    // 5 фрагментов × 7 фильтров = 35 > PROFILE_MAX_FILTERS (32).
    let mut wide_fragments = Vec::new();
    for frag_index in 0..5 {
        let mut filters = Vec::new();
        for filter_index in 0..7 {
            let domain = format!("wide{}-{}.example", frag_index, filter_index);
            filters.push(filter_with_domain(&domain, "tls_google", 5, None));
        }
        wide_fragments.push(fragment_with_filters(
            &format!("wide-{frag_index}"),
            FragmentPriority::Normal,
            "youtube",
            filters,
        ));
    }
    let wide_recipe = recipe_for(
        "youtube",
        &["wide-0", "wide-1", "wide-2", "wide-3", "wide-4"],
    );
    let err = compose_recipe(&wide_recipe, &wide_fragments, &ctx()).unwrap_err();
    assert!(
        matches!(err, ComposeError::TooManyFilters { count: 35, max: 32 }),
        "{err}"
    );

    // 65 ссылок > MAX_RECIPE_REFS (64) — отклоняется до разбора.
    let repeated: Vec<FragmentRef> = (0..65).map(|_| FragmentRef::new("wide-0")).collect();
    let recipe =
        StrategyRecipe::from_per_service(BTreeMap::from([("youtube".to_owned(), repeated)]));
    let err = compose_recipe(&recipe, &wide_fragments, &ctx()).unwrap_err();
    assert!(
        matches!(err, ComposeError::TooManyRefs { count: 65, max: 64 }),
        "{err}"
    );
}

#[test]
fn invalid_fragments_and_services_are_rejected() {
    let seed_ctx = ctx();
    let seed = seed_fragments().expect("seed");

    // Неизвестный фрагмент.
    let recipe = recipe_for("youtube", &["does-not-exist"]);
    let err = compose_recipe(&recipe, &seed, &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::UnknownFragment { ref fragment_id, .. } if fragment_id == "does-not-exist"),
        "{err}"
    );

    // Неизвестный сервис и protected-сервис.
    let unknown_service = StrategyRecipe::from_per_service(BTreeMap::from([(
        "unknown-service".to_owned(),
        vec![FragmentRef::new("general-tls-fake-tls-alt3")],
    )]));
    let err = compose_recipe(&unknown_service, &seed, &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::UnknownService { ref service } if service == "unknown-service"),
        "{err}"
    );
    let protected_service = StrategyRecipe::from_per_service(BTreeMap::from([(
        "github".to_owned(),
        vec![FragmentRef::new("general-tls-fake-tls-alt3")],
    )]));
    let err = compose_recipe(&protected_service, &seed, &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::ProtectedService { ref service } if service == "github"),
        "{err}"
    );

    // Невалидный фрагмент: неизвестный blob.
    let bad_blob = fragment_with_filters(
        "bad-blob",
        FragmentPriority::Normal,
        "youtube",
        vec![filter_with_domain("example.com", "not_a_blob", 5, None)],
    );
    let recipe = recipe_for("youtube", &["bad-blob"]);
    let err = compose_recipe(&recipe, &[bad_blob], &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::InvalidFragment { ref fragment_id, ref reason } if fragment_id == "bad-blob" && reason.contains("неизвестный blob")),
        "{err}"
    );

    // ipset запрещён валидатором core::dpi.
    let mut ipset_filter = filter_with_domain("example.com", "tls_google", 5, None);
    ipset_filter.ipset = Some(json!({"file": "lists/ipset-all.txt"}));
    let bad_ipset = fragment_with_filters(
        "bad-ipset",
        FragmentPriority::Normal,
        "youtube",
        vec![ipset_filter],
    );
    let recipe = recipe_for("youtube", &["bad-ipset"]);
    let err = compose_recipe(&recipe, &[bad_ipset], &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::InvalidFragment { ref reason, .. } if reason.contains("ipset")),
        "{err}"
    );

    // protected-домен запрещён.
    let bad_protected = fragment_with_filters(
        "bad-protected",
        FragmentPriority::Normal,
        "youtube",
        vec![filter_with_domain("github.com", "tls_google", 5, None)],
    );
    let recipe = recipe_for("youtube", &["bad-protected"]);
    let err = compose_recipe(&recipe, &[bad_protected], &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::InvalidFragment { ref reason, .. } if reason.contains("protected")),
        "{err}"
    );

    // Пустой сервис: ошибка по умолчанию, предупреждение по политике Warn.
    let empty_youtube =
        StrategyRecipe::from_per_service(BTreeMap::from([("youtube".to_owned(), Vec::new())]));
    let err = compose_recipe(&empty_youtube, &seed, &seed_ctx).unwrap_err();
    assert!(
        matches!(err, ComposeError::MissingFragmentsForService { ref service } if service == "youtube"),
        "{err}"
    );
    let mixed = StrategyRecipe::from_per_service(BTreeMap::from([
        (
            "discord".to_owned(),
            vec![FragmentRef::new("discord-media-fake-tls")],
        ),
        ("youtube".to_owned(), Vec::new()),
    ]));
    let err = compose_recipe(&mixed, &seed, &seed_ctx).unwrap_err();
    assert!(matches!(
        err,
        ComposeError::MissingFragmentsForService { .. }
    ));
    let warn_ctx =
        ComposeContext::new(seeds_ctx()).with_missing_service_policy(MissingServicePolicy::Warn);
    let composed = compose_recipe(&mixed, &seed, &warn_ctx).expect("Warn-политика");
    assert_eq!(composed.profile.for_services, vec!["discord".to_owned()]);
    assert!(
        composed
            .warnings
            .iter()
            .any(|warning| warning.contains("youtube") && warning.contains("пропущен")),
        "{:?}",
        composed.warnings
    );

    // Явный невалидный id рецепта.
    let mut bad_id = recipe_for("youtube", &["youtube-tls-zero-multidisorder"]);
    bad_id.id = Some("Bad ID".to_owned());
    let err = compose_recipe(&bad_id, &seed, &seed_ctx).unwrap_err();
    assert!(matches!(err, ComposeError::InvalidRecipeId { .. }), "{err}");
    // Явный валидный id используется как id профиля.
    let mut explicit = recipe_for("youtube", &["youtube-tls-zero-multidisorder"]);
    explicit.id = Some("my-recipe-1".to_owned());
    let composed = compose_recipe(&explicit, &seed, &seed_ctx).expect("явный id");
    assert_eq!(composed.profile.id, "my-recipe-1");
}

#[test]
fn recipe_id_depends_on_composition_and_fragments_order_does_not_matter() {
    let fragments = seed_fragments().expect("seed");
    let recipe_a = recipe_for("youtube", &["youtube-tls-zero-multidisorder"]);
    let recipe_b = recipe_for("youtube", &["general-tls-fake-tls-alt3"]);
    let a = compose_recipe(&recipe_a, &fragments, &ctx()).expect("a");
    let b = compose_recipe(&recipe_b, &fragments, &ctx()).expect("b");
    assert_ne!(a.profile.id, b.profile.id);
    assert!(a.profile.id.starts_with("composed-"));
    assert!(b.profile.id.starts_with("composed-"));
    // Другой порядок фрагментов в библиотеке не меняет результат.
    let mut reversed = fragments.clone();
    reversed.reverse();
    let a_rev = compose_recipe(&recipe_a, &reversed, &ctx()).expect("a rev");
    assert_eq!(a, a_rev);
}

#[test]
fn compose_candidates_builds_baseline_and_low_variants_for_targets() {
    let fragments = seed_fragments().expect("seed");
    let seed_ctx = ctx();
    let targets = vec![
        "youtube".to_owned(),
        "discord".to_owned(),
        "twitch".to_owned(),
    ];
    let candidates = compose_candidates(&targets, &fragments, &seed_ctx, None);
    assert!(
        (1..=3).contains(&candidates.len()),
        "ожидается 1..=3 кандидата, есть {}",
        candidates.len()
    );
    let mut ids = Vec::new();
    for candidate in &candidates {
        assert!(candidate.recipe.id.is_some());
        assert!(candidate.profile.id.starts_with("composed-"));
        assert_eq!(
            candidate.recipe.id.as_deref(),
            Some(candidate.profile.id.as_str())
        );
        assert!(
            ids.iter().all(|id| id != &candidate.profile.id),
            "id уникальны"
        );
        ids.push(candidate.profile.id.clone());
        validate(&candidate.profile, &seed_ctx.validation).expect("валидный профиль");
    }
    let baseline = &candidates[0];
    for expected in [
        "general-tls-fake-tls-alt3",
        "youtube-tls-zero-multidisorder",
        "discord-media-fake-tls",
        "discord-voice-basic",
        "quic-general-alt",
    ] {
        assert!(
            baseline.fragment_ids.iter().any(|id| id == expected),
            "в базовом кандидате нет {expected}: {:?}",
            baseline.fragment_ids
        );
    }
    let priority_of = |id: &str| {
        fragments
            .iter()
            .find(|fragment| fragment.id == id)
            .map(|fragment| fragment.priority)
            .expect("фрагмент")
    };
    assert!(baseline
        .fragment_ids
        .iter()
        .all(|id| priority_of(id) != FragmentPriority::Low));
    assert!(candidates.len() >= 2, "ожидается вариант с low-заменой");
    assert!(candidates[1..].iter().any(|candidate| candidate
        .fragment_ids
        .iter()
        .any(|id| priority_of(id) == FragmentPriority::Low)));

    // Детерминизм при другом порядке библиотеки и целей.
    let mut reversed = fragments.clone();
    reversed.reverse();
    let mut reversed_targets = targets.clone();
    reversed_targets.reverse();
    let again = compose_candidates(&reversed_targets, &reversed, &seed_ctx, None);
    let ids_again: Vec<String> = again
        .iter()
        .map(|candidate| candidate.profile.id.clone())
        .collect();
    assert_eq!(ids_again, ids);

    // Исключённые bad_fragments не попадают в кандидатов, состав меняется.
    let mut bad = BTreeMap::new();
    bad.insert(
        "youtube".to_owned(),
        ["youtube-tls-zero-multidisorder".to_owned()]
            .into_iter()
            .collect(),
    );
    let filtered = compose_candidates(&targets, &fragments, &seed_ctx, Some(&bad));
    assert!(!filtered.is_empty());
    for candidate in &filtered {
        assert!(!candidate
            .fragment_ids
            .contains(&"youtube-tls-zero-multidisorder".to_owned()));
        for refs in candidate.recipe.per_service.values() {
            assert!(refs
                .iter()
                .all(|item| item.fragment_id != "youtube-tls-zero-multidisorder"));
        }
    }
    assert_ne!(filtered[0].profile.id, baseline.profile.id);

    // Без целей или без подходящих фрагментов кандидатов нет (fallback на seed).
    assert!(compose_candidates(&[], &fragments, &seed_ctx, None).is_empty());
    assert!(compose_candidates(&["youtube".to_owned()], &[], &seed_ctx, None).is_empty());
    // Сервис без фрагментов вообще (даже general) → кандидатов нет.
    let only_unknown_fragments = [fragment_with_filters(
        "only-for-twitch",
        FragmentPriority::High,
        "twitch",
        vec![filter_with_domain("example.com", "tls_google", 5, None)],
    )];
    assert!(compose_candidates(
        &["youtube".to_owned()],
        &only_unknown_fragments,
        &seed_ctx,
        None
    )
    .is_empty());
}

#[test]
fn compose_candidates_skip_invalid_fragments_and_keep_general_fallback() {
    // Невалидный фрагмент не должен ломать генерацию кандидатов: он отсеивается
    // проверкой validate_fragment; общий (general) фрагмент работает для twitch.
    let mut invalid = fragment_with_filters(
        "broken-youtube",
        FragmentPriority::High,
        "youtube",
        vec![filter_with_domain("example.com", "not_a_blob", 5, None)],
    );
    invalid.title = "Битый фрагмент".to_owned();
    let mut general = fragment_with_filters(
        "general-ok",
        FragmentPriority::High,
        "general",
        vec![filter_with_domain("example.org", "tls_google", 5, None)],
    );
    general.for_services = vec!["general".to_owned()];
    general.tags = vec!["general".to_owned()];
    let candidates = compose_candidates(&["twitch".to_owned()], &[invalid, general], &ctx(), None);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].fragment_ids, vec!["general-ok".to_owned()]);
    assert_eq!(
        candidates[0].profile.for_services,
        vec!["twitch".to_owned()]
    );
}
