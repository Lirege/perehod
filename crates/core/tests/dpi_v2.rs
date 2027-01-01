mod support;

use perehod_common::{AppFilter, DesyncStep, OptsMap, StrategyProfile};
use perehod_core::dpi::{compile, validate, ProfileError, APP_FILTER_MAX_PROCESSES};
use serde_json::{json, Value};
use support::*;

fn lua_init(root: &std::path::Path, file: &str) -> String {
    format!("--lua-init=@{}", root.join("lua").join(file).display())
}

fn app_profile(mode: &str, processes: &[&str], unknown: Option<&str>) -> StrategyProfile {
    let mut profile = base_profile();
    profile.id = "app-test".to_owned();
    profile.schema_version = 2;
    profile.app_filter = Some(AppFilter {
        mode: mode.to_owned(),
        processes: processes.iter().map(|p| (*p).to_owned()).collect(),
        unknown: unknown.map(str::to_owned),
    });
    profile
}

fn step_with_typed_options(step_type: &str, opts: &[(&str, Value)]) -> DesyncStep {
    let mut map = OptsMap::new();
    for (key, value) in opts {
        map.insert(*key, value.clone());
    }
    step_with_opts(step_type, map)
}

#[test]
fn old_profiles_without_new_fields_are_valid_schema_v1() {
    for id in SEED_PROFILE_IDS {
        let profile = load_seed_profile(id);
        assert_eq!(profile.schema_version, 1, "{id}");
        assert!(profile.app_filter.is_none(), "{id}");
        assert!(
            profile.filters.iter().all(|filter| filter.l3.is_none()),
            "{id}"
        );
        validate(&profile, &seeds_ctx()).unwrap_or_else(|err| panic!("{id}: {err}"));
    }
    let value: Value = serde_json::from_str(
        &std::fs::read_to_string(seed_profiles_dir().join("general.json")).unwrap(),
    )
    .unwrap();
    assert!(value.get("schema_version").is_none());
    let profile = load_seed_profile("general");
    let roundtrip = serde_json::to_value(&profile).unwrap();
    assert_eq!(
        roundtrip, value,
        "старый профиль не должен обрастать новыми полями"
    );
}

#[test]
fn schema_version_validation() {
    let ctx = seeds_ctx();
    let mut profile = base_profile();
    profile.schema_version = 2;
    validate(&profile, &ctx).expect("схема 2 валидна");

    for bad in [0u32, 3, 99] {
        profile.schema_version = bad;
        let err = validate(&profile, &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::UnsupportedSchemaVersion { version } if version == bad),
            "{err}"
        );
    }
}

#[test]
fn l3_ipv6_filter_emits_filter_l3_and_v6_filters_come_first() {
    let root = engine_root();
    let json = r#"{
      "schema_version": 2,
      "id": "v6-order",
      "engine": "winws2",
      "title": "V6 order",
      "for_services": ["general"],
      "isp_hints": [],
      "capture": {"tcp_out": [443, 8443], "udp_out": []},
      "filters": [
        {
          "proto": "tcp", "ports": [443], "l3": "ipv6",
          "hostlist": ["lists/list-google.txt"], "hostlist_exclude": ["lists/list-exclude.txt"],
          "payload": ["tls_client_hello"],
          "desync": [{"type": "fake", "opts": {"blob": "fake_default_tls", "ip6_ttl": 3}}]
        },
        {
          "proto": "tcp", "ports": [8443],
          "hostlist": ["lists/list-general.txt"], "hostlist_exclude": ["lists/list-exclude.txt"],
          "payload": ["tls_client_hello"],
          "desync": [{"type": "fake", "opts": {"blob": "tls_google"}}]
        },
        {
          "proto": "tcp", "ports": [443], "l3": "ipv6",
          "hostlist": ["lists/list-general.txt"], "hostlist_exclude": ["lists/list-exclude.txt"],
          "payload": ["tls_client_hello"],
          "desync": [{"type": "fake", "opts": {"blob": "tls_google", "ip6_ttl": 5}}]
        }
      ],
      "raw_args": null
    }"#;
    let profile: StrategyProfile = serde_json::from_str(json).unwrap();
    let ctx = seeds_ctx();
    validate(&profile, &ctx).expect("v2 профиль с l3 валиден");
    let by_ctx = compile(&profile, &root, Some(&ctx)).unwrap();
    let by_none = compile(&profile, &root, None).unwrap();
    assert_eq!(by_ctx, by_none);
    assert!(
        !by_ctx.args.iter().any(|arg| arg.contains("--wf-l3")),
        "глобальный --wf-l3 не должен эмититься"
    );

    let expected = vec![
        "--wf-tcp-out=443,8443".to_owned(),
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        "--name=v6-order-1".to_owned(),
        "--filter-tcp=443".to_owned(),
        "--filter-l3=ipv6".to_owned(),
        format!("--hostlist={}", list_path(&root, "lists/list-google.txt")),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/list-exclude.txt")
        ),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/protected-exclude.txt")
        ),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=fake_default_tls:ip6_ttl=3".to_owned(),
        "--new".to_owned(),
        "--name=v6-order-2".to_owned(),
        "--filter-tcp=443".to_owned(),
        "--filter-l3=ipv6".to_owned(),
        format!("--hostlist={}", list_path(&root, "lists/list-general.txt")),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/list-exclude.txt")
        ),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/protected-exclude.txt")
        ),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=tls_google:ip6_ttl=5".to_owned(),
        "--new".to_owned(),
        "--name=v6-order-3".to_owned(),
        "--filter-tcp=8443".to_owned(),
        format!("--hostlist={}", list_path(&root, "lists/list-general.txt")),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/list-exclude.txt")
        ),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/protected-exclude.txt")
        ),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--new".to_owned(),
    ];
    assert_eq!(by_ctx.args, expected);
}

#[test]
fn l3_ipv4_and_any_and_invalid_values() {
    let ctx = seeds_ctx();
    let root = engine_root();

    let mut profile = base_profile();
    profile.filters[0].l3 = Some("ipv4".to_owned());
    let command = compile(&profile, &root, Some(&ctx)).unwrap();
    assert!(command.args.contains(&"--filter-l3=ipv4".to_owned()));

    let mut profile = base_profile();
    profile.filters[0].l3 = Some("any".to_owned());
    validate(&profile, &ctx).unwrap();
    let command = compile(&profile, &root, None).unwrap();
    assert!(!command
        .args
        .iter()
        .any(|arg| arg.starts_with("--filter-l3=")));

    let command = compile(&base_profile(), &root, None).unwrap();
    assert!(!command
        .args
        .iter()
        .any(|arg| arg.starts_with("--filter-l3=")));

    let mut profile = base_profile();
    profile.filters[0].l3 = Some("ipv5".to_owned());
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::InvalidL3 { index: 1, ref value } if value == "ipv5"),
        "{err}"
    );
    assert!(matches!(
        compile(&profile, &root, None).unwrap_err(),
        ProfileError::InvalidL3 { .. }
    ));
}

#[test]
fn ip_ttl_ip6_ttl_ranges_and_l3_compatibility() {
    let ctx = seeds_ctx();

    for key in ["ip_ttl", "ip6_ttl"] {
        for good in [1i64, 64, 255] {
            validate(&profile_with_opt(key, json!(good)), &ctx)
                .unwrap_or_else(|err| panic!("{key}={good}: {err}"));
        }
        for bad in [0i64, 256, -1] {
            let err = validate(&profile_with_opt(key, json!(bad)), &ctx).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::OptOutOfRange { key: ref k, min: 1, max: 255, .. }
                        if k.as_str() == key
                ),
                "{key}={bad}: {err}"
            );
        }
        for bad in [json!("3"), json!(3.5), json!(true)] {
            let err = validate(&profile_with_opt(key, bad.clone()), &ctx).unwrap_err();
            assert!(
                matches!(err, ProfileError::InvalidOptValue { key: ref k, .. } if k.as_str() == key),
                "{key}={bad}: {err}"
            );
        }
    }

    // ip_ttl допустим для ipv4 и any, но не для ipv6.
    let mut profile = profile_with_opt("ip_ttl", json!(64));
    profile.filters[0].l3 = Some("ipv4".to_owned());
    validate(&profile, &ctx).expect("ip_ttl на ipv4 валиден");
    let root = engine_root();
    let command = compile(&profile, &root, None).unwrap();
    assert!(command
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=fake:ip_ttl=64"));
    profile.filters[0].l3 = Some("ipv6".to_owned());
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            ProfileError::IncompatibleOptWithL3 { ref key, ref l3, .. }
                if key == "ip_ttl" && l3 == "ipv6"
        ),
        "{err}"
    );

    // ip_id запрещён для ipv6.
    let mut profile = profile_with_opt("ip_id", json!("zero"));
    profile.filters[0].l3 = Some("ipv6".to_owned());
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            ProfileError::IncompatibleOptWithL3 { ref key, ref l3, .. }
                if key == "ip_id" && l3 == "ipv6"
        ),
        "{err}"
    );

    // ip6_ttl допустим для ipv6, но не для ipv4.
    let mut profile = profile_with_opt("ip6_ttl", json!(64));
    profile.filters[0].l3 = Some("ipv6".to_owned());
    validate(&profile, &ctx).expect("ip6_ttl на ipv6 валиден");
    profile.filters[0].l3 = Some("ipv4".to_owned());
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            ProfileError::IncompatibleOptWithL3 { ref key, ref l3, .. }
                if key == "ip6_ttl" && l3 == "ipv4"
        ),
        "{err}"
    );

    // tcp_ts не IPv4-специфичен и для ipv6 разрешён.
    let mut profile = profile_with_opt("tcp_ts", json!(-600000));
    profile.filters[0].l3 = Some("ipv6".to_owned());
    validate(&profile, &ctx).expect("tcp_ts на ipv6 допустим");

    // any допускает оба TTL.
    let mut opts = OptsMap::new();
    opts.insert("ip_ttl", json!(64));
    opts.insert("ip6_ttl", json!(64));
    let mut profile = profile_with_step(step_with_opts("fake", opts));
    profile.filters[0].l3 = Some("any".to_owned());
    validate(&profile, &ctx).expect("ip_ttl+ip6_ttl на any валидны");
}

#[test]
fn sld_marker_midhost_and_tcp_md5_options() {
    let ctx = seeds_ctx();
    let root = engine_root();

    let mut opts = OptsMap::new();
    opts.insert("pos", json!(["sld", "sld+3", "endhost-1"]));
    opts.insert("seqovl", json!(600));
    opts.insert("seqovl_pattern", json!("tls_google3"));
    opts.insert("ip_id", json!("zero"));
    let profile = profile_with_step(step_with_opts("multisplit", opts));
    validate(&profile, &ctx).expect("маркер sld валиден");
    let command = compile(&profile, &root, None).unwrap();
    let desync: Vec<&str> = command
        .args
        .iter()
        .filter(|arg| arg.starts_with("--lua-desync="))
        .map(String::as_str)
        .collect();
    assert_eq!(
        desync,
        vec![
            "--lua-desync=multisplit:pos=sld+0,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero"
        ]
    );

    let mut opts = OptsMap::new();
    opts.insert("pos", json!("sld"));
    let command = compile(
        &profile_with_step(step_with_opts("fake", opts)),
        &root,
        None,
    )
    .unwrap();
    assert!(command
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=fake:pos=sld+0"));

    let mut bad_pos = OptsMap::new();
    bad_pos.insert("pos", json!("sld-1"));
    assert!(matches!(
        validate(&profile_with_step(step_with_opts("fake", bad_pos)), &ctx).unwrap_err(),
        ProfileError::InvalidOptValue { ref key, .. } if key == "pos"
    ));

    // midhost: маркер для hostfakesplit.
    let mut midhost_opts = OptsMap::new();
    midhost_opts.insert("host", json!("www.google.com"));
    midhost_opts.insert("midhost", json!("midsld-1"));
    let midhost_profile = profile_with_step(step_with_opts("hostfakesplit", midhost_opts));
    validate(&midhost_profile, &ctx).expect("midhost валиден");
    let command = compile(&midhost_profile, &root, None).unwrap();
    assert!(command
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=hostfakesplit:host=www.google.com:midhost=midsld-1"));

    let mut bad_midhost = OptsMap::new();
    bad_midhost.insert("midhost", json!("bad"));
    assert!(matches!(
        validate(
            &profile_with_step(step_with_opts("hostfakesplit", bad_midhost)),
            &ctx
        )
        .unwrap_err(),
        ProfileError::InvalidOptValue { ref key, .. } if key == "midhost"
    ));

    // tcp_md5: boolean-флаг.
    let mut md5_opts = OptsMap::new();
    md5_opts.insert("host", json!("ozon.ru"));
    md5_opts.insert("tcp_ts", json!(-600000));
    md5_opts.insert("tcp_md5", json!(true));
    md5_opts.insert("repeats", json!(4));
    let md5_profile = profile_with_step(step_with_opts("hostfakesplit", md5_opts));
    validate(&md5_profile, &ctx).expect("tcp_md5 валиден");
    let command = compile(&md5_profile, &root, None).unwrap();
    assert!(command.args.iter().any(
        |arg| arg == "--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-600000:tcp_md5:repeats=4"
    ));

    let mut md5_false = OptsMap::new();
    md5_false.insert("tcp_md5", json!(false));
    let command = compile(
        &profile_with_step(step_with_opts("fake", md5_false)),
        &root,
        None,
    )
    .unwrap();
    assert!(!command.args.iter().any(|arg| arg.contains("tcp_md5")));

    let mut bad_md5 = OptsMap::new();
    bad_md5.insert("tcp_md5", json!("yes"));
    assert!(matches!(
        validate(
            &profile_with_step(step_with_opts("fake", bad_md5)),
            &ctx
        )
        .unwrap_err(),
        ProfileError::InvalidOptValue { ref key, .. } if key == "tcp_md5"
    ));
}

#[test]
fn zero256_blob_and_quic_upgrade_emit_lua_inits() {
    let ctx = seeds_ctx();
    let root = engine_root();

    let zero256_profile = profile_with_blob("zero256");
    validate(&zero256_profile, &ctx).expect("blob zero256 валиден");
    let command = compile(&zero256_profile, &root, None).unwrap();
    let inline = "--lua-init=zero256=string.rep(string.char(0),256)".to_owned();
    assert_eq!(command.args.iter().filter(|arg| **arg == inline).count(), 1);
    assert_eq!(command.args[0], "--wf-tcp-out=443");
    assert_eq!(command.args[1], lua_init(&root, "blobs.lua"));
    assert_eq!(command.args[2], lua_init(&root, "zapret-lib.lua"));
    assert_eq!(command.args[3], lua_init(&root, "zapret-antidpi.lua"));
    assert_eq!(command.args[4], inline);
    assert_eq!(command.args[5], "--name=test-1");
    assert!(!command
        .args
        .iter()
        .any(|arg| arg == "--blob=zero4:0x00000000"));

    let quic_profile = profile_with_step(step_with_opts("quic_upgrade", OptsMap::new()));
    validate(&quic_profile, &ctx).expect("quic_upgrade валиден");
    let command = compile(&quic_profile, &root, None).unwrap();
    let quic_lua = lua_init(&root, "quic-upgrade.lua");
    assert_eq!(
        command.args.iter().filter(|arg| **arg == quic_lua).count(),
        1
    );
    let quic_pos = command
        .args
        .iter()
        .position(|arg| *arg == quic_lua)
        .unwrap();
    let antidpi_pos = command
        .args
        .iter()
        .position(|arg| *arg == lua_init(&root, "zapret-antidpi.lua"))
        .unwrap();
    assert_eq!(quic_pos, antidpi_pos + 1);
    assert!(command
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=quic_upgrade"));

    let base_command = compile(&base_profile(), &root, None).unwrap();
    assert!(!base_command
        .args
        .iter()
        .any(|arg| arg.contains("quic-upgrade")));
    assert!(!base_command.args.iter().any(|arg| arg.contains("zero256")));

    // Оба расширения: порядок 3 стандартных -> quic-upgrade.lua -> zero256 inline.
    let mut combined = base_profile();
    combined.filters[0].desync = vec![
        step_with_opts("quic_upgrade", OptsMap::new()),
        step_with_typed_options("fake", &[("blob", json!("zero256"))]),
    ];
    validate(&combined, &ctx).unwrap();
    let command = compile(&combined, &root, None).unwrap();
    let lp: Vec<usize> = [
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        quic_lua,
        inline,
    ]
    .iter()
    .map(|needle| command.args.iter().position(|arg| arg == needle).unwrap())
    .collect();
    assert!(lp.windows(2).all(|w| w[0] + 1 == w[1]), "{lp:?}");
}

#[test]
fn app_filter_exclude_golden_argv() {
    let root = engine_root();
    let ctx = seeds_ctx();
    let mut profile = base_profile();
    profile.id = "app-excl".to_owned();
    profile.schema_version = 2;
    profile.app_filter = Some(AppFilter {
        mode: "exclude".to_owned(),
        processes: vec![
            "Curl.EXE".to_owned(),
            "other.exe".to_owned(),
            "curl.exe".to_owned(),
        ],
        unknown: Some("skip".to_owned()),
    });
    validate(&profile, &ctx).expect("app_filter exclude+unknown skip валиден");
    let command = compile(&profile, &root, Some(&ctx)).unwrap();
    let expected = vec![
        "--wf-tcp-out=443".to_owned(),
        "--applist=skip:curl.exe,other.exe".to_owned(),
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        "--name=app-excl-skip".to_owned(),
        "--filter-applist=skip".to_owned(),
        "--new".to_owned(),
        "--name=app-excl-unknown".to_owned(),
        "--filter-app-status=unknown".to_owned(),
        "--new".to_owned(),
        "--name=app-excl-1".to_owned(),
        "--filter-tcp=443".to_owned(),
        format!("--hostlist={}", list_path(&root, "lists/list-general.txt")),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/list-exclude.txt")
        ),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/protected-exclude.txt")
        ),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=tls_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ];
    assert_eq!(command.args, expected);

    // exclude без unknown (по умолчанию bypass): только преамбула skip.
    let default_profile = app_profile("exclude", &["Firefox.exe"], None);
    validate(&default_profile, &ctx).unwrap();
    let command = compile(&default_profile, &root, None).unwrap();
    assert!(command
        .args
        .contains(&"--applist=skip:firefox.exe".to_owned()));
    assert!(command.args.contains(&"--name=app-test-skip".to_owned()));
    assert!(!command
        .args
        .iter()
        .any(|arg| arg.contains("-unknown") || arg.contains("--filter-app-status")));
    assert_eq!(
        command
            .args
            .iter()
            .filter(|arg| arg.as_str() == "--new")
            .count(),
        2
    );
}

#[test]
fn app_filter_only_golden_argv() {
    let root = engine_root();
    let ctx = seeds_ctx();
    let mut profile = base_profile();
    profile.id = "app-only".to_owned();
    profile.schema_version = 2;
    profile.app_filter = Some(AppFilter {
        mode: "only".to_owned(),
        processes: vec!["Firefox.EXE".to_owned()],
        unknown: None,
    });
    validate(&profile, &ctx).expect("app_filter only валиден");
    let command = compile(&profile, &root, Some(&ctx)).unwrap();
    let expected = vec![
        "--wf-tcp-out=443".to_owned(),
        "--applist=only:firefox.exe".to_owned(),
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        "--name=app-only-not-listed".to_owned(),
        "--filter-applist=only".to_owned(),
        "--filter-applist-neg=1".to_owned(),
        "--new".to_owned(),
        "--name=app-only-unknown".to_owned(),
        "--filter-app-status=unknown".to_owned(),
        "--new".to_owned(),
        "--name=app-only-1".to_owned(),
        "--filter-tcp=443".to_owned(),
        "--filter-applist=only".to_owned(),
        format!("--hostlist={}", list_path(&root, "lists/list-general.txt")),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/list-exclude.txt")
        ),
        format!(
            "--hostlist-exclude={}",
            list_path(&root, "lists/protected-exclude.txt")
        ),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=tls_google:repeats=6".to_owned(),
        "--new".to_owned(),
    ];
    assert_eq!(command.args, expected);

    // only с явным unknown=skip эквивалентен умолчанию.
    let mut explicit = app_profile("only", &["Firefox.EXE"], Some("skip"));
    explicit.id = "app-only".to_owned();
    validate(&explicit, &ctx).unwrap();
    let explicit_command = compile(&explicit, &root, None).unwrap();
    assert_eq!(explicit_command.args, command.args);
}

#[test]
fn app_filter_from_config_golden_argv_exclude_only_and_unknown() {
    use perehod_common::{AppFilterConfig, AppFilterMode};
    let root = engine_root();
    let ctx = seeds_ctx();

    // exclude из Config.app_filter: преамбула skip, без unknown-профиля (bypass).
    let mut excl = base_profile();
    excl.id = "cfg-exclude".to_owned();
    excl.schema_version = 2;
    excl.app_filter = Some(
        AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["CS2.EXE".to_owned(), "cs2.exe".to_owned()],
        }
        .to_profile_app_filter()
        .expect("фильтр exclude"),
    );
    validate(&excl, &ctx).unwrap();
    let cmd = compile(&excl, &root, Some(&ctx)).unwrap();
    let expected_head = vec![
        "--wf-tcp-out=443".to_owned(),
        "--applist=skip:cs2.exe".to_owned(),
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        "--name=cfg-exclude-skip".to_owned(),
        "--filter-applist=skip".to_owned(),
        "--new".to_owned(),
        "--name=cfg-exclude-1".to_owned(),
        "--filter-tcp=443".to_owned(),
    ];
    assert_eq!(&cmd.args[..expected_head.len()], expected_head.as_slice());
    assert!(!cmd
        .args
        .iter()
        .any(|arg| arg.contains("filter-app-status") || arg.contains("-unknown")));

    // exclude с unknown=skip: добавляется пустой unknown-профиль.
    let mut excl_skip = excl.clone();
    excl_skip.id = "cfg-exclude-unknown".to_owned();
    if let Some(app) = excl_skip.app_filter.as_mut() {
        app.unknown = Some("skip".to_owned());
    }
    validate(&excl_skip, &ctx).unwrap();
    let cmd = compile(&excl_skip, &root, Some(&ctx)).unwrap();
    let skip_profile = [
        "--name=cfg-exclude-unknown-skip".to_owned(),
        "--filter-applist=skip".to_owned(),
        "--new".to_owned(),
        "--name=cfg-exclude-unknown-unknown".to_owned(),
        "--filter-app-status=unknown".to_owned(),
        "--new".to_owned(),
    ];
    let pos = cmd
        .args
        .windows(skip_profile.len())
        .position(|window| window == skip_profile)
        .expect("unknown-преамбула");

    // only из Config.app_filter: not-listed + unknown + --filter-applist=only на рабочих фильтрах.
    let mut only = base_profile();
    only.id = "cfg-only".to_owned();
    only.schema_version = 2;
    only.app_filter = Some(
        AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Only,
            processes: vec!["Firefox.exe".to_owned()],
        }
        .to_profile_app_filter()
        .expect("фильтр only"),
    );
    validate(&only, &ctx).unwrap();
    let cmd = compile(&only, &root, Some(&ctx)).unwrap();
    let expected = vec![
        "--wf-tcp-out=443".to_owned(),
        "--applist=only:firefox.exe".to_owned(),
        lua_init(&root, "blobs.lua"),
        lua_init(&root, "zapret-lib.lua"),
        lua_init(&root, "zapret-antidpi.lua"),
        "--name=cfg-only-not-listed".to_owned(),
        "--filter-applist=only".to_owned(),
        "--filter-applist-neg=1".to_owned(),
        "--new".to_owned(),
        "--name=cfg-only-unknown".to_owned(),
        "--filter-app-status=unknown".to_owned(),
        "--new".to_owned(),
        "--name=cfg-only-1".to_owned(),
        "--filter-tcp=443".to_owned(),
        "--filter-applist=only".to_owned(),
    ];
    assert_eq!(&cmd.args[..expected.len()], expected.as_slice());
    assert!(pos > 0);
}

#[test]
fn app_filter_process_validation_and_limits() {
    let ctx = seeds_ctx();

    let err = validate(&app_profile("bogus", &["curl.exe"], None), &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::InvalidAppFilter { .. }),
        "{err}"
    );

    let err = validate(&app_profile("exclude", &["curl.exe"], Some("bogus")), &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::InvalidAppFilter { .. }),
        "{err}"
    );

    let err = validate(&app_profile("only", &["curl.exe"], Some("bypass")), &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::InvalidAppFilter { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("only"));

    let err = validate(&app_profile("exclude", &[], None), &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::InvalidAppFilter { .. }),
        "{err}"
    );

    for bad in [
        "C:\\Windows\\System32\\curl.exe",
        "curl",
        "curl.exe ",
        "cu rl.exe",
        "foo:bar.exe",
        ".exe",
        "a..b.exe",
        "curl.exe\n",
        "cu/rl.exe",
        "cu@rl.exe",
    ] {
        let err = validate(&app_profile("exclude", &[bad], None), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidProcessName { ref process, .. } if process == bad),
            "{bad}: {err}"
        );
    }
    let long_base = format!("{}.exe", "a".repeat(65));
    assert!(matches!(
        validate(&app_profile("exclude", &[&long_base], None), &ctx).unwrap_err(),
        ProfileError::InvalidProcessName { .. }
    ));
    let max_base = format!("{}.exe", "a".repeat(64));
    for good in [
        "curl.exe",
        "CURL.EXE",
        "Telegram.exe",
        "a-b_c.1.exe",
        max_base.as_str(),
    ] {
        validate(&app_profile("exclude", &[good], None), &ctx)
            .unwrap_or_else(|err| panic!("{good}: {err}"));
    }

    let many: Vec<String> = (0..=APP_FILTER_MAX_PROCESSES)
        .map(|i| format!("p{i}.exe"))
        .collect();
    let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let err = validate(&app_profile("exclude", &many_refs, None), &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            ProfileError::TooManyProcesses { count, max }
                if count == APP_FILTER_MAX_PROCESSES + 1 && max == APP_FILTER_MAX_PROCESSES
        ),
        "{err}"
    );
    let ok_refs = &many_refs[..APP_FILTER_MAX_PROCESSES];
    validate(&app_profile("exclude", ok_refs, None), &ctx).expect("100 процессов допустимы");
}

#[test]
fn app_filter_preambles_count_towards_filter_limit() {
    let ctx = seeds_ctx();

    let mut profile = base_profile();
    profile.filters = vec![base_filter(); 30];
    profile.app_filter = Some(AppFilter {
        mode: "exclude".to_owned(),
        processes: vec!["curl.exe".to_owned()],
        unknown: Some("skip".to_owned()),
    });
    validate(&profile, &ctx).expect("30 фильтров + 2 преамбулы = 32");

    profile.filters = vec![base_filter(); 31];
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::TooManyFilters { count: 33, max: 32 }),
        "{err}"
    );

    let mut profile = base_profile();
    profile.filters = vec![base_filter(); 31];
    profile.app_filter = Some(AppFilter {
        mode: "exclude".to_owned(),
        processes: vec!["curl.exe".to_owned()],
        unknown: None,
    });
    validate(&profile, &ctx).expect("31 фильтр + 1 преамбула = 32");

    profile.filters = vec![base_filter(); 32];
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(err, ProfileError::TooManyFilters { count: 33, max: 32 }),
        "{err}"
    );
}

#[test]
fn new_errors_display_in_russian() {
    let cases = [
        ProfileError::UnsupportedSchemaVersion { version: 3 },
        ProfileError::InvalidL3 {
            index: 1,
            value: "ipv5".to_owned(),
        },
        ProfileError::InvalidAppFilter {
            reason: "режим недопустим".to_owned(),
        },
        ProfileError::TooManyProcesses {
            count: 101,
            max: 100,
        },
        ProfileError::InvalidProcessName {
            process: "curl".to_owned(),
            reason: "требуется расширение .exe",
        },
        ProfileError::IncompatibleOptWithL3 {
            location: "фильтр #1, шаг #1".to_owned(),
            key: "ip_id".to_owned(),
            l3: "ipv6".to_owned(),
            reason: "ip_id действует только на IPv4",
        },
    ];
    for error in cases {
        let text = error.to_string();
        assert!(!text.is_empty());
        assert!(!text.contains('{') && !text.contains('}'), "{text}");
        assert!(
            text.chars()
                .any(|c| ('а'..='я').contains(&c) || ('А'..='Я').contains(&c)),
            "нет русских букв: {text}"
        );
    }
}
