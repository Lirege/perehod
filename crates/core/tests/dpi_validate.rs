mod support;

use perehod_common::{
    CaptureSpec, FilterL7, FilterSpec, OptsMap, PayloadType, PortSpec, Protocol, StrategyProfile,
    ARGV_MAX_LEN,
};
use perehod_core::dpi::{
    compile, validate, validate_with_stem, ProfileError, ValidationContext, BLOB_NAMES,
    DESYNC_TYPES, OPTS_KEYS, PROTECTED_DOMAINS,
};
use serde_json::json;
use support::*;

fn voice_filter() -> FilterSpec {
    FilterSpec {
        proto: Protocol::Udp,
        ports: vec![PortSpec::range(19294, 19344), PortSpec::range(50000, 50100)],
        hostlist: None,
        hostlist_domains: None,
        hostlist_exclude: None,
        filter_l7: Some(vec![FilterL7::Discord, FilterL7::Stun]),
        ipset: None,
        payload: vec![PayloadType::DiscordIpDiscovery, PayloadType::Stun],
        out_range: None,
        in_range: None,
        desync: vec![fake_step("ACTIVE_DISCORD")],
        l3: None,
    }
}

fn voice_profile() -> StrategyProfile {
    let filter = voice_filter();
    let mut profile = base_profile();
    profile.capture = CaptureSpec {
        tcp_out: Vec::new(),
        udp_out: filter.ports.clone(),
    };
    profile.filters = vec![filter];
    profile
}

fn domain_profile(domain: &str) -> StrategyProfile {
    let mut profile = base_profile();
    profile.filters[0].hostlist = None;
    profile.filters[0].hostlist_domains = Some(vec![domain.to_owned()]);
    profile
}

fn ctx_with_custom_list(lines: &[&str]) -> ValidationContext<'static> {
    let mut ctx = seeds_ctx();
    ctx.available_lists.insert("lists/custom.txt".to_owned());
    ctx.list_contents.insert(
        "lists/custom.txt".to_owned(),
        lines.iter().map(|line| (*line).to_owned()).collect(),
    );
    ctx
}

fn custom_list_profile() -> StrategyProfile {
    let mut profile = base_profile();
    profile.filters[0].hostlist = Some(vec!["lists/custom.txt".to_owned()]);
    profile
}

#[test]
fn base_profile_and_voice_are_valid() {
    let ctx = seeds_ctx();
    validate(&base_profile(), &ctx).expect("базовый профиль валиден");
    validate(&voice_profile(), &ctx).expect("Discord Voice валиден");
    validate(&domain_profile("discord.media"), &ctx).expect("hostlist_domains валиден");
}

#[test]
fn rejects_bad_header_fields() {
    let ctx = seeds_ctx();

    let mut profile = base_profile();
    profile.id = "Bad_ID".to_owned();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidProfileId { .. }
    ));

    let mut profile = base_profile();
    profile.engine = "winws".to_owned();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::UnsupportedEngine { .. }
    ));

    let mut profile = base_profile();
    profile.raw_args = Some(json!(["--wf-tcp-out=443"]));
    assert_eq!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::RawArgsForbidden
    );

    let mut profile = base_profile();
    profile.filters.clear();
    assert_eq!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::NoFilters
    );

    let mut profile = base_profile();
    profile.for_services.clear();
    assert_eq!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyForServices
    );

    let mut profile = base_profile();
    profile.for_services = vec!["twitter".to_owned()];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::UnknownService { .. }
    ));

    let profile = base_profile();
    assert!(matches!(
        validate_with_stem(&profile, "other", &ctx).unwrap_err(),
        ProfileError::ProfileIdMismatch { .. }
    ));
}

#[test]
fn rejects_capture_mismatch_and_bad_ports() {
    let ctx = seeds_ctx();

    let mut profile = base_profile();
    profile.capture.tcp_out = vec![PortSpec::Port(80), PortSpec::Port(443)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::CaptureMismatch {
            proto: Protocol::Tcp,
            ..
        }
    ));

    let mut profile = base_profile();
    profile.capture.tcp_out.clear();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::CaptureMismatch {
            proto: Protocol::Tcp,
            ..
        }
    ));

    let mut profile = base_profile();
    profile.capture.udp_out = vec![PortSpec::Port(443)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::CaptureMismatch {
            proto: Protocol::Udp,
            ..
        }
    ));

    let mut profile = base_profile();
    profile.filters[0].ports = vec![PortSpec::Port(0)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidPort { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].ports = vec![PortSpec::range(100, 50)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidPort { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].ports.clear();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyPorts { .. }
    ));

    let mut profile = base_profile();
    profile.capture.tcp_out = vec![PortSpec::Port(0)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidPort { .. }
    ));
}

#[test]
fn rejects_ipset_and_missing_hostlist() {
    let ctx = seeds_ctx();

    let mut profile = base_profile();
    profile.filters[0].ipset = Some(json!({"file": "lists/ipset-all.txt", "approved": true}));
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::IpSetForbidden { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].hostlist = None;
    profile.filters[0].hostlist_domains = None;
    profile.filters[0].hostlist_exclude = None;
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::FilterWithoutHostlist { .. }
    ));
}

#[test]
fn discord_voice_variants() {
    let ctx = seeds_ctx();

    let mut profile = voice_profile();
    profile.filters[0].ports = vec![PortSpec::Port(443)];
    profile.capture.udp_out = vec![PortSpec::Port(443)];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidDiscordVoice { .. }
    ));

    let mut profile = voice_profile();
    profile.filters[0].payload = vec![PayloadType::QuicInitial];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidDiscordVoice { .. }
    ));

    let mut profile = voice_profile();
    profile.filters[0].hostlist_exclude = Some(vec!["lists/list-exclude.txt".to_owned()]);
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::InvalidDiscordVoice { .. }
    ));

    let mut profile = voice_profile();
    profile.filters[0].filter_l7 = Some(vec![FilterL7::Http]);
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::FilterWithoutHostlist { .. }
    ));

    let mut profile = voice_profile();
    profile.filters[0].proto = Protocol::Tcp;
    profile.capture.tcp_out = profile.filters[0].ports.clone();
    profile.capture.udp_out.clear();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::FilterWithoutHostlist { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].filter_l7 = Some(Vec::new());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyFilterL7 { .. }
    ));
}

#[test]
fn blob_type_opt_payload_whitelists() {
    let ctx = seeds_ctx();

    assert!(matches!(
        validate(&profile_with_blob("not_a_blob"), &ctx).unwrap_err(),
        ProfileError::UnknownBlob { .. }
    ));
    let mut bad_pattern = OptsMap::new();
    bad_pattern.insert("pattern", json!("not_a_blob"));
    assert!(matches!(
        validate(&profile_with_step(step_with_opts("udplen", bad_pattern)), &ctx)
            .unwrap_err(),
        ProfileError::UnknownBlob { key, .. } if key == "pattern"
    ));
    let mut bad_seqovl = OptsMap::new();
    bad_seqovl.insert("seqovl_pattern", json!("not_a_blob"));
    assert!(matches!(
        validate(
            &profile_with_step(step_with_opts("multisplit", bad_seqovl)),
            &ctx
        )
        .unwrap_err(),
        ProfileError::UnknownBlob { key, .. } if key == "seqovl_pattern"
    ));
    for name in BLOB_NAMES {
        validate(&profile_with_blob(name), &ctx).unwrap_or_else(|err| panic!("blob {name}: {err}"));
    }
    validate(&profile_with_blob("zero4"), &ctx).unwrap();
    let mut udplen_opts = OptsMap::new();
    udplen_opts.insert("increment", json!(32));
    udplen_opts.insert("pattern", json!("zero4"));
    udplen_opts.insert("min", json!(1200));
    udplen_opts.insert("max", json!(1300));
    validate(
        &profile_with_step(step_with_opts("udplen", udplen_opts)),
        &ctx,
    )
    .unwrap();

    for desync_type in DESYNC_TYPES {
        let profile = profile_with_step(step_with_opts(desync_type, OptsMap::new()));
        validate(&profile, &ctx).unwrap_or_else(|err| panic!("тип {desync_type}: {err}"));
    }
    for bad_type in ["wssize_first_retry", "wssize_compensate", "bogus", ""] {
        let profile = profile_with_step(step_with_opts(bad_type, OptsMap::new()));
        assert!(matches!(
            validate(&profile, &ctx).unwrap_err(),
            ProfileError::UnknownDesyncType { .. }
        ));
    }

    // Все whitelisted-ключи opts с валидными значениями.
    let mut all_opts = OptsMap::new();
    all_opts.insert("blob", json!("tls_google"));
    all_opts.insert("seqovl_pattern", json!("tls_google"));
    all_opts.insert("pattern", json!("zero4"));
    all_opts.insert("host", json!("www.google.com"));
    all_opts.insert("tls_mod", json!("rnd,dupsid,sni=www.google.com"));
    all_opts.insert("repeats", json!(6));
    all_opts.insert("seqovl", json!(681));
    all_opts.insert("tcp_seq", json!(-10000));
    all_opts.insert("tcp_ack", json!(-66000));
    all_opts.insert("tcp_ts", json!(-600000));
    all_opts.insert("increment", json!(32));
    all_opts.insert("min", json!(1200));
    all_opts.insert("max", json!(1300));
    all_opts.insert("pos", json!([1, "midsld"]));
    all_opts.insert("ip_id", json!("zero"));
    all_opts.insert("dir", json!("out"));
    all_opts.insert("nofake1", json!(true));
    all_opts.insert("nofake2", json!(true));
    all_opts.insert("nofake3", json!(true));
    all_opts.insert("nofake4", json!(true));
    all_opts.insert("tcp_ts_up", json!(true));
    all_opts.insert("ip_ttl", json!(64));
    all_opts.insert("ip6_ttl", json!(64));
    all_opts.insert("midhost", json!("midsld-1"));
    all_opts.insert("tcp_md5", json!(true));
    let keys: Vec<&str> = all_opts.keys().collect();
    assert_eq!(keys, OPTS_KEYS);
    validate(&profile_with_step(step_with_opts("fake", all_opts)), &ctx).unwrap();

    assert!(matches!(
        validate(&profile_with_opt("unknown_key", json!(1)), &ctx).unwrap_err(),
        ProfileError::UnknownOptKey { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].payload = vec![PayloadType::All];
    profile.filters[0].out_range = Some("-n2".to_owned());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::PayloadAllForbidden { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].payload = vec![PayloadType::All];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::PayloadAllForbidden { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].desync[0].payload = Some(vec![PayloadType::All]);
    profile.filters[0].desync[0].out_range = Some("-n2".to_owned());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::PayloadAllForbidden { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].payload.clear();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyPayload { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].desync[0].payload = Some(Vec::new());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyPayload { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].desync.clear();
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyDesync { .. }
    ));
}

#[test]
fn numeric_opts_ranges_and_types() {
    let ctx = seeds_ctx();

    for bad in [json!(0), json!(13), json!(-1), json!(100)] {
        let err = validate(&profile_with_opt("repeats", bad), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::OptOutOfRange { ref key, min: 1, max: 12, .. } if key == "repeats"),
            "{err}"
        );
    }
    for good in [json!(1), json!(12)] {
        validate(&profile_with_opt("repeats", good), &ctx).unwrap();
    }
    for bad in [json!("6"), json!(6.0), json!(true), json!([6])] {
        let err = validate(&profile_with_opt("repeats", bad), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidOptValue { ref key, .. } if key == "repeats"),
            "{err}"
        );
    }

    for bad in [json!(0), json!(70000), json!(-5)] {
        let err = validate(&profile_with_opt("seqovl", bad), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::OptOutOfRange { ref key, min: 1, max: 65535, .. } if key == "seqovl"),
            "{err}"
        );
    }
    for good in [json!(1), json!(65535)] {
        validate(&profile_with_opt("seqovl", good), &ctx).unwrap();
    }

    for key in ["min", "max"] {
        for bad in [json!(0), json!(65536)] {
            let err = validate(&profile_with_opt(key, bad), &ctx).unwrap_err();
            assert!(
                matches!(err, ProfileError::OptOutOfRange { key: ref k, .. } if k == key),
                "{err}"
            );
        }
        validate(&profile_with_opt(key, json!(1)), &ctx).unwrap();
        validate(&profile_with_opt(key, json!(65535)), &ctx).unwrap();
    }

    for key in ["tcp_seq", "tcp_ack", "tcp_ts", "increment"] {
        for good in [json!(-600000), json!(0), json!(32)] {
            validate(&profile_with_opt(key, good), &ctx).unwrap();
        }
        for bad in [json!(1.5), json!("6"), json!(false)] {
            let err = validate(&profile_with_opt(key, bad), &ctx).unwrap_err();
            assert!(
                matches!(err, ProfileError::InvalidOptValue { key: ref k, .. } if k == key),
                "{err}"
            );
        }
    }

    // false/null для boolean-флагов и null для прочих ключей допустимы и не выводятся.
    validate(&profile_with_opt("tcp_ts_up", json!(false)), &ctx).unwrap();
    validate(&profile_with_opt("nofake4", json!(true)), &ctx).unwrap();
    validate(&profile_with_opt("tcp_ts_up", json!(null)), &ctx).unwrap();
    validate(&profile_with_opt("blob", json!(null)), &ctx).unwrap();
    assert!(validate(&profile_with_opt("tcp_ts_up", json!("yes")), &ctx).is_err());
    assert!(validate(&profile_with_opt("nofake4", json!(1)), &ctx).is_err());
}

#[test]
fn forbidden_chars_tls_mod_host_pos() {
    let ctx = seeds_ctx();

    for c in [':', '@', '%', '#', '"', ' ', '\n', '\r', '\t'] {
        let blob = format!("bad{c}name");
        let err = validate(&profile_with_opt("blob", json!(blob)), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidOptValue { ref key, .. } if key == "blob"),
            "{err}"
        );

        let tls_mod = format!("rnd,sni=www.google.com{c}evil");
        assert!(validate(&profile_with_opt("tls_mod", json!(tls_mod)), &ctx).is_err());

        let host = format!("www.google.com{c}");
        assert!(validate(&profile_with_opt("host", json!(host)), &ctx).is_err());
    }
    assert!(validate(&profile_with_opt("ip_id", json!("zero:evil")), &ctx).is_err());
    assert!(validate(&profile_with_opt("dir", json!("out;rm")), &ctx).is_err());

    for good in [
        "rnd",
        "dupsid",
        "rnd,dupsid,sni=www.google.com",
        "sni=ya.ru",
    ] {
        validate(&profile_with_opt("tls_mod", json!(good)), &ctx)
            .unwrap_or_else(|err| panic!("tls_mod {good}: {err}"));
    }
    for bad in [
        "",
        "rnd,,dupsid",
        "sni=",
        "sni=bad host",
        "rnd:evil",
        "rnd,dupsid,",
        "rnd=foo",
        "unknown",
        "sni=www.google.com/",
        "sni=www.google.com_2",
        "rnd%20",
    ] {
        let err = validate(&profile_with_opt("tls_mod", json!(bad)), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidOptValue { ref key, .. } if key == "tls_mod"),
            "{bad}: {err}"
        );
    }

    for good in ["www.google.com", "a-b.c", "ya.ru"] {
        validate(&profile_with_opt("host", json!(good)), &ctx).unwrap();
    }
    for bad in [
        "",
        "www.google.com:443",
        "bad host",
        "bad_host",
        "a/b",
        "www.google.com\n",
    ] {
        assert!(validate(&profile_with_opt("host", json!(bad)), &ctx).is_err());
    }

    for good in [
        json!(1),
        json!(0),
        json!("midsld"),
        json!(["midsld"]),
        json!([
            1,
            "host",
            "endhost",
            "midhost",
            "sld+0",
            "sld+64",
            "endhost-0",
            "endhost-64",
            "midsld+2",
            "midsld-64"
        ]),
    ] {
        validate(&profile_with_opt("pos", good.clone()), &ctx)
            .unwrap_or_else(|err| panic!("pos {good}: {err}"));
    }
    for bad in [
        json!(-1),
        json!(1.5),
        json!("sld+65"),
        json!("endhost-65"),
        json!("midsld+65"),
        json!("midsld-65"),
        json!("sld-1"),
        json!("endhost+1"),
        json!("bad"),
        json!(""),
        json!([]),
        json!([true]),
        json!(["midsld", "bad"]),
        json!([null]),
        json!({}),
        json!(true),
        json!("sld+"),
        json!("midsld+-1"),
    ] {
        let err = validate(&profile_with_opt("pos", bad.clone()), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidOptValue { ref key, .. } if key == "pos"),
            "{bad}: {err}"
        );
    }

    for good in ["seq", "rnd", "zero", "none"] {
        validate(&profile_with_opt("ip_id", json!(good)), &ctx).unwrap();
    }
    for good in ["in", "out"] {
        validate(&profile_with_opt("dir", json!(good)), &ctx).unwrap();
    }
    assert!(matches!(
        validate(&profile_with_opt("ip_id", json!("bad")), &ctx).unwrap_err(),
        ProfileError::InvalidOptValue { .. }
    ));
    assert!(matches!(
        validate(&profile_with_opt("dir", json!("sideways")), &ctx).unwrap_err(),
        ProfileError::InvalidOptValue { .. }
    ));
}

#[test]
fn range_syntax_validation() {
    let ctx = seeds_ctx();
    let valid = ["-n2", "-n3", "-n4", "-s1", "x", "a", "-n2,-s1"];
    let invalid = ["", "-N2", "a b", "-n2;", "a/b", "-n2\n"];

    for value in valid {
        let mut profile = base_profile();
        profile.filters[0].out_range = Some(value.to_owned());
        profile.filters[0].in_range = Some(value.to_owned());
        validate(&profile, &ctx).unwrap_or_else(|err| panic!("{value}: {err}"));
    }
    for value in invalid {
        let mut profile = base_profile();
        profile.filters[0].out_range = Some(value.to_owned());
        assert!(matches!(
            validate(&profile, &ctx).unwrap_err(),
            ProfileError::InvalidRangeSyntax {
                field: "out_range",
                ..
            }
        ));
        let mut profile = base_profile();
        profile.filters[0].in_range = Some(value.to_owned());
        assert!(matches!(
            validate(&profile, &ctx).unwrap_err(),
            ProfileError::InvalidRangeSyntax {
                field: "in_range",
                ..
            }
        ));
        let mut profile = base_profile();
        profile.filters[0].desync[0].out_range = Some(value.to_owned());
        assert!(matches!(
            validate(&profile, &ctx).unwrap_err(),
            ProfileError::InvalidRangeSyntax {
                field: "out_range",
                ..
            }
        ));
        let mut profile = base_profile();
        profile.filters[0].desync[0].in_range = Some(value.to_owned());
        assert!(matches!(
            validate(&profile, &ctx).unwrap_err(),
            ProfileError::InvalidRangeSyntax {
                field: "in_range",
                ..
            }
        ));
    }
}

#[test]
fn list_paths_validation_and_availability() {
    let ctx = seeds_ctx();
    let bad_paths = [
        "",
        "../x.txt",
        "lists/../x.txt",
        "/abs/x.txt",
        r"C:\x.txt",
        "lists/x.lua",
        "lists/sub/x.txt",
        "lists/",
        "lists/.txt",
        "bin/winws2.exe",
        "lua/blobs.lua",
        "lists/x.txt:stream",
        "lists/x y.txt",
        "lists/x%20y.txt",
        r"lists\x.txt",
        "lists/x..txt",
        "lists/x.json",
        "lists/x*.txt",
    ];
    for path in bad_paths {
        let mut profile = base_profile();
        profile.filters[0].hostlist = Some(vec![path.to_owned()]);
        let err = validate(&profile, &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidListPath { .. }),
            "hostlist {path:?}: {err}"
        );

        let mut profile = base_profile();
        profile.filters[0].hostlist_exclude = Some(vec![path.to_owned()]);
        let err = validate(&profile, &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::InvalidListPath { .. }),
            "exclude {path:?}: {err}"
        );
    }

    let mut profile = base_profile();
    profile.filters[0].hostlist = Some(vec!["lists/missing.txt".to_owned()]);
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::ListNotFound { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = Some(vec!["lists/missing.txt".to_owned()]);
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::ListNotFound { .. }
    ));

    // Файл есть в available_lists, но нет в list_contents → проверка содержимого пропускается.
    let mut ctx_no_content = seeds_ctx();
    ctx_no_content
        .available_lists
        .insert("lists/no-content.txt".to_owned());
    let mut profile = base_profile();
    profile.filters[0].hostlist = Some(vec!["lists/no-content.txt".to_owned()]);
    validate(&profile, &ctx_no_content).unwrap();

    // loaded list с валидным содержимым.
    let ctx_custom = ctx_with_custom_list(&["^dns.google", "discord.com"]);
    validate(&custom_list_profile(), &ctx_custom).unwrap();

    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = None;
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::MissingListExclude { .. }
    ));

    let mut ctx_other = seeds_ctx();
    ctx_other
        .available_lists
        .insert("lists/other.txt".to_owned());
    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = Some(vec!["lists/other.txt".to_owned()]);
    assert!(matches!(
        validate(&profile, &ctx_other).unwrap_err(),
        ProfileError::MissingListExclude { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = Some(Vec::new());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyHostlistExclude { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = Some(vec![
        "lists/list-exclude.txt".to_owned(),
        "lists/other.txt".to_owned(),
    ]);
    validate(&profile, &ctx_other).unwrap();

    let mut profile = base_profile();
    profile.filters[0].hostlist = Some(Vec::new());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyHostlist { .. }
    ));

    let mut profile = base_profile();
    profile.filters[0].hostlist = None;
    profile.filters[0].hostlist_domains = Some(Vec::new());
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::EmptyHostlistDomains { .. }
    ));
}

#[test]
fn protected_domains_validation() {
    let ctx = seeds_ctx();

    assert!(PROTECTED_DOMAINS.contains(&"opencode.ai"));
    assert!(PROTECTED_DOMAINS.contains(&"github.com"));
    assert!(PROTECTED_DOMAINS.contains(&"api.github.com"));
    assert!(PROTECTED_DOMAINS.contains(&"raw.githubusercontent.com"));
    assert!(PROTECTED_DOMAINS.contains(&"yandex.ru"));
    assert!(PROTECTED_DOMAINS.contains(&"ya.ru"));
    assert!(PROTECTED_DOMAINS.contains(&"gosuslugi.ru"));
    assert!(PROTECTED_DOMAINS.contains(&"steampowered.com"));
    assert!(PROTECTED_DOMAINS.contains(&"steamcommunity.com"));
    assert!(PROTECTED_DOMAINS.contains(&"githubusercontent.com"));

    for bad in [
        "yandex.ru",
        "^yandex.ru",
        "www.yandex.ru",
        "ya.ru",
        "yandex.com",
        "yandex.net",
        "yandex.cloud",
        "opencode.ai",
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "githubusercontent.com",
        "gosuslugi.ru",
        "steampowered.com",
        "store.steampowered.com",
        "steamcommunity.com",
    ] {
        let err = validate(&domain_profile(bad), &ctx).unwrap_err();
        assert!(
            matches!(err, ProfileError::ProtectedDomainInHostlistDomains { .. }),
            "{bad}: {err}"
        );
    }
    for good in [
        "discord.media",
        "youtube.com",
        "example.com",
        "notyandex.ru",
        "yandex.ru.evil.example",
        "yandex.cloud.example",
    ] {
        validate(&domain_profile(good), &ctx).unwrap_or_else(|err| panic!("{good}: {err}"));
    }
    for bad in [
        "",
        "bad domain",
        "foo..bar",
        "foo/bar",
        "*.example.com",
        "exa_mple.com",
    ] {
        assert!(
            matches!(
                validate(&domain_profile(bad), &ctx).unwrap_err(),
                ProfileError::InvalidDomain { .. }
            ),
            "{bad}"
        );
    }

    let ctx_custom = ctx_with_custom_list(&[
        "# комментарий",
        "",
        "   ",
        "discord.com",
        "^dns.google",
        "!yandex.ru",
        "yandex.ru.evil.com",
        "notyandex.ru",
        "example.com/path",
    ]);
    validate(&custom_list_profile(), &ctx_custom).unwrap();

    for line in [
        "opencode.ai",
        "^opencode.ai",
        "https://opencode.ai/path",
        "www.github.com",
        "store.steampowered.com",
        "yandex.ru",
        "sub.yandex.cloud",
        "raw.githubusercontent.com",
    ] {
        let ctx_bad = ctx_with_custom_list(&["discord.com", line]);
        let err = validate(&custom_list_profile(), &ctx_bad).unwrap_err();
        assert!(
            matches!(err, ProfileError::ProtectedDomainInHostlistFile { .. }),
            "{line}: {err}"
        );
    }

    // Контекст с собственным списком protected-доменов.
    let custom_protected = ["example.org"];
    let mut custom_ctx = ValidationContext::new(&custom_protected);
    custom_ctx
        .available_lists
        .insert("lists/list-exclude.txt".to_owned());
    let err = validate(&domain_profile("example.org"), &custom_ctx).unwrap_err();
    assert!(matches!(
        err,
        ProfileError::ProtectedDomainInHostlistDomains { .. }
    ));
    validate(&domain_profile("yandex.ru"), &custom_ctx).unwrap();
}

#[test]
fn filter_limit_and_argv_length() {
    let ctx = seeds_ctx();

    let mut profile = base_profile();
    profile.filters = vec![base_filter(); 33];
    assert!(matches!(
        validate(&profile, &ctx).unwrap_err(),
        ProfileError::TooManyFilters { count: 33, max: 32 }
    ));

    let mut profile = base_profile();
    profile.filters = vec![base_filter(); 32];
    validate(&profile, &ctx).unwrap();

    let mut opts = OptsMap::new();
    opts.insert("blob", json!("tls_google"));
    opts.insert("tls_mod", json!("rnd,dupsid,sni=www.google.com"));
    opts.insert("tcp_ts", json!(-600000));
    opts.insert("repeats", json!(6));
    let mut profile = base_profile();
    profile.filters[0].desync = vec![step_with_opts("fake", opts); 700];
    let err = validate(&profile, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            ProfileError::ArgvTooLong { len, max }
                if len > ARGV_MAX_LEN && max == ARGV_MAX_LEN
        ),
        "{err}"
    );
    assert!(matches!(
        compile(&profile, &engine_root(), None).unwrap_err(),
        ProfileError::ArgvTooLong { .. }
    ));
}

#[test]
fn compile_context_checks_files() {
    let ctx = seeds_ctx();
    let profile = base_profile();
    compile(&profile, &engine_root(), Some(&ctx)).unwrap();
    compile(&profile, &engine_root(), None).unwrap();

    let empty_ctx = ValidationContext::new(PROTECTED_DOMAINS);
    assert!(matches!(
        compile(&profile, &engine_root(), Some(&empty_ctx)).unwrap_err(),
        ProfileError::ListNotFound { .. }
    ));

    let protected = domain_profile("yandex.ru");
    assert!(matches!(
        compile(&protected, &engine_root(), None).unwrap_err(),
        ProfileError::ProtectedDomainInHostlistDomains { .. }
    ));

    let mut ctx_bad_file = seeds_ctx();
    ctx_bad_file.list_contents.insert(
        "lists/list-general.txt".to_owned(),
        vec!["opencode.ai".to_owned()],
    );
    assert!(matches!(
        compile(&profile, &engine_root(), Some(&ctx_bad_file)).unwrap_err(),
        ProfileError::ProtectedDomainInHostlistFile { .. }
    ));
}

#[test]
fn unknown_payload_and_filter_l7_rejected_by_model_deserialization() {
    let mut value = serde_json::to_value(base_profile()).unwrap();
    value["filters"][0]["filter_l7"] = json!(["bogus"]);
    assert!(serde_json::from_value::<StrategyProfile>(value).is_err());

    let mut value = serde_json::to_value(base_profile()).unwrap();
    value["filters"][0]["payload"] = json!(["bogus"]);
    assert!(serde_json::from_value::<StrategyProfile>(value).is_err());

    let mut value = serde_json::to_value(base_profile()).unwrap();
    value["filters"][0]["desync"][0]["payload"] = json!(["bogus"]);
    assert!(serde_json::from_value::<StrategyProfile>(value).is_err());
}

#[test]
fn errors_display_in_russian() {
    let cases = [
        ProfileError::RawArgsForbidden,
        ProfileError::NoFilters,
        ProfileError::ArgvTooLong {
            len: 31000,
            max: 30000,
        },
        ProfileError::CaptureMismatch {
            proto: Protocol::Tcp,
            capture: "443".to_owned(),
            filters: "80,443".to_owned(),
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
