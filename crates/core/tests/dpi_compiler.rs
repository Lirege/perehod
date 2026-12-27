mod support;

use std::path::PathBuf;

use perehod_common::{CaptureSpec, OptsMap, PortSpec, StrategyProfile};
use perehod_core::dpi::{compile, format_argv_for_display, CompiledCommand};
use serde_json::json;
use support::*;

#[test]
fn opts_formatting_order_negative_arrays_flags() {
    let json = r#"{
      "id": "fmt",
      "engine": "winws2",
      "title": "Format opts",
      "for_services": ["general"],
      "isp_hints": [],
      "capture": {"tcp_out": [443], "udp_out": []},
      "filters": [{
        "proto": "tcp",
        "ports": [443],
        "hostlist": ["lists/list-general.txt"],
        "hostlist_domains": null,
        "hostlist_exclude": ["lists/list-exclude.txt"],
        "filter_l7": null,
        "ipset": null,
        "payload": ["tls_client_hello"],
        "desync": [
          {
            "type": "fake",
            "opts": {
              "blob": "fake_default_tls",
              "tls_mod": "rnd,dupsid,sni=www.google.com",
              "tcp_seq": -10000,
              "tcp_ack": -66000,
              "tcp_ts_up": true,
              "nofake4": false,
              "ip_id": "zero",
              "repeats": 6
            }
          },
          {
            "type": "multisplit",
            "opts": {
              "pos": [1, "midsld", "sld+2"],
              "seqovl": 681,
              "seqovl_pattern": "tls_google",
              "nofake1": true,
              "tcp_ts": -600000
            }
          },
          {"type": "rst", "opts": {}}
        ]
      }],
      "raw_args": null
    }"#;
    let profile: StrategyProfile = serde_json::from_str(json).unwrap();
    let command = compile(&profile, &engine_root(), None).unwrap();
    let desync: Vec<&String> = command
        .args
        .iter()
        .filter(|arg| arg.starts_with("--lua-desync="))
        .collect();
    assert_eq!(desync.len(), 3);
    assert_eq!(
        desync[0],
        "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:tcp_ts_up:ip_id=zero:repeats=6"
    );
    assert_eq!(
        desync[1],
        "--lua-desync=multisplit:pos=1,midsld,sld+2:seqovl=681:seqovl_pattern=tls_google:nofake1:tcp_ts=-600000"
    );
    assert_eq!(desync[2], "--lua-desync=rst");
    assert!(!command
        .args
        .iter()
        .any(|arg| arg.contains("nofake4") || arg.contains("6.0")));
    // tls_mod с '=' и ',' остаётся внутри одного аргумента без пробелов.
    let tls_arg = desync[0];
    assert!(tls_arg.contains("tls_mod=rnd,dupsid,sni=www.google.com"));
    assert!(!tls_arg.chars().any(char::is_whitespace));
}

#[test]
fn step_level_overrides_suppression() {
    let json = r#"{
      "id": "test",
      "engine": "winws2",
      "title": "Step overrides",
      "for_services": ["general"],
      "isp_hints": [],
      "capture": {"tcp_out": [443], "udp_out": []},
      "filters": [{
        "proto": "tcp",
        "ports": [443],
        "hostlist": ["lists/list-general.txt"],
        "hostlist_domains": null,
        "hostlist_exclude": ["lists/list-exclude.txt"],
        "filter_l7": null,
        "ipset": null,
        "payload": ["tls_client_hello"],
        "out_range": "-n2",
        "in_range": "x",
        "desync": [
          {"type": "fake", "opts": {"blob": "tls_google"}},
          {
            "type": "fake",
            "payload": ["http_req"],
            "out_range": "-n3",
            "in_range": "-s1",
            "opts": {"blob": "tls_google"}
          },
          {
            "type": "fake",
            "payload": ["http_req"],
            "out_range": "-n3",
            "in_range": "-s1",
            "opts": {"blob": "tls_google"}
          },
          {
            "type": "fake",
            "payload": ["tls_client_hello"],
            "out_range": "-n3",
            "in_range": "-s1",
            "opts": {"blob": "tls_google"}
          },
          {"type": "fake", "opts": {"blob": "tls_google"}}
        ]
      }],
      "raw_args": null
    }"#;
    let profile: StrategyProfile = serde_json::from_str(json).unwrap();
    let command = compile(&profile, &engine_root(), None).unwrap();
    let root = engine_root();
    let expected = vec![
        "--name=test-1".to_owned(),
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
        "--out-range=-n2".to_owned(),
        "--in-range=x".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--payload=http_req".to_owned(),
        "--out-range=-n3".to_owned(),
        "--in-range=-s1".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--payload=tls_client_hello".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--lua-desync=fake:blob=tls_google".to_owned(),
        "--new".to_owned(),
    ];
    let start = command
        .args
        .iter()
        .position(|arg| arg == "--name=test-1")
        .unwrap();
    assert_eq!(&command.args[start..], expected.as_slice());
}

#[test]
fn zero4_global_blob_added_only_when_used() {
    let root = engine_root();

    let profile = profile_with_blob("zero4");
    let command = compile(&profile, &root, None).unwrap();
    assert_eq!(command.args[0], "--wf-tcp-out=443");
    assert_eq!(command.args[1], "--blob=zero4:0x00000000");
    let lua_pos = command
        .args
        .iter()
        .position(|arg| arg.starts_with("--lua-init=@"))
        .unwrap();
    assert!(1 < lua_pos, "zero4 должен быть до --lua-init");
    assert_eq!(
        command
            .args
            .iter()
            .filter(|arg| arg.as_str() == "--blob=zero4:0x00000000")
            .count(),
        1
    );

    let mut opts = OptsMap::new();
    opts.insert("increment", json!(32));
    opts.insert("pattern", json!("zero4"));
    opts.insert("min", json!(1200));
    opts.insert("max", json!(1300));
    let pattern_profile = profile_with_step(step_with_opts("udplen", opts));
    let pattern_command = compile(&pattern_profile, &root, None).unwrap();
    assert!(pattern_command
        .args
        .iter()
        .any(|arg| arg == "--blob=zero4:0x00000000"));
    assert!(pattern_command
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=udplen:increment=32:pattern=zero4:min=1200:max=1300"));

    let mut seqovl_opts = OptsMap::new();
    seqovl_opts.insert("seqovl_pattern", json!("zero4"));
    let seqovl_profile = profile_with_step(step_with_opts("multisplit", seqovl_opts));
    let seqovl_command = compile(&seqovl_profile, &root, None).unwrap();
    assert!(seqovl_command
        .args
        .iter()
        .any(|arg| arg == "--blob=zero4:0x00000000"));

    let plain = compile(&base_profile(), &root, None).unwrap();
    assert!(!plain.args.iter().any(|arg| arg.starts_with("--blob=")));
}

#[test]
fn hostlist_exclude_protected_added_once_after_list_exclude() {
    let root = engine_root();

    let mut profile = base_profile();
    profile.filters[0].hostlist_exclude = Some(vec![
        "lists/list-exclude.txt".to_owned(),
        "lists/protected-exclude.txt".to_owned(),
    ]);
    let command = compile(&profile, &root, None).unwrap();
    let protected_arg = format!(
        "--hostlist-exclude={}",
        list_path(&root, "lists/protected-exclude.txt")
    );
    let list_arg = format!(
        "--hostlist-exclude={}",
        list_path(&root, "lists/list-exclude.txt")
    );
    assert_eq!(
        command
            .args
            .iter()
            .filter(|arg| **arg == protected_arg)
            .count(),
        1,
        "protected-exclude не должен дублироваться"
    );
    let list_pos = command
        .args
        .iter()
        .position(|arg| *arg == list_arg)
        .unwrap();
    let protected_pos = command
        .args
        .iter()
        .position(|arg| *arg == protected_arg)
        .unwrap();
    assert!(protected_pos > list_pos);

    let mut domains_only = base_profile();
    domains_only.filters[0].hostlist = None;
    domains_only.filters[0].hostlist_domains = Some(vec!["discord.media".to_owned()]);
    let command = compile(&domains_only, &root, None).unwrap();
    let domains_pos = command
        .args
        .iter()
        .position(|arg| arg == "--hostlist-domains=discord.media")
        .unwrap();
    let list_pos = command
        .args
        .iter()
        .position(|arg| {
            *arg == format!(
                "--hostlist-exclude={}",
                list_path(&root, "lists/list-exclude.txt")
            )
        })
        .unwrap();
    let protected_pos = command
        .args
        .iter()
        .position(|arg| *arg == protected_arg)
        .unwrap();
    assert!(domains_pos < list_pos && list_pos < protected_pos);
}

#[test]
fn canonical_port_union_ranges_and_dedupe() {
    let root = engine_root();
    let ctx = seeds_ctx();

    let mut filter1 = base_filter();
    filter1.ports = vec![PortSpec::Port(443), PortSpec::Port(80)];
    let mut filter2 = base_filter();
    filter2.ports = vec![PortSpec::Port(81)];
    let mut profile = base_profile();
    profile.capture = CaptureSpec {
        tcp_out: vec![
            PortSpec::range(80, 81),
            PortSpec::Port(443),
            PortSpec::Port(443),
        ],
        udp_out: Vec::new(),
    };
    profile.filters = vec![filter1, filter2];

    let command = compile(&profile, &root, Some(&ctx)).unwrap();
    assert_eq!(command.args[0], "--wf-tcp-out=80-81,443");
    assert!(!command
        .args
        .iter()
        .any(|arg| arg.starts_with("--wf-udp-out=")));
    assert!(command.args.iter().any(|arg| arg == "--filter-tcp=80,443"));
    assert!(command.args.iter().any(|arg| arg == "--filter-tcp=81"));
    assert_eq!(
        command
            .args
            .iter()
            .filter(|arg| arg.as_str() == "--new")
            .count(),
        2
    );
    assert!(command.args.iter().any(|arg| arg == "--name=test-1"));
    assert!(command.args.iter().any(|arg| arg == "--name=test-2"));

    let mut simple = base_profile();
    simple.capture.tcp_out = vec![PortSpec::Port(443), PortSpec::Port(443)];
    let command = compile(&simple, &root, Some(&ctx)).unwrap();
    assert_eq!(command.args[0], "--wf-tcp-out=443");
}

#[test]
fn compiled_command_paths_and_display() {
    let root = engine_root();
    let command = compile(&base_profile(), &root, None).unwrap();
    assert_eq!(command.program, root.join("bin").join("winws2.exe"));
    assert_eq!(command.cwd, root.join("bin"));
    assert_eq!(command.argv_for_log, command.args);
    assert!(command.args.contains(&format!(
        "--lua-init=@{}",
        root.join("lua").join("blobs.lua").display()
    )));
    assert!(command.args.contains(&format!(
        "--lua-init=@{}",
        root.join("lua").join("zapret-lib.lua").display()
    )));
    assert!(command.args.contains(&format!(
        "--lua-init=@{}",
        root.join("lua").join("zapret-antidpi.lua").display()
    )));
    let display = format_argv_for_display(&command);
    assert_eq!(
        display,
        format!("{} {}", command.program.display(), command.args.join(" "))
    );
    assert_eq!(display, command.format_for_display());

    let tricky = CompiledCommand {
        program: PathBuf::from(r"C:\Program Files\winws2.exe"),
        args: vec![
            "--flag=1".to_owned(),
            r"--hostlist=C:\My Lists\x.txt".to_owned(),
            "--q=\"quoted\"".to_owned(),
        ],
        cwd: PathBuf::from(r"C:\Program Files"),
        argv_for_log: Vec::new(),
    };
    let expected = concat!(
        "\"C:\\Program Files\\winws2.exe\" ",
        "--flag=1 ",
        "\"--hostlist=C:\\My Lists\\x.txt\" ",
        "\"--q=\\\"quoted\\\"\""
    );
    assert_eq!(format_argv_for_display(&tricky), expected);
    assert_eq!(tricky.format_for_display(), expected);
}
