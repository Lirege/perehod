mod support;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use perehod_common::{
    FragmentDef, FragmentPriority, PortSpec, FRAGMENT_SCHEMA_VERSION, MAX_FRAGMENT_FILTERS,
};
use perehod_core::dpi::{compile, validate_with_stem};
use perehod_core::fragments::{
    fragment_to_profile, load_fragments_dir, seed_fragments, FragmentError,
};
use serde_json::{json, Value};
use support::{engine_root, seeds_ctx};

fn fragments_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/fragments")
}

fn base_filter_json() -> Value {
    json!({
        "proto": "tcp",
        "ports": [443],
        "hostlist": ["lists/list-general.txt"],
        "hostlist_domains": null,
        "hostlist_exclude": ["lists/list-exclude.txt"],
        "filter_l7": null,
        "ipset": null,
        "payload": ["tls_client_hello"],
        "desync": [{"type": "fake", "opts": {"blob": "tls_google"}}]
    })
}

fn minimal_fragment_json(id: &str) -> Value {
    json!({
        "schema_version": 2,
        "id": id,
        "title": "Тестовый фрагмент",
        "description": "Описание тестового фрагмента",
        "provenance": "unit-test",
        "priority": "normal",
        "tags": ["general"],
        "for_services": ["general"],
        "filters": [base_filter_json()]
    })
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "perehod-fragments-{}-{}-{id}",
            std::process::id(),
            label
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.path.join(name), content).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn compile_fragment(fragment: &FragmentDef) -> perehod_core::dpi::CompiledCommand {
    let ctx = seeds_ctx();
    let profile = fragment_to_profile(fragment);
    validate_with_stem(&profile, &fragment.id, &ctx)
        .unwrap_or_else(|err| panic!("{}: {err}", fragment.id));
    compile(&profile, &engine_root(), Some(&ctx))
        .unwrap_or_else(|err| panic!("{}: {err}", fragment.id))
}

#[test]
fn all_seed_fragments_are_valid_and_compile() {
    let ctx = seeds_ctx();
    let root = engine_root();
    let fragments = seed_fragments().expect("seed_fragments должны разбираться");
    assert!(
        fragments.len() >= 15,
        "ожидается минимум 15 фрагментов, есть {}",
        fragments.len()
    );
    let mut ids = BTreeSet::new();
    for fragment in &fragments {
        assert!(ids.insert(fragment.id.clone()), "дубль id {}", fragment.id);
        assert_eq!(fragment.schema_version, FRAGMENT_SCHEMA_VERSION);
        assert!(
            !fragment.title.trim().is_empty(),
            "{}: пустой title",
            fragment.id
        );
        assert!(
            fragment
                .title
                .chars()
                .any(|c| ('а'..='я').contains(&c) || ('А'..='Я').contains(&c)),
            "{}: title должен быть по-русски",
            fragment.id
        );
        assert!(
            !fragment.description.trim().is_empty(),
            "{}: пустое description",
            fragment.id
        );
        assert!(
            !fragment.provenance.trim().is_empty(),
            "{}: пустой provenance",
            fragment.id
        );
        assert!(!fragment.tags.is_empty(), "{}: нет тегов", fragment.id);
        assert!(
            !fragment.filters.is_empty(),
            "{}: нет фильтров",
            fragment.id
        );
        let value = serde_json::to_value(fragment).unwrap();
        assert!(value.get("raw_args").is_none(), "{}", fragment.id);
        for filter in &fragment.filters {
            assert!(filter.ipset.is_none(), "{}: ipset запрещён", fragment.id);
        }
        assert!(
            fragment.filters.iter().all(|filter| !filter
                .hostlist
                .as_ref()
                .is_some_and(|list| list.iter().any(|path| path.contains("ipset")))),
            "{}: ipset-списки запрещены",
            fragment.id
        );

        let profile = fragment_to_profile(fragment);
        validate_with_stem(&profile, &fragment.id, &ctx)
            .unwrap_or_else(|err| panic!("{}: {err}", fragment.id));
        let by_ctx = compile(&profile, &root, Some(&ctx)).unwrap();
        let by_none = compile(&profile, &root, None).unwrap();
        assert_eq!(by_ctx, by_none, "{}", fragment.id);
        assert_eq!(by_ctx.argv_for_log, by_ctx.args);
        assert_eq!(by_ctx.args.last().map(String::as_str), Some("--new"));

        for arg in &by_ctx.args {
            for forbidden in [
                "--ipset",
                "--template",
                "--import",
                "--wf-l3",
                "--payload=all",
                "wssize",
            ] {
                assert!(
                    !arg.contains(forbidden),
                    "{}: запрещённый фрагмент {forbidden} в {arg}",
                    fragment.id
                );
            }
            assert!(
                !arg.chars().any(|c| c.is_whitespace() || c.is_control()),
                "{}: пробел/управляющий символ в {arg}",
                fragment.id
            );
            assert!(!arg.contains('"'), "{}: кавычка в {arg}", fragment.id);
        }
    }
}

#[test]
fn fragment_library_loads_from_disk_and_matches_seed() {
    let ctx = seeds_ctx();
    let dir = fragments_dir();
    let from_dir = load_fragments_dir(&dir, &ctx).expect("каталог фрагментов должен грузиться");
    let seed = seed_fragments().unwrap();
    assert_eq!(from_dir.len(), seed.len());

    let mut dir_ids: Vec<String> = from_dir.iter().map(|f| f.id.clone()).collect();
    let mut seed_ids: Vec<String> = seed.iter().map(|f| f.id.clone()).collect();
    dir_ids.sort();
    seed_ids.sort();
    assert_eq!(dir_ids, seed_ids);

    let json_files = fs::read_dir(&dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .path()
                .extension()
                .and_then(|ext| ext.to_str())
                == Some("json")
        })
        .count();
    assert_eq!(json_files, seed.len(), "число JSON-файлов и фрагментов");
    assert!(seed.len() >= 15);

    let mut from_dir_ids: Vec<String> = from_dir.iter().map(|f| f.id.clone()).collect();
    from_dir_ids.sort();
    assert_eq!(from_dir_ids, dir_ids);

    let by_id = |id: &str| {
        seed.iter()
            .find(|fragment| fragment.id == id)
            .unwrap_or_else(|| panic!("нет фрагмента {id}"))
    };
    for id in [
        "youtube-alt14-multidisorder",
        "youtube-faketls-auto-alt4",
        "googlevideo-alt13",
        "youtube-hostfakesplit-alt13-midhost",
        "general-tls-ozon-tcp-md5",
        "quic-general-rutube-upgrade",
    ] {
        assert_eq!(by_id(id).priority, FragmentPriority::Low, "{id}");
    }
    for id in [
        "youtube-tls-zero-multidisorder",
        "general-tls-fake-tls-alt3",
        "discord-media-fake-tls",
    ] {
        assert_eq!(by_id(id).priority, FragmentPriority::High, "{id}");
    }
}

#[test]
fn fragments_cover_v2_features_in_compiled_argv() {
    let seed = seed_fragments().unwrap();
    let by_id = |id: &str| {
        seed.iter()
            .find(|fragment| fragment.id == id)
            .unwrap_or_else(|| panic!("нет фрагмента {id}"))
    };

    let alt4 = compile_fragment(by_id("youtube-faketls-auto-alt4"));
    assert!(alt4.args.iter().any(|arg| {
        arg == "--lua-desync=multisplit:pos=sld+0,sld+3,endhost-1:seqovl=600:seqovl_pattern=tls_google3:ip_id=zero"
    }));

    let midhost = compile_fragment(by_id("youtube-hostfakesplit-alt13-midhost"));
    assert!(midhost.args.iter().any(|arg| {
        arg == "--lua-desync=hostfakesplit:host=www.google.com:midhost=midsld-1:tcp_ts=-600000:ip_id=zero:repeats=4"
    }));

    let md5 = compile_fragment(by_id("general-tls-ozon-tcp-md5"));
    assert!(md5.args.iter().any(|arg| {
        arg == "--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-600000:tcp_md5:repeats=4"
    }));

    let upgrade = compile_fragment(by_id("quic-general-rutube-upgrade"));
    let quic_lua = format!(
        "--lua-init=@{}",
        engine_root().join("lua").join("quic-upgrade.lua").display()
    );
    assert!(upgrade.args.contains(&quic_lua));
    assert!(upgrade
        .args
        .iter()
        .any(|arg| arg == "--lua-desync=quic_upgrade"));
    assert!(upgrade
        .args
        .iter()
        .any(|arg| { arg == "--lua-desync=fake:blob=quic_rutube:repeats=5" }));

    let udplen = compile_fragment(by_id("quic-general-udplen-zero4"));
    assert!(udplen
        .args
        .iter()
        .any(|arg| arg == "--blob=zero4:0x00000000"));

    let alt14 = compile_fragment(by_id("youtube-alt14-multidisorder"));
    assert!(alt14.args.iter().any(|arg| {
        arg == "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero"
    }));

    let googlevideo = compile_fragment(by_id("googlevideo-alt13"));
    assert!(googlevideo
        .args
        .iter()
        .any(|arg| arg == "--hostlist-domains=googlevideo.com"));
    let googlevideo_profile = fragment_to_profile(by_id("googlevideo-alt13"));
    assert_eq!(
        googlevideo_profile.capture.tcp_out,
        vec![PortSpec::Port(443)]
    );
    assert!(googlevideo_profile.capture.udp_out.is_empty());

    let voice_profile = fragment_to_profile(by_id("discord-voice-basic"));
    assert_eq!(
        voice_profile.capture.udp_out,
        vec![PortSpec::range(19294, 19344), PortSpec::range(50000, 50100)]
    );
    assert!(voice_profile.capture.tcp_out.is_empty());

    let quic_profile = fragment_to_profile(by_id("quic-general-google"));
    assert_eq!(quic_profile.capture.udp_out, vec![PortSpec::Port(443)]);
    assert!(quic_profile.capture.tcp_out.is_empty());
}

#[test]
fn experimental_ipv6_fragments_compile_with_filter_l3_and_ip6_ttl() {
    let seed = seed_fragments().unwrap();
    let by_id = |id: &str| {
        seed.iter()
            .find(|fragment| fragment.id == id)
            .unwrap_or_else(|| panic!("нет фрагмента {id}"))
    };
    for id in ["youtube-ipv6-tls-fake", "general-ipv6-tls-fake"] {
        let fragment = by_id(id);
        assert!(
            fragment.experimental_ipv6,
            "{id}: должен быть экспериментальным"
        );
        assert!(
            fragment.tags.iter().any(|tag| tag == "ipv6"),
            "{id}: тег ipv6"
        );
        assert!(fragment
            .filters
            .iter()
            .all(|filter| filter.l3.as_deref() == Some("ipv6")));
        let compiled = compile_fragment(fragment);
        assert!(
            compiled.args.iter().any(|arg| arg == "--filter-l3=ipv6"),
            "{id}: нет --filter-l3=ipv6: {:?}",
            compiled.args
        );
        assert!(
            !compiled.args.iter().any(|arg| arg.contains("--wf-l3")),
            "{id}: глобальный --wf-l3 запрещён"
        );
        assert!(
            compiled
                .args
                .iter()
                .any(|arg| arg.contains("--lua-desync=") && arg.contains("ip6_ttl=")),
            "{id}: нет ip6_ttl: {:?}",
            compiled.args
        );
        for arg in &compiled.args {
            assert!(
                !arg.contains("ip_id=") && !arg.contains("ip_ttl="),
                "{id}: IPv4-only опция в v6-фрагменте: {arg}"
            );
        }
        let profile = fragment_to_profile(fragment);
        assert!(profile
            .filters
            .iter()
            .all(|filter| filter.l3.as_deref() == Some("ipv6")));
    }
    // v6-фильтр компилируется раньше any-фильтра в общем профиле.
    let youtube_v6 = by_id("youtube-ipv6-tls-fake");
    let youtube_any = by_id("youtube-tls-zero-multidisorder");
    let mut profile = fragment_to_profile(youtube_any);
    profile.id = "composed-v6-order".to_owned();
    profile.filters.extend(youtube_v6.filters.clone());
    let ctx = seeds_ctx();
    validate_with_stem(&profile, "composed-v6-order", &ctx).expect("композиция v6+any валидна");
    let compiled = compile(&profile, &engine_root(), Some(&ctx)).expect("argv");
    let v6_pos = compiled
        .args
        .iter()
        .position(|arg| arg == "--filter-l3=ipv6")
        .expect("--filter-l3=ipv6");
    assert!(
        compiled.args[..v6_pos]
            .iter()
            .all(|arg| !arg.starts_with("--lua-desync=") || !arg.contains("ip_id=")),
        "v6-профиль должен идти раньше any-правил с ip_id: {:?}",
        compiled.args
    );
}

#[test]
fn broken_fragments_are_rejected_with_russian_errors() {
    let ctx = seeds_ctx();

    let dir = TempDir::new("valid");
    dir.write(
        "valid.json",
        &serde_json::to_string(&minimal_fragment_json("valid")).unwrap(),
    );
    let loaded = load_fragments_dir(&dir.path, &ctx).expect("валидный фрагмент грузится");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, "valid");

    let dir = TempDir::new("bad-json");
    dir.write("broken.json", "{oops");
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Parse { .. }), "{err}");
    assert!(err.to_string().contains("ошибка разбора JSON"), "{err}");

    let dir = TempDir::new("mismatch");
    dir.write(
        "mismatch.json",
        &serde_json::to_string(&minimal_fragment_json("other")).unwrap(),
    );
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Invalid { .. }), "{err}");
    assert!(err.to_string().contains("не совпадает"), "{err}");

    let dir = TempDir::new("raw-args");
    let mut raw_args = minimal_fragment_json("raw-args");
    raw_args["raw_args"] = json!(["--wf-tcp-out=443"]);
    dir.write("raw-args.json", &serde_json::to_string(&raw_args).unwrap());
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Parse { .. }), "{err}");

    let dir = TempDir::new("bad-blob");
    let mut bad_blob = minimal_fragment_json("bad-blob");
    bad_blob["filters"][0]["desync"][0]["opts"]["blob"] = json!("not_a_blob");
    dir.write("bad-blob.json", &serde_json::to_string(&bad_blob).unwrap());
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Profile { .. }), "{err}");
    assert!(err.to_string().contains("неизвестный blob"), "{err}");

    let dir = TempDir::new("ipset");
    let mut ipset = minimal_fragment_json("ipset");
    ipset["filters"][0]["ipset"] = json!({"file": "lists/ipset-all.txt"});
    dir.write("ipset.json", &serde_json::to_string(&ipset).unwrap());
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            FragmentError::Profile { ref source, .. }
                if matches!(
                    source.as_ref(),
                    perehod_core::dpi::ProfileError::IpSetForbidden { .. }
                )
        ),
        "{err}"
    );

    let dir = TempDir::new("protected");
    let mut protected = minimal_fragment_json("protected");
    protected["filters"][0]["hostlist"] = Value::Null;
    protected["filters"][0]["hostlist_domains"] = json!(["github.com"]);
    dir.write(
        "protected.json",
        &serde_json::to_string(&protected).unwrap(),
    );
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(
        matches!(
            err,
            FragmentError::Profile { ref source, .. }
                if matches!(
                    source.as_ref(),
                    perehod_core::dpi::ProfileError::ProtectedDomainInHostlistDomains { .. }
                )
        ),
        "{err}"
    );

    let dir = TempDir::new("empty-title");
    let mut empty = minimal_fragment_json("empty-title");
    empty["title"] = json!("   ");
    dir.write("empty-title.json", &serde_json::to_string(&empty).unwrap());
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Invalid { .. }), "{err}");
    assert!(err.to_string().contains("title"), "{err}");

    let dir = TempDir::new("bad-tag");
    let mut bad_tag = minimal_fragment_json("bad-tag");
    bad_tag["tags"] = json!(["Bad Tag"]);
    dir.write("bad-tag.json", &serde_json::to_string(&bad_tag).unwrap());
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Invalid { .. }), "{err}");
    assert!(err.to_string().contains("тег"), "{err}");

    let dir = TempDir::new("too-many-filters");
    let mut too_many = minimal_fragment_json("too-many-filters");
    too_many["filters"] = Value::Array(vec![base_filter_json(); MAX_FRAGMENT_FILTERS + 1]);
    dir.write(
        "too-many-filters.json",
        &serde_json::to_string(&too_many).unwrap(),
    );
    let err = load_fragments_dir(&dir.path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::Invalid { .. }), "{err}");
    assert!(err.to_string().contains("слишком много фильтров"), "{err}");

    let missing = TempDir::new("missing");
    let missing_path = missing.path.join("does-not-exist");
    let err = load_fragments_dir(&missing_path, &ctx).unwrap_err();
    assert!(matches!(err, FragmentError::ReadDir { .. }), "{err}");
    let text = err.to_string();
    assert!(text.contains("не удалось прочитать каталог"), "{text}");
    assert!(!text.contains('{') && !text.contains('}'), "{text}");
    assert!(text.chars().any(|c| ('а'..='я').contains(&c)), "{text}");
}
