#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use perehod_common::{
    CaptureSpec, DesyncStep, FilterSpec, OptsMap, PayloadType, PortSpec, Protocol, StrategyProfile,
};
use perehod_core::dpi::{ValidationContext, PROTECTED_DOMAINS};
use serde_json::Value;

pub const ENGINE_ROOT_STR: &str = r"C:\ProgramData\Perehod\engines\zapret\2.0.0";

pub const SEED_PROFILE_IDS: [&str; 9] = [
    "general",
    "general-alt",
    "general-alt2",
    "general-alt3",
    "general-fake-tls-auto",
    "general-fake-tls-auto-alt",
    "general-mixed",
    "general-simple-fake",
    "general-simple-fake-alt",
];

pub fn engine_root() -> PathBuf {
    PathBuf::from(ENGINE_ROOT_STR)
}

pub fn seed_profiles_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/profiles")
}

pub fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/argv")
}

pub fn load_seed_profile(id: &str) -> StrategyProfile {
    let path = seed_profiles_dir().join(format!("{id}.json"));
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {path:?}: {err}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("parse {path:?}: {err}"))
}

pub fn list_path(engine_root: &Path, relative: &str) -> String {
    let mut path = engine_root.to_path_buf();
    for part in relative.split('/') {
        path.push(part);
    }
    path.display().to_string()
}

pub fn seeds_ctx() -> ValidationContext<'static> {
    let mut available = BTreeSet::new();
    for path in [
        "lists/list-general.txt",
        "lists/list-general-user.txt",
        "lists/list-google.txt",
        "lists/list-exclude.txt",
    ] {
        available.insert(path.to_owned());
    }
    let mut contents = BTreeMap::new();
    contents.insert(
        "lists/list-general-user.txt".to_owned(),
        vec!["co.uk".to_owned()],
    );
    contents.insert(
        "lists/list-general.txt".to_owned(),
        vec![
            "# фикстура по lists/list-general.txt 2.0.0".to_owned(),
            "^dns.google".to_owned(),
            "cloudflare-ech.com".to_owned(),
            "cloudflareaccess.com".to_owned(),
            "cloudfront.net".to_owned(),
            "discord.com".to_owned(),
            "discord.gg".to_owned(),
            "discord.media".to_owned(),
            "discordapp.net".to_owned(),
            "googlevideo.com".to_owned(),
        ],
    );
    contents.insert(
        "lists/list-google.txt".to_owned(),
        vec![
            "yt3.ggpht.com".to_owned(),
            "googlevideo.com".to_owned(),
            "youtube.com".to_owned(),
            "youtu.be".to_owned(),
            "ytimg.com".to_owned(),
            "play.google.com".to_owned(),
            "google.ru".to_owned(),
        ],
    );
    contents.insert(
        "lists/list-exclude.txt".to_owned(),
        vec![
            "yandex.ru".to_owned(),
            "yandex.com".to_owned(),
            "gosuslugi.ru".to_owned(),
            "steampowered.com".to_owned(),
            "steamcommunity.com".to_owned(),
        ],
    );
    ValidationContext {
        available_lists: available,
        list_contents: contents,
        protected_domains: PROTECTED_DOMAINS,
    }
}

pub fn base_filter() -> FilterSpec {
    FilterSpec {
        proto: Protocol::Tcp,
        ports: vec![PortSpec::Port(443)],
        hostlist: Some(vec!["lists/list-general.txt".to_owned()]),
        hostlist_domains: None,
        hostlist_exclude: Some(vec!["lists/list-exclude.txt".to_owned()]),
        filter_l7: None,
        ipset: None,
        payload: vec![PayloadType::TlsClientHello],
        out_range: None,
        in_range: None,
        desync: vec![fake_step("tls_google")],
        l3: None,
    }
}

pub fn fake_step(blob: &str) -> DesyncStep {
    let mut opts = OptsMap::new();
    opts.insert("blob", Value::String(blob.to_owned()));
    opts.insert("repeats", Value::from(6));
    DesyncStep {
        r#type: "fake".to_owned(),
        payload: None,
        out_range: None,
        in_range: None,
        opts,
    }
}

pub fn step_with_opts(step_type: &str, opts: OptsMap) -> DesyncStep {
    DesyncStep {
        r#type: step_type.to_owned(),
        payload: None,
        out_range: None,
        in_range: None,
        opts,
    }
}

pub fn base_profile() -> StrategyProfile {
    StrategyProfile {
        id: "test".to_owned(),
        engine: "winws2".to_owned(),
        title: "Test profile".to_owned(),
        for_services: vec!["youtube".to_owned(), "general".to_owned()],
        isp_hints: Vec::new(),
        capture: CaptureSpec {
            tcp_out: vec![PortSpec::Port(443)],
            udp_out: Vec::new(),
        },
        filters: vec![base_filter()],
        raw_args: None,
        schema_version: 1,
        app_filter: None,
    }
}

pub fn profile_with_step(step: DesyncStep) -> StrategyProfile {
    let mut profile = base_profile();
    profile.filters[0].desync = vec![step];
    profile
}

pub fn profile_with_opt(key: &str, value: Value) -> StrategyProfile {
    let mut opts = OptsMap::new();
    opts.insert(key, value);
    profile_with_step(step_with_opts("fake", opts))
}

pub fn profile_with_blob(blob: &str) -> StrategyProfile {
    let mut opts = OptsMap::new();
    opts.insert("blob", Value::String(blob.to_owned()));
    profile_with_step(step_with_opts("fake", opts))
}
