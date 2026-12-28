//! Политика QUIC M3: `apply_quic_policy` заменяет UDP/443 fake-QUIC на `drop`
//! при `QuicPolicy::BlockUdp443`, не затрагивая TCP и Discord Voice.

use std::path::PathBuf;

use perehod_common::{QuicPolicy, StrategyProfile};
use perehod_core::dpi::{apply_quic_policy, compile, validate, ValidationContext};

fn load_profile(name: &str) -> StrategyProfile {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../assets/seed/profiles")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn permissive_ctx() -> ValidationContext<'static> {
    let mut ctx = ValidationContext::new(perehod_core::dpi::PROTECTED_DOMAINS);
    for list in [
        "lists/list-general.txt",
        "lists/list-general-user.txt",
        "lists/list-google.txt",
        "lists/list-exclude.txt",
        "lists/protected-exclude.txt",
    ] {
        ctx.available_lists.insert(list.to_owned());
    }
    ctx
}

#[test]
fn fake_policy_keeps_profile_unchanged() {
    let profile = load_profile("general");
    let same = apply_quic_policy(&profile, QuicPolicy::Fake).unwrap();
    assert_eq!(same, profile);
}

#[test]
fn block_policy_replaces_quic_fake_with_drop_and_validates() {
    let profile = load_profile("general");
    let blocked = apply_quic_policy(&profile, QuicPolicy::BlockUdp443).unwrap();
    assert_eq!(blocked.filters.len(), profile.filters.len());
    let udp443: Vec<_> = blocked
        .filters
        .iter()
        .filter(|filter| {
            filter.proto == perehod_common::Protocol::Udp
                && filter
                    .ports
                    .iter()
                    .any(|p| p == &perehod_common::PortSpec::Port(443))
        })
        .collect();
    assert_eq!(udp443.len(), 1);
    assert_eq!(udp443[0].desync.len(), 1);
    assert_eq!(udp443[0].desync[0].r#type, "drop");
    assert!(udp443[0].desync[0].opts.is_empty());
    assert_eq!(
        udp443[0].payload,
        vec![perehod_common::PayloadType::QuicInitial]
    );
    // Discord Voice (UDP 19294-19344/50000-50100) не затронут.
    let voice = blocked
        .filters
        .iter()
        .find(|filter| filter.filter_l7.is_some())
        .expect("Discord Voice");
    assert_eq!(voice.desync[0].r#type, "fake");
    // TCP-фильтры не изменены.
    let tcp_orig: Vec<_> = profile
        .filters
        .iter()
        .filter(|f| f.proto == perehod_common::Protocol::Tcp)
        .collect();
    let tcp_new: Vec<_> = blocked
        .filters
        .iter()
        .filter(|f| f.proto == perehod_common::Protocol::Tcp)
        .collect();
    assert_eq!(tcp_orig, tcp_new);

    let ctx = permissive_ctx();
    validate(&blocked, &ctx).expect("профиль с drop должен проходить валидатор");
    let compiled = compile(
        &blocked,
        std::path::Path::new(r"C:\ProgramData\Perehod\engines\zapret\2.0.0"),
        Some(&ctx),
    )
    .expect("компиляция профиля с drop");
    assert!(
        compiled.args.iter().any(|arg| arg == "--lua-desync=drop"),
        "нет --lua-desync=drop: {:?}",
        compiled.args
    );
    assert!(
        !compiled.args.iter().any(|arg| arg.contains("quic_google")),
        "fake-QUIC не должен оставаться в argv"
    );
    // Компиляция исходного профиля (Fake) не содержит drop.
    let original = compile(
        &profile,
        std::path::Path::new(r"C:\ProgramData\Perehod\engines\zapret\2.0.0"),
        Some(&ctx),
    )
    .unwrap();
    assert!(!original.args.iter().any(|arg| arg == "--lua-desync=drop"));
}

#[test]
fn block_policy_works_for_all_seed_profiles() {
    let ctx = permissive_ctx();
    for name in [
        "general",
        "general-alt",
        "general-alt2",
        "general-alt3",
        "general-fake-tls-auto",
        "general-fake-tls-auto-alt",
        "general-simple-fake",
        "general-simple-fake-alt",
    ] {
        let profile = load_profile(name);
        let blocked = apply_quic_policy(&profile, QuicPolicy::BlockUdp443).unwrap();
        validate(&blocked, &ctx).unwrap_or_else(|error| panic!("{name}: {error}"));
        let compiled = compile(
            &blocked,
            std::path::Path::new(r"C:\ProgramData\Perehod\engines\zapret\2.0.0"),
            Some(&ctx),
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(
            compiled.args.iter().any(|arg| arg == "--lua-desync=drop"),
            "{name}: нет drop"
        );
    }
}
