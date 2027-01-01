//! Интеграционные тесты чтения реальных seed-файлов репозитория:
//! 8 профилей `assets/seed/profiles/*.json` и `assets/seed/engines.json`.

use std::fs;
use std::path::{Path, PathBuf};

use perehod_common::{
    seed_services, ArchiveKind, EngineManifest, InstallLayout, PortSpec, ServicesManifest,
    StrategyProfile,
};
use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn profiles_dir() -> PathBuf {
    repo_root().join("assets").join("seed").join("profiles")
}

#[test]
fn all_nine_seed_profiles_deserialize_without_loss() {
    let dir = profiles_dir();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("каталог seed-профилей должен существовать")
        .map(|entry| entry.expect("чтение записи каталога").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 9, "ожидается 9 seed-профилей: {files:?}");

    let expected_ids = [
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

    let mut seen_ids = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("чтение профиля");
        let original: Value = serde_json::from_str(&text).expect("исходный JSON валиден");
        let profile: StrategyProfile =
            serde_json::from_str(&text).expect("StrategyProfile должен читаться без ошибок");
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap();
        assert_eq!(profile.id, stem);
        assert_eq!(profile.engine, "winws2");
        assert!(profile.raw_args.is_none());
        assert!(!profile.title.is_empty());
        assert!(!profile.filters.is_empty());
        assert!(!profile.capture.tcp_out.is_empty());
        assert!(!profile.capture.udp_out.is_empty());
        assert_eq!(profile.for_services, ["youtube", "discord", "general"]);

        // Модель не теряет и не добавляет поля относительно seed-файла.
        let roundtrip = serde_json::to_value(&profile).expect("сериализация профиля");
        assert_eq!(
            roundtrip, original,
            "round-trip значения профиля {} разошёлся",
            stem
        );

        // Serde round-trip строкой (сохраняет порядок ключей opts).
        let serialized = serde_json::to_string(&profile).expect("сериализация профиля в строку");
        let back: StrategyProfile = serde_json::from_str(&serialized).expect("обратный разбор");
        assert_eq!(back, profile);

        for filter in &profile.filters {
            assert!(!filter.ports.is_empty());
            for port in &filter.ports {
                assert!(port.is_valid(), "невалидный порт {port} в {stem}");
                assert!(matches!(port, PortSpec::Port(_) | PortSpec::Range { .. }));
            }
            assert!(!filter.payload.is_empty());
            assert!(!filter.desync.is_empty());
            for step in &filter.desync {
                assert!(!step.r#type.is_empty());
                assert!(!step.opts.is_empty());
            }
        }
        seen_ids.push(profile.id);
    }

    // Файлы в каталоге совпадают с 8 файлами (SCHEMA-NOTES.md отфильтрован по .json).
    seen_ids.sort();
    assert_eq!(seen_ids, expected_ids);
}

#[test]
fn general_profile_details_match_seed() {
    let text = fs::read_to_string(profiles_dir().join("general.json")).unwrap();
    let profile: StrategyProfile = serde_json::from_str(&text).unwrap();
    assert_eq!(profile.title, "General: fake QUIC и split TLS (hostlist)");
    assert_eq!(profile.capture.tcp_out.len(), 7);
    assert_eq!(profile.capture.udp_out.len(), 3);
    assert_eq!(
        profile.capture.udp_out[1],
        PortSpec::Range {
            lo: 19294,
            hi: 19344
        }
    );
    assert_eq!(profile.filters.len(), 5);
    assert_eq!(profile.filters[1].filter_l7.as_ref().unwrap().len(), 2);
    let keys: Vec<&str> = profile.filters[3].desync[0].opts.keys().collect();
    assert_eq!(
        keys,
        ["pos", "seqovl", "seqovl_pattern", "ip_id"],
        "порядок ключей opts должен сохраняться"
    );
}

#[test]
fn zero4_profiles_present() {
    for name in ["general-fake-tls-auto", "general-fake-tls-auto-alt"] {
        let text = fs::read_to_string(profiles_dir().join(format!("{name}.json"))).unwrap();
        let profile: StrategyProfile = serde_json::from_str(&text).unwrap();
        let uses_zero4 = profile
            .filters
            .iter()
            .flat_map(|filter| filter.desync.iter())
            .flat_map(|step| step.opts.values())
            .any(|value| value.as_str() == Some("zero4"));
        assert!(uses_zero4, "{name} должен использовать zero4");
    }
}

#[test]
fn services_manifest_matches_seed_services() {
    let path = repo_root()
        .join("assets")
        .join("seed")
        .join("services.json");
    let text = fs::read_to_string(&path).expect("services.json должен существовать");
    let manifest: ServicesManifest = serde_json::from_str(&text).expect("services.json читается");
    manifest.validate().expect("services.json валиден");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.services, seed_services());
}

#[test]
fn engines_manifest_has_four_entries_and_roundtrips() {
    let path = repo_root().join("assets").join("seed").join("engines.json");
    let text = fs::read_to_string(&path).expect("engines.json должен существовать");
    let original: Value = serde_json::from_str(&text).unwrap();
    let manifest: EngineManifest =
        serde_json::from_str(&text).expect("EngineManifest должен читаться");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.updated_at, "2027-01-02");
    assert_eq!(manifest.engines.len(), 4);
    let ids: Vec<&str> = manifest.engines.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["zapret", "sing-box", "wintun", "tg-ws-proxy"]);

    for entry in &manifest.engines {
        assert!(entry.has_valid_sha256(), "sha256 {}", entry.id);
        assert!(entry.has_safe_entry(), "entry {}", entry.id);
        assert!(entry.url.starts_with("https://"));
        assert!(entry.size > 0);
        assert!(!entry.license.is_empty());
        assert!(!entry.source.is_empty());
        assert!(manifest.find(&entry.id).is_some());
    }

    let zapret = manifest.find("zapret").unwrap();
    assert_eq!(zapret.version, "2.0.0");
    assert_eq!(zapret.archive, ArchiveKind::Zip);
    assert_eq!(
        zapret.archive_root.as_deref(),
        Some("zapret-discord-youtube-2.0.0")
    );
    assert_eq!(zapret.install_dir, "engines/zapret/2.0.0");
    assert_eq!(zapret.entry, "bin/winws2.exe");
    assert!(zapret.commit.is_some());
    assert!(zapret.notes.is_some());
    let overlay = zapret
        .winws2_override
        .as_ref()
        .expect("оверлей winws2 1.0.9");
    assert_eq!(overlay.version, "1.0.9");
    assert_eq!(overlay.commit, "2f6ef759a704e86c94b7e3556de09cb519892f61");
    assert_eq!(overlay.size, 667136);
    assert_eq!(
        overlay.sha256,
        "9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d"
    );
    assert!(overlay.url.starts_with(
        "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/2f6ef759a704e86c94b7e3556de09cb519892f61/"
    ));

    let sing_box = manifest.find("sing-box").unwrap();
    assert_eq!(sing_box.version, "1.14.11");
    assert_eq!(sing_box.entry, "sing-box.exe");

    let wintun = manifest.find("wintun").unwrap();
    assert_eq!(wintun.version, "0.14.1");
    assert_eq!(wintun.commit, None);
    assert_eq!(wintun.archive_root.as_deref(), Some("wintun"));
    assert_eq!(wintun.entry, "wintun/bin/amd64/wintun.dll");

    let tg = manifest.find("tg-ws-proxy").unwrap();
    assert_eq!(tg.version, "1.12.0");
    assert_eq!(tg.archive, ArchiveKind::Exe);
    assert_eq!(tg.archive_root, None);
    assert_eq!(tg.entry, "TgWsProxy_windows.exe");
    assert_eq!(tg.install_dir, "engines/tg-ws-proxy/1.12.0");

    assert!(manifest.validate().is_ok());
    assert_eq!(
        serde_json::to_value(&manifest).unwrap(),
        original,
        "EngineManifest должен сериализоваться без потерь"
    );
    let back: EngineManifest =
        serde_json::from_value(serde_json::to_value(&manifest).unwrap()).unwrap();
    assert_eq!(back, manifest);
}

#[test]
fn install_layout_resolves_manifest_entries() {
    let path = repo_root().join("assets").join("seed").join("engines.json");
    let manifest: EngineManifest =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let layout = InstallLayout::from_program_data_base(Path::new(r"C:\PD"));
    for entry in &manifest.engines {
        let dir = layout.engine_dir_for_entry(entry).unwrap();
        assert_eq!(
            dir,
            Path::new(r"C:\PD")
                .join("Perehod")
                .join("engines")
                .join(&entry.id)
                .join(&entry.version)
        );
        let entry_path = layout.entry_path(entry).unwrap();
        assert!(entry_path.starts_with(&dir));
        assert!(layout.validate_entry(entry).is_ok());
    }
}
