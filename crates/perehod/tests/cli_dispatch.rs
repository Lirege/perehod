//! Интеграционные тесты диспетчера режимов `perehod.exe` (без запуска UI,
//! службы и без сети): `--version`, `--help`, `daemon ...`, `ctl ...`, ошибки.

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_perehod");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("запуск perehod.exe")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn version_prints_product_version() {
    let out = run(&["--version"]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(
        stdout(&out).trim(),
        format!("perehod {} (by Lirege)", env!("CARGO_PKG_VERSION"))
    );
    assert!(stderr(&out).is_empty());

    let short = run(&["-V"]);
    assert!(short.status.success(), "stderr={}", stderr(&short));
    assert_eq!(stdout(&short).trim(), stdout(&out).trim());
}

#[test]
fn help_lists_modes_and_flags() {
    for flag in ["--help", "-h"] {
        let out = run(&[flag]);
        assert!(out.status.success(), "stderr={}", stderr(&out));
        let text = stdout(&out);
        for needle in [
            "Использование",
            "--tray",
            "ctl",
            "service",
            "autostart",
            "daemon",
            "--service",
            "--pipe-name",
            "--version",
            "status --json",
            "service restart",
            "autostart status",
            "daemon --install-engines --only zapret",
        ] {
            assert!(text.contains(needle), "в справке нет {needle}: {text}");
        }
        assert!(stderr(&out).is_empty());
    }
}

#[test]
fn ctl_help_and_version_use_ctl_cli() {
    let help = run(&["ctl", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    assert!(text.contains("perehod-ctl"), "stdout={text}");
    assert!(text.contains("--json"), "stdout={text}");
    assert!(text.contains("status"), "stdout={text}");
    assert!(text.contains("metrics"), "stdout={text}");

    let version = run(&["ctl", "--version"]);
    assert!(version.status.success(), "stderr={}", stderr(&version));
    assert_eq!(
        stdout(&version).trim(),
        format!("perehod-ctl {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn ctl_help_lists_measure_ping_dns_commands() {
    let help = run(&["ctl", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    for needle in [
        "measure <quick|full|ping|speed|dns|route|ab>",
        "optimize measure --quick|--full",
        "ping <host> [--port <p>] [--count <n>]",
        "dns bench",
    ] {
        assert!(text.contains(needle), "в справке ctl нет {needle}: {text}");
    }
}

#[test]
fn ctl_scenario_help_and_bad_args() {
    let help = run(&["ctl", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    for needle in [
        "scenario list",
        "scenario preview <id>",
        "scenario apply <id>",
    ] {
        assert!(text.contains(needle), "в справке ctl нет {needle}: {text}");
    }

    for args in [
        &["ctl", "scenario"][..],
        &["ctl", "scenario", "bogus"][..],
        &["ctl", "scenario", "preview"][..],
        &["ctl", "scenario", "apply"][..],
        &["ctl", "scenario", "preview", "Bad ID"][..],
        &["ctl", "scenario", "list", "extra"][..],
        &["ctl", "scenario", "apply", "auto", "extra"][..],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(!stderr(&out).trim().is_empty(), "args={args:?}");
    }
}

#[test]
fn ctl_measure_ping_dns_bad_args_exit_code_2() {
    for args in [
        &["ctl", "measure"][..],
        &["ctl", "measure", "bogus"][..],
        &["ctl", "ping"][..],
        &["ctl", "ping", "example.com", "--port", "0"][..],
        &["ctl", "ping", "example.com", "--count", "21"][..],
        &["ctl", "optimize", "measure"][..],
        &["ctl", "optimize", "measure", "--quick", "--full"][..],
        &["ctl", "dns", "bogus"][..],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(!stderr(&out).trim().is_empty(), "args={args:?}");
    }
}

#[test]
fn ctl_optimize_plan_apply_keep_rollback_status_help_and_bad_args() {
    let help = run(&["ctl", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    for needle in [
        "optimize plan [--run <id>]",
        "optimize apply <proposal-id> --yes",
        "optimize keep <record-id>",
        "optimize rollback <record-id>",
        "optimize status",
        "Коды выхода",
    ] {
        assert!(text.contains(needle), "в справке ctl нет {needle}: {text}");
    }

    // apply без --yes → код 2 и подсказка «--yes».
    let out = run(&["ctl", "optimize", "apply", "prop-1"]);
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr(&out));
    assert!(stderr(&out).contains("--yes"), "stderr={}", stderr(&out));

    for args in [
        &["ctl", "optimize"][..],
        &["ctl", "optimize", "bogus"][..],
        &["ctl", "optimize", "plan", "extra"][..],
        &["ctl", "optimize", "plan", "--yes"][..],
        &["ctl", "optimize", "apply", "--yes"][..],
        &["ctl", "optimize", "apply", "prop-1", "--yes", "extra"][..],
        &["ctl", "optimize", "keep"][..],
        &["ctl", "optimize", "rollback"][..],
        &["ctl", "optimize", "status", "--yes"][..],
        &["ctl", "optimize", "status", "--run", "run-1"][..],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(!stderr(&out).trim().is_empty(), "args={args:?}");
    }
}

#[test]
fn ctl_without_args_prints_help_and_bad_command_is_code_2() {
    let help = run(&["ctl"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    assert!(stdout(&help).contains("perehod-ctl"));

    let bad = run(&["ctl", "--definitely-unknown"]);
    assert_eq!(bad.status.code(), Some(2), "stderr={}", stderr(&bad));
    assert!(stderr(&bad).contains("неизвестная опция"));

    let bad_metrics = run(&["ctl", "metrics", "bad"]);
    assert_eq!(
        bad_metrics.status.code(),
        Some(2),
        "stderr={}",
        stderr(&bad_metrics)
    );
    assert!(stderr(&bad_metrics).contains("metrics"));
}

#[test]
fn daemon_version_and_help() {
    let version = run(&["daemon", "--version"]);
    assert!(version.status.success(), "stderr={}", stderr(&version));
    assert_eq!(
        stdout(&version).trim(),
        format!("perehod-daemon {}", env!("CARGO_PKG_VERSION"))
    );

    let help = run(&["daemon", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    assert!(text.contains("--console"), "stdout={text}");
    assert!(text.contains("--install-engines"), "stdout={text}");
}

#[test]
fn daemon_feed_keygen_and_sign_feed_via_cli() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("perehod-cli-feed-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let key_path = dir.join("keys").join("feed.seed");
    let key = key_path.to_string_lossy().into_owned();

    let keygen = run(&["daemon", "--feed-keygen", &key]);
    assert!(keygen.status.success(), "stderr={}", stderr(&keygen));
    let keygen_out = stdout(&keygen);
    assert!(keygen_out.contains("Публичный ключ feed"), "{keygen_out}");
    let key_text = std::fs::read_to_string(&key_path).expect("файл ключа");
    let seed_hex = key_text.trim().to_owned();
    assert_eq!(seed_hex.len(), 64);
    assert!(seed_hex.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(
        !keygen_out.contains(&seed_hex),
        "приватный seed не должен выводиться в CLI"
    );
    assert!(stderr(&keygen).is_empty());

    // Без --force повторная генерация запрещена и код выхода 1.
    let again = run(&["daemon", "--feed-keygen", &key]);
    assert_eq!(again.status.code(), Some(1), "stderr={}", stderr(&again));
    assert!(
        stderr(&again).contains("уже существует"),
        "{}",
        stderr(&again)
    );
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_text);

    let payload_path = dir.join("payload.json");
    std::fs::write(
        &payload_path,
        r#"{"feed_version":2,"engines":[],"revoked_engines":[],"profile_packs":[]}"#,
    )
    .unwrap();
    let envelope_path = dir.join("envelope.json");
    let payload = payload_path.to_string_lossy().into_owned();
    let envelope_arg = envelope_path.to_string_lossy().into_owned();
    let signed = run(&[
        "daemon",
        "--sign-feed",
        &payload,
        &key,
        "--out",
        &envelope_arg,
    ]);
    assert!(signed.status.success(), "stderr={}", stderr(&signed));
    assert!(
        stdout(&signed).contains("Envelope подписан"),
        "{}",
        stdout(&signed)
    );
    // Ключ, сгенерированный в тесте, отличается от боевого ключа — предупреждение.
    assert!(
        stderr(&signed).contains("не совпадает"),
        "{}",
        stderr(&signed)
    );
    assert!(!stdout(&signed).contains(&seed_hex));
    assert!(!stderr(&signed).contains(&seed_hex));
    let envelope_text = std::fs::read_to_string(&envelope_path).unwrap();
    assert!(
        envelope_text.contains("\"schema_version\": 1"),
        "{envelope_text}"
    );
    assert!(
        envelope_text.contains("\"signature\": \""),
        "{envelope_text}"
    );
    let signature_start = envelope_text
        .find("\"signature\": \"")
        .map(|index| index + "\"signature\": \"".len())
        .unwrap();
    let signature_hex: String = envelope_text[signature_start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    assert_eq!(signature_hex.len(), 128);
    assert!(!envelope_text.contains(&seed_hex));

    // Конверт в stdout без --out.
    let stdout_mode = run(&["daemon", "--sign-feed", &payload, &key]);
    assert!(
        stdout_mode.status.success(),
        "stderr={}",
        stderr(&stdout_mode)
    );
    let envelope_stdout = stdout(&stdout_mode);
    assert!(envelope_stdout.trim_start().starts_with('{'));
    assert!(
        envelope_stdout.contains("\"schema_version\": 1"),
        "{envelope_stdout}"
    );
    assert!(
        envelope_stdout.contains("\"payload\": \""),
        "{envelope_stdout}"
    );
    assert!(
        envelope_stdout.contains("\"signature\": \""),
        "{envelope_stdout}"
    );
    assert!(!envelope_stdout.contains(&seed_hex));

    // Битый ключ и битый payload — код 1 и понятная ошибка.
    let bad_key = dir.join("bad.seed");
    std::fs::write(&bad_key, "not-a-key").unwrap();
    let bad_key_s = bad_key.to_string_lossy().into_owned();
    let bad_sign = run(&["daemon", "--sign-feed", &payload, &bad_key_s]);
    assert_eq!(
        bad_sign.status.code(),
        Some(1),
        "stderr={}",
        stderr(&bad_sign)
    );
    assert!(
        stderr(&bad_sign).contains("приватный ключ"),
        "{}",
        stderr(&bad_sign)
    );
    assert!(!stderr(&bad_sign).contains("not-a-key"));

    let bad_payload = dir.join("bad.json");
    std::fs::write(&bad_payload, "{broken").unwrap();
    let bad_payload_s = bad_payload.to_string_lossy().into_owned();
    let bad_sign = run(&["daemon", "--sign-feed", &bad_payload_s, &key]);
    assert_eq!(
        bad_sign.status.code(),
        Some(1),
        "stderr={}",
        stderr(&bad_sign)
    );
    assert!(
        stderr(&bad_sign).contains("payload"),
        "{}",
        stderr(&bad_sign)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_apply_and_rollback_profile_pack_via_cli() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("perehod-cli-pack-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let data_base = dir.join("ProgramData");

    let make_pack = |pack_id: &str, profile_id: &str| -> std::path::PathBuf {
        let profile = include_str!("../../../assets/seed/profiles/general-simple-fake.json")
            .replacen(
                "\"id\": \"general-simple-fake\"",
                &format!("\"id\": \"{profile_id}\""),
                1,
            );
        assert!(profile.contains(&format!("\"id\": \"{profile_id}\"")));
        let pack = format!(
            "{{\"schema_version\":1,\"id\":\"{pack_id}\",\"version\":\"1.0.0\",\"profiles\":[{profile}]}}"
        );
        let path = dir.join(format!("{pack_id}.json"));
        std::fs::write(&path, pack).unwrap();
        path
    };
    let pack1 = make_pack("pack-one", "pack-a");
    let pack2 = make_pack("pack-two", "pack-b");
    let pack1_s = pack1.to_string_lossy().into_owned();
    let pack2_s = pack2.to_string_lossy().into_owned();
    let data_s = data_base.to_string_lossy().into_owned();

    let applied = run(&[
        "daemon",
        "--apply-profile-pack",
        &pack1_s,
        "--data-dir",
        &data_s,
    ]);
    assert!(applied.status.success(), "stderr={}", stderr(&applied));
    assert!(
        stdout(&applied).contains("Активный слот: a"),
        "{}",
        stdout(&applied)
    );
    let pointer = data_base
        .join("Perehod")
        .join("profile-packs")
        .join("active.json");
    assert!(pointer.is_file());

    let applied = run(&[
        "daemon",
        "--apply-profile-pack",
        &pack2_s,
        "--data-dir",
        &data_s,
    ]);
    assert!(applied.status.success(), "stderr={}", stderr(&applied));
    assert!(
        stdout(&applied).contains("Активный слот: b"),
        "{}",
        stdout(&applied)
    );

    let rolled = run(&["daemon", "--rollback-profile-pack", "--data-dir", &data_s]);
    assert!(rolled.status.success(), "stderr={}", stderr(&rolled));
    assert!(stdout(&rolled).contains("pack-one"), "{}", stdout(&rolled));
    assert!(
        stdout(&rolled).contains("Активный слот: a"),
        "{}",
        stdout(&rolled)
    );

    // Невалидный пак (raw_args) → код 1, активный слот не меняется.
    let bad_profile = include_str!("../../../assets/seed/profiles/general-simple-fake.json")
        .replacen("\"id\": \"general-simple-fake\"", "\"id\": \"pack-bad\"", 1)
        .replacen(
            "\"raw_args\": null",
            "\"raw_args\": [\"--wf-tcp-out=443\"]",
            1,
        );
    assert!(bad_profile.contains("\"raw_args\": ["));
    let bad = dir.join("bad.json");
    std::fs::write(
        &bad,
        format!(
            "{{\"schema_version\":1,\"id\":\"pack-bad\",\"version\":\"1.0.0\",\"profiles\":[{bad_profile}]}}"
        ),
    )
    .unwrap();
    let bad_s = bad.to_string_lossy().into_owned();
    let rejected = run(&[
        "daemon",
        "--apply-profile-pack",
        &bad_s,
        "--data-dir",
        &data_s,
    ]);
    assert_eq!(
        rejected.status.code(),
        Some(1),
        "stderr={}",
        stderr(&rejected)
    );
    let pointer_text = std::fs::read_to_string(&pointer).unwrap();
    assert!(pointer_text.contains("\"active\": \"a\""), "{pointer_text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_bad_args_exit_code_2() {
    let out = run(&["daemon", "--definitely-unknown"]);
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("неизвестный аргумент"), "stderr={text}");
    assert!(text.contains("--console"), "stderr={text}");
}

#[test]
fn unknown_top_level_arg_exit_code_2() {
    let out = run(&["--definitely-unknown"]);
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("неизвестный аргумент"), "stderr={text}");
    assert!(text.contains("--service"), "stderr={text}");
}

#[test]
fn tray_passthrough_version_uses_ui_cli_without_opening_window() {
    let out = run(&["--tray", "--version"]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    assert_eq!(
        stdout(&out).trim(),
        format!("perehod-ui {} (by Lirege)", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn service_status_queries_scm_without_admin() {
    let out = run(&["service", "status"]);
    let code = out.status.code();
    assert!(
        matches!(code, Some(0) | Some(1)),
        "ожидался код 0/1, получено {code:?}; stderr={}",
        stderr(&out)
    );
    if code == Some(0) {
        let text = stdout(&out);
        assert!(text.contains("Служба perehod-daemon:"), "stdout={text}");
        for state in [
            "работает",
            "Running",
            "остановлена",
            "Stopped",
            "запускается",
            "останавливается",
            "на паузе",
            "возобновляется",
        ] {
            if text.contains(state) {
                return;
            }
        }
        panic!("в выводе нет состояния службы: {text}");
    } else {
        assert!(
            !stderr(&out).trim().is_empty(),
            "при коде 1 ожидалось сообщение в stderr"
        );
    }
}

#[test]
fn service_usage_errors_exit_code_2() {
    for args in [&["service"][..], &["service", "bogus"][..]] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("perehod service"),
            "stderr={}",
            stderr(&out)
        );
    }
}

#[test]
fn autostart_status_reads_registry_without_changes() {
    let out = run(&["autostart", "status"]);
    assert!(out.status.success(), "stderr={}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Автозапуск Perehod:"), "stdout={text}");
    assert!(
        text.contains("включён")
            || text.contains("выключен")
            || text.contains("указывает на другой путь"),
        "stdout={text}"
    );
    assert!(stderr(&out).is_empty());
}

#[test]
fn autostart_usage_errors_exit_code_2() {
    for args in [&["autostart"][..], &["autostart", "bogus"][..]] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("perehod autostart"),
            "stderr={}",
            stderr(&out)
        );
    }
}

#[test]
fn ctl_mobile_export_help_bad_args_and_missing_service() {
    let help = run(&["ctl", "--help"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    let text = stdout(&help);
    assert!(
        text.contains("mobile export [--out <file>] [--force]"),
        "в справке ctl нет mobile export: {text}"
    );
    assert!(text.contains("содержит секреты подписки"), "{text}");

    for args in [
        &["ctl", "mobile"][..],
        &["ctl", "mobile", "bogus"][..],
        &["ctl", "mobile", "export", "--out"][..],
        &["ctl", "mobile", "export", "--out="][..],
        &["ctl", "mobile", "export", "extra"][..],
        &["ctl", "mobile", "export", "--force=1"][..],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args={args:?}; stderr={}",
            stderr(&out)
        );
        assert!(!stderr(&out).trim().is_empty(), "args={args:?}");
    }

    // Без службы: код 3, файл не создаётся, секретов в выводе нет.
    let pipe = format!(r"\\.\pipe\perehod-mobile-missing-{}", std::process::id());
    let target = std::env::temp_dir().join(format!(
        "perehod-cli-mobile-missing-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&target);
    let target_s = target.to_string_lossy().into_owned();
    let out = run(&[
        "ctl",
        "--pipe-name",
        &pipe,
        "--timeout",
        "1",
        "--json",
        "mobile",
        "export",
        "--out",
        &target_s,
    ]);
    assert_eq!(out.status.code(), Some(3), "stderr={}", stderr(&out));
    assert!(!target.exists(), "файл не должен создаваться без службы");
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("подключиться") || combined.contains("ctl_error"),
        "{combined}"
    );
    assert!(!combined.contains("90909090"), "{combined}");
    let _ = std::fs::remove_file(&target);
}

#[test]
fn ctl_shortcut_status_routes_to_ctl_and_fails_on_missing_pipe() {
    let pipe = format!(r"\\.\pipe\perehod-shortcut-missing-{}", std::process::id());
    let out = run(&["status", "--json", "--pipe-name", &pipe, "--timeout", "1"]);
    let code = out.status.code();
    assert_ne!(code, Some(0), "stderr={}", stderr(&out));
    assert_ne!(code, Some(2), "stderr={}", stderr(&out));
    assert_eq!(code, Some(3), "stderr={}", stderr(&out));
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        combined.contains("подключиться"),
        "ожидалась ошибка подключения ctl: {combined}"
    );
    assert!(
        !combined.contains("неизвестная команда") && !combined.contains("неизвестный аргумент"),
        "сокращение не должно считаться неизвестной командой: {combined}"
    );
}
