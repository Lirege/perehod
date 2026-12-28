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

    let version = run(&["ctl", "--version"]);
    assert!(version.status.success(), "stderr={}", stderr(&version));
    assert_eq!(
        stdout(&version).trim(),
        format!("perehod-ctl {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn ctl_without_args_prints_help_and_bad_command_is_code_2() {
    let help = run(&["ctl"]);
    assert!(help.status.success(), "stderr={}", stderr(&help));
    assert!(stdout(&help).contains("perehod-ctl"));

    let bad = run(&["ctl", "--definitely-unknown"]);
    assert_eq!(bad.status.code(), Some(2), "stderr={}", stderr(&bad));
    assert!(stderr(&bad).contains("неизвестная опция"));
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
