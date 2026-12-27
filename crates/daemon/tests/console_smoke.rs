//! Smoke-тест реального процесса `perehod-daemon --console --data-dir <temp>
//! --pipe-name perehod-test-<pid>`: старт, `hello`/`get_state`/`get_diagnostics`,
//! single instance, `stop_daemon` и корректный выход. Без админа, без сети и без
//! изменения системы (режим `off`, движок не запускается, NetGuard не вызывается).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use perehod_common::ipc::methods;
use perehod_common::{
    ClientKind, CoreState, DiagnosticsResult, Envelope, EnvelopeKind, GetStateResult, HelloParams,
    HelloResult, Mode, ServiceRuntime, State, StopDaemonParams,
};
use perehod_win::pipe::PipeClient;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_perehod-daemon");

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-smoke-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunningDaemon {
    child: Child,
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-test-{tag}-{}-{n}", std::process::id())
}

fn copy_asset_seed(program_data_base: &Path) {
    let repo_seed = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed");
    let seed_dir = program_data_base.join("Perehod").join("seed");
    fs::create_dir_all(seed_dir.join("profiles")).expect("seed dirs");
    fs::copy(
        repo_seed.join("services.json"),
        seed_dir.join("services.json"),
    )
    .expect("services");
    fs::copy(
        repo_seed.join("engines.json"),
        seed_dir.join("engines.json"),
    )
    .expect("engines");
    for entry in fs::read_dir(repo_seed.join("profiles")).expect("profiles dir") {
        let entry = entry.expect("profile entry");
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("json") {
            fs::copy(
                entry.path(),
                seed_dir.join("profiles").join(entry.file_name()),
            )
            .expect("profile copy");
        }
    }
}

fn spawn_daemon(program_data_base: &Path, local_data_base: &Path, pipe: &str) -> RunningDaemon {
    let child = Command::new(BIN)
        .arg("--console")
        .arg("--data-dir")
        .arg(program_data_base)
        .arg("--local-data-dir")
        .arg(local_data_base)
        .arg("--pipe-name")
        .arg(pipe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("запуск perehod-daemon");
    RunningDaemon { child }
}

fn connect_with_retry(child: &mut Child, pipe: &str) -> PipeClient {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match PipeClient::connect_with_timeout(pipe, Duration::from_millis(300)) {
            Ok(client) => return client,
            Err(error) => {
                if let Ok(Some(status)) = child.try_wait() {
                    panic!("perehod-daemon завершился до подключения: {status}");
                }
                if Instant::now() >= deadline {
                    panic!("не удалось подключиться к pipe {pipe}: {error}");
                }
            }
        }
    }
}

fn request(client: &mut PipeClient, id: &str, method: &str, params: Value) -> Envelope {
    let envelope = Envelope::command(id, method, params);
    client
        .send_line(&serde_json::to_string(&envelope).expect("json"))
        .expect("отправка команды");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("таймаут ответа на {method}");
        }
        match client.recv_line(remaining) {
            Ok(Some(line)) => {
                let parsed: Envelope = serde_json::from_str(&line).expect("конверт");
                if parsed.kind == EnvelopeKind::Resp && parsed.id == id {
                    return parsed;
                }
            }
            Ok(None) => panic!("таймаут ответа на {method}"),
            Err(error) => panic!("ошибка pipe при ожидании ответа на {method}: {error}"),
        }
    }
}

fn ok_result(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(true)),
        "ожидался ok: {envelope:?}"
    );
    envelope
        .params
        .get("result")
        .cloned()
        .unwrap_or(Value::Null)
}

#[test]
fn console_daemon_smoke() {
    let dir = TempDir::new("console");
    let program_data_base = dir.path.join("pd");
    let local_data_base = dir.path.join("lad");
    fs::create_dir_all(program_data_base.join("Perehod")).expect("pd dir");
    copy_asset_seed(&program_data_base);
    // Режим off + лог уровня debug из config.json.
    fs::write(
        program_data_base.join("Perehod").join("config.json"),
        br#"{"config_version": 1, "mode": "off", "log_level": "debug"}"#,
    )
    .expect("config.json");

    let pipe = unique_pipe("smoke");
    let mut daemon = spawn_daemon(&program_data_base, &local_data_base, &pipe);

    let mut client = connect_with_retry(&mut daemon.child, &pipe);

    // hello
    let hello: HelloResult = serde_json::from_value(ok_result(&request(
        &mut client,
        "h1",
        methods::HELLO,
        serde_json::to_value(HelloParams {
            client: ClientKind::Ctl,
            version: "0.1.0".to_owned(),
        })
        .unwrap(),
    )))
    .expect("hello result");
    assert_eq!(hello.daemon_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(hello.protocol, 1);
    assert!(!hello.service);

    // get_state: Off/Direct, 7 сервисов из seed, движок не запущен.
    let state: GetStateResult = serde_json::from_value(ok_result(&request(
        &mut client,
        "g1",
        methods::GET_STATE,
        json!({}),
    )))
    .expect("get_state result");
    assert_eq!(state.mode, Mode::Off);
    assert_eq!(state.core_state, CoreState::Off);
    assert_eq!(state.services.len(), 19);
    assert_eq!(
        state
            .services
            .iter()
            .filter(|service| service.enabled)
            .count(),
        7
    );
    assert!(state.services.iter().all(|service| {
        let expected = if service.enabled {
            ServiceRuntime::Direct
        } else {
            ServiceRuntime::Disabled
        };
        service.runtime == expected
    }));
    assert_eq!(state.telegram.port, 1443);
    assert!(!state.subscription.configured);

    // get_diagnostics: движок не установлен/не запущен, проб нет.
    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&request(
        &mut client,
        "d1",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .expect("get_diagnostics result");
    let dpi = diagnostics.engine_status.dpi.expect("статус dpi");
    assert!(!dpi.running);
    assert_eq!(dpi.version.as_deref(), Some("2.0.0"));
    assert!(diagnostics.last_probes.is_empty());
    assert!(diagnostics.netguard_snapshot_summary.is_none());

    // Ждём пару тиков фонового цикла (500 мс): в Off нет проб/NetGuard/движка.
    std::thread::sleep(Duration::from_millis(1100));
    let diagnostics: DiagnosticsResult = serde_json::from_value(ok_result(&request(
        &mut client,
        "d2",
        methods::GET_DIAGNOSTICS,
        json!({}),
    )))
    .expect("get_diagnostics result");
    assert!(
        diagnostics.last_probes.is_empty(),
        "в Off не должно быть проб: {:?}",
        diagnostics.last_probes
    );
    let state: GetStateResult = serde_json::from_value(ok_result(&request(
        &mut client,
        "g2",
        methods::GET_STATE,
        json!({}),
    )))
    .expect("get_state result");
    assert_eq!(state.core_state, CoreState::Off);
    assert!(state.services.iter().all(|service| {
        let expected = if service.enabled {
            ServiceRuntime::Direct
        } else {
            ServiceRuntime::Disabled
        };
        service.runtime == expected
    }));

    // Второй экземпляр, пока первый работает, завершается с кодом 3.
    let second = Command::new(BIN)
        .arg("--console")
        .arg("--data-dir")
        .arg(&program_data_base)
        .arg("--local-data-dir")
        .arg(&local_data_base)
        .arg("--pipe-name")
        .arg(&pipe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("запуск второго экземпляра");
    assert_eq!(
        second.status.code(),
        Some(3),
        "stderr={:?}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stderr).contains("уже запущен"));

    // stop_daemon {confirm:true} → ok, затем процесс штатно завершается с кодом 0.
    let stop = ok_result(&request(
        &mut client,
        "stop1",
        methods::STOP_DAEMON,
        serde_json::to_value(StopDaemonParams { confirm: true }).unwrap(),
    ));
    assert_eq!(stop, json!({"ok": true}));
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match daemon.child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let log_text = fs::read_to_string(
                        program_data_base
                            .join("Perehod")
                            .join("logs")
                            .join("daemon.log"),
                    )
                    .unwrap_or_default();
                    let _ = daemon.child.kill();
                    let _ = daemon.child.wait();
                    panic!("perehod-daemon не завершился за 15s; лог:\n{log_text}");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    assert_eq!(status.code(), Some(0), "статус завершения: {status:?}");

    // Файлы состояния и лога созданы; лог содержит redaction-формат и остановку.
    let state_path = program_data_base.join("Perehod").join("state.json");
    let state_text = fs::read_to_string(&state_path).expect("state.json после остановки");
    let persisted: State = serde_json::from_str(&state_text).expect("state.json парсится");
    assert_eq!(persisted.state_version, 1);
    assert_eq!(persisted.last_mode, Mode::Off);
    assert!(!persisted.network.fingerprint.is_empty());

    let log_path = program_data_base
        .join("Perehod")
        .join("logs")
        .join("daemon.log");
    let log_text = fs::read_to_string(&log_path).expect("daemon.log");
    assert!(log_text.contains("perehod-daemon"), "log={log_text}");
    assert!(log_text.contains("остановлен"), "log={log_text}");
    assert!(
        log_text.contains("DEBUG"),
        "config log_level=debug должен действовать: {log_text}"
    );
    // В логе не должно быть секретов/URL подписки (seed не содержит секретов).
    assert!(!log_text.to_lowercase().contains("password"));
}

#[test]
fn version_help_and_bad_args() {
    let version = Command::new(BIN)
        .arg("--version")
        .output()
        .expect("--version");
    assert!(version.status.success());
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert_eq!(
        stdout.trim(),
        format!("perehod-daemon {}", env!("CARGO_PKG_VERSION"))
    );

    let help = Command::new(BIN).arg("--help").output().expect("--help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--console"));

    let bad = Command::new(BIN)
        .arg("--definitely-unknown")
        .output()
        .expect("bad arg");
    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("неизвестный аргумент"), "stderr={stderr}");

    let missing = Command::new(BIN)
        .arg("--data-dir")
        .output()
        .expect("missing value");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("требуется значение"));
}
