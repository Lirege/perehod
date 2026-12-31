//! Интеграционные тесты T6.0.6: персистентность/восстановление NetGuard v2,
//! preflight-конфликты и защита опасных IPC-методов (на mock-бэкендах).

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::methods;
use perehod_common::{
    seed_services, ClientKind, Config, DaemonPaths, DiagnosticsResult, EngineProcessStatus,
    Envelope, EnvelopeKind, HelloParams, Mode, ProbeDef, ProbeResult, State, StrategyProfile,
    SubscribeParams, SubscribeTopic,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend, PreflightProvider};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{
    read_snapshot_file, save_snapshot_file, IfaceDns, IfaceMtu, NetSnapshot, ScState,
    ServiceSnapshot, NET_SNAPSHOT_SCHEMA_VERSION,
};
use perehod_win::pipe::{ClientIdentity, PipeClient, PipeServer};
use perehod_win::preflight::{detect_conflicts, PreflightReport};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-t63-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("perehod-t63-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp dir");
        fs::create_dir_all(path.join("lad")).expect("temp dir");
        Self { path }
    }

    fn paths(&self) -> DaemonPaths {
        DaemonPaths::from_bases(&self.path.join("pd"), &self.path.join("lad"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockEngine {
    running: Option<String>,
}

impl DpiEngine for MockEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        self.running = Some(strategy_id.to_owned());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.running = None;
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        self.running.as_deref()
    }
}

impl DpiEngineDiagnostics for MockEngine {
    fn process_status(&self) -> EngineProcessStatus {
        EngineProcessStatus {
            running: self.running.is_some(),
            pid: None,
            version: Some("2.0.0-test".to_owned()),
            detail: None,
        }
    }
}

struct MockProbes;

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Ok {
            latency_ms: 10,
            mbps: Some(20.0),
            timings: None,
        }
    }
}

#[derive(Default)]
struct NetGuardLog {
    captures: usize,
    restores: usize,
    last_restored: Option<NetSnapshot>,
}

struct MockNetGuard {
    log: Arc<Mutex<NetGuardLog>>,
}

impl MockNetGuard {
    fn new(log: Arc<Mutex<NetGuardLog>>) -> Self {
        Self { log }
    }
}

fn test_snapshot_v2() -> NetSnapshot {
    NetSnapshot {
        schema_version: NET_SNAPSHOT_SCHEMA_VERSION,
        tcp_timestamps_enabled: Some(true),
        win_divert_services: vec![ServiceSnapshot {
            name: "WinDivert".to_owned(),
            state: ScState::Absent,
        }],
        hosts_hash: Some("abcdef0123456789".to_owned()),
        default_route: Some("0.0.0.0/0 via 192.168.1.1".to_owned()),
        dns_servers: vec!["1.1.1.1".to_owned()],
        dns_by_interface: vec![IfaceDns {
            luid: 7,
            name: "Ethernet".to_owned(),
            servers_v4: vec!["1.1.1.1".to_owned()],
            servers_v6: Vec::new(),
        }],
        mtu_by_interface: vec![IfaceMtu {
            luid: 7,
            name: "Ethernet".to_owned(),
            mtu_v4: Some(1500),
            mtu_v6: Some(1500),
        }],
        default_routes_v4: vec!["0.0.0.0/0 via 192.168.1.1 (if Ethernet, metric 0)".to_owned()],
        default_routes_v6: Vec::new(),
        tcp_globals: None,
        qos_policies_owned: vec!["Perehod-Old".to_owned()],
    }
}

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).captures += 1;
        Ok(test_snapshot_v2())
    }

    fn restore(&mut self, snapshot: &NetSnapshot) -> Result<(), String> {
        let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
        log.restores += 1;
        log.last_restored = Some(snapshot.clone());
        Ok(())
    }
}

struct MockPreflight {
    report: PreflightReport,
    calls: Arc<AtomicUsize>,
}

impl PreflightProvider for MockPreflight {
    fn detect(&self) -> PreflightReport {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.report.clone()
    }
}

fn load_general_profile() -> StrategyProfile {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/seed/profiles/general.json");
    let text = fs::read_to_string(path).expect("general.json");
    serde_json::from_str(&text).expect("профиль general")
}

struct Harness {
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    _dir: TempDir,
    netguard: Arc<Mutex<NetGuardLog>>,
    preflight_calls: Arc<AtomicUsize>,
}

struct BuildOptions {
    mode: Mode,
    profiles: Vec<StrategyProfile>,
    preflight: PreflightReport,
    identity: Option<ClientIdentity>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            profiles: Vec::new(),
            preflight: PreflightReport::default(),
            identity: None,
        }
    }
}

fn build_harness(tag: &str, dir: TempDir, options: BuildOptions) -> Harness {
    let paths = dir.paths();
    let pipe = unique_pipe(tag);
    let netguard = Arc::new(Mutex::new(NetGuardLog::default()));
    let preflight_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(MockPreflight {
        report: options.preflight,
        calls: Arc::clone(&preflight_calls),
    });
    let mut init = DaemonInit::new(paths, pipe.clone(), false);
    init.preflight_provider = Some(provider);
    if let Some(identity) = options.identity {
        init.client_identity_provider =
            Some(Arc::new(move |_client, _handle| Some(identity.clone())));
    }
    let config = Config {
        mode: options.mode,
        ..Config::default()
    };
    let shared = DaemonShared::new(
        init,
        config,
        State::default(),
        seed_services(),
        options.profiles,
        MockEngine { running: None },
        MockProbes,
        NoProxy,
        Box::new(MockNetGuard::new(Arc::clone(&netguard))),
    );
    shared.initialize_startup(None);
    Harness {
        shared,
        server: None,
        pipe,
        _dir: dir,
        netguard,
        preflight_calls,
    }
}

impl Harness {
    fn start_server(&mut self) {
        let server = start_ipc_server(&self.pipe, Arc::clone(&self.shared)).expect("IPC сервер");
        self.server = Some(server);
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
    }
}

struct TestClient {
    client: PipeClient,
    pending: VecDeque<Envelope>,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("подключение к pipe");
        Self {
            client,
            pending: VecDeque::new(),
        }
    }

    fn send_cmd(&mut self, id: &str, method: &str, params: Value) {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).expect("json"))
            .expect("send");
    }

    fn wait_for<F>(&mut self, timeout: Duration, predicate: F) -> Option<Envelope>
    where
        F: Fn(&Envelope) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(index) = self.pending.iter().position(&predicate) {
                return self.pending.remove(index);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let line = match self.client.recv_line(remaining) {
                Ok(Some(line)) => line,
                Ok(None) => continue,
                Err(_) => return None,
            };
            let envelope: Envelope = serde_json::from_str(&line).expect("envelope");
            if predicate(&envelope) {
                return Some(envelope);
            }
            self.pending.push_back(envelope);
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        self.send_cmd(id, method, params);
        let id_owned = id.to_owned();
        self.wait_for(WAIT, |env| {
            env.kind == EnvelopeKind::Resp && env.id == id_owned
        })
        .unwrap_or_else(|| panic!("нет ответа на {method}"))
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

fn error_code(envelope: &Envelope) -> String {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(false)),
        "ожидалась ошибка: {envelope:?}"
    );
    envelope.params["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn hello_params() -> Value {
    serde_json::to_value(HelloParams {
        client: ClientKind::Ctl,
        version: "0.3.0".to_owned(),
    })
    .unwrap()
}

#[test]
fn persisted_snapshot_is_restored_on_start_and_removed_after_success() {
    let dir = TempDir::new("recover");
    let paths = dir.paths();
    let snapshot = test_snapshot_v2();
    save_snapshot_file(&paths.netguard_snapshot_file(), &snapshot).expect("сохранение снапшота");
    assert!(paths.netguard_snapshot_file().is_file());

    // Первый старт после «kill»: снапшот восстановлен и файл удалён.
    let harness = build_harness("recover1", dir, BuildOptions::default());
    {
        let log = harness.netguard.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restores, 1);
        assert_eq!(log.last_restored.as_ref(), Some(&snapshot));
    }
    assert!(
        !harness.shared.paths().netguard_snapshot_file().exists(),
        "файл снапшота должен быть удалён после успешного восстановления"
    );

    // Повторный старт без файла: restore не вызывается (no-op).
    let dir2 = TempDir::new("recover2");
    let harness2 = build_harness("recover2", dir2, BuildOptions::default());
    {
        let log = harness2.netguard.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(log.restores, 0);
    }
}

#[test]
fn corrupt_snapshot_file_is_logged_and_removed_without_panic() {
    let dir = TempDir::new("corrupt");
    let paths = dir.paths();
    let snapshot_path = paths.netguard_snapshot_file();
    fs::create_dir_all(snapshot_path.parent().expect("run dir")).expect("run dir");
    fs::write(&snapshot_path, b"{not-json").expect("битый файл");

    let harness = build_harness("corrupt", dir, BuildOptions::default());
    let log = harness.netguard.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(log.restores, 0);
    assert!(
        !harness.shared.paths().netguard_snapshot_file().exists(),
        "битый файл снапшота должен быть удалён"
    );
}

#[test]
fn capture_persists_v2_snapshot_and_restore_cleans_file() {
    let dir = TempDir::new("capture");
    let harness = build_harness(
        "capture",
        dir,
        BuildOptions {
            mode: Mode::Dpi,
            profiles: vec![load_general_profile()],
            ..BuildOptions::default()
        },
    );
    let snapshot_path = harness.shared.paths().netguard_snapshot_file();
    assert!(!snapshot_path.exists());

    let job = harness
        .shared
        .op_pick_strategy(Some(vec!["youtube".to_owned()]))
        .expect("запуск подбора");
    assert!(job.job_id.starts_with("job-"));

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let captured = harness
            .netguard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .captures
            > 0;
        if captured && snapshot_path.is_file() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        snapshot_path.is_file(),
        "снапшот должен сохраняться на диск при снятии"
    );
    let persisted = read_snapshot_file(&snapshot_path)
        .expect("чтение файла")
        .expect("файл есть");
    assert_eq!(persisted, test_snapshot_v2());
    assert_eq!(persisted.schema_version, NET_SNAPSHOT_SCHEMA_VERSION);

    // Дожидаемся завершения подбора, затем shutdown → restore и удаление файла.
    while harness.shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    harness.shared.shutdown();
    let log = harness.netguard.lock().unwrap_or_else(|p| p.into_inner());
    assert!(log.restores >= 1, "restore при остановке не выполнен");
    assert!(
        !snapshot_path.exists(),
        "файл снапшота должен удаляться после успешного restore"
    );
}

#[test]
fn preflight_warnings_reach_diagnostics_once_and_send_single_toast() {
    let report = detect_conflicts(
        &[perehod_common::NetInterface {
            name: "Radmin VPN".to_owned(),
            description: "Radmin VPN".to_owned(),
            up: true,
            ..perehod_common::NetInterface::default()
        }],
        &["wireguard.exe".to_owned()],
        &[ServiceSnapshot {
            name: "WinDivert1.4".to_owned(),
            state: ScState::Running,
        }],
        None,
    );
    assert_eq!(report.warnings.len(), 3);
    let mut harness = build_harness(
        "preflight",
        TempDir::new("preflight"),
        BuildOptions {
            preflight: report,
            ..BuildOptions::default()
        },
    );
    {
        let calls = harness.preflight_calls.load(Ordering::SeqCst);
        assert_eq!(calls, 1, "preflight выполняется один раз при старте");
    }
    let diag = harness.shared.op_get_diagnostics();
    assert_eq!(diag.preflight_warnings.len(), 3);
    assert!(diag
        .preflight_warnings
        .iter()
        .any(|w| w.contains("Radmin VPN") && w.contains("Perehod его не изменяет")));
    assert!(diag
        .preflight_warnings
        .iter()
        .any(|w| w.contains("wireguard.exe")));
    assert!(diag
        .preflight_warnings
        .iter()
        .any(|w| w.contains("WinDivert1.4")));
    assert_eq!(harness.preflight_calls.load(Ordering::SeqCst), 1);

    harness.start_server();
    let mut client = TestClient::connect(&harness.pipe);
    let sub = serde_json::to_value(SubscribeParams {
        topics: vec![SubscribeTopic::Toast],
    })
    .unwrap();
    let response = client.request("sub", methods::SUBSCRIBE, sub);
    assert_eq!(ok_result(&response), json!({"ok": true}));
    let toast = client
        .wait_for(WAIT, |env| {
            env.kind == EnvelopeKind::Evt && env.method == "toast"
        })
        .expect("toast о preflight-конфликтах");
    let text = toast.params["text"].as_str().unwrap_or_default().to_owned();
    assert!(text.contains("Radmin VPN"), "toast={text}");
    assert_eq!(toast.params["level"], json!("warn"));

    let diag_again: DiagnosticsResult = harness.shared.op_get_diagnostics();
    assert_eq!(diag_again.preflight_warnings.len(), 3);
    assert_eq!(harness.preflight_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn preflight_empty_report_yields_no_warnings_or_toast() {
    let harness = build_harness(
        "preflight-clean",
        TempDir::new("preflight-clean"),
        BuildOptions::default(),
    );
    let diag = harness.shared.op_get_diagnostics();
    assert!(diag.preflight_warnings.is_empty());
    assert_eq!(harness.preflight_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn untrusted_client_gets_forbidden_for_sensitive_methods() {
    let identity = ClientIdentity {
        pid: 999_999,
        session_id: 0,
        image_path: Some(r"C:\Windows\System32\evil.exe".to_owned()),
    };
    let mut harness = build_harness(
        "untrusted",
        TempDir::new("untrusted"),
        BuildOptions {
            identity: Some(identity),
            ..BuildOptions::default()
        },
    );
    harness.start_server();
    let mut client = TestClient::connect(&harness.pipe);

    let hello = client.request("h1", methods::HELLO, hello_params());
    assert!(ok_result(&hello).get("daemon_version").is_some());

    for (id, method) in [
        ("s1", "custom_sites.import"),
        ("s2", "optimize.apply"),
        ("s3", "updates.apply"),
        ("s4", "dns.enable"),
        ("s5", "warp.register"),
    ] {
        let response = client.request(id, method, json!({}));
        assert_eq!(error_code(&response), "forbidden", "method={method}");
        let message = response.params["error"]["message"]
            .as_str()
            .unwrap_or_default();
        assert_eq!(
            message,
            "Команда доступна только из Perehod, запущенного в вашей сессии"
        );
        assert!(!message.contains("evil.exe"));
    }

    // Неопасные методы по-прежнему доступны.
    let list = client.request("l1", "custom_sites.list", json!({}));
    assert!(ok_result(&list).get("sites").is_some());
}

#[test]
fn trusted_dev_client_passes_guard_and_reaches_normal_dispatch() {
    let current_exe = std::env::current_exe().expect("current_exe");
    let identity = ClientIdentity {
        pid: std::process::id(),
        session_id: perehod_win::session::current_session_id().unwrap_or(1),
        image_path: Some(current_exe.to_string_lossy().into_owned()),
    };
    let mut harness = build_harness(
        "trusted",
        TempDir::new("trusted"),
        BuildOptions {
            identity: Some(identity),
            ..BuildOptions::default()
        },
    );
    assert_ne!(
        harness.pipe, "perehod-daemon-v1",
        "тест должен идти на dev-канале"
    );
    harness.start_server();
    let mut client = TestClient::connect(&harness.pipe);

    // Доверенный dev-клиент не получает Forbidden: custom_sites.import доходит до
    // диспетчера (неизвестный/пустой params → bad_request, валидные данные — импорт).
    let bad_import = client.request("s1a", "custom_sites.import", json!({}));
    assert_eq!(error_code(&bad_import), "bad_request");
    let import = client.request("s1b", "custom_sites.import", json!({"data": "example.com"}));
    let body = ok_result(&import);
    assert_eq!(body["added"], json!(1), "{body:?}");
    // optimize.apply теперь реализован: пустые params — BadRequest (не Forbidden).
    let optimize = client.request("s2", "optimize.apply", json!({}));
    assert_eq!(error_code(&optimize), "bad_request");
    // updates.apply реализован как NotAvailable — доверенный клиент получает его, не Forbidden.
    let updates = client.request("s3", "updates.apply", json!({}));
    assert_eq!(error_code(&updates), "not_available");
}
