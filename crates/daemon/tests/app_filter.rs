//! Интеграционные тесты per-app фильтра (T6.2.7): `app_filter.status/set` по
//! IPC, capability-детект (mock), валидация, сохранение config.json, сценарий
//! «Игры» (app_filter exclude) и отключение фильтра другими сценариями.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::methods;
use perehod_common::{
    seed_services, AppFilterConfig, AppFilterMode, AppFilterSetParams, Config, DaemonPaths,
    EngineProcessStatus, Envelope, EnvelopeKind, ProbeDef, ProbeResult, State,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::config::ConfigStore;
use perehod_daemon::ipc_handler::{is_sensitive_method, start_ipc_server};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_engines::dpi::Winws2Capability;
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};
use perehod_win::pipe::{PipeClient, PipeError};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-appfilter-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-appfilter-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("pd").join("Perehod").join("logs")).expect("temp pd");
        fs::create_dir_all(path.join("lad")).expect("temp lad");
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

struct MockEngine;

impl DpiEngine for MockEngine {
    fn start(&mut self, _strategy_id: &str) -> Result<(), EngineError> {
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        Ok(())
    }

    fn running_strategy(&self) -> Option<&str> {
        None
    }
}

impl DpiEngineDiagnostics for MockEngine {
    fn process_status(&self) -> EngineProcessStatus {
        EngineProcessStatus::default()
    }
}

struct MockProbes;

impl ProbeExecutor for MockProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Unknown
    }
}

struct MockNetGuard;

impl NetGuardBackend for MockNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        Ok(NetSnapshot {
            tcp_timestamps_enabled: Some(true),
            win_divert_services: vec![ServiceSnapshot {
                name: "WinDivert".to_owned(),
                state: ScState::Absent,
            }],
            ..NetSnapshot::default()
        })
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        Ok(())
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
            match self.client.recv_line(remaining) {
                Ok(Some(line)) => {
                    let envelope: Envelope = serde_json::from_str(&line).expect("конверт");
                    if predicate(&envelope) {
                        return Some(envelope);
                    }
                    self.pending.push_back(envelope);
                }
                Ok(None) | Err(PipeError::Disconnected) => return None,
                Err(error) => panic!("ошибка pipe: {error}"),
            }
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).unwrap())
            .expect("отправка команды");
        let id_owned = id.to_owned();
        self.wait_for(WAIT, |env| {
            env.kind == EnvelopeKind::Resp && env.id == id_owned
        })
        .unwrap_or_else(|| panic!("нет ответа на {method}"))
    }
}

fn result_of(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(true)),
        "{envelope:?}"
    );
    envelope
        .params
        .get("result")
        .cloned()
        .unwrap_or(Value::Null)
}

fn error_of(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(false)),
        "{envelope:?}"
    );
    envelope.params.get("error").cloned().unwrap_or(Value::Null)
}

struct SharedFixture {
    dir: TempDir,
    shared: Arc<DaemonShared<MockEngine, MockProbes, NoProxy>>,
    app_filter_handle: Arc<Mutex<AppFilterConfig>>,
}

fn make_shared(tag: &str, capability: Option<Winws2Capability>) -> SharedFixture {
    let dir = TempDir::new(tag);
    let paths = dir.paths();
    let mut init = DaemonInit::new(paths.clone(), unique_pipe(tag), false);
    init.client_identity_provider = Some(Arc::new(|_client, _handle| None));
    init.winws2_capability = capability;
    let handle = Arc::new(Mutex::new(AppFilterConfig::default()));
    init.app_filter_handle = Some(Arc::clone(&handle));
    let shared = DaemonShared::new(
        init,
        Config::default(),
        State::default(),
        seed_services(),
        Vec::new(),
        MockEngine,
        MockProbes,
        NoProxy,
        Box::new(MockNetGuard),
    );
    shared.initialize_startup(None);
    SharedFixture {
        dir,
        shared,
        app_filter_handle: handle,
    }
}

fn supported_109() -> Winws2Capability {
    Winws2Capability {
        applist: true,
        version: Some("1.0.9".to_owned()),
    }
}

#[test]
fn app_filter_set_validates_persists_and_normalizes_processes() {
    let fx = make_shared("ops", Some(supported_109()));

    let status = fx.shared.op_app_filter_status();
    assert!(status.supported);
    assert_eq!(status.engine_version.as_deref(), Some("1.0.9"));
    assert!(!status.enabled);
    assert_eq!(status.mode, AppFilterMode::Exclude);
    assert!(status.processes.is_empty());
    let preset_ids: Vec<&str> = status.presets.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(preset_ids, vec!["games", "browsers", "telegram", "custom"]);
    assert!(status
        .presets
        .iter()
        .find(|p| p.id == "games")
        .unwrap()
        .processes
        .contains(&"cs2.exe".to_owned()));

    // preset_id + enabled: процессы пресета, нижний регистр.
    let set = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: Some(true),
            mode: Some(AppFilterMode::Exclude),
            processes: None,
            preset_id: Some("games".to_owned()),
        })
        .unwrap();
    assert!(set.status.enabled);
    assert_eq!(set.status.mode, AppFilterMode::Exclude);
    assert!(set.status.processes.contains(&"cs2.exe".to_owned()));
    assert!(!set.status.processes.iter().any(|p| p == "CS2.EXE"));
    let saved = fx.shared.op_app_filter_status();
    assert_eq!(saved.processes, set.status.processes);
    assert_eq!(
        *fx.app_filter_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: set.status.processes.clone(),
        }
    );

    // config.json сохранён с app_filter.
    let loaded = ConfigStore::new(fx.dir.paths()).load_config();
    assert!(loaded.config.app_filter.enabled);
    assert_eq!(loaded.config.app_filter.mode, AppFilterMode::Exclude);
    assert_eq!(loaded.config.app_filter.processes, set.status.processes);
    assert!(
        !loaded
            .notices
            .iter()
            .any(|n| n.contains("неизвестные поля")),
        "{:?}",
        loaded.notices
    );

    // mode=only + произвольный регистр процессов -> нормализация и дедуп.
    let set = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: None,
            mode: Some(AppFilterMode::Only),
            processes: Some(vec![
                "Firefox.EXE".to_owned(),
                "firefox.exe".to_owned(),
                "Telegram.exe".to_owned(),
            ]),
            preset_id: None,
        })
        .unwrap();
    assert_eq!(set.status.mode, AppFilterMode::Only);
    assert_eq!(
        set.status.processes,
        vec!["firefox.exe".to_owned(), "telegram.exe".to_owned()]
    );
    assert!(set.status.enabled);

    // Ошибки валидации -> BadRequest с русским текстом.
    let err = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            preset_id: Some("nope".to_owned()),
            ..AppFilterSetParams::default()
        })
        .unwrap_err();
    assert!(
        err.message.contains("пресет") && err.message.contains("nope"),
        "{}",
        err.message
    );
    let err = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            processes: Some(vec!["C:\\Windows\\System32\\curl.exe".to_owned()]),
            ..AppFilterSetParams::default()
        })
        .unwrap_err();
    assert!(err.message.contains("процесс"), "{}", err.message);
    let err = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: Some(true),
            processes: Some(Vec::new()),
            ..AppFilterSetParams::default()
        })
        .unwrap_err();
    assert!(err.message.contains("процесс"), "{}", err.message);

    // Выключение без очистки процессов допустимо.
    let off = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: Some(false),
            ..AppFilterSetParams::default()
        })
        .unwrap();
    assert!(!off.status.enabled);
    assert_eq!(
        off.status.processes,
        vec!["firefox.exe".to_owned(), "telegram.exe".to_owned()]
    );
}

#[test]
fn app_filter_unsupported_engine_rejects_set_with_clear_message() {
    let fx = make_shared(
        "unsupported",
        Some(Winws2Capability {
            applist: false,
            version: Some("1.0.7".to_owned()),
        }),
    );
    let status = fx.shared.op_app_filter_status();
    assert!(!status.supported);
    assert_eq!(status.engine_version.as_deref(), Some("1.0.7"));
    // Пресеты всё равно доступны для UI/CLI.
    assert_eq!(status.presets.len(), 4);

    let err = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: Some(true),
            preset_id: Some("games".to_owned()),
            ..AppFilterSetParams::default()
        })
        .unwrap_err();
    assert_eq!(err.code, perehod_common::ErrorCode::BadRequest);
    assert_eq!(
        err.message,
        "движок winws2 не поддерживает фильтр приложений — обновите движки"
    );
    // Конфиг не изменён.
    assert!(!fx.shared.op_app_filter_status().enabled);
}

#[test]
fn app_filter_status_and_set_over_ipc_pipe() {
    assert!(!is_sensitive_method(methods::APP_FILTER_STATUS));
    assert!(!is_sensitive_method(methods::APP_FILTER_SET));
    let fx = make_shared("pipe", Some(supported_109()));
    let pipe = fx.shared.pipe_name();
    let server = start_ipc_server(pipe, Arc::clone(&fx.shared)).expect("IPC сервер");
    let mut client = TestClient::connect(pipe);

    let status = result_of(&client.request("af0", methods::APP_FILTER_STATUS, json!({})));
    assert_eq!(status["supported"], json!(true));
    assert_eq!(status["engine_version"], json!("1.0.9"));
    assert_eq!(status["enabled"], json!(false));
    assert_eq!(status["mode"], json!("exclude"));
    assert_eq!(status["processes"], json!([]));
    assert_eq!(status["presets"][0]["id"], json!("games"));
    assert!(status["presets"][0]["processes"]
        .as_array()
        .unwrap()
        .contains(&json!("cs2.exe")));

    let set = result_of(&client.request(
        "af1",
        methods::APP_FILTER_SET,
        json!({"enabled": true, "preset_id": "games"}),
    ));
    assert_eq!(set["status"]["enabled"], json!(true));
    assert_eq!(set["status"]["mode"], json!("exclude"));
    assert!(set["status"]["processes"]
        .as_array()
        .unwrap()
        .contains(&json!("cs2.exe")));

    let set = result_of(&client.request(
        "af2",
        methods::APP_FILTER_SET,
        json!({"mode": "only", "processes": ["Firefox.EXE"]}),
    ));
    assert_eq!(set["status"]["mode"], json!("only"));
    assert_eq!(set["status"]["processes"], json!(["firefox.exe"]));

    let err = error_of(&client.request(
        "af3",
        methods::APP_FILTER_SET,
        json!({"preset_id": "missing"}),
    ));
    assert_eq!(err["code"], json!("bad_request"));
    assert!(err["message"].as_str().unwrap().contains("missing"));

    drop(server);
}

#[test]
fn scenario_games_enables_games_app_filter_and_other_scenario_disables() {
    let fx = make_shared("scenario", Some(supported_109()));
    let preview = fx.shared.op_scenarios_preview("games").unwrap();
    let change = preview
        .app_filter_change
        .as_ref()
        .expect("предпросмотр Игр показывает фильтр приложений");
    assert!(!change.from.enabled);
    assert!(change.to.enabled);
    assert_eq!(change.to.mode, AppFilterMode::Exclude);
    assert!(change.to.processes.contains(&"cs2.exe".to_owned()));

    let applied = fx.shared.op_scenarios_apply("games").unwrap();
    assert_eq!(applied.current, "games");
    let status = fx.shared.op_app_filter_status();
    assert!(status.enabled);
    assert_eq!(status.mode, AppFilterMode::Exclude);
    assert_eq!(status.processes, change.to.processes);
    assert_eq!(
        *fx.app_filter_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        change.to
    );

    // Ручное изменение живёт до следующей смены сценария.
    let manual = fx
        .shared
        .op_app_filter_set(&AppFilterSetParams {
            mode: Some(AppFilterMode::Only),
            processes: Some(vec!["firefox.exe".to_owned()]),
            ..AppFilterSetParams::default()
        })
        .unwrap();
    assert_eq!(manual.status.mode, AppFilterMode::Only);

    let applied = fx.shared.op_scenarios_apply("auto").unwrap();
    assert_eq!(applied.current, "auto");
    let status = fx.shared.op_app_filter_status();
    assert!(!status.enabled);
    assert_eq!(status.mode, AppFilterMode::Exclude);
    assert!(status.processes.is_empty());
    assert_eq!(
        *fx.app_filter_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        AppFilterConfig::default()
    );

    // Настройки сохраняются в config.json (app_filter после auto выключен).
    let loaded = ConfigStore::new(fx.dir.paths()).load_config();
    assert!(!loaded.config.app_filter.enabled);
}

struct ObservedEngine {
    running: Option<String>,
    starts: Arc<Mutex<Vec<String>>>,
}

impl DpiEngine for ObservedEngine {
    fn start(&mut self, strategy_id: &str) -> Result<(), EngineError> {
        self.starts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(strategy_id.to_owned());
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

impl DpiEngineDiagnostics for ObservedEngine {
    fn process_status(&self) -> EngineProcessStatus {
        EngineProcessStatus {
            running: self.running.is_some(),
            pid: self.running.as_ref().map(|_| 4242),
            version: Some("2.0.0-test".to_owned()),
            detail: None,
        }
    }
}

struct OkProbes;

impl ProbeExecutor for OkProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Ok {
            latency_ms: 20,
            mbps: Some(12.0),
            timings: None,
        }
    }
}

#[test]
fn app_filter_set_reapplies_active_dpi_strategy() {
    let dir = TempDir::new("reapply");
    let paths = dir.paths();
    let mut init = DaemonInit::new(paths.clone(), unique_pipe("reapply"), false);
    init.winws2_capability = Some(supported_109());
    let starts = Arc::new(Mutex::new(Vec::new()));
    let profile_text = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/seed/profiles/general.json"),
    )
    .expect("seed profile");
    let profile: perehod_common::StrategyProfile =
        serde_json::from_str(&profile_text).expect("profile json");
    let shared = DaemonShared::new(
        init,
        Config::default(),
        State::default(),
        seed_services(),
        vec![profile],
        ObservedEngine {
            running: None,
            starts: Arc::clone(&starts),
        },
        OkProbes,
        NoProxy,
        Box::new(MockNetGuard),
    );
    shared.initialize_startup(None);
    let pick = shared.op_pick_strategy(None).expect("pick");
    assert!(pick.job_id.starts_with("job-"));
    let deadline = Instant::now() + WAIT;
    while shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!shared.is_pick_running(), "подбор не завершился");
    let starts_before = starts.lock().unwrap_or_else(|p| p.into_inner()).len();
    assert!(starts_before >= 1, "стратегия должна быть запущена");

    shared
        .op_app_filter_set(&AppFilterSetParams {
            enabled: Some(true),
            mode: Some(AppFilterMode::Exclude),
            processes: None,
            preset_id: Some("games".to_owned()),
        })
        .expect("app_filter.set");
    let deadline = Instant::now() + WAIT;
    loop {
        let count = starts.lock().unwrap_or_else(|p| p.into_inner()).len();
        if count > starts_before {
            break;
        }
        assert!(Instant::now() < deadline, "пере-применение не запустилось");
        std::thread::sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + WAIT;
    while shared.is_pick_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(shared.op_app_filter_status().enabled);
}

#[test]
fn ipc_app_filter_unsupported_returns_bad_request() {
    let fx = make_shared(
        "pipe-unsupported",
        Some(Winws2Capability {
            applist: false,
            version: None,
        }),
    );
    let pipe = fx.shared.pipe_name();
    let server = start_ipc_server(pipe, Arc::clone(&fx.shared)).expect("IPC сервер");
    let mut client = TestClient::connect(pipe);
    let status = result_of(&client.request("u0", methods::APP_FILTER_STATUS, json!({})));
    assert_eq!(status["supported"], json!(false));
    assert!(status.get("engine_version").is_none());
    let err = error_of(&client.request(
        "u1",
        methods::APP_FILTER_SET,
        json!({"enabled": true, "preset_id": "games"}),
    ));
    assert_eq!(err["code"], json!("bad_request"));
    assert_eq!(
        err["message"],
        json!("движок winws2 не поддерживает фильтр приложений — обновите движки")
    );
    drop(server);
}
