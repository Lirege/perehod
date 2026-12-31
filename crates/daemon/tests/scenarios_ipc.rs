//! IPC-тесты сценариев через реальный named pipe: `scenarios.list/preview/apply`
//! и аддитивные поля `get_state.scenario/previous_scenario`; методы не sensitive
//! (недоверенный клиент допускается). Без службы, сети и изменений системы.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use perehod_common::ipc::methods;
use perehod_common::{
    seed_services, Config, DaemonPaths, EngineProcessStatus, Envelope, EnvelopeKind,
    GetStateResult, ProbeDef, ProbeResult, State,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::ipc_handler::{is_sensitive_method, start_ipc_server};
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::{NetSnapshot, ScState, ServiceSnapshot};
use perehod_win::pipe::{PipeClient, PipeError};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(5);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-scen-ipc-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-scen-ipc-{tag}-{}-{n}",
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

    fn read_pipe(&mut self, timeout: Duration) -> Option<Envelope> {
        match self.client.recv_line(timeout) {
            Ok(Some(line)) => Some(serde_json::from_str(&line).expect("конверт")),
            Ok(None) | Err(PipeError::Disconnected) => None,
            Err(error) => panic!("ошибка pipe: {error}"),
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
            let envelope = self.read_pipe(remaining)?;
            if predicate(&envelope) {
                return Some(envelope);
            }
            self.pending.push_back(envelope);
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

#[test]
fn scenarios_ipc_over_pipe_for_untrusted_client_and_get_state_fields() {
    assert!(!is_sensitive_method(methods::SCENARIOS_LIST));
    assert!(!is_sensitive_method(methods::SCENARIOS_PREVIEW));
    assert!(!is_sensitive_method(methods::SCENARIOS_APPLY));

    let dir = TempDir::new("pipe");
    let paths = dir.paths();
    let pipe = unique_pipe("pipe");
    let mut init = DaemonInit::new(paths, pipe.clone(), false);
    // Недоверенный клиент: идентичность не определяется.
    init.client_identity_provider = Some(Arc::new(|_client, _handle| None));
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
    let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
    let mut client = TestClient::connect(&pipe);

    // get_state: scenario=auto, previous_scenario отсутствует.
    let state_json = result_of(&client.request("s0", methods::GET_STATE, json!({})));
    assert_eq!(state_json["scenario"], json!("auto"));
    assert!(state_json.get("previous_scenario").is_none());
    let state: GetStateResult = serde_json::from_value(state_json).unwrap();
    assert_eq!(state.scenario, "auto");

    // scenarios.list.
    let list = result_of(&client.request("s1", methods::SCENARIOS_LIST, json!({})));
    assert_eq!(list["current"], json!("auto"));
    assert!(list.get("previous").is_none());
    assert_eq!(list["scenarios"].as_array().unwrap().len(), 6);
    assert_eq!(list["scenarios"][0]["id"], json!("auto"));
    assert_eq!(list["scenarios"][0]["name"], json!("Авто"));

    // scenarios.preview.
    let preview =
        result_of(&client.request("s2", methods::SCENARIOS_PREVIEW, json!({"id": "streaming"})));
    assert_eq!(preview["preview"]["scenario"]["id"], json!("streaming"));
    assert_eq!(preview["preview"]["services_disable"], json!(["discord"]));
    assert_eq!(
        preview["preview"]["services_enable"],
        json!(["spotify", "twitch"])
    );
    assert_eq!(preview["preview"]["telegram_enabled_change"], json!(false));
    assert_eq!(
        preview["preview"]["preserved_note"],
        json!(perehod_common::SCENARIO_PRESERVED_NOTE)
    );
    // preview не применился.
    let state_json = result_of(&client.request("s2g", methods::GET_STATE, json!({})));
    assert_eq!(state_json["scenario"], json!("auto"));

    // scenarios.apply streaming недоверенным клиентом (метод не sensitive).
    let applied =
        result_of(&client.request("s3", methods::SCENARIOS_APPLY, json!({"id": "streaming"})));
    assert_eq!(applied["current"], json!("streaming"));
    assert!(applied.get("previous").is_none());
    assert_eq!(applied["changed"], json!(true));
    assert_eq!(applied["preview"]["scenario"]["id"], json!("streaming"));
    let state_json = result_of(&client.request("s3g", methods::GET_STATE, json!({})));
    assert_eq!(state_json["scenario"], json!("streaming"));
    assert!(state_json.get("previous_scenario").is_none());

    // direct → previous=streaming.
    let applied =
        result_of(&client.request("s4", methods::SCENARIOS_APPLY, json!({"id": "direct"})));
    assert_eq!(applied["current"], json!("direct"));
    assert_eq!(applied["previous"], json!("streaming"));
    assert_eq!(applied["changed"], json!(true));
    assert_eq!(
        applied["preview"]["mode_change"],
        json!({"from": "auto", "to": "off"})
    );
    let state_json = result_of(&client.request("s4g", methods::GET_STATE, json!({})));
    assert_eq!(state_json["scenario"], json!("direct"));
    assert_eq!(state_json["previous_scenario"], json!("streaming"));
    assert_eq!(state_json["mode"], json!("off"));

    // Повторный direct — changed=false, previous сохраняется.
    let applied =
        result_of(&client.request("s5", methods::SCENARIOS_APPLY, json!({"id": "direct"})));
    assert_eq!(applied["changed"], json!(false));
    assert_eq!(applied["previous"], json!("streaming"));

    // Вернуть прошлый сценарий (apply previous): previous очищается.
    let applied =
        result_of(&client.request("s6", methods::SCENARIOS_APPLY, json!({"id": "streaming"})));
    assert_eq!(applied["current"], json!("streaming"));
    assert!(applied.get("previous").is_none());
    let state_json = result_of(&client.request("s6g", methods::GET_STATE, json!({})));
    assert_eq!(state_json["scenario"], json!("streaming"));
    assert!(state_json.get("previous_scenario").is_none());

    // list видит текущий сценарий.
    let list = result_of(&client.request("s7", methods::SCENARIOS_LIST, json!({})));
    assert_eq!(list["current"], json!("streaming"));

    // Неизвестный id → NotFound с русским текстом; пустой id → BadRequest.
    let err = error_of(&client.request("e1", methods::SCENARIOS_PREVIEW, json!({"id": "nope"})));
    assert_eq!(err["code"], json!("not_found"));
    assert!(err["message"].as_str().unwrap().contains("не найден"));
    let err = error_of(&client.request("e2", methods::SCENARIOS_APPLY, json!({"id": "nope"})));
    assert_eq!(err["code"], json!("not_found"));
    let err = error_of(&client.request("e3", methods::SCENARIOS_APPLY, json!({"id": ""})));
    assert_eq!(err["code"], json!("bad_request"));
    // Некорректные параметры preview.
    let err = error_of(&client.request("e4", methods::SCENARIOS_PREVIEW, json!({})));
    assert_eq!(err["code"], json!("bad_request"));

    drop(server);
}
