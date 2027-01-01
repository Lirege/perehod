//! Интеграционные тесты «Интернет-паспорта» (M6.2, T6.2.6): mock-бэкенд
//! классификации без сети, real named pipe, события `passport.*`,
//! `get_state.passport_job`, кэш по сети, `passport.get/export/invalidate`,
//! `Conflict` и ошибки.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    BlockerClass, Config, CustomSiteKind, DaemonPaths, DiagnosisReport, Envelope, EnvelopeKind,
    GetStateResult, Mode, NetworkCapabilities, NetworkKind, NetworkObservation,
    PassportExportFormat, PassportExportParams, PassportExportResult, PassportGetResult,
    PassportInvalidateResult, PassportJobState, PassportProgressEvent, PassportResultEvent,
    PassportScanParams, PassportScanResult, PassportTargetSpec, ProbeDef, ProbeResult,
    RouteSnapshot, State, SubscribeParams, SubscribeTopic,
};
use perehod_core::orchestrator::{DpiEngine, EngineError, ProbeExecutor};
use perehod_daemon::app::{DaemonInit, DaemonShared, NetGuardBackend};
use perehod_daemon::ipc_handler::start_ipc_server;
use perehod_daemon::network_profiles::NetworkSource;
use perehod_daemon::passport_runtime::PassportBackend;
use perehod_daemon::runtime::{DpiEngineDiagnostics, NoProxy};
use perehod_win::netguard::NetSnapshot;
use perehod_win::pipe::{PipeClient, PipeError, PipeServer};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(8);

fn unique_pipe(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-daemon-passport-{tag}-{}-{n}", std::process::id())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "perehod-daemon-passport-{tag}-{}-{n}",
            std::process::id()
        ));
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
    fn process_status(&self) -> perehod_common::EngineProcessStatus {
        perehod_common::EngineProcessStatus {
            running: self.running.is_some(),
            pid: self.running.as_ref().map(|_| 4242),
            version: Some("0.0.0-test".to_owned()),
            detail: self.running.clone(),
        }
    }
}

struct NoProbes;

impl ProbeExecutor for NoProbes {
    fn run(&mut self, _service_id: &str, _probe: &ProbeDef) -> ProbeResult {
        ProbeResult::Unknown
    }
}

struct NoNetGuard;

impl NetGuardBackend for NoNetGuard {
    fn capture(&mut self) -> Result<NetSnapshot, String> {
        Ok(NetSnapshot::default())
    }

    fn restore(&mut self, _snapshot: &NetSnapshot) -> Result<(), String> {
        Ok(())
    }
}

struct MockNetworkSource {
    observation: NetworkObservation,
}

impl MockNetworkSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            observation: NetworkObservation {
                kind: NetworkKind::Wifi,
                ssid: Some("PassportNet".to_owned()),
                bssid_hash: Some("sha256:0011223344556677".to_owned()),
                gateway_oui: Some("aa-bb-cc".to_owned()),
                gateway_ip: Some("192.168.1.1".to_owned()),
                subnet: Some("192.168.1.0/24".to_owned()),
                dns_v4: vec!["192.168.1.1".to_owned()],
                dns_v6: Vec::new(),
                mtu: Some(1500),
                iface_alias: Some("Wi-Fi".to_owned()),
                iface_luid_hash: Some("sha256:luid".to_owned()),
                capabilities: NetworkCapabilities {
                    ipv4: true,
                    ipv6_global: false,
                    ipv6_working: None,
                },
            },
        })
    }
}

impl NetworkSource for MockNetworkSource {
    fn fingerprint(&self) -> String {
        self.observation.fingerprint_key()
    }

    fn observation(&self) -> NetworkObservation {
        self.observation.clone()
    }
}

struct Gate {
    state: Mutex<(bool, bool)>,
    condvar: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, false)),
            condvar: Condvar::new(),
        })
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if state.0 {
                return true;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, _) = self
                .condvar
                .wait_timeout(state, remaining)
                .unwrap_or_else(|p| p.into_inner());
            state = guard;
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.1 = true;
        self.condvar.notify_all();
    }

    fn block_once(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.1 {
            return;
        }
        state.0 = true;
        self.condvar.notify_all();
        while !state.1 {
            state = self.condvar.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }
}

#[derive(Default)]
struct MockState {
    verdicts: HashMap<String, BlockerClass>,
    calls: Vec<String>,
    fast_flags: Vec<bool>,
    panic: bool,
    fail: bool,
    block_first: bool,
}

struct MockPassportBackend {
    state: Mutex<MockState>,
    gate: Option<Arc<Gate>>,
}

impl MockPassportBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockState::default()),
            gate: None,
        })
    }

    fn with_gate(gate: Arc<Gate>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockState {
                block_first: true,
                ..MockState::default()
            }),
            gate: Some(gate),
        })
    }

    fn set(&self, id: &str, class: BlockerClass) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.verdicts.insert(id.to_owned(), class);
    }

    fn set_panic(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).panic = true;
    }

    fn calls(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .calls
            .clone()
    }

    fn fast_flags(&self) -> Vec<bool> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fast_flags
            .clone()
    }
}

impl PassportBackend for MockPassportBackend {
    fn classify(
        &self,
        target: &PassportTargetSpec,
        fast: bool,
        route: &RouteSnapshot,
    ) -> Result<DiagnosisReport, String> {
        let (panic, fail, block, verdict) = {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.calls.push(target.id.clone());
            state.fast_flags.push(fast);
            let block = state.block_first && state.calls.len() == 1;
            let verdict = state
                .verdicts
                .get(&target.id)
                .copied()
                .unwrap_or(BlockerClass::OkDirect);
            (state.panic, state.fail, block, verdict)
        };
        if panic {
            panic!("mock panic in passport backend");
        }
        if block {
            if let Some(gate) = &self.gate {
                gate.block_once();
            }
        }
        if fail {
            return Err("mock ошибка диагностики".to_owned());
        }
        Ok(DiagnosisReport::from_verdict(
            "diag-mock",
            format!("service:{}", target.id),
            "service",
            None,
            "2026-12-31T10:00:00Z",
            route.clone(),
            Vec::new(),
            verdict,
            Vec::new(),
            None,
        ))
    }
}

struct TestEnv {
    shared: Arc<DaemonShared<MockEngine, NoProbes, NoProxy>>,
    server: Option<PipeServer>,
    pipe: String,
    dir: TempDir,
    paths: DaemonPaths,
    profile_id: String,
}

impl TestEnv {
    fn start(tag: &str, backend: Arc<MockPassportBackend>) -> Self {
        let dir = TempDir::new(tag);
        let paths = dir.paths();
        let pipe = unique_pipe(tag);
        let source = MockNetworkSource::new();
        let profile_id = source.observation().profile_id();
        let config = Config {
            mode: Mode::Dpi,
            ..Config::default()
        };
        let mut init = DaemonInit::new(paths.clone(), pipe.clone(), false);
        init.network_source = Some(source);
        init.passport_backend = Some(backend);
        let shared = DaemonShared::new(
            init,
            config,
            State::default(),
            perehod_common::seed_services(),
            Vec::new(),
            MockEngine { running: None },
            NoProbes,
            NoProxy,
            Box::new(NoNetGuard),
        );
        shared.initialize_startup(Some("legacy-fingerprint"));
        let server = start_ipc_server(&pipe, Arc::clone(&shared)).expect("IPC сервер");
        Self {
            shared,
            server: Some(server),
            pipe,
            dir,
            paths,
            profile_id,
        }
    }

    fn client(&self) -> TestClient {
        TestClient::connect(&self.pipe)
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        let _ = &self.dir;
    }
}

struct TestClient {
    client: PipeClient,
    early_events: Vec<Envelope>,
}

impl TestClient {
    fn connect(pipe: &str) -> Self {
        let client = PipeClient::connect_with_timeout(pipe, WAIT).expect("подключение к pipe");
        Self {
            client,
            early_events: Vec::new(),
        }
    }

    fn next_event(&mut self, timeout: Duration) -> Option<Envelope> {
        if !self.early_events.is_empty() {
            return Some(self.early_events.remove(0));
        }
        self.recv_envelope(timeout)
    }

    fn send_cmd(&mut self, id: &str, method: &str, params: Value) {
        let envelope = Envelope::command(id, method, params);
        self.client
            .send_line(&serde_json::to_string(&envelope).expect("json"))
            .expect("отправка строки");
    }

    fn recv_envelope(&mut self, timeout: Duration) -> Option<Envelope> {
        match self.client.recv_line(timeout) {
            Ok(Some(line)) => Some(serde_json::from_str(&line).expect("конверт")),
            Ok(None) | Err(PipeError::Disconnected) => None,
            Err(error) => panic!("ошибка pipe: {error}"),
        }
    }

    fn request(&mut self, id: &str, method: &str, params: Value) -> Envelope {
        self.send_cmd(id, method, params);
        let deadline = Instant::now() + WAIT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет ответа на {method} (id={id})");
            let envelope = self
                .recv_envelope(remaining)
                .unwrap_or_else(|| panic!("pipe закрыт до ответа на {method}"));
            if envelope.kind == EnvelopeKind::Resp && envelope.id == id {
                return envelope;
            }
            if envelope.kind == EnvelopeKind::Evt {
                // События, пришедшие до ответа на команду, сохраняем для collect_scan.
                self.early_events.push(envelope);
            }
        }
    }

    fn subscribe_passport(&mut self) {
        let envelope = self.request(
            "sub",
            methods::SUBSCRIBE,
            json!(SubscribeParams {
                topics: vec![SubscribeTopic::Passport],
            }),
        );
        assert_eq!(ok_result(&envelope), json!({"ok": true}));
    }

    fn start_scan(&mut self, params: Value) -> Result<PassportScanResult, Value> {
        let envelope = self.request("scan", methods::PASSPORT_SCAN, params);
        if envelope.params.get("ok") == Some(&json!(true)) {
            Ok(serde_json::from_value(ok_result(&envelope)).expect("PassportScanResult"))
        } else {
            Err(error_body(&envelope))
        }
    }

    fn collect_scan(&mut self, timeout: Duration) -> ScanEvents {
        let deadline = Instant::now() + timeout;
        let mut out = ScanEvents::default();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "нет события завершения паспорта");
            let envelope = self
                .next_event(remaining)
                .expect("pipe закрыт до завершения паспорта");
            if envelope.kind != EnvelopeKind::Evt {
                continue;
            }
            match envelope.method.as_str() {
                events::PASSPORT_PROGRESS => {
                    if let Ok(progress) =
                        serde_json::from_value::<PassportProgressEvent>(envelope.params)
                    {
                        out.progress.push(progress);
                    }
                }
                events::PASSPORT_RESULT => {
                    let event: PassportResultEvent =
                        serde_json::from_value(envelope.params).expect("passport.result");
                    out.result = Some(event.report);
                    return out;
                }
                events::PASSPORT_ERROR => {
                    let event: perehod_common::PassportErrorEvent =
                        serde_json::from_value(envelope.params).expect("passport.error");
                    out.error = Some(event);
                    return out;
                }
                _ => {}
            }
        }
    }

    fn get_state(&mut self) -> GetStateResult {
        let envelope = self.request("state", methods::GET_STATE, json!({}));
        serde_json::from_value(ok_result(&envelope)).expect("GetStateResult")
    }

    fn get_passport(&mut self) -> PassportGetResult {
        let envelope = self.request("pget", methods::PASSPORT_GET, json!({}));
        serde_json::from_value(ok_result(&envelope)).expect("PassportGetResult")
    }
}

#[derive(Default)]
struct ScanEvents {
    progress: Vec<PassportProgressEvent>,
    result: Option<perehod_common::PassportReport>,
    error: Option<perehod_common::PassportErrorEvent>,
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

fn error_body(envelope: &Envelope) -> Value {
    assert_eq!(
        envelope.params.get("ok"),
        Some(&json!(false)),
        "ожидалась ошибка: {envelope:?}"
    );
    envelope.params.get("error").cloned().unwrap_or(Value::Null)
}

#[test]
fn fast_scan_events_cache_get_export_and_job_state() {
    let backend = MockPassportBackend::new();
    backend.set("instagram-web", BlockerClass::IpBlocked);
    backend.set("youtube-web", BlockerClass::SniReset);
    let env = TestEnv::start("fast", backend.clone());
    let mut client = env.client();
    client.subscribe_passport();

    let initial = client.get_state();
    assert!(initial.passport_job.is_none());

    // До сканирования get пуст (не ошибка), export — NotFound.
    let empty = client.get_passport();
    assert!(empty.report.is_none());
    assert!(empty.history.is_empty());
    let export_before = client.request("exp0", methods::PASSPORT_EXPORT, json!({"format": "txt"}));
    assert_eq!(error_body(&export_before)["code"], json!("not_found"));

    let started = client
        .start_scan(json!(PassportScanParams {
            include_custom: false,
            fast: true,
        }))
        .expect("passport.scan стартует");
    assert!(started.job_id.starts_with("passport-"));
    let events = client.collect_scan(WAIT);
    assert!(events.error.is_none(), "{:?}", events.error);
    let report = events.result.expect("passport.result");
    assert!(report.fast);
    assert_eq!(report.network_profile_id, env.profile_id);
    assert_eq!(report.network_label.as_deref(), Some("Wi-Fi PassportNet"));
    assert!(report.targets.len() <= 8, "быстрый режим ограничен");
    assert!(report.targets.iter().all(|target| !target.custom));
    assert_eq!(report.summary.blocked_ip, 1);
    assert_eq!(report.summary.dpi_bypass, 1);
    assert!(report
        .recommendations
        .iter()
        .any(|item| item.contains("резервный туннель")));
    assert!(!backend.calls().is_empty());
    assert!(backend.fast_flags().iter().all(|fast| *fast));

    // Прогресс: монотонный, есть этап classify и done 100%.
    assert!(!events.progress.is_empty());
    assert!(events.progress.iter().all(|p| p.job_id == started.job_id));
    assert!(events
        .progress
        .iter()
        .any(|p| p.stage == "done" && p.percent == 100));
    for pair in events.progress.windows(2) {
        assert!(pair[0].percent <= pair[1].percent);
    }
    assert!(events
        .progress
        .iter()
        .all(|p| p.done <= p.total && p.total == report.targets.len() as u32));

    // get_state.passport_job: done, 100%, fast.
    let state = client.get_state();
    let job = state.passport_job.expect("passport_job");
    assert_eq!(job.job_id, started.job_id);
    assert_eq!(job.state, PassportJobState::Done);
    assert!(job.fast);
    assert_eq!(job.percent, 100);
    assert_eq!(job.total, report.targets.len() as u32);
    assert!(job
        .message
        .as_deref()
        .unwrap_or("")
        .contains("паспорт готов"));

    // Кэш по сети записан атомарно в passport/<id>.json.
    let cache_path = env
        .paths
        .passport_dir()
        .join(format!("{}.json", env.profile_id));
    assert!(cache_path.exists(), "нет кэша {}", cache_path.display());
    let raw = fs::read_to_string(&cache_path).unwrap();
    assert!(raw.len() <= perehod_common::MAX_PASSPORT_CACHE_BYTES);
    assert!(!raw.contains("token="));

    // passport.get: последний отчёт и история.
    let fetched = client.get_passport();
    let fetched_report = fetched.report.expect("отчёт из кэша");
    assert_eq!(fetched_report.id, report.id);
    assert_eq!(fetched.history.len(), 1);
    assert_eq!(fetched.history[0].id, report.id);
    assert_eq!(fetched.history[0].summary.blocked_ip, 1);

    // export json/txt без секретов; файлы имеют безопасные имена.
    let export_json = client.request(
        "expj",
        methods::PASSPORT_EXPORT,
        json!(PassportExportParams {
            format: PassportExportFormat::Json
        }),
    );
    let json_result: PassportExportResult =
        serde_json::from_value(ok_result(&export_json)).expect("PassportExportResult");
    assert_eq!(json_result.format, PassportExportFormat::Json);
    assert!(json_result.filename.ends_with(".json"));
    assert!(!json_result.filename.contains(['/', '\\']));
    let parsed: perehod_common::PassportReport =
        serde_json::from_str(&json_result.content).expect("валидный JSON-паспорт");
    assert_eq!(parsed.id, report.id);
    assert!(!json_result.content.contains("token="));
    assert!(json_result.content.contains("\"blocker\": \"ip_blocked\""));

    let export_txt = client.request(
        "expt",
        methods::PASSPORT_EXPORT,
        json!(PassportExportParams {
            format: PassportExportFormat::Txt
        }),
    );
    let txt_result: PassportExportResult =
        serde_json::from_value(ok_result(&export_txt)).expect("PassportExportResult");
    assert_eq!(txt_result.format, PassportExportFormat::Txt);
    assert!(txt_result.filename.ends_with(".txt"));
    assert!(txt_result.content.contains("Паспорт сети Perehod"));
    assert!(txt_result.content.contains("Требует резерв: Instagram"));
    assert!(txt_result.content.contains("а не аудит всего интернета"));

    // invalidate очищает кэш текущей сети.
    let invalidated = client.request("inv", methods::PASSPORT_INVALIDATE, json!({}));
    let inv: PassportInvalidateResult =
        serde_json::from_value(ok_result(&invalidated)).expect("PassportInvalidateResult");
    assert!(inv.removed);
    assert!(client.get_passport().report.is_none());
    assert!(!cache_path.exists());
}

#[test]
fn full_scan_with_custom_sites_includes_them_and_reports_counter_settings() {
    let backend = MockPassportBackend::new();
    backend.set("custom-1", BlockerClass::IpBlocked);
    let env = TestEnv::start("custom", backend.clone());
    let added = env
        .shared
        .op_custom_sites_add("Patreon", CustomSiteKind::Site, "patreon.com", Some(true))
        .expect("свой сайт добавлен");
    assert_eq!(added.site.id, "custom-1");
    let mut client = env.client();
    client.subscribe_passport();

    let _started = client
        .start_scan(json!(PassportScanParams {
            include_custom: true,
            fast: false,
        }))
        .expect("полный scan");
    let events = client.collect_scan(WAIT);
    assert!(events.error.is_none());
    let report = events.result.expect("report");
    assert!(!report.fast);
    assert!(report.targets.len() > 20, "полный каталог");
    assert!(report
        .targets
        .iter()
        .any(|t| t.custom && t.id == "custom-1" && t.target == "patreon.com"));
    assert!(report
        .targets
        .iter()
        .any(|t| t.id == "youtube-video" && !t.custom));
    assert!(report
        .targets
        .iter()
        .any(|t| t.id == "discord-voice" && !t.custom));
    assert!(backend.fast_flags().iter().all(|fast| !*fast));
    assert!(report.summary.total == report.targets.len());
    assert!(report.summary.blocked_ip >= 1);

    // Без include_custom своих целей в каталоге нет.
    let second = client
        .start_scan(json!({"fast": true, "include_custom": false}))
        .expect("повторный scan");
    assert!(second.job_id.starts_with("passport-"));
    let events2 = client.collect_scan(WAIT);
    let report2 = events2.result.expect("report2");
    assert!(!report2.targets.iter().any(|t| t.custom));
    // История кэша хранит последние отчёты (≤ 3).
    let history = client.get_passport().history;
    assert_eq!(history.len(), 2);
}

#[test]
fn concurrent_scan_returns_conflict_and_errors_are_events() {
    let gate = Gate::new();
    let backend = MockPassportBackend::with_gate(gate.clone());
    let env = TestEnv::start("conflict", backend.clone());
    let mut client = env.client();
    client.subscribe_passport();

    let first = client
        .start_scan(json!({"fast": true}))
        .expect("первый scan");
    assert!(
        gate.wait_entered(WAIT),
        "mock-бэкенд должен войти в классификацию"
    );
    let state = client.get_state();
    let job = state.passport_job.expect("running job");
    assert_eq!(job.state, PassportJobState::Running);
    assert_eq!(job.job_id, first.job_id);
    assert!(job.fast);
    let second = client.start_scan(json!({"fast": true}));
    let conflict = second.expect_err("повторный scan должен дать Conflict");
    assert_eq!(conflict["code"], json!("conflict"));
    gate.release();
    let events = client.collect_scan(WAIT);
    assert!(events.result.is_some(), "первый scan завершился");
    assert!(events.error.is_none());

    // Паника бэкенда превращается в passport.error и job=failed.
    let env2 = TestEnv::start("panic", {
        let backend = MockPassportBackend::new();
        backend.set_panic();
        backend
    });
    let mut client2 = env2.client();
    client2.subscribe_passport();
    client2
        .start_scan(json!({"fast": true}))
        .expect("scan стартует");
    let events2 = client2.collect_scan(WAIT);
    assert!(events2.result.is_none());
    let error = events2.error.expect("passport.error");
    assert!(error.message.contains("panic") || error.message.contains("внутренняя ошибка"));
    let state2 = client2.get_state();
    let job2 = state2.passport_job.expect("job after error");
    assert_eq!(job2.state, PassportJobState::Failed);
    assert!(job2.finished_at.is_some());
    // Ошибка не создаёт кэш.
    assert!(client2.get_passport().report.is_none());
}

#[test]
fn base_url_matches_get_state_without_passport_job_and_export_redaction() {
    let backend = MockPassportBackend::new();
    let env = TestEnv::start("compat", backend);
    let mut client = env.client();
    client.subscribe_passport();
    // Старый JSON get_state без passport_job читается (аддитивность).
    let state_value = serde_json::to_value(client.get_state()).unwrap();
    assert!(state_value.get("passport_job").is_none());
    let parsed: GetStateResult = serde_json::from_value(state_value).unwrap();
    assert!(parsed.passport_job.is_none());

    let started = client.start_scan(json!({})).expect("scan");
    let events = client.collect_scan(WAIT);
    let report = events.result.expect("report");
    assert_eq!(report.network_profile_id, env.profile_id);
    assert!(!report.fast);
    assert!(started.job_id.starts_with("passport-"));
    assert!(!report.targets.is_empty());
    // В целях нет схем/query/секретов.
    for target in &report.targets {
        assert!(!target.target.contains("://"), "{}", target.target);
        assert!(!target.target.contains('?'), "{}", target.target);
        assert!(!target.name.contains("token="));
    }
}
