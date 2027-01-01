//! Интеграционный тест `perehod-ctl` против реального `PipeServer` (mock
//! обработчик, без службы и сети): проверяет JSON-lines, пропуск событий,
//! успешные ответы и преобразование ошибок службы.

use std::ffi::OsString;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use perehod_common::ipc::events;
use perehod_common::ipc::methods;
use perehod_common::{
    CoreState, ErrorBody, ErrorCode, GetStateResult, HealthSummary, HelloResult, MeasurementKind,
    MeasurementRunSummary, MetricsResultEvent, MetricsRunResult, Mode, ResponseError, ServiceRoute,
    ServiceRuntime, ServiceStateView, StateResult, SubscriptionStatusView, TelegramBridgeState,
    TelegramStatusView,
};
use perehod_ctl::{run_with, Options, PipeCtlClient};
use perehod_win::pipe::{PipeEvent, PipeServer};
use serde_json::{json, Value};

fn unique_pipe_name(tag: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("perehod-ctl-test-{tag}-{}-{n}", std::process::id())
}

fn sample_state() -> GetStateResult {
    GetStateResult {
        core_state: CoreState::Off,
        mode: Mode::Auto,
        services: vec![ServiceStateView {
            id: "youtube".into(),
            enabled: true,
            route: ServiceRoute::Auto,
            runtime: ServiceRuntime::Direct,
        }],
        health: HealthSummary {
            healthy: true,
            last_check_at: Some("2026-12-27T10:00:00Z".into()),
            last_failure: None,
            ..HealthSummary::default()
        },
        telegram: TelegramStatusView {
            state: TelegramBridgeState::Stopped,
            port: 1443,
            secret_configured: false,
            client_stats: None,
            client_seen: false,
        },
        subscription: SubscriptionStatusView {
            configured: false,
            display_name: None,
            masked_source: None,
            updated_at: None,
            servers_count: 0,
        },
        quic_policy: Default::default(),
        pick: None,
        metrics_job: None,
        optimization: None,
        scenario: "auto".into(),
        previous_scenario: None,
        strategy_composition: None,
        dns_guard: None,
        passport_job: None,
        ipv6: None,
    }
}

fn ok_response<T: serde::Serialize>(id: &str, method: &str, result: &T) -> String {
    serde_json::to_string(&perehod_common::Envelope::response_ok(id, method, result).unwrap())
        .unwrap()
}

fn error_response(id: &str, method: &str, code: ErrorCode, message: &str) -> String {
    let body = ErrorBody::new(code, message);
    serde_json::to_string(
        &perehod_common::Envelope::response_error(id, method, ResponseError::new(body)).unwrap(),
    )
    .unwrap()
}

#[test]
fn ctl_roundtrip_over_real_pipe() {
    let name = unique_pipe_name("roundtrip");
    let seen_methods: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_methods);
    let server = PipeServer::start(&name, move |event, handle| {
        let PipeEvent::Message { client, line } = event else {
            return;
        };
        let envelope: perehod_common::Envelope = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => return,
        };
        seen_clone.lock().unwrap().push(envelope.method.clone());
        let response = match envelope.method.as_str() {
            methods::HELLO => ok_response(
                &envelope.id,
                &envelope.method,
                &HelloResult::new("0.1.0", false),
            ),
            methods::GET_STATE => {
                // Сначала шлём событие — клиент обязан его пропустить.
                let evt = perehod_common::Envelope::event(
                    "evt-1",
                    "state",
                    json!({"core_state": {"state": "off"}, "mode": "auto"}),
                );
                let _ = handle.send_to(client, &serde_json::to_string(&evt).unwrap());
                ok_response(&envelope.id, &envelope.method, &sample_state())
            }
            methods::SET_MODE => ok_response(
                &envelope.id,
                &envelope.method,
                &StateResult {
                    state: CoreState::Active,
                },
            ),
            methods::TELEGRAM_GET_LINK => error_response(
                &envelope.id,
                &envelope.method,
                ErrorCode::NotAvailable,
                "Telegram-мост будет доступен в M2",
            ),
            _ => error_response(
                &envelope.id,
                &envelope.method,
                ErrorCode::UnknownMethod,
                "неизвестный метод",
            ),
        };
        let _ = handle.send_to(client, &response);
    })
    .expect("сервер pipe должен запуститься");

    let mut client = PipeCtlClient::new(&name);

    // hello
    let options = Options {
        pipe_name: name.clone(),
        json: false,
        timeout: None,
        command: perehod_ctl::parse_args(["--pipe-name", &name, "hello"].map(OsString::from))
            .unwrap()
            .command,
    };
    let mut out = Vec::new();
    run_with(&mut client, &options, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("0.1.0"), "{text}");
    assert!(text.contains("консоль"), "{text}");

    // status (с пропуском события перед ответом)
    let options =
        perehod_ctl::parse_args(["--pipe-name", &name, "status"].map(OsString::from)).unwrap();
    let mut out = Vec::new();
    run_with(&mut client, &options, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("youtube"), "{text}");
    assert!(text.contains("напрямую"), "{text}");
    assert!(text.contains("выключено"), "{text}");

    // mode dpi
    let options =
        perehod_ctl::parse_args(["--pipe-name", &name, "mode", "dpi"].map(OsString::from)).unwrap();
    let mut out = Vec::new();
    run_with(&mut client, &options, &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("активно"));

    // ошибка службы -> Daemon error с кодом
    let options =
        perehod_ctl::parse_args(["--pipe-name", &name, "telegram", "link"].map(OsString::from))
            .unwrap();
    let mut out = Vec::new();
    let error = run_with(&mut client, &options, &mut out).unwrap_err();
    match error {
        perehod_ctl::CtlError::Daemon { code, message, .. } => {
            assert_eq!(code, "not_available");
            assert!(message.contains("M2"));
        }
        other => panic!("ожидалась ошибка службы, получено {other}"),
    }

    let methods_seen = seen_methods.lock().unwrap().clone();
    assert_eq!(
        methods_seen,
        vec![
            methods::HELLO,
            methods::GET_STATE,
            methods::SET_MODE,
            methods::TELEGRAM_GET_LINK
        ]
    );
    drop(client);
    drop(server);
}

#[test]
fn ctl_measure_over_real_pipe_keeps_early_events() {
    let name = unique_pipe_name("measure");
    let seen_methods: Arc<std::sync::Mutex<Vec<(String, Value)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_methods);
    let server = PipeServer::start(&name, move |event, handle| {
        let PipeEvent::Message { client, line } = event else {
            return;
        };
        let envelope: perehod_common::Envelope = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => return,
        };
        seen_clone
            .lock()
            .unwrap()
            .push((envelope.method.clone(), envelope.params.clone()));
        match envelope.method.as_str() {
            methods::SUBSCRIBE => {
                let response = ok_response(&envelope.id, &envelope.method, &json!({"ok": true}));
                let _ = handle.send_to(client, &response);
            }
            methods::METRICS_RUN => {
                let run = MeasurementRunSummary::new(
                    MeasurementKind::Quick,
                    "2026-12-31T10:00:00Z",
                    "np-1",
                );
                let mut run = run;
                run.id = "run-1".into();
                // События приходят раньше ответа на metrics.run — клиент обязан
                // сохранить их в очереди и не потерять metrics.result.
                let progress = perehod_common::Envelope::event(
                    "evt-p1",
                    events::METRICS_PROGRESS,
                    json!({"job_id": "metrics-1-1", "stage": "ping", "percent": 5}),
                );
                let _ = handle.send_to(client, &serde_json::to_string(&progress).unwrap());
                let result = perehod_common::Envelope::event(
                    "evt-r1",
                    events::METRICS_RESULT,
                    serde_json::to_value(MetricsResultEvent { run }).unwrap(),
                );
                let _ = handle.send_to(client, &serde_json::to_string(&result).unwrap());
                let response = ok_response(
                    &envelope.id,
                    &envelope.method,
                    &MetricsRunResult {
                        job_id: "metrics-1-1".into(),
                    },
                );
                let _ = handle.send_to(client, &response);
            }
            _ => {}
        }
    })
    .expect("сервер pipe");

    let mut client = PipeCtlClient::new(&name);
    let options = perehod_ctl::parse_args(
        ["--pipe-name", &name, "--json", "measure", "quick"].map(OsString::from),
    )
    .unwrap();
    let mut out = Vec::new();
    run_with(&mut client, &options, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["result"]["id"], "run-1");
    assert_eq!(parsed["result"]["kind"], "quick");
    let seen = seen_methods.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, methods::SUBSCRIBE);
    assert_eq!(seen[0].1, json!({"topics": ["metrics"]}));
    assert_eq!(seen[1].0, methods::METRICS_RUN);
    assert_eq!(seen[1].1, json!({"suite": "quick"}));
    drop(client);
    drop(server);
}

#[test]
fn ctl_connect_error_when_no_service() {
    let name = unique_pipe_name("missing");
    let options =
        perehod_ctl::parse_args(["--pipe-name", &name, "status"].map(OsString::from)).unwrap();
    let mut client = PipeCtlClient::new(&name);
    let mut out = Vec::new();
    let error = run_with(&mut client, &options, &mut out).unwrap_err();
    assert!(matches!(error, perehod_ctl::CtlError::Connect(_)));
    assert_eq!(error.exit_code(), 3);
    let parsed: Value = error.to_json();
    assert_eq!(parsed["ok"], false);
}
