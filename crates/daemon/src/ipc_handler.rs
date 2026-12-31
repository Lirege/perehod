//! IPC-диспетчер демона поверх named pipe (`perehod-win::pipe`).
//!
//! Клиент присылает `Envelope{kind:cmd}`; проверяются JSON, версия/размер
//! конверта (`validate_envelope`), после чего метод диспетчеризуется в
//! [`DaemonShared`]. Ответ — `Envelope{kind:resp, id тот же}` с
//! `ResponseOk<T>`/`ResponseError`. Неизвестный метод → `UnknownMethod`,
//! некорректные параметры → `BadRequest`, методы M2/M3 → `NotAvailable`.
//!
//! События (`evt`) отправляются только подписанным на тему клиентам через
//! [`perehod_win::pipe::PipeServerHandle::send_to`].

use std::sync::Arc;
use std::time::Duration;

use perehod_common::ipc::{methods, ExportReportParams};
use perehod_common::redact::redact_text;
use perehod_common::{
    validate_envelope, CustomSiteAddParams, CustomSiteParams, CustomSiteSetEnabledParams,
    CustomSitesParams, DiagnoseParams, EmptyParams, Envelope, EnvelopeKind, ErrorBody, ErrorCode,
    GetDiagnosticsParams, HelloParams, HelloResult, OkResult, PauseParams, PickCancelParams,
    PickStrategyParams, ProbeServiceParams, ProxyImportSubscriptionParams,
    ProxyRefreshSubscriptionParams, ProxyRemoveSubscriptionParams, ResponseError, SetModeParams,
    SetQuicPolicyParams, SetServiceParams, StopDaemonParams, SubscribeParams, SubscribeTopic,
    TelegramConnectParams, TelegramDisconnectParams, TelegramGetLinkParams, TelegramStatusParams,
};
use perehod_core::orchestrator::{DpiEngine, ProbeExecutor, ProxyStub};
use perehod_win::pipe::{ClientId, PipeError, PipeEvent, PipeServer, PipeServerHandle};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::app::{DaemonShared, STOP_DAEMON_DELAY};
use crate::runtime::DpiEngineDiagnostics;

/// Запускает IPC-сервер на `pipe_name` и привязывает его ручку к шине событий.
pub fn start_ipc_server<D, P, X>(
    pipe_name: &str,
    shared: Arc<DaemonShared<D, P, X>>,
) -> Result<PipeServer, PipeError>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let handler_shared = Arc::clone(&shared);
    let server = PipeServer::start(pipe_name, move |event, handle| {
        on_pipe_event(&handler_shared, event, handle);
    })?;
    shared.bus().set_handle(server.handle());
    Ok(server)
}

fn on_pipe_event<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    event: PipeEvent,
    handle: &PipeServerHandle,
) where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    match event {
        PipeEvent::Connected(client) => {
            shared.bus().client_connected(client);
            tracing::debug!("IPC: клиент {client} подключён");
        }
        PipeEvent::Disconnected(client) => {
            shared.bus().client_disconnected(client);
            tracing::debug!("IPC: клиент {client} отключён");
        }
        PipeEvent::Message { client, line } => handle_line(shared, client, &line, handle),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostAction {
    None,
    SendStateEvent,
    ShutdownAfter(Duration),
}

struct DispatchOutcome {
    result: Result<Value, ErrorBody>,
    post: PostAction,
}

impl DispatchOutcome {
    fn ok<T: Serialize>(value: T) -> Self {
        Self::ok_with_post(value, PostAction::None)
    }

    fn ok_with_post<T: Serialize>(value: T, post: PostAction) -> Self {
        match serde_json::to_value(value) {
            Ok(value) => Self {
                result: Ok(value),
                post,
            },
            Err(error) => Self {
                result: Err(ErrorBody::new(
                    ErrorCode::Internal,
                    format!("ошибка сериализации результата: {error}"),
                )),
                post: PostAction::None,
            },
        }
    }

    fn err(body: ErrorBody) -> Self {
        Self {
            result: Err(body),
            post: PostAction::None,
        }
    }
}

fn parse_command(line: &str) -> Result<Envelope, (String, String, ErrorBody)> {
    let raw: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return Err((
                String::new(),
                String::new(),
                ErrorBody::new(
                    ErrorCode::BadRequest,
                    format!("некорректный JSON: {}", redact_text(&error.to_string())),
                ),
            ));
        }
    };
    let fallback_id = raw
        .get("id")
        .and_then(Value::as_str)
        .map(|value| value.chars().take(128).collect::<String>())
        .unwrap_or_default();
    let fallback_method = raw
        .get("method")
        .and_then(Value::as_str)
        .map(|value| value.chars().take(64).collect::<String>())
        .unwrap_or_default();
    let envelope: Envelope = match serde_json::from_value(raw) {
        Ok(envelope) => envelope,
        Err(error) => {
            return Err((
                fallback_id,
                fallback_method,
                ErrorBody::new(
                    ErrorCode::BadRequest,
                    format!("некорректный конверт: {}", redact_text(&error.to_string())),
                ),
            ));
        }
    };
    if let Err(error) = validate_envelope(&envelope) {
        return Err((
            envelope.id.clone(),
            envelope.method.clone(),
            ErrorBody::new(
                ErrorCode::BadRequest,
                format!("некорректный конверт: {error}"),
            ),
        ));
    }
    if envelope.kind != EnvelopeKind::Cmd {
        return Err((
            envelope.id.clone(),
            envelope.method.clone(),
            ErrorBody::new(ErrorCode::BadRequest, "ожидается сообщение kind=cmd"),
        ));
    }
    Ok(envelope)
}

fn handle_line<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    client: ClientId,
    line: &str,
    handle: &PipeServerHandle,
) where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let (id, method, outcome) = match parse_command(line) {
        Ok(envelope) => {
            let outcome = dispatch(shared, client, &envelope);
            (envelope.id.clone(), envelope.method.clone(), outcome)
        }
        Err((id, method, body)) => {
            tracing::debug!("IPC: отклонён некорректный запрос: {body:?}");
            (
                id,
                method,
                DispatchOutcome {
                    result: Err(body),
                    post: PostAction::None,
                },
            )
        }
    };
    let response = match outcome.result {
        Ok(value) => Envelope::response_ok(id, method, &value),
        Err(body) => Envelope::response_error(id, method, ResponseError::new(body)),
    };
    match response {
        Ok(envelope) => match serde_json::to_string(&envelope) {
            Ok(line) => {
                if let Err(error) = handle.send_to(client, &line) {
                    tracing::warn!("IPC: не удалось отправить ответ клиенту {client}: {error}");
                }
            }
            Err(error) => tracing::error!("IPC: ошибка сериализации ответа: {error}"),
        },
        Err(error) => tracing::error!("IPC: ошибка сериализации ответа: {error}"),
    }
    match outcome.post {
        PostAction::None => {}
        PostAction::SendStateEvent => shared.send_state_event_to(client),
        PostAction::ShutdownAfter(delay) => {
            let shutdown = shared.shutdown_signal().clone();
            let fallback = shutdown.clone();
            let spawn = std::thread::Builder::new()
                .name("perehod-shutdown".to_owned())
                .spawn(move || {
                    std::thread::sleep(delay);
                    shutdown.request();
                });
            if let Err(error) = spawn {
                tracing::error!("не удалось запустить поток остановки: {error}");
                fallback.request();
            }
        }
    }
}

fn parse_params<T: DeserializeOwned>(params: &Value) -> Result<T, ErrorBody> {
    serde_json::from_value::<T>(params.clone()).map_err(|error| {
        ErrorBody::new(
            ErrorCode::BadRequest,
            format!(
                "некорректные параметры запроса: {}",
                redact_text(&error.to_string())
            ),
        )
    })
}

fn with_params<T, R, F>(params: &Value, handler: F) -> DispatchOutcome
where
    T: DeserializeOwned,
    R: Serialize,
    F: FnOnce(T) -> Result<R, ErrorBody>,
{
    match parse_params::<T>(params) {
        Ok(parsed) => match handler(parsed) {
            Ok(value) => DispatchOutcome::ok(value),
            Err(body) => DispatchOutcome::err(body),
        },
        Err(body) => DispatchOutcome::err(body),
    }
}

fn dispatch<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    client: ClientId,
    envelope: &Envelope,
) -> DispatchOutcome
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let params = &envelope.params;
    match envelope.method.as_str() {
        methods::HELLO => match parse_params::<HelloParams>(params) {
            Ok(hello) => {
                tracing::info!("IPC hello: клиент {:?}", hello.client);
                DispatchOutcome::ok(HelloResult::new(
                    shared.daemon_version().to_owned(),
                    shared.is_service(),
                ))
            }
            Err(body) => DispatchOutcome::err(body),
        },
        methods::GET_STATE => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_get_state()))
        }
        methods::SUBSCRIBE => match parse_params::<SubscribeParams>(params) {
            Ok(subscribe) => {
                shared.bus().subscribe(client, &subscribe.topics);
                tracing::debug!(
                    "IPC: клиент {client} подписан на {} тем",
                    subscribe.topics.len()
                );
                if subscribe.topics.contains(&SubscribeTopic::Toast) {
                    shared.send_startup_toasts_to(client);
                }
                let post = if subscribe.topics.contains(&SubscribeTopic::State) {
                    PostAction::SendStateEvent
                } else {
                    PostAction::None
                };
                DispatchOutcome::ok_with_post(OkResult::ok(), post)
            }
            Err(body) => DispatchOutcome::err(body),
        },
        methods::SET_MODE => {
            with_params::<SetModeParams, _, _>(params, |parsed| Ok(shared.op_set_mode(parsed.mode)))
        }
        methods::SET_QUIC_POLICY => with_params::<SetQuicPolicyParams, _, _>(params, |parsed| {
            shared.op_set_quic_policy(parsed.policy)
        }),
        methods::SET_SERVICE => with_params::<SetServiceParams, _, _>(params, |parsed| {
            shared.op_set_service(&parsed.id, parsed.enabled, parsed.route)
        }),
        methods::PICK_STRATEGY => with_params::<PickStrategyParams, _, _>(params, |parsed| {
            shared.op_pick_strategy(parsed.services)
        }),
        methods::CANCEL_PICK => {
            with_params::<PickCancelParams, _, _>(params, |_| Ok(shared.op_cancel_pick()))
        }
        methods::PROBE_SERVICE => with_params::<ProbeServiceParams, _, _>(params, |parsed| {
            shared.op_probe_service(&parsed.id)
        }),
        methods::DIAGNOSE => with_params::<DiagnoseParams, _, _>(params, |parsed| {
            shared.op_diagnose(parsed.service.as_deref(), parsed.url.as_deref())
        }),
        methods::CUSTOM_SITES_LIST => with_params::<CustomSitesParams, _, _>(params, |_parsed| {
            Ok(shared.op_custom_sites_list())
        }),
        methods::CUSTOM_SITES_ADD => with_params::<CustomSiteAddParams, _, _>(params, |parsed| {
            shared.op_custom_sites_add(&parsed.name, parsed.kind, &parsed.domains, parsed.enabled)
        }),
        methods::CUSTOM_SITES_REMOVE => with_params::<CustomSiteParams, _, _>(params, |parsed| {
            shared.op_custom_sites_remove(&parsed.id)
        }),
        methods::CUSTOM_SITES_SET_ENABLED => {
            with_params::<CustomSiteSetEnabledParams, _, _>(params, |parsed| {
                shared.op_custom_sites_set_enabled(&parsed.id, parsed.enabled)
            })
        }
        methods::CUSTOM_SITES_PROBE => with_params::<CustomSiteParams, _, _>(params, |parsed| {
            shared.op_custom_sites_probe(&parsed.id)
        }),
        methods::NETWORK_PROFILES => {
            with_params::<perehod_common::NetworkProfilesParams, _, _>(params, |_parsed| {
                Ok(shared.op_network_profiles())
            })
        }
        methods::NETWORK_RENAME_PROFILE => {
            with_params::<perehod_common::NetworkRenameProfileParams, _, _>(params, |parsed| {
                shared.op_network_rename_profile(&parsed.id, &parsed.label)
            })
        }
        methods::PAUSE => {
            with_params::<PauseParams, _, _>(params, |parsed| Ok(shared.op_pause(parsed.minutes)))
        }
        methods::GET_DIAGNOSTICS => {
            with_params::<GetDiagnosticsParams, _, _>(params, |_| Ok(shared.op_get_diagnostics()))
        }
        methods::EXPORT_REPORT => {
            with_params::<ExportReportParams, _, _>(params, |_| shared.op_export_report())
        }
        methods::STOP_DAEMON => match parse_params::<StopDaemonParams>(params) {
            Ok(stop) => {
                if shared.is_service() {
                    DispatchOutcome::err(ErrorBody::new(
                        ErrorCode::NotAvailable,
                        "остановка службы выполняется через SCM (sc stop perehod-daemon)",
                    ))
                } else if !stop.confirm {
                    DispatchOutcome::err(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "для остановки требуется confirm=true",
                    ))
                } else {
                    tracing::info!("IPC: получена команда stop_daemon — остановка");
                    DispatchOutcome::ok_with_post(
                        OkResult::ok(),
                        PostAction::ShutdownAfter(STOP_DAEMON_DELAY),
                    )
                }
            }
            Err(body) => DispatchOutcome::err(body),
        },
        methods::TELEGRAM_CONNECT => {
            with_params::<TelegramConnectParams, _, _>(params, |_parsed| {
                shared.op_telegram_connect()
            })
        }
        methods::TELEGRAM_DISCONNECT => {
            with_params::<TelegramDisconnectParams, _, _>(params, |_parsed| {
                shared.op_telegram_disconnect()
            })
        }
        methods::TELEGRAM_GET_LINK => {
            with_params::<TelegramGetLinkParams, _, _>(params, |_parsed| {
                shared.op_telegram_get_link()
            })
        }
        methods::TELEGRAM_STATUS => {
            with_params::<TelegramStatusParams, _, _>(params, |_parsed| shared.op_telegram_status())
        }
        methods::PROXY_IMPORT_SUBSCRIPTION => {
            with_params::<ProxyImportSubscriptionParams, _, _>(params, |parsed| {
                shared.op_import_subscription(&parsed.secret)
            })
        }
        methods::PROXY_REFRESH_SUBSCRIPTION => {
            with_params::<ProxyRefreshSubscriptionParams, _, _>(params, |_parsed| {
                shared.op_refresh_subscription()
            })
        }
        methods::PROXY_REMOVE_SUBSCRIPTION => {
            with_params::<ProxyRemoveSubscriptionParams, _, _>(params, |_parsed| {
                shared.op_remove_subscription()
            })
        }
        methods::UPDATES_CHECK | methods::UPDATES_APPLY => DispatchOutcome::err(ErrorBody::new(
            ErrorCode::NotAvailable,
            "обновления будут доступны начиная с M3",
        )),
        other => {
            let shown: String = redact_text(&other.chars().take(64).collect::<String>());
            DispatchOutcome::err(ErrorBody::new(
                ErrorCode::UnknownMethod,
                format!("неизвестный метод: {shown}"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_command_rejects_garbage_and_bad_envelopes() {
        assert!(parse_command("not json").is_err());
        let err = parse_command("not json").unwrap_err();
        assert_eq!(err.2.code, ErrorCode::BadRequest);

        // Неподдерживаемая версия конверта → BadRequest с тем же id.
        let line = r#"{"v":2,"id":"req-1","kind":"cmd","method":"hello","params":{}}"#;
        let err = parse_command(line).unwrap_err();
        assert_eq!(err.0, "req-1");
        assert_eq!(err.1, "hello");
        assert_eq!(err.2.code, ErrorCode::BadRequest);

        // Пустой id.
        let line = r#"{"v":1,"id":"  ","kind":"cmd","method":"get_state","params":{}}"#;
        assert_eq!(
            parse_command(line).unwrap_err().2.code,
            ErrorCode::BadRequest
        );

        // Не cmd (например, evt/resp от клиента).
        let line = r#"{"v":1,"id":"req-2","kind":"evt","method":"state","params":{}}"#;
        let err = parse_command(line).unwrap_err();
        assert_eq!(err.0, "req-2");
        assert_eq!(err.2.code, ErrorCode::BadRequest);

        // Валидный cmd.
        let line = r#"{"v":1,"id":"req-3","kind":"cmd","method":"get_state","params":{}}"#;
        let envelope = parse_command(line).expect("валидный конверт");
        assert_eq!(envelope.id, "req-3");
        assert_eq!(envelope.method, "get_state");
    }
}
