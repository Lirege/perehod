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

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use perehod_common::ipc::{methods, ExportReportParams};
use perehod_common::redact::redact_text;
use perehod_common::{
    validate_envelope, AppFilterSetParams, CustomSiteAddParams, CustomSiteImportParams,
    CustomSiteParams, CustomSiteSetEnabledParams, CustomSiteUpdateParams, CustomSitesParams,
    DiagnoseParams, EmptyParams, Envelope, EnvelopeKind, ErrorBody, ErrorCode,
    GetDiagnosticsParams, HelloParams, HelloResult, MetricsCompareParams, MetricsHistoryParams,
    OkResult, OptimizeApplyParams, OptimizePlanParams, OptimizeRecordParams, PauseParams,
    PickCancelParams, PickStrategyParams, ProbeServiceParams, ProxyImportSubscriptionParams,
    ProxyRefreshSubscriptionParams, ProxyRemoveSubscriptionParams, ResponseError, ScenarioIdParams,
    ScenarioPreviewResult, SetModeParams, SetQuicPolicyParams, SetServiceParams, StopDaemonParams,
    SubscribeParams, SubscribeTopic, TelegramConnectParams, TelegramDisconnectParams,
    TelegramGetLinkParams, TelegramHealthCheckParams, TelegramSetCfDomainParams,
    TelegramSmartStatusParams, TelegramStatusParams,
};
use perehod_core::orchestrator::{DpiEngine, ProbeExecutor, ProxyStub};
use perehod_win::pipe::{
    ClientId, ClientIdentity, PipeError, PipeEvent, PipeServer, PipeServerHandle,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::app::{DaemonShared, STOP_DAEMON_DELAY};
use crate::runtime::DpiEngineDiagnostics;

/// Опасные IPC-методы: доступны только доверенному клиенту (Perehod.exe
/// активной сессии пользователя). Список — единая константа для daemon/тестов.
pub const SENSITIVE_METHODS: &[&str] = &[
    "optimize.apply",
    "updates.apply",
    "warp.register",
    "warp.enable",
    "warp.forget",
    "dns.enable",
    "dns.disable",
    "custom_sites.import",
    "mobile.export_profile",
];

/// Относится ли метод к опасным (требует проверки доверия клиента).
pub fn is_sensitive_method(name: &str) -> bool {
    SENSITIVE_METHODS.contains(&name)
}

/// Является ли имя канала production-каналом службы (`\\.\pipe\perehod-daemon-v1`).
pub fn is_production_pipe_name(name: &str) -> bool {
    let bare = name
        .strip_prefix(r"\\.\pipe\")
        .or_else(|| name.strip_prefix(r"\\?\pipe\"))
        .unwrap_or(name);
    bare.eq_ignore_ascii_case("perehod-daemon-v1")
}

/// Политика доверия для опасных IPC-методов.
#[derive(Debug, Clone)]
pub struct ClientTrustPolicy {
    /// Канал — production (`\\.\pipe\perehod-daemon-v1`).
    pub production_pipe: bool,
    /// Установлена env `PEREHOD_ALLOW_DEV_IPC=1` (разрешает dev-исключение).
    pub allow_dev_ipc_env: bool,
    /// Ожидаемый путь установленного `perehod.exe` (`%ProgramData%\Perehod\bin\perehod.exe`).
    pub program_data_exe: PathBuf,
    /// Путь текущего исполняемого файла (`std::env::current_exe()`).
    pub current_exe: Option<PathBuf>,
    /// Id активной интерактивной сессии пользователя (`WTSGetActiveConsoleSessionId`).
    pub active_session_id: Option<u32>,
    /// Id сессии текущего процесса (fallback для dev-режима/тестов).
    pub current_process_session_id: Option<u32>,
}

fn normalize_windows_path(path: &str) -> String {
    let mut text = path
        .trim()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text
}

fn paths_equal(left: &Path, right: &Path) -> bool {
    normalize_windows_path(&left.to_string_lossy())
        == normalize_windows_path(&right.to_string_lossy())
}

/// Чистое правило доверия клиента для опасных IPC-методов.
///
/// Клиент доверенный, если:
/// - есть идентичность с ненулевыми PID и сессией (SYSTEM/Session 0 — отказ);
/// - путь процесса равен `%ProgramData%\Perehod\bin\perehod.exe` **или** это
///   dev-режим (канал не production либо `PEREHOD_ALLOW_DEV_IPC=1`) и путь
///   равен `std::env::current_exe()`;
/// - сессия клиента совпадает с активной интерактивной сессией пользователя
///   (в dev-режиме допускается совпадение с сессией текущего процесса).
pub fn is_trusted_client(identity: Option<&ClientIdentity>, policy: &ClientTrustPolicy) -> bool {
    let Some(identity) = identity else {
        return false;
    };
    if identity.pid == 0 || identity.session_id == 0 {
        return false;
    }
    let dev_mode = !policy.production_pipe || policy.allow_dev_ipc_env;
    let Some(image_path) = identity.image_path.as_deref() else {
        return false;
    };
    let image = Path::new(image_path);
    let matches_program_data = paths_equal(image, &policy.program_data_exe);
    let matches_current = policy
        .current_exe
        .as_deref()
        .is_some_and(|current| paths_equal(image, current));
    let image_ok = matches_program_data || (dev_mode && matches_current);
    if !image_ok {
        return false;
    }
    policy.active_session_id == Some(identity.session_id)
        || (dev_mode && policy.current_process_session_id == Some(identity.session_id))
}

fn forbidden_body() -> ErrorBody {
    ErrorBody::new(
        ErrorCode::Forbidden,
        "Команда доступна только из Perehod, запущенного в вашей сессии",
    )
}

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
            let outcome = if is_sensitive_method(&envelope.method) {
                let policy = shared.client_trust_policy();
                let identity = shared.client_identity(client, handle);
                if is_trusted_client(identity.as_ref(), &policy) {
                    dispatch(shared, client, &envelope)
                } else {
                    tracing::warn!(
                        "IPC: опасный метод {} отклонён для клиента {client}: недоверенный клиент",
                        redact_text(&envelope.method)
                    );
                    DispatchOutcome::err(forbidden_body())
                }
            } else {
                dispatch(shared, client, &envelope)
            };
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
        methods::APP_FILTER_STATUS => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_app_filter_status()))
        }
        methods::APP_FILTER_SET => with_params::<AppFilterSetParams, _, _>(params, |parsed| {
            shared.op_app_filter_set(&parsed)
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
        methods::CUSTOM_SITES_UPDATE => {
            with_params::<CustomSiteUpdateParams, _, _>(params, |parsed| {
                shared.op_custom_sites_update(
                    &parsed.id,
                    parsed.name.as_deref(),
                    parsed.kind,
                    parsed.domains.as_deref(),
                    parsed.enabled,
                )
            })
        }
        methods::CUSTOM_SITES_EXPORT => with_params::<CustomSitesParams, _, _>(params, |_parsed| {
            Ok(shared.op_custom_sites_export())
        }),
        methods::CUSTOM_SITES_IMPORT => {
            with_params::<CustomSiteImportParams, _, _>(params, |parsed| {
                shared.op_custom_sites_import(&parsed.data)
            })
        }
        methods::CUSTOM_SITES_PRESETS => {
            with_params::<CustomSitesParams, _, _>(params, |_parsed| {
                Ok(shared.op_custom_sites_presets())
            })
        }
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
        methods::SCENARIOS_LIST => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_scenarios_list()))
        }
        methods::SCENARIOS_PREVIEW => with_params::<ScenarioIdParams, _, _>(params, |parsed| {
            shared
                .op_scenarios_preview(&parsed.id)
                .map(|preview| ScenarioPreviewResult { preview })
        }),
        methods::SCENARIOS_APPLY => with_params::<ScenarioIdParams, _, _>(params, |parsed| {
            shared.op_scenarios_apply(&parsed.id)
        }),
        methods::STRATEGY_FRAGMENTS => {
            with_params::<perehod_common::StrategyFragmentsParams, _, _>(params, |_| {
                Ok(shared.op_strategy_fragments())
            })
        }
        methods::STRATEGY_PREVIEW => {
            with_params::<perehod_common::StrategyPreviewParams, _, _>(params, |parsed| {
                shared.op_strategy_preview(&parsed.recipe)
            })
        }
        methods::STRATEGY_RECOMPOSE => {
            with_params::<perehod_common::StrategyRecomposeParams, _, _>(params, |parsed| {
                shared.op_strategy_recompose(parsed.targets)
            })
        }
        methods::METRICS_GET_STATE => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_metrics_get_state()))
        }
        methods::METRICS_HISTORY => with_params::<MetricsHistoryParams, _, _>(params, |parsed| {
            shared.op_metrics_history(parsed.kind, parsed.limit)
        }),
        methods::METRICS_COMPARE => with_params::<MetricsCompareParams, _, _>(params, |parsed| {
            shared.op_metrics_compare(&parsed.a, &parsed.b)
        }),
        methods::METRICS_RUN => {
            with_params::<perehod_common::MetricsRunParams, _, _>(params, |parsed| {
                shared.op_metrics_run(parsed)
            })
        }
        methods::OPTIMIZE_PLAN => with_params::<OptimizePlanParams, _, _>(params, |parsed| {
            shared.op_optimize_plan(parsed.run_id.as_deref())
        }),
        methods::OPTIMIZE_APPLY => with_params::<OptimizeApplyParams, _, _>(params, |parsed| {
            shared.op_optimize_apply(&parsed.proposal_id, parsed.confirm)
        }),
        methods::OPTIMIZE_KEEP => with_params::<OptimizeRecordParams, _, _>(params, |parsed| {
            shared.op_optimize_keep(&parsed.record_id)
        }),
        methods::OPTIMIZE_ROLLBACK => with_params::<OptimizeRecordParams, _, _>(params, |parsed| {
            shared.op_optimize_rollback(&parsed.record_id)
        }),
        methods::OPTIMIZE_STATUS => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_optimize_status()))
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
        methods::TELEGRAM_SMART_STATUS => {
            with_params::<TelegramSmartStatusParams, _, _>(params, |_parsed| {
                shared.op_telegram_smart_status()
            })
        }
        methods::TELEGRAM_HEALTH_CHECK => {
            with_params::<TelegramHealthCheckParams, _, _>(params, |_parsed| {
                shared.op_telegram_health_check()
            })
        }
        methods::TELEGRAM_SET_CF_DOMAIN => {
            with_params::<TelegramSetCfDomainParams, _, _>(params, |parsed| {
                shared.op_telegram_set_cf_domain(parsed.domain.as_deref())
            })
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
        methods::MOBILE_EXPORT_PROFILE => {
            with_params::<EmptyParams, _, _>(params, |_parsed| shared.op_mobile_export_profile())
        }
        methods::DNS_STATUS => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_dns_status()))
        }
        methods::DNS_ENABLE => {
            with_params::<perehod_common::DnsEnableParams, _, _>(params, |parsed| {
                shared.op_dns_enable(parsed)
            })
        }
        methods::DNS_DISABLE => {
            with_params::<perehod_common::DnsDisableParams, _, _>(params, |_| {
                shared.op_dns_disable()
            })
        }
        methods::DNS_FLUSH => with_params::<perehod_common::DnsFlushParams, _, _>(params, |_| {
            Ok(shared.op_dns_flush())
        }),
        methods::DNS_POISON_CHECK => {
            with_params::<perehod_common::DnsPoisonCheckParams, _, _>(params, |_| {
                Ok(shared.op_dns_poison_check())
            })
        }
        methods::DNS_BENCHMARK => {
            with_params::<perehod_common::DnsBenchmarkParams, _, _>(params, |_| {
                shared.op_dns_benchmark()
            })
        }
        methods::PASSPORT_SCAN => {
            with_params::<perehod_common::PassportScanParams, _, _>(params, |parsed| {
                shared.op_passport_scan(parsed)
            })
        }
        methods::PASSPORT_GET => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_passport_get()))
        }
        methods::PASSPORT_EXPORT => {
            with_params::<perehod_common::PassportExportParams, _, _>(params, |parsed| {
                shared.op_passport_export(&parsed)
            })
        }
        methods::PASSPORT_INVALIDATE => {
            with_params::<EmptyParams, _, _>(params, |_| shared.op_passport_invalidate())
        }
        methods::IPV6_STATUS => {
            with_params::<EmptyParams, _, _>(params, |_| Ok(shared.op_ipv6_status()))
        }
        methods::IPV6_SET_POLICY => {
            with_params::<perehod_common::Ipv6SetPolicyParams, _, _>(params, |parsed| {
                shared.op_ipv6_set_policy(parsed)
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

    fn base_policy() -> ClientTrustPolicy {
        ClientTrustPolicy {
            production_pipe: true,
            allow_dev_ipc_env: false,
            program_data_exe: PathBuf::from(r"C:\ProgramData\Perehod\bin\perehod.exe"),
            current_exe: Some(PathBuf::from(r"C:\dev\perehod\target\debug\perehod.exe")),
            active_session_id: Some(1),
            current_process_session_id: Some(1),
        }
    }

    fn identity(path: &str, session_id: u32) -> ClientIdentity {
        ClientIdentity {
            pid: 4242,
            session_id,
            image_path: Some(path.to_string()),
        }
    }

    #[test]
    fn sensitive_methods_list_is_complete() {
        for method in [
            "optimize.apply",
            "updates.apply",
            "warp.register",
            "warp.enable",
            "warp.forget",
            "dns.enable",
            "dns.disable",
            "custom_sites.import",
            "mobile.export_profile",
        ] {
            assert!(is_sensitive_method(method), "{method} должен быть опасным");
        }
        assert!(!is_sensitive_method("hello"));
        assert!(!is_sensitive_method("get_state"));
        assert!(!is_sensitive_method("custom_sites.add"));
        assert!(!is_sensitive_method("scenarios.list"));
        assert!(!is_sensitive_method("scenarios.preview"));
        assert!(!is_sensitive_method("scenarios.apply"));
        assert!(is_production_pipe_name(r"\\.\pipe\perehod-daemon-v1"));
        assert!(is_production_pipe_name("perehod-daemon-v1"));
        assert!(!is_production_pipe_name("perehod-daemon-it-test"));
    }

    #[test]
    fn trust_allows_programdata_exe_in_active_session() {
        let policy = base_policy();
        assert!(is_trusted_client(
            Some(&identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 1)),
            &policy
        ));
        // Нормализация: регистр, прямые слэши, префикс \\?\.
        assert!(is_trusted_client(
            Some(&identity(r"\\?\C:/PROGRAMDATA/Perehod/BIN/Perehod.EXE", 1)),
            &policy
        ));
        // Неактивная сессия/чужой путь — отказ.
        assert!(!is_trusted_client(
            Some(&identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 2)),
            &policy
        ));
        assert!(!is_trusted_client(
            Some(&identity(r"C:\Temp\evil.exe", 1)),
            &policy
        ));
        assert!(!is_trusted_client(None, &policy));
        let mut no_path = identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 1);
        no_path.image_path = None;
        assert!(!is_trusted_client(Some(&no_path), &policy));
        let mut zero_pid = identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 1);
        zero_pid.pid = 0;
        assert!(!is_trusted_client(Some(&zero_pid), &policy));
    }

    #[test]
    fn trust_denies_system_session_zero() {
        let policy = base_policy();
        assert!(!is_trusted_client(
            Some(&identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 0)),
            &policy
        ));
        let mut dev_policy = base_policy();
        dev_policy.production_pipe = false;
        dev_policy.current_process_session_id = Some(0);
        assert!(!is_trusted_client(
            Some(&identity(r"C:\dev\perehod\target\debug\perehod.exe", 0)),
            &dev_policy
        ));
    }

    #[test]
    fn trust_dev_pipe_allows_current_exe_but_prod_pipe_does_not() {
        let dev_identity = identity(r"C:\dev\perehod\target\debug\perehod.exe", 1);
        let mut dev_policy = base_policy();
        dev_policy.production_pipe = false;
        assert!(is_trusted_client(Some(&dev_identity), &dev_policy));

        // Dev-режим: текущая сессия процесса, даже если активная консольная иная.
        dev_policy.active_session_id = Some(7);
        dev_policy.current_process_session_id = Some(1);
        assert!(is_trusted_client(Some(&dev_identity), &dev_policy));

        // Production-канал + current_exe → отказ (без env-исключения).
        let prod = base_policy();
        assert!(!is_trusted_client(Some(&dev_identity), &prod));

        // PEREHOD_ALLOW_DEV_IPC=1 разрешает current_exe и в production-канале.
        let mut allow_env = base_policy();
        allow_env.allow_dev_ipc_env = true;
        assert!(is_trusted_client(Some(&dev_identity), &allow_env));

        // Без активной сессии и не dev — отказ.
        let mut no_active = base_policy();
        no_active.active_session_id = None;
        assert!(!is_trusted_client(
            Some(&identity(r"C:\ProgramData\Perehod\bin\perehod.exe", 1)),
            &no_active
        ));
    }
}
