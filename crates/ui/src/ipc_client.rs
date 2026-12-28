//! Фоновый IPC-клиент UI к службе `perehod-daemon` через named pipe.
//!
//! Поток клиента подключается к каналу (с переподключением и backoff),
//! выполняет рукопожатие `hello` → `subscribe`, читает ответы и события,
//! обновляет общую [`UiModel`] и вызывает колбэк перерисовки egui.
//! UI-поток не блокируется: команды отправляются через канал
//! [`IpcCommandSender`], ответы обрабатываются в фоновом потоке.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use perehod_common::ipc::{events, methods};
use perehod_common::{
    ClientKind, DiagnosticsResult, EmptyParams, Envelope, EnvelopeKind, ErrorBody,
    ExportReportResult, GetStateResult, HelloParams, HelloResult, Mode, OkResult, PauseParams,
    PickCancelParams, PickCancelResult, PickStrategyParams, PickStrategyResult, ProbeResultEvent,
    ProbeServiceParams, ProbeServiceResult, ServiceRoute, ServiceStatusEvent, SetModeParams,
    SetServiceParams, SetServiceResult, StateEvent, StateResult, SubscribeParams, SubscribeTopic,
    SubscriptionInput, TelegramGetLinkResult, TelegramStateResult, ToastEvent, ToastLevel,
    PIPE_NAME,
};
use perehod_win::{PipeClient, PipeError};

use crate::model::{ConnectionState, UiModel, MANUAL_PROBE_NAME};

/// Команда UI к службе (сериализуется в вызов IPC-метода).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCommand {
    /// `set_mode { mode }`.
    SetMode(Mode),
    /// `set_service { id, enabled?, route? }`.
    SetService {
        /// Идентификатор сервиса.
        id: String,
        /// Включить/выключить сервис.
        enabled: Option<bool>,
        /// Новый маршрут сервиса.
        route: Option<ServiceRoute>,
    },
    /// `pick_strategy { services? }`.
    PickStrategy {
        /// Подмножество сервисов (пусто — все активные).
        services: Option<Vec<String>>,
    },
    /// `cancel_pick {}` — отменить активный подбор, не меняя режим.
    CancelPick,
    /// `probe_service { id }`.
    ProbeService {
        /// Идентификатор сервиса.
        id: String,
    },
    /// `pause { minutes }` (`0` — снять паузу).
    Pause {
        /// Длительность паузы в минутах.
        minutes: u32,
    },
    /// `get_state {}`.
    GetState,
    /// `get_diagnostics {}`.
    GetDiagnostics,
    /// `export_report {}`.
    ExportReport,
    /// `stop_daemon { confirm: true }`.
    StopDaemon,
    /// `telegram.connect {}` (M2).
    TelegramConnect,
    /// `telegram.disconnect {}` (M2).
    TelegramDisconnect,
    /// `telegram.get_link {}` (M2; ссылка с секретом не сохраняется в модели).
    TelegramGetLink,
    /// `proxy.import_subscription { secret }` (M2; секрет передаётся только в службу).
    ProxyImport(SubscriptionInput),
    /// `proxy.refresh_subscription {}` (M2).
    ProxyRefreshSubscription,
    /// `proxy.remove_subscription {}` (M2).
    ProxyRemoveSubscription,
}

impl IpcCommand {
    /// Имя IPC-метода.
    pub fn method(&self) -> &'static str {
        match self {
            Self::SetMode(_) => methods::SET_MODE,
            Self::SetService { .. } => methods::SET_SERVICE,
            Self::PickStrategy { .. } => methods::PICK_STRATEGY,
            Self::CancelPick => methods::CANCEL_PICK,
            Self::ProbeService { .. } => methods::PROBE_SERVICE,
            Self::Pause { .. } => methods::PAUSE,
            Self::GetState => methods::GET_STATE,
            Self::GetDiagnostics => methods::GET_DIAGNOSTICS,
            Self::ExportReport => methods::EXPORT_REPORT,
            Self::StopDaemon => methods::STOP_DAEMON,
            Self::TelegramConnect => methods::TELEGRAM_CONNECT,
            Self::TelegramDisconnect => methods::TELEGRAM_DISCONNECT,
            Self::TelegramGetLink => methods::TELEGRAM_GET_LINK,
            Self::ProxyImport(_) => methods::PROXY_IMPORT_SUBSCRIPTION,
            Self::ProxyRefreshSubscription => methods::PROXY_REFRESH_SUBSCRIPTION,
            Self::ProxyRemoveSubscription => methods::PROXY_REMOVE_SUBSCRIPTION,
        }
    }

    /// Русская подпись команды для сообщений об ошибках/таймаутах.
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::SetMode(_) => "смена режима",
            Self::SetService { .. } => "настройка сервиса",
            Self::PickStrategy { .. } => "подбор стратегии",
            Self::CancelPick => "отмена подбора",
            Self::ProbeService { .. } => "проверка сервиса",
            Self::Pause { .. } => "пауза",
            Self::GetState => "запрос состояния",
            Self::GetDiagnostics => "запрос диагностики",
            Self::ExportReport => "сбор отчёта",
            Self::StopDaemon => "остановка службы",
            Self::TelegramConnect => "подключение Telegram",
            Self::TelegramDisconnect => "отключение Telegram",
            Self::TelegramGetLink => "получение ссылки Telegram",
            Self::ProxyImport(_) => "импорт подписки",
            Self::ProxyRefreshSubscription => "обновление подписки",
            Self::ProxyRemoveSubscription => "удаление подписки",
        }
    }

    /// Параметры запроса (`params` конверта).
    pub fn params(&self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::SetMode(mode) => serde_json::to_value(SetModeParams { mode: *mode }),
            Self::SetService { id, enabled, route } => serde_json::to_value(SetServiceParams {
                id: id.clone(),
                enabled: *enabled,
                route: *route,
            }),
            Self::PickStrategy { services } => serde_json::to_value(PickStrategyParams {
                services: services.clone(),
            }),
            Self::CancelPick => serde_json::to_value(PickCancelParams::default()),
            Self::ProbeService { id } => {
                serde_json::to_value(ProbeServiceParams { id: id.clone() })
            }
            Self::Pause { minutes } => serde_json::to_value(PauseParams { minutes: *minutes }),
            Self::GetState
            | Self::GetDiagnostics
            | Self::ExportReport
            | Self::TelegramConnect
            | Self::TelegramDisconnect
            | Self::TelegramGetLink => serde_json::to_value(EmptyParams {}),
            Self::StopDaemon => {
                serde_json::to_value(perehod_common::StopDaemonParams { confirm: true })
            }
            Self::ProxyImport(secret) => {
                serde_json::to_value(perehod_common::ProxyImportSubscriptionParams {
                    secret: secret.clone(),
                })
            }
            Self::ProxyRefreshSubscription => {
                serde_json::to_value(perehod_common::ProxyRefreshSubscriptionParams { id: None })
            }
            Self::ProxyRemoveSubscription => {
                serde_json::to_value(perehod_common::ProxyRemoveSubscriptionParams { id: None })
            }
        }
    }
}

/// Классифицирует введённый текст подписки для `proxy.import_subscription`
/// (URL/https, `incy://`, JSON sing-box или список share-ссылок).
pub fn classify_subscription_input(raw: &str) -> Result<SubscriptionInput, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("введите ключ или ссылку подписки".to_owned());
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Ok(SubscriptionInput::SingBoxJson(trimmed.to_owned()));
    }
    if trimmed.starts_with("incy://") {
        return Ok(SubscriptionInput::IncyKey(trimmed.to_owned()));
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return Ok(SubscriptionInput::SubscriptionUrl(trimmed.to_owned()));
    }
    let lines: Vec<String> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    const SCHEMES: &[&str] = &[
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria2://",
        "hy2://",
        "socks://",
        "socks5://",
        "wireguard://",
        "wg://",
    ];
    if !lines.is_empty()
        && lines
            .iter()
            .all(|line| SCHEMES.iter().any(|scheme| line.starts_with(scheme)))
    {
        return Ok(SubscriptionInput::Links(lines));
    }
    Err(
        "не удалось распознать формат: https://, incy://, JSON sing-box или share-ссылки"
            .to_owned(),
    )
}

/// Колбэк уведомления о перерисовке (обычно `egui::Context::request_repaint`).
pub type RepaintCallback = Arc<dyn Fn() + Send + Sync>;

/// Обработчик `telegram.get_link` (M2): получает ссылку с секретом во временное
/// владение; в [`UiModel`] и логи она не попадает.
pub type TelegramLinkCallback = Arc<dyn Fn(TelegramGetLinkResult) + Send + Sync>;

/// Настройки фонового IPC-клиента.
pub struct IpcClientConfig {
    /// Имя named pipe (полное `\\.\pipe\...` или короткое).
    pub pipe_name: String,
    /// Таймаут ожидания ответа на запрос.
    pub request_timeout: Duration,
    /// Таймаут одной попытки подключения к pipe.
    pub connect_timeout: Duration,
    /// Задержки переподключения (1→2→5 с по умолчанию; последняя повторяется).
    /// Пустой список — переподключаться без задержки.
    pub reconnect_delays: Vec<Duration>,
    /// Интервал опроса входящих сообщений и очереди команд.
    pub poll_interval: Duration,
    /// Темы подписки `subscribe`.
    pub subscribe_topics: Vec<SubscribeTopic>,
    /// Версия клиента в `hello`.
    pub client_version: String,
    /// Колбэк для `telegram.get_link` (ссылка с секретом не хранится в модели).
    pub on_telegram_link: Option<TelegramLinkCallback>,
}

impl Default for IpcClientConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_millis(300),
            reconnect_delays: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(5),
            ],
            poll_interval: Duration::from_millis(50),
            subscribe_topics: vec![
                SubscribeTopic::State,
                SubscribeTopic::ServiceStatus,
                SubscribeTopic::ProbeResult,
                SubscribeTopic::Log,
                SubscribeTopic::Toast,
            ],
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            on_telegram_link: None,
        }
    }
}

impl fmt::Debug for IpcClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcClientConfig")
            .field("pipe_name", &self.pipe_name)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("reconnect_delays", &self.reconnect_delays)
            .field("poll_interval", &self.poll_interval)
            .field("subscribe_topics", &self.subscribe_topics)
            .field("client_version", &self.client_version)
            .field(
                "on_telegram_link",
                &self.on_telegram_link.as_ref().map(|_| "callback"),
            )
            .finish()
    }
}

/// Ошибка отправки команды в фоновый поток IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcClientError {
    /// Фоновый поток клиента уже остановлен.
    Stopped,
}

impl fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("фоновый IPC-поток остановлен"),
        }
    }
}

impl std::error::Error for IpcClientError {}

/// Клонируемая ручка отправки команд в IPC-клиент (для трея и UI).
#[derive(Clone)]
pub struct IpcCommandSender {
    commands: Sender<IpcCommand>,
}

impl IpcCommandSender {
    /// Ставит команду в очередь фонового потока (не блокирует UI).
    pub fn send(&self, command: IpcCommand) -> Result<(), IpcClientError> {
        self.commands
            .send(command)
            .map_err(|_| IpcClientError::Stopped)
    }
}

/// Фоновый IPC-клиент UI: владеет потоком и состоянием модели.
pub struct IpcClient {
    commands: IpcCommandSender,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    model: Arc<Mutex<UiModel>>,
}

impl IpcClient {
    /// Запускает фоновый поток IPC-клиента.
    ///
    /// Начальное состояние подключения — [`ConnectionState::Connecting`];
    /// при недоступности службы модель переходит в
    /// [`ConnectionState::Disconnected`] и клиент продолжает переподключаться.
    pub fn start(
        config: IpcClientConfig,
        model: Arc<Mutex<UiModel>>,
        repaint: Option<RepaintCallback>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_model = model.clone();
        let thread_stop = stop.clone();
        let spawn_result = std::thread::Builder::new()
            .name("perehod-ui-ipc".to_owned())
            .spawn(move || {
                run_client_loop(config, receiver, thread_model, repaint, thread_stop);
            });
        let thread = match spawn_result {
            Ok(handle) => Some(handle),
            Err(err) => {
                eprintln!("perehod-ui: не удалось запустить IPC-поток: {err}");
                None
            }
        };
        Self {
            commands: IpcCommandSender { commands: sender },
            stop,
            thread,
            model,
        }
    }

    /// Отправляет команду службе (не блокирует вызывающий поток).
    pub fn send(&self, command: IpcCommand) -> Result<(), IpcClientError> {
        self.commands.send(command)
    }

    /// Запрашивает отмену активного подбора (`cancel_pick`).
    ///
    /// Не блокирует UI-поток: результат [`PickCancelResult`] применяется в
    /// фоновом потоке (см. [`UiModel::apply_pick_cancel_result`]); при ошибке
    /// или таймауте появляется уведомление.
    pub fn cancel_pick(&self) -> Result<(), IpcClientError> {
        self.send(IpcCommand::CancelPick)
    }

    /// Клонируемая ручка отправки команд.
    pub fn sender(&self) -> IpcCommandSender {
        self.commands.clone()
    }

    /// Общая модель состояния, обновляемая фоновым потоком.
    pub fn model(&self) -> Arc<Mutex<UiModel>> {
        self.model.clone()
    }
}

impl Drop for IpcClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                eprintln!("perehod-ui: IPC-поток завершился с паникой");
            }
        }
    }
}

fn lock_model(model: &Arc<Mutex<UiModel>>) -> MutexGuard<'_, UiModel> {
    model
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn notify(repaint: &Option<RepaintCallback>) {
    if let Some(callback) = repaint {
        callback();
    }
}

fn update_model<F>(model: &Arc<Mutex<UiModel>>, repaint: &Option<RepaintCallback>, update: F)
where
    F: FnOnce(&mut UiModel),
{
    {
        let mut guard = lock_model(model);
        update(&mut guard);
    }
    notify(repaint);
}

/// Вид ожидающего ответа запроса.
enum PendingKind {
    Hello,
    Subscribe,
    Command(IpcCommand),
}

struct PendingRequest {
    kind: PendingKind,
    deadline: Instant,
}

/// Итог сессии с подключённым pipe.
enum SessionEnd {
    Stopped,
    Disconnected { reason: String, was_connected: bool },
}

/// Контекст сессии (общий для обработчиков сообщений).
struct SessionContext<'a> {
    config: &'a IpcClientConfig,
    model: &'a Arc<Mutex<UiModel>>,
    repaint: &'a Option<RepaintCallback>,
    client: &'a mut PipeClient,
    next_request_id: &'a mut u64,
    connected: bool,
}

impl SessionContext<'_> {
    fn update<F: FnOnce(&mut UiModel)>(&self, update: F) {
        update_model(self.model, self.repaint, update);
    }
}

fn next_deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(3600))
}

fn send_request(
    client: &mut PipeClient,
    next_request_id: &mut u64,
    pending: &mut HashMap<String, PendingRequest>,
    method: &'static str,
    params: serde_json::Value,
    kind: PendingKind,
    timeout: Duration,
) -> Result<(), String> {
    let id = format!("ui-{}", *next_request_id);
    *next_request_id = next_request_id.wrapping_add(1);
    let envelope = Envelope::command(id.clone(), method, params);
    envelope
        .validate()
        .map_err(|err| format!("некорректный запрос {method}: {err}"))?;
    let line = serde_json::to_string(&envelope)
        .map_err(|err| format!("ошибка сериализации запроса {method}: {err}"))?;
    client
        .send_line(&line)
        .map_err(|err| format!("ошибка отправки запроса {method}: {err}"))?;
    pending.insert(
        id,
        PendingRequest {
            kind,
            deadline: next_deadline(timeout),
        },
    );
    Ok(())
}

fn next_delay(delays: &[Duration], index: &mut usize) -> Duration {
    if delays.is_empty() {
        return Duration::ZERO;
    }
    let delay = delays[(*index).min(delays.len() - 1)];
    *index = (*index + 1).min(delays.len() - 1);
    delay
}

fn connect_error_reason(error: &PipeError) -> String {
    match error {
        PipeError::Connect { .. } => "Служба не запущена".to_owned(),
        other => other.to_string(),
    }
}

/// Ожидание перед переподключением с обработкой входящих команд
/// (пока служба недоступна, команды сразу отклоняются уведомлением).
fn wait_before_reconnect(
    delay: Duration,
    stop: &AtomicBool,
    commands: &Receiver<IpcCommand>,
    model: &Arc<Mutex<UiModel>>,
    repaint: &Option<RepaintCallback>,
) {
    let deadline = Instant::now()
        .checked_add(delay)
        .unwrap_or_else(Instant::now);
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        loop {
            match commands.try_recv() {
                Ok(command) => update_model(model, repaint, |state| {
                    state.push_notice(
                        ToastLevel::Error,
                        format!(
                            "Служба недоступна — команда «{}» не отправлена",
                            command.label_ru()
                        ),
                    );
                }),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn run_client_loop(
    config: IpcClientConfig,
    commands: Receiver<IpcCommand>,
    model: Arc<Mutex<UiModel>>,
    repaint: Option<RepaintCallback>,
    stop: Arc<AtomicBool>,
) {
    let mut delay_index = 0usize;
    let mut next_request_id: u64 = 1;
    update_model(&model, &repaint, |state| {
        state.set_connection(ConnectionState::Connecting);
    });

    while !stop.load(Ordering::SeqCst) {
        match PipeClient::connect_with_timeout(&config.pipe_name, config.connect_timeout) {
            Ok(mut client) => {
                let end = run_session(
                    &mut client,
                    &config,
                    &model,
                    &repaint,
                    &stop,
                    &commands,
                    &mut next_request_id,
                );
                match end {
                    SessionEnd::Stopped => break,
                    SessionEnd::Disconnected {
                        reason,
                        was_connected,
                    } => {
                        if was_connected {
                            delay_index = 0;
                        }
                        update_model(&model, &repaint, |state| {
                            state.set_connection(ConnectionState::Disconnected { reason });
                        });
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let delay = next_delay(&config.reconnect_delays, &mut delay_index);
                        wait_before_reconnect(delay, &stop, &commands, &model, &repaint);
                    }
                }
            }
            Err(error) => {
                let reason = connect_error_reason(&error);
                update_model(&model, &repaint, |state| {
                    state.set_connection(ConnectionState::Disconnected { reason });
                });
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let delay = next_delay(&config.reconnect_delays, &mut delay_index);
                wait_before_reconnect(delay, &stop, &commands, &model, &repaint);
            }
        }
    }
}

fn fail_pending(pending: &mut HashMap<String, PendingRequest>, ctx: &SessionContext<'_>) {
    let requests: Vec<PendingRequest> = pending.drain().map(|(_, request)| request).collect();
    for request in requests {
        if let PendingKind::Command(command) = request.kind {
            ctx.update(|state| {
                state.push_notice(
                    ToastLevel::Error,
                    format!(
                        "Связь со службой потеряна — команда «{}» не выполнена",
                        command.label_ru()
                    ),
                );
            });
        }
    }
}

fn run_session(
    client: &mut PipeClient,
    config: &IpcClientConfig,
    model: &Arc<Mutex<UiModel>>,
    repaint: &Option<RepaintCallback>,
    stop: &AtomicBool,
    commands: &Receiver<IpcCommand>,
    next_request_id: &mut u64,
) -> SessionEnd {
    let mut ctx = SessionContext {
        config,
        model,
        repaint,
        client,
        next_request_id,
        connected: false,
    };
    let mut pending: HashMap<String, PendingRequest> = HashMap::new();

    let hello_params = match serde_json::to_value(HelloParams {
        client: ClientKind::Ui,
        version: config.client_version.clone(),
    }) {
        Ok(params) => params,
        Err(err) => {
            return SessionEnd::Disconnected {
                reason: format!("ошибка формирования hello: {err}"),
                was_connected: false,
            };
        }
    };
    if let Err(reason) = send_request(
        ctx.client,
        ctx.next_request_id,
        &mut pending,
        methods::HELLO,
        hello_params,
        PendingKind::Hello,
        config.request_timeout,
    ) {
        return SessionEnd::Disconnected {
            reason,
            was_connected: false,
        };
    }

    loop {
        if stop.load(Ordering::SeqCst) {
            fail_pending(&mut pending, &ctx);
            return SessionEnd::Stopped;
        }

        // 1. Таймауты ожидающих ответов.
        let now = Instant::now();
        let expired: Vec<String> = pending
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            let Some(request) = pending.remove(&id) else {
                continue;
            };
            match request.kind {
                PendingKind::Hello | PendingKind::Subscribe => {
                    fail_pending(&mut pending, &ctx);
                    return SessionEnd::Disconnected {
                        reason: "Служба не ответила на приветствие".to_owned(),
                        was_connected: false,
                    };
                }
                PendingKind::Command(command) => {
                    let is_cancel_pick = matches!(&command, IpcCommand::CancelPick);
                    ctx.update(|state| {
                        if is_cancel_pick {
                            state.pick_cancel_requested = false;
                        }
                        state.push_notice(
                            ToastLevel::Error,
                            format!(
                                "Служба не ответила на команду «{}» (таймаут)",
                                command.label_ru()
                            ),
                        );
                    });
                }
            }
        }

        // 2. Исходящие команды UI. В работе одновременно не больше одной
        // команды: следующая берётся из очереди после ответа/таймаута
        // предыдущей (UI-поток при этом не блокируется). Это также исключает
        // пачку одновременных ответов сервера на несколько команд.
        loop {
            let command_in_flight = pending
                .values()
                .any(|request| matches!(request.kind, PendingKind::Command(_)));
            if command_in_flight {
                break;
            }
            match commands.try_recv() {
                Ok(command) => {
                    if !ctx.connected {
                        ctx.update(|state| {
                            state.push_notice(
                                ToastLevel::Error,
                                format!(
                                    "Служба недоступна — команда «{}» не отправлена",
                                    command.label_ru()
                                ),
                            );
                        });
                        continue;
                    }
                    let params = match command.params() {
                        Ok(params) => params,
                        Err(err) => {
                            ctx.update(|state| {
                                state.push_command_error(command.label_ru(), &err.to_string());
                            });
                            continue;
                        }
                    };
                    let method = command.method();
                    let label_kind = PendingKind::Command(command);
                    if let Err(reason) = send_request(
                        ctx.client,
                        ctx.next_request_id,
                        &mut pending,
                        method,
                        params,
                        label_kind,
                        config.request_timeout,
                    ) {
                        fail_pending(&mut pending, &ctx);
                        return SessionEnd::Disconnected {
                            reason,
                            was_connected: ctx.connected,
                        };
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    fail_pending(&mut pending, &ctx);
                    return SessionEnd::Stopped;
                }
            }
        }

        // 3. Ожидание очередной строки (не дольше poll_interval и ближайшего дедлайна).
        let mut wait = config.poll_interval;
        let now = Instant::now();
        for request in pending.values() {
            let remaining = request.deadline.saturating_duration_since(now);
            if remaining < wait {
                wait = remaining;
            }
        }
        if wait < Duration::from_millis(1) {
            wait = Duration::from_millis(1);
        }

        match ctx.client.recv_line(wait) {
            Ok(Some(line)) => {
                if let Some(end) = handle_line(&line, &mut pending, &mut ctx) {
                    fail_pending(&mut pending, &ctx);
                    return end;
                }
            }
            Ok(None) => {}
            Err(PipeError::Disconnected) => {
                fail_pending(&mut pending, &ctx);
                return SessionEnd::Disconnected {
                    reason: "Связь со службой потеряна".to_owned(),
                    was_connected: ctx.connected,
                };
            }
            Err(error) => {
                fail_pending(&mut pending, &ctx);
                return SessionEnd::Disconnected {
                    reason: format!("Ошибка канала IPC: {error}"),
                    was_connected: ctx.connected,
                };
            }
        }
    }
}

fn handle_line(
    line: &str,
    pending: &mut HashMap<String, PendingRequest>,
    ctx: &mut SessionContext<'_>,
) -> Option<SessionEnd> {
    let envelope: Envelope = match serde_json::from_str(line) {
        Ok(envelope) => envelope,
        Err(_) => return None,
    };
    if envelope.validate().is_err() {
        return None;
    }
    match envelope.kind {
        EnvelopeKind::Resp => handle_response(envelope, pending, ctx),
        EnvelopeKind::Evt => {
            handle_event(&envelope, ctx);
            None
        }
        EnvelopeKind::Cmd => None,
    }
}

fn handle_event(envelope: &Envelope, ctx: &mut SessionContext<'_>) {
    match envelope.method.as_str() {
        events::STATE => {
            if let Ok(event) = serde_json::from_value::<StateEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_state_event(event));
            }
        }
        events::SERVICE_STATUS => {
            if let Ok(event) = serde_json::from_value::<ServiceStatusEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.apply_service_status(&event));
            }
        }
        events::PROBE_RESULT => {
            if let Ok(event) = serde_json::from_value::<ProbeResultEvent>(envelope.params.clone()) {
                ctx.update(|state| state.apply_probe_event(event));
            }
        }
        events::LOG => {
            if let Ok(event) =
                serde_json::from_value::<perehod_common::LogEvent>(envelope.params.clone())
            {
                ctx.update(|state| state.push_log(event));
            }
        }
        events::TOAST => {
            if let Ok(event) = serde_json::from_value::<ToastEvent>(envelope.params.clone()) {
                ctx.update(|state| state.push_toast(event));
            }
        }
        _ => {}
    }
}

fn response_error_text(params: &serde_json::Value) -> String {
    let Some(error_value) = params.get("error") else {
        return "ошибка службы".to_owned();
    };
    match serde_json::from_value::<ErrorBody>(error_value.clone()) {
        Ok(body) if !body.message.trim().is_empty() => body.message,
        Ok(body) => body.code.as_str().to_owned(),
        Err(_) => error_value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .filter(|message| !message.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "ошибка службы".to_owned()),
    }
}

fn handle_response(
    envelope: Envelope,
    pending: &mut HashMap<String, PendingRequest>,
    ctx: &mut SessionContext<'_>,
) -> Option<SessionEnd> {
    let request = pending.remove(&envelope.id)?;
    let ok = envelope
        .params
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !ok {
        let message = response_error_text(&envelope.params);
        match request.kind {
            PendingKind::Hello => {
                return Some(SessionEnd::Disconnected {
                    reason: format!("Служба отклонила подключение: {message}"),
                    was_connected: false,
                });
            }
            PendingKind::Subscribe => {
                return Some(SessionEnd::Disconnected {
                    reason: format!("Служба отклонила подписку на события: {message}"),
                    was_connected: false,
                });
            }
            PendingKind::Command(command) => {
                let is_cancel_pick = matches!(&command, IpcCommand::CancelPick);
                ctx.update(|state| {
                    if is_cancel_pick {
                        state.pick_cancel_requested = false;
                    }
                    state.push_command_error(command.label_ru(), &message);
                });
                return None;
            }
        }
    }

    let result = envelope
        .params
        .get("result")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    match request.kind {
        PendingKind::Hello => {
            let hello = match serde_json::from_value::<HelloResult>(result) {
                Ok(hello) => hello,
                Err(_) => {
                    return Some(SessionEnd::Disconnected {
                        reason: "Некорректный ответ службы на hello".to_owned(),
                        was_connected: false,
                    });
                }
            };
            ctx.update(|state| state.apply_hello(hello));
            let subscribe = match serde_json::to_value(SubscribeParams {
                topics: ctx.config.subscribe_topics.clone(),
            }) {
                Ok(params) => params,
                Err(err) => {
                    return Some(SessionEnd::Disconnected {
                        reason: format!("ошибка формирования subscribe: {err}"),
                        was_connected: false,
                    });
                }
            };
            if let Err(reason) = send_request(
                ctx.client,
                ctx.next_request_id,
                pending,
                methods::SUBSCRIBE,
                subscribe,
                PendingKind::Subscribe,
                ctx.config.request_timeout,
            ) {
                return Some(SessionEnd::Disconnected {
                    reason,
                    was_connected: false,
                });
            }
        }
        PendingKind::Subscribe => {
            if serde_json::from_value::<OkResult>(result).is_err() {
                return Some(SessionEnd::Disconnected {
                    reason: "Некорректный ответ службы на subscribe".to_owned(),
                    was_connected: false,
                });
            }
            ctx.connected = true;
            ctx.update(|state| state.set_connection(ConnectionState::Connected));
            // Сразу запрашиваем снимок состояния, чтобы заполнить экраны.
            if let Err(reason) = send_request(
                ctx.client,
                ctx.next_request_id,
                pending,
                methods::GET_STATE,
                empty_params(),
                PendingKind::Command(IpcCommand::GetState),
                ctx.config.request_timeout,
            ) {
                return Some(SessionEnd::Disconnected {
                    reason,
                    was_connected: true,
                });
            }
        }
        PendingKind::Command(command) => {
            apply_command_result(command, result, ctx);
        }
    }
    None
}

fn empty_params() -> serde_json::Value {
    serde_json::to_value(EmptyParams {}).unwrap_or(serde_json::Value::Null)
}

fn apply_command_result(command: IpcCommand, result: serde_json::Value, ctx: &SessionContext<'_>) {
    match command {
        IpcCommand::SetMode(_) | IpcCommand::Pause { .. } => {
            match serde_json::from_value::<StateResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_core_state(response.state)),
                Err(err) => ctx.update(|state| {
                    state.push_command_error("смена состояния", &err.to_string());
                }),
            }
        }
        IpcCommand::SetService { .. } => match serde_json::from_value::<SetServiceResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_service(response.service)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("настройка сервиса", &err.to_string());
            }),
        },
        IpcCommand::PickStrategy { .. } => {
            match serde_json::from_value::<PickStrategyResult>(result) {
                Ok(response) => ctx.update(|state| state.set_job(response.job_id)),
                Err(err) => ctx.update(|state| {
                    state.push_command_error("подбор стратегии", &err.to_string());
                }),
            }
        }
        IpcCommand::CancelPick => match serde_json::from_value::<PickCancelResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_pick_cancel_result(response)),
            Err(err) => ctx.update(|state| {
                state.pick_cancel_requested = false;
                state.push_command_error("отмена подбора", &err.to_string());
            }),
        },
        IpcCommand::ProbeService { id } => {
            match serde_json::from_value::<ProbeServiceResult>(result) {
                Ok(response) => {
                    let record = perehod_common::ProbeRecord {
                        service_id: id,
                        probe: MANUAL_PROBE_NAME.to_owned(),
                        result: response.result,
                        at: None,
                    };
                    ctx.update(|state| state.apply_probe_record(record));
                }
                Err(err) => ctx.update(|state| {
                    state.push_command_error("проверка сервиса", &err.to_string());
                }),
            }
        }
        IpcCommand::GetState => match serde_json::from_value::<GetStateResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_state(response)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("запрос состояния", &err.to_string());
            }),
        },
        IpcCommand::GetDiagnostics => match serde_json::from_value::<DiagnosticsResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_diagnostics(response)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("запрос диагностики", &err.to_string());
            }),
        },
        IpcCommand::ExportReport => match serde_json::from_value::<ExportReportResult>(result) {
            Ok(response) => ctx.update(|state| state.apply_export_report(response)),
            Err(err) => ctx.update(|state| {
                state.push_command_error("сбор отчёта", &err.to_string());
            }),
        },
        IpcCommand::StopDaemon => {
            if serde_json::from_value::<OkResult>(result).is_ok() {
                ctx.update(|state| {
                    state.push_notice(ToastLevel::Info, "Команда остановки службы выполнена");
                });
            } else {
                ctx.update(|state| {
                    state.push_command_error("остановка службы", "некорректный ответ службы");
                });
            }
        }
        IpcCommand::TelegramConnect | IpcCommand::TelegramDisconnect => {
            match serde_json::from_value::<TelegramStateResult>(result) {
                Ok(response) => ctx.update(|state| state.apply_telegram_state(response.state)),
                Err(err) => ctx.update(|state| {
                    state.push_command_error("состояние Telegram", &err.to_string());
                }),
            }
        }
        IpcCommand::TelegramGetLink => {
            match serde_json::from_value::<TelegramGetLinkResult>(result) {
                Ok(response) => {
                    // Ссылка содержит секрет: не сохраняем её в модели и не логируем.
                    if let Some(callback) = &ctx.config.on_telegram_link {
                        callback(response);
                    }
                }
                Err(err) => ctx.update(|state| {
                    state.push_command_error("получение ссылки Telegram", &err.to_string());
                }),
            }
        }
        IpcCommand::ProxyImport(_) | IpcCommand::ProxyRefreshSubscription => {
            match serde_json::from_value::<perehod_common::ProxySubscriptionResult>(result) {
                Ok(response) => ctx.update(|state| {
                    state.push_notice(
                        ToastLevel::Info,
                        format!(
                            "Подписка «{}»: серверов {}, пропущено {}",
                            response.view.display_name,
                            response.view.servers_count,
                            response.view.skipped.len()
                        ),
                    );
                }),
                Err(err) => ctx.update(|state| {
                    state.push_command_error("подписка", &err.to_string());
                }),
            }
        }
        IpcCommand::ProxyRemoveSubscription => match serde_json::from_value::<OkResult>(result) {
            Ok(_) => ctx.update(|state| {
                state.push_notice(ToastLevel::Info, "Подписка удалена");
            }),
            Err(err) => ctx.update(|state| {
                state.push_command_error("удаление подписки", &err.to_string());
            }),
        },
    }
}
