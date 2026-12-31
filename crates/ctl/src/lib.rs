//! CLI `perehod-ctl` — управление службой `perehod-daemon` через named pipe.
//!
//! Библиотечная часть отделяет разбор аргументов и форматирование от
//! транспорта ([`CtlTransport`]), чтобы тестировать команды без реальной
//! службы (mock-транспорт) и с реальным named pipe.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use perehod_common::ipc::methods;
use perehod_common::redact::redact_text;
use perehod_common::{
    ClientKind, CoreState, DiagnoseParams, DiagnosisReport, DiagnosticsResult, EmptyParams,
    Envelope, EnvelopeKind, ErrorBody, ExportReportResult, GetStateResult, HelloParams,
    HelloResult, Mode, OkResult, PauseParams, PickCancelParams, PickCancelResult, PickProgress,
    PickProgressState, PickStrategyParams, PickStrategyResult, ProbeResult, ProbeServiceParams,
    ProbeServiceResult, ServiceRoute, ServiceRuntime, ServiceStateView, SetModeParams,
    SetServiceParams, SetServiceResult, StateResult, StopDaemonParams, SubscriptionInput,
    TelegramGetLinkParams, TelegramGetLinkResult, PIPE_NAME,
};
use perehod_win::pipe::PipeClient;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use thiserror::Error;

/// Текст справки `perehod-ctl --help`.
pub const USAGE: &str = "\
perehod-ctl — управление службой Perehod (perehod-daemon)

Использование:
  perehod-ctl [--pipe-name <name>] [--json] [--timeout <sec>] <команда> [аргументы]
  perehod-ctl --version | --help

Общие опции:
  --pipe-name <name>   имя named pipe (по умолчанию \\\\.\\pipe\\perehod-daemon-v1)
  --json               печатать результат в JSON (машиночитаемо)
  --timeout <sec>      таймаут ожидания ответа (по умолчанию 15 с; probe — 90 с; diagnose — 20 с)

Команды:
  hello                         проверить связь со службой
  status                        состояние ядра, режим, сервисы, здоровье
  mode <auto|dpi|off>           переключить режим
  service <id> [--enable|--disable] [--route auto|dpi|vpn|direct|telegram]
                                изменить настройки сервиса
  pick [--services a,b]         подобрать и включить стратегию (в фоне)
  cancel                        отменить активный подбор стратегии (режим не меняется)
  probe <service_id>            выполнить пробы сервиса
  diagnose <service|url>        пошаговая диагностика «Почему не работает» (L0–L8)
  pause <minutes>               пауза (0 — снять паузу)
  diag                          диагностика (движки, последние пробы)
  report                        собрать отчёт (zip) и показать путь
  telegram <status|connect|disconnect|link>
  proxy import --file <path>    импортировать подписку (URL/incy://…/JSON/ссылки)
  proxy refresh [id]            обновить подписку
  proxy remove [id]             удалить подписку
  updates <check|apply>         проверка/установка обновлений
  stop                          остановить демон (в консольном режиме; служба — sc stop)
";

/// Ошибка CLI/транспорта.
#[derive(Debug, Error)]
pub enum CtlError {
    /// Ошибка разбора аргументов.
    #[error("{0}")]
    Cli(String),
    /// Не удалось подключиться к службе.
    #[error("не удалось подключиться к службе: {0}")]
    Connect(String),
    /// Ошибка ввода-вывода/транспорта.
    #[error("ошибка связи со службой: {0}")]
    Io(String),
    /// Нарушение протокола IPC.
    #[error("ошибка протокола IPC: {0}")]
    Protocol(String),
    /// Служба вернула ошибку (`ok:false`).
    #[error("служба вернула ошибку [{code}]: {message}")]
    Daemon {
        /// Код ошибки (`snake_case`).
        code: String,
        /// Сообщение службы.
        message: String,
        /// Уточняющий код (если есть).
        detail_code: Option<String>,
    },
}

impl CtlError {
    /// Код выхода процесса для данного класса ошибок.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Cli(_) => 2,
            Self::Connect(_) => 3,
            Self::Io(_) => 3,
            Self::Protocol(_) => 4,
            Self::Daemon { .. } => 1,
        }
    }

    /// Машиночитаемое представление ошибки для `--json`.
    pub fn to_json(&self) -> Value {
        match self {
            Self::Daemon {
                code,
                message,
                detail_code,
            } => json!({
                "ok": false,
                "error": {
                    "code": code,
                    "message": message,
                    "detail_code": detail_code,
                }
            }),
            other => json!({
                "ok": false,
                "error": {
                    "code": "ctl_error",
                    "message": other.to_string(),
                }
            }),
        }
    }
}

/// Источник входа для `proxy import`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSource {
    /// Файл с ключом/ссылкой/JSON (без передачи секрета в аргументах).
    File(PathBuf),
    /// Литеральное значение (для тестов/скриптов; не рекомендуется — секрет
    /// остаётся в истории команд).
    Literal(String),
}

/// Разобранная команда CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `--version`.
    Version,
    /// `--help`.
    Help,
    /// `hello`.
    Hello,
    /// `status`.
    Status,
    /// `mode <mode>`.
    Mode(Mode),
    /// `service <id> ...`.
    Service {
        /// Идентификатор сервиса.
        id: String,
        /// Новое значение `enabled`.
        enabled: Option<bool>,
        /// Новый маршрут.
        route: Option<ServiceRoute>,
    },
    /// `pick [--services ...]`.
    Pick {
        /// Ограничить подбор перечисленными сервисами.
        services: Vec<String>,
    },
    /// `cancel` — отменить активный подбор стратегии.
    Cancel,
    /// `probe <id>`.
    Probe {
        /// Идентификатор сервиса.
        id: String,
    },
    /// `diagnose <service|url>`.
    Diagnose {
        /// Идентификатор сервиса или URL (`http://`/`https://`).
        target: String,
    },
    /// `pause <minutes>`.
    Pause(u32),
    /// `diag`.
    Diag,
    /// `report`.
    Report,
    /// `telegram status`.
    TelegramStatus,
    /// `telegram connect`.
    TelegramConnect,
    /// `telegram disconnect`.
    TelegramDisconnect,
    /// `telegram link`.
    TelegramLink,
    /// `proxy import ...`.
    ProxyImport(ImportSource),
    /// `proxy refresh [id]`.
    ProxyRefresh(Option<String>),
    /// `proxy remove [id]`.
    ProxyRemove(Option<String>),
    /// `updates check`.
    UpdatesCheck,
    /// `updates apply`.
    UpdatesApply,
    /// `stop`.
    Stop,
}

/// Опции запуска `perehod-ctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Имя named pipe.
    pub pipe_name: String,
    /// Печатать JSON.
    pub json: bool,
    /// Таймаут ожидания ответа (если `None` — по умолчанию для команды).
    pub timeout: Option<Duration>,
    /// Команда.
    pub command: Command,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_owned(),
            json: false,
            timeout: None,
            command: Command::Help,
        }
    }
}

fn parse_mode(value: &str) -> Result<Mode, CtlError> {
    match value {
        "auto" => Ok(Mode::Auto),
        "dpi" => Ok(Mode::Dpi),
        "off" => Ok(Mode::Off),
        other => Err(CtlError::Cli(format!(
            "неизвестный режим «{other}» (ожидается auto, dpi или off)"
        ))),
    }
}

fn parse_route(value: &str) -> Result<ServiceRoute, CtlError> {
    match value {
        "auto" => Ok(ServiceRoute::Auto),
        "dpi" => Ok(ServiceRoute::Dpi),
        "vpn" => Ok(ServiceRoute::Vpn),
        "direct" => Ok(ServiceRoute::Direct),
        "telegram" => Ok(ServiceRoute::Telegram),
        other => Err(CtlError::Cli(format!(
            "неизвестный маршрут «{other}» (ожидается auto, dpi, vpn, direct или telegram)"
        ))),
    }
}

fn require_value(
    iter: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
    flag: &str,
) -> Result<String, CtlError> {
    iter.next()
        .ok_or_else(|| CtlError::Cli(format!("для {flag} требуется значение")))
}

/// Разбирает аргументы командной строки (без имени программы).
pub fn parse_args<I>(args: I) -> Result<Options, CtlError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut text_args = Vec::new();
    for arg in args {
        let text = arg.into_string().map_err(|_| {
            CtlError::Cli("аргумент не является корректной UTF-8 строкой".to_owned())
        })?;
        text_args.push(text);
    }
    let mut iter = text_args.into_iter().peekable();
    let mut options = Options::default();
    let mut positionals: Vec<String> = Vec::new();
    let mut service_enable: Option<bool> = None;
    let mut service_route: Option<ServiceRoute> = None;
    let mut pick_services: Option<Vec<String>> = None;
    let mut import_file: Option<PathBuf> = None;
    let mut import_literal: Option<String> = None;

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        match flag.as_str() {
            "--pipe-name" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--pipe-name")?,
                };
                if value.trim().is_empty() {
                    return Err(CtlError::Cli(
                        "--pipe-name не должен быть пустым".to_owned(),
                    ));
                }
                options.pipe_name = value;
            }
            "--json" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--json не принимает значения".to_owned()));
                }
                options.json = true;
            }
            "--timeout" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--timeout")?,
                };
                let secs: u64 = value.parse().map_err(|_| {
                    CtlError::Cli(format!(
                        "--timeout: ожидается целое число секунд, получено «{value}»"
                    ))
                })?;
                if secs == 0 || secs > 3600 {
                    return Err(CtlError::Cli(
                        "--timeout должен быть в диапазоне 1..=3600 секунд".to_owned(),
                    ));
                }
                options.timeout = Some(Duration::from_secs(secs));
            }
            "--enable" => service_enable = Some(true),
            "--disable" => service_enable = Some(false),
            "--route" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--route")?,
                };
                service_route = Some(parse_route(&value)?);
            }
            "--services" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--services")?,
                };
                let list: Vec<String> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect();
                if list.is_empty() {
                    return Err(CtlError::Cli(
                        "--services: укажите список идентификаторов через запятую".to_owned(),
                    ));
                }
                pick_services = Some(list);
            }
            "--file" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--file")?,
                };
                if value.trim().is_empty() {
                    return Err(CtlError::Cli("--file не должен быть пустым".to_owned()));
                }
                import_file = Some(PathBuf::from(value));
            }
            "--literal" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--literal")?,
                };
                import_literal = Some(value);
            }
            "--version" | "-V" => {
                options.command = Command::Version;
                return Ok(options);
            }
            "--help" | "-h" => {
                options.command = Command::Help;
                return Ok(options);
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CtlError::Cli(format!("неизвестная опция: {other}")));
            }
            _ => positionals.push(arg),
        }
    }

    let Some(head) = positionals.first().cloned() else {
        options.command = Command::Help;
        return Ok(options);
    };
    let rest: Vec<String> = positionals.into_iter().skip(1).collect();
    let command = match head.as_str() {
        "hello" => {
            ensure_no_args(&rest, "hello")?;
            Command::Hello
        }
        "status" | "state" => {
            ensure_no_args(&rest, "status")?;
            Command::Status
        }
        "mode" => {
            let Some(value) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: mode <auto|dpi|off>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "mode")?;
            Command::Mode(parse_mode(value)?)
        }
        "service" => {
            let Some(id) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: service <id> [--enable|--disable] [--route <маршрут>]"
                        .to_owned(),
                ));
            };
            if id.starts_with('-') {
                return Err(CtlError::Cli(
                    "service: не указан идентификатор сервиса".to_owned(),
                ));
            }
            if rest.len() > 1 {
                return Err(CtlError::Cli(format!(
                    "service: лишние аргументы: {}",
                    rest[1..].join(" ")
                )));
            }
            if service_enable.is_none() && service_route.is_none() {
                return Err(CtlError::Cli(
                    "service: укажите --enable/--disable и/или --route".to_owned(),
                ));
            }
            Command::Service {
                id: id.clone(),
                enabled: service_enable,
                route: service_route,
            }
        }
        "pick" => {
            ensure_no_args(&rest, "pick")?;
            Command::Pick {
                services: pick_services.unwrap_or_default(),
            }
        }
        "cancel" => {
            ensure_no_args(&rest, "cancel")?;
            Command::Cancel
        }
        "probe" => {
            let Some(id) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: probe <service_id>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "probe")?;
            Command::Probe { id: id.clone() }
        }
        "diagnose" => {
            let Some(target) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: diagnose <service_id|url>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "diagnose")?;
            let trimmed = target.trim();
            let is_url = trimmed.starts_with("http://") || trimmed.starts_with("https://");
            if trimmed.is_empty()
                || (!is_url && !perehod_common::is_valid_service_id(trimmed))
                || trimmed
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(CtlError::Cli(format!(
                    "diagnose: «{target}» не похоже на id сервиса ([a-z0-9-]+) или URL http(s)://…"
                )));
            }
            Command::Diagnose {
                target: trimmed.to_owned(),
            }
        }
        "pause" => {
            let Some(value) = rest.first() else {
                return Err(CtlError::Cli("использование: pause <minutes>".to_owned()));
            };
            ensure_max_args(&rest[1..], 0, "pause")?;
            let minutes: u32 = value.parse().map_err(|_| {
                CtlError::Cli(format!(
                    "pause: ожидается целое число минут, получено «{value}»"
                ))
            })?;
            if minutes > 24 * 60 {
                return Err(CtlError::Cli("pause: максимум 1440 минут".to_owned()));
            }
            Command::Pause(minutes)
        }
        "resume" => {
            ensure_no_args(&rest, "resume")?;
            Command::Pause(0)
        }
        "diag" | "diagnostics" => {
            ensure_no_args(&rest, "diag")?;
            Command::Diag
        }
        "report" => {
            ensure_no_args(&rest, "report")?;
            Command::Report
        }
        "stop" => {
            ensure_no_args(&rest, "stop")?;
            Command::Stop
        }
        "telegram" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: telegram <status|connect|disconnect|link>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "telegram")?;
            match sub.as_str() {
                "status" => Command::TelegramStatus,
                "connect" => Command::TelegramConnect,
                "disconnect" => Command::TelegramDisconnect,
                "link" => Command::TelegramLink,
                other => {
                    return Err(CtlError::Cli(format!(
                        "telegram: неизвестная подкоманда «{other}» (status, connect, disconnect, link)"
                    )))
                }
            }
        }
        "proxy" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: proxy <import --file <path> | refresh [id] | remove [id]>"
                        .to_owned(),
                ));
            };
            let sub_rest = &rest[1..];
            match sub.as_str() {
                "import" => {
                    if import_file.is_some() && import_literal.is_some() {
                        return Err(CtlError::Cli(
                            "proxy import: укажите только --file или --literal".to_owned(),
                        ));
                    }
                    let source =
                        match (import_file, import_literal) {
                            (Some(path), None) => ImportSource::File(path),
                            (None, Some(value)) => ImportSource::Literal(value),
                            _ => return Err(CtlError::Cli(
                                "proxy import: укажите --file <path> (или --literal <значение>)"
                                    .to_owned(),
                            )),
                        };
                    if !sub_rest.is_empty() {
                        return Err(CtlError::Cli(format!(
                            "proxy import: лишние аргументы: {}",
                            sub_rest.join(" ")
                        )));
                    }
                    Command::ProxyImport(source)
                }
                "refresh" => {
                    ensure_max_args(sub_rest, 1, "proxy refresh")?;
                    Command::ProxyRefresh(sub_rest.first().cloned())
                }
                "remove" => {
                    ensure_max_args(sub_rest, 1, "proxy remove")?;
                    Command::ProxyRemove(sub_rest.first().cloned())
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "proxy: неизвестная подкоманда «{other}» (import, refresh, remove)"
                    )))
                }
            }
        }
        "updates" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: updates <check|apply>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "updates")?;
            match sub.as_str() {
                "check" => Command::UpdatesCheck,
                "apply" => Command::UpdatesApply,
                other => {
                    return Err(CtlError::Cli(format!(
                        "updates: неизвестная подкоманда «{other}» (check, apply)"
                    )))
                }
            }
        }
        other => {
            return Err(CtlError::Cli(format!(
                "неизвестная команда «{other}» (см. perehod-ctl --help)"
            )))
        }
    };
    options.command = command;
    Ok(options)
}

fn ensure_no_args(rest: &[String], command: &str) -> Result<(), CtlError> {
    if !rest.is_empty() {
        return Err(CtlError::Cli(format!(
            "{command}: лишние аргументы: {}",
            rest.join(" ")
        )));
    }
    Ok(())
}

fn ensure_max_args(rest: &[String], max: usize, command: &str) -> Result<(), CtlError> {
    if rest.len() > max {
        return Err(CtlError::Cli(format!(
            "{command}: лишние аргументы: {}",
            rest.join(" ")
        )));
    }
    Ok(())
}

/// Классифицирует введённый пользователем текст подписки.
pub fn classify_subscription_input(raw: &str) -> Result<SubscriptionInput, CtlError> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(CtlError::Cli("пустой ввод подписки".to_owned()));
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
    if lines.is_empty() {
        return Err(CtlError::Cli("пустой ввод подписки".to_owned()));
    }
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
    let all_links = lines
        .iter()
        .all(|line| SCHEMES.iter().any(|scheme| line.starts_with(scheme)));
    if all_links {
        Ok(SubscriptionInput::Links(lines))
    } else {
        Err(CtlError::Cli(
            "не удалось распознать формат: ожидается https://, incy://, JSON sing-box или share-ссылки"
                .to_owned(),
        ))
    }
}

/// Транспорт запросов к службе.
pub trait CtlTransport {
    /// Отправляет команду `method` с параметрами `params` и возвращает
    /// `result` из успешного ответа либо ошибку.
    fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CtlError>;
}

/// Реализация транспорта поверх named pipe (`perehod-win`).
pub struct PipeCtlClient {
    pipe_name: String,
    client: Option<PipeClient>,
    next_id: u64,
}

impl PipeCtlClient {
    /// Создаёт клиент (подключение — лениво при первом запросе).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            client: None,
            next_id: 0,
        }
    }

    fn ensure_connected(&mut self) -> Result<&mut PipeClient, CtlError> {
        if self.client.is_none() {
            let client = PipeClient::connect_with_timeout(&self.pipe_name, Duration::from_secs(3))
                .map_err(|error| CtlError::Connect(error.to_string()))?;
            self.client = Some(client);
        }
        self.client
            .as_mut()
            .ok_or_else(|| CtlError::Connect("нет соединения".to_owned()))
    }
}

impl CtlTransport for PipeCtlClient {
    fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CtlError> {
        self.next_id = self.next_id.wrapping_add(1);
        let id = format!("ctl-{}", self.next_id);
        let envelope = Envelope::command(id.clone(), method, params);
        envelope
            .validate()
            .map_err(|error| CtlError::Protocol(error.to_string()))?;
        let line = serde_json::to_string(&envelope)
            .map_err(|error| CtlError::Protocol(error.to_string()))?;
        let client = self.ensure_connected()?;
        client
            .send_line(&line)
            .map_err(|error| CtlError::Io(error.to_string()))?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(CtlError::Io("таймаут ожидания ответа службы".to_owned()));
            }
            let line = client
                .recv_line(remaining)
                .map_err(|error| CtlError::Io(error.to_string()))?;
            let Some(line) = line else {
                return Err(CtlError::Io("таймаут ожидания ответа службы".to_owned()));
            };
            let incoming: Envelope = match serde_json::from_str(&line) {
                Ok(envelope) => envelope,
                Err(error) => {
                    return Err(CtlError::Protocol(format!(
                        "некорректный ответ службы: {}",
                        redact_text(&error.to_string())
                    )))
                }
            };
            if incoming.kind == EnvelopeKind::Evt {
                continue;
            }
            if incoming.kind != EnvelopeKind::Resp || incoming.id != id {
                continue;
            }
            return parse_response_params(incoming.params);
        }
    }
}

fn parse_response_params(params: Value) -> Result<Value, CtlError> {
    let ok = params.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if ok {
        return Ok(params.get("result").cloned().unwrap_or(Value::Null));
    }
    let error: ErrorBody = params
        .get("error")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_else(|| ErrorBody {
            code: perehod_common::ErrorCode::Internal,
            message: "служба вернула ошибку без описания".to_owned(),
            detail_code: None,
        });
    let code = serde_json::to_value(error.code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "internal".to_owned());
    Err(CtlError::Daemon {
        code,
        message: error.message,
        detail_code: error.detail_code,
    })
}

fn from_value<T: DeserializeOwned>(value: Value, what: &str) -> Result<T, CtlError> {
    serde_json::from_value(value)
        .map_err(|error| CtlError::Protocol(format!("некорректный ответ {what}: {error}")))
}

fn mode_ru(mode: Mode) -> &'static str {
    match mode {
        Mode::Auto => "авто",
        Mode::Dpi => "только DPI",
        Mode::Off => "выкл",
    }
}

fn route_ru(route: ServiceRoute) -> &'static str {
    match route {
        ServiceRoute::Auto => "авто",
        ServiceRoute::Dpi => "DPI",
        ServiceRoute::Vpn => "VPN",
        ServiceRoute::Direct => "напрямую",
        ServiceRoute::Telegram => "Telegram",
    }
}

fn runtime_ru(runtime: &ServiceRuntime) -> String {
    match runtime {
        ServiceRuntime::Disabled => "выключен".to_owned(),
        ServiceRuntime::Direct => "напрямую".to_owned(),
        ServiceRuntime::Probing => "проверка".to_owned(),
        ServiceRuntime::Dpi { strategy_id } => format!("DPI ({strategy_id})"),
        ServiceRuntime::Proxy { group } => format!("VPN ({group})"),
        ServiceRuntime::TelegramBridge => "Telegram-мост".to_owned(),
        ServiceRuntime::Degraded => "деградация".to_owned(),
        ServiceRuntime::Failed { reason } => format!("ошибка: {reason}"),
    }
}

fn core_state_ru(state: &CoreState) -> String {
    match state {
        CoreState::Off => "выключено".to_owned(),
        CoreState::Active => "активно".to_owned(),
        CoreState::Paused { until, reason } => format!("пауза до {until} ({reason})"),
        CoreState::SafeMode => "безопасный режим".to_owned(),
    }
}

fn format_probe(result: &ProbeResult) -> String {
    match result {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => match mbps {
            Some(mbps) => format!("OK {latency_ms} мс, {mbps:.2} Мбит/с"),
            None => format!("OK {latency_ms} мс"),
        },
        ProbeResult::Fail { class, latency_ms } => format!("FAIL {class:?} ({latency_ms} мс)"),
        ProbeResult::Unknown => "неизвестно".to_owned(),
    }
}

fn format_service_line(service: &ServiceStateView) -> String {
    format!(
        "  {:<12} {:<9} маршрут: {:<10} состояние: {}",
        service.id,
        if service.enabled {
            "вкл"
        } else {
            "выкл"
        },
        route_ru(service.route),
        runtime_ru(&service.runtime)
    )
}

/// Печатает человекочитаемый `status`.
fn print_status(state: &GetStateResult, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "Состояние ядра: {}", core_state_ru(&state.core_state))?;
    writeln!(out, "Режим: {}", mode_ru(state.mode))?;
    writeln!(
        out,
        "Здоровье: {}",
        if state.health.healthy {
            "в норме"
        } else {
            "есть проблемы"
        }
    )?;
    if let Some(at) = &state.health.last_check_at {
        writeln!(out, "Последняя проверка: {at}")?;
    }
    if let Some(failure) = &state.health.last_failure {
        writeln!(out, "Последний сбой: {failure:?}")?;
    }
    if let Some(pick) = &state.pick {
        writeln!(out, "{}", pick_progress_ru(pick))?;
    }
    writeln!(out, "Сервисы:")?;
    if state.services.is_empty() {
        writeln!(out, "  (нет)")?;
    }
    for service in &state.services {
        writeln!(out, "{}", format_service_line(service))?;
    }
    writeln!(
        out,
        "Подписка: {}",
        if state.subscription.configured {
            format!(
                "настроена ({}), серверов: {}",
                state.subscription.masked_source.as_deref().unwrap_or("—"),
                state.subscription.servers_count
            )
        } else {
            "не настроена".to_owned()
        }
    )?;
    write!(
        out,
        "Telegram: {} (порт {})",
        telegram_state_ru(&state.telegram.state),
        state.telegram.port
    )?;
    if state.telegram.secret_configured {
        write!(out, ", секрет сохранён")?;
    }
    writeln!(out)?;
    Ok(())
}

fn pick_progress_ru(pick: &PickProgress) -> String {
    match pick.state {
        PickProgressState::Running => {
            let mut parts = Vec::new();
            if pick.candidate_total > 0 {
                parts.push(format!(
                    "кандидат {}/{}",
                    pick.candidate_index, pick.candidate_total
                ));
            } else if let Some(id) = &pick.candidate_id {
                parts.push(format!("кандидат {id}"));
            }
            if let Some(probe) = &pick.probe_name {
                let label = match &pick.service_id {
                    Some(service) => format!("{service}/{probe}"),
                    None => probe.clone(),
                };
                parts.push(format!("проба {label}"));
            }
            if pick.run > 0 && pick.runs_total > 0 {
                parts.push(format!("прогон {}/{}", pick.run, pick.runs_total));
            }
            if let Some(id) = &pick.candidate_id {
                parts.push(format!("стратегия {id}"));
            }
            if parts.is_empty() {
                "Подбор: выполняется".to_owned()
            } else {
                format!("Подбор: {}", parts.join(", "))
            }
        }
        PickProgressState::Done => match pick.message.as_deref() {
            Some(message) => format!("Подбор: завершён — {message}"),
            None => "Подбор: завершён".to_owned(),
        },
        PickProgressState::Cancelled => match pick.message.as_deref() {
            Some(message) => format!("Подбор: отменён — {message}"),
            None => "Подбор: отменён".to_owned(),
        },
        PickProgressState::Failed => match pick.message.as_deref() {
            Some(message) => format!("Подбор: не удался — {message}"),
            None => "Подбор: не удался".to_owned(),
        },
    }
}

fn telegram_state_ru(state: &perehod_common::TelegramBridgeState) -> String {
    use perehod_common::TelegramBridgeState as S;
    match state {
        S::Stopped => "остановлен".to_owned(),
        S::Starting => "запускается".to_owned(),
        S::Running { pid, port } => format!("работает (pid {pid}, порт {port})"),
        S::Degraded { reason } => format!("деградация: {reason}"),
        S::Stopping => "останавливается".to_owned(),
        S::Failed { reason } => format!("ошибка: {reason}"),
    }
}

fn print_diag(diag: &DiagnosticsResult, out: &mut dyn Write) -> std::io::Result<()> {
    if let Some(netguard) = &diag.netguard_snapshot_summary {
        writeln!(out, "NetGuard: {netguard}")?;
    }
    if let Some(dpi) = &diag.engine_status.dpi {
        writeln!(
            out,
            "DPI-движок: {} (pid: {}, версия: {})",
            if dpi.running {
                "работает"
            } else {
                "не запущен"
            },
            dpi.pid
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_owned()),
            dpi.version.as_deref().unwrap_or("—")
        )?;
    }
    if let Some(proxy) = &diag.engine_status.proxy {
        writeln!(
            out,
            "Proxy-движок: {}",
            if proxy.running {
                "работает"
            } else {
                "не запущен"
            }
        )?;
    }
    if let Some(telegram) = &diag.engine_status.telegram {
        writeln!(
            out,
            "Telegram-мост: {}",
            if telegram.running {
                "работает"
            } else {
                "не запущен"
            }
        )?;
    }
    writeln!(out, "Последние пробы ({}):", diag.last_probes.len())?;
    for record in diag.last_probes.iter().rev().take(20) {
        writeln!(
            out,
            "  {:<12} {:<10} {} {}",
            record.service_id,
            record.probe,
            format_probe(&record.result),
            record.at.as_deref().unwrap_or("")
        )?;
    }
    Ok(())
}

fn print_probe_result(result: &ProbeServiceResult, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "Результат пробы: {}", format_probe(&result.result))
}

fn print_diagnose(report: &DiagnosisReport, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Диагностика: {} ({})",
        report.target, report.checked_at
    )?;
    writeln!(out, "Шаги:")?;
    for step in &report.steps {
        let latency = step
            .latency_ms
            .map(|ms| format!(" ({ms} мс)"))
            .unwrap_or_default();
        writeln!(
            out,
            "  [{}] {} — {}{}",
            step.status.title_ru(),
            step.title,
            step.detail,
            latency
        )?;
    }
    writeln!(
        out,
        "Вердикт: {} ({})",
        report.verdict.title_ru(),
        report.verdict.as_str()
    )?;
    writeln!(out, "{}", report.verdict_text_ru)?;
    if !report.actions.is_empty() {
        writeln!(out, "Рекомендации:")?;
        for action in &report.actions {
            writeln!(out, "  - {}", action.title)?;
        }
    }
    if let Some(timings) = &report.timings {
        let mut parts: Vec<String> = Vec::new();
        if let Some(dns) = timings.dns_ms {
            parts.push(format!("DNS {dns} мс"));
        }
        if let Some(connect) = timings.connect_ms {
            parts.push(format!("TCP {connect} мс"));
        }
        if let Some(tls) = timings.tls_ms {
            parts.push(format!("TLS {tls} мс"));
        }
        if let Some(ttfb) = timings.ttfb_ms {
            parts.push(format!("TTFB {ttfb} мс"));
        }
        if let Some(total) = timings.total_ms {
            parts.push(format!("всего {total} мс"));
        }
        if let Some(version) = &timings.http_version {
            parts.push(format!("HTTP {version}"));
        }
        if !parts.is_empty() {
            writeln!(out, "Тайминги: {}", parts.join(", "))?;
        }
    }
    Ok(())
}

fn command_timeout(options: &Options) -> Duration {
    if let Some(timeout) = options.timeout {
        return timeout;
    }
    match options.command {
        Command::Probe { .. } => Duration::from_secs(90),
        Command::Diagnose { .. } => Duration::from_secs(20),
        Command::Report => Duration::from_secs(30),
        _ => Duration::from_secs(15),
    }
}

/// Выполняет команду через переданный транспорт и печатает результат.
///
/// Возвращает `Ok(())` при успехе; при ошибке службы/транспорта — `Err`.
pub fn run_with<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    if matches!(options.command, Command::Version) {
        writeln!(out, "perehod-ctl {}", env!("CARGO_PKG_VERSION")).ok();
        return Ok(());
    }
    if matches!(options.command, Command::Help) {
        write!(out, "{USAGE}").ok();
        return Ok(());
    }
    let timeout = command_timeout(options);
    let (method, params): (&str, Value) = match &options.command {
        Command::Version | Command::Help => unreachable!("обработаны выше"),
        Command::Hello => (
            methods::HELLO,
            json!(HelloParams {
                client: ClientKind::Ctl,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            }),
        ),
        Command::Status => (methods::GET_STATE, json!(EmptyParams {})),
        Command::Mode(mode) => (methods::SET_MODE, json!(SetModeParams { mode: *mode })),
        Command::Service { id, enabled, route } => (
            methods::SET_SERVICE,
            json!(SetServiceParams {
                id: id.clone(),
                enabled: *enabled,
                route: *route,
            }),
        ),
        Command::Pick { services } => (
            methods::PICK_STRATEGY,
            json!(PickStrategyParams {
                services: if services.is_empty() {
                    None
                } else {
                    Some(services.clone())
                },
            }),
        ),
        Command::Cancel => (methods::CANCEL_PICK, json!(PickCancelParams {})),
        Command::Probe { id } => (
            methods::PROBE_SERVICE,
            json!(ProbeServiceParams { id: id.clone() }),
        ),
        Command::Diagnose { target } => {
            let params = if target.starts_with("http://") || target.starts_with("https://") {
                DiagnoseParams {
                    service: None,
                    url: Some(target.clone()),
                }
            } else {
                DiagnoseParams {
                    service: Some(target.clone()),
                    url: None,
                }
            };
            (methods::DIAGNOSE, json!(params))
        }
        Command::Pause(minutes) => (methods::PAUSE, json!(PauseParams { minutes: *minutes })),
        Command::Diag => (methods::GET_DIAGNOSTICS, json!(EmptyParams {})),
        Command::Report => (methods::EXPORT_REPORT, json!(EmptyParams {})),
        Command::TelegramStatus => (methods::TELEGRAM_STATUS, json!(EmptyParams {})),
        Command::TelegramConnect => (methods::TELEGRAM_CONNECT, json!(EmptyParams {})),
        Command::TelegramDisconnect => (methods::TELEGRAM_DISCONNECT, json!(EmptyParams {})),
        Command::TelegramLink => (methods::TELEGRAM_GET_LINK, json!(TelegramGetLinkParams {})),
        Command::ProxyImport(source) => {
            let raw = match source {
                ImportSource::File(path) => std::fs::read_to_string(path).map_err(|error| {
                    CtlError::Cli(format!(
                        "не удалось прочитать файл {}: {error}",
                        path.display()
                    ))
                })?,
                ImportSource::Literal(value) => value.clone(),
            };
            let input = classify_subscription_input(&raw)?;
            (
                methods::PROXY_IMPORT_SUBSCRIPTION,
                json!(perehod_common::ProxyImportSubscriptionParams { secret: input }),
            )
        }
        Command::ProxyRefresh(id) => (
            methods::PROXY_REFRESH_SUBSCRIPTION,
            json!(perehod_common::ProxyRefreshSubscriptionParams { id: id.clone() }),
        ),
        Command::ProxyRemove(id) => (
            methods::PROXY_REMOVE_SUBSCRIPTION,
            json!(perehod_common::ProxyRemoveSubscriptionParams { id: id.clone() }),
        ),
        Command::UpdatesCheck => (methods::UPDATES_CHECK, json!(EmptyParams {})),
        Command::UpdatesApply => (methods::UPDATES_APPLY, json!(EmptyParams {})),
        Command::Stop => (
            methods::STOP_DAEMON,
            json!(StopDaemonParams { confirm: true }),
        ),
    };

    let result = client.request(method, params, timeout)?;
    if options.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({"ok": true, "result": result}))
                .unwrap_or_else(|_| "{\"ok\":true}".to_owned())
        )
        .ok();
        return Ok(());
    }
    match &options.command {
        Command::Hello => {
            let hello: HelloResult = from_value(result, "hello")?;
            writeln!(
                out,
                "Служба Perehod {} (протокол {}, режим: {})",
                hello.daemon_version,
                hello.protocol,
                if hello.service {
                    "служба Windows"
                } else {
                    "консоль"
                }
            )
            .ok();
        }
        Command::Status => {
            let state: GetStateResult = from_value(result, "get_state")?;
            print_status(&state, out).ok();
        }
        Command::Mode(_) | Command::Pause(_) => {
            let state: StateResult = from_value(result, "state")?;
            writeln!(out, "Состояние: {}", core_state_ru(&state.state)).ok();
        }
        Command::Service { .. } => {
            let updated: SetServiceResult = from_value(result, "set_service")?;
            writeln!(out, "{}", format_service_line(&updated.service)).ok();
        }
        Command::Pick { .. } => {
            let picked: PickStrategyResult = from_value(result, "pick_strategy")?;
            writeln!(
                out,
                "Подбор запущен в фоне (job {}). Следите за статусом: perehod-ctl status",
                picked.job_id
            )
            .ok();
        }
        Command::Cancel => {
            let cancelled: PickCancelResult = from_value(result, "cancel_pick")?;
            if cancelled.cancelled {
                writeln!(out, "Подбор отменён").ok();
            } else {
                writeln!(out, "Активного подбора нет").ok();
            }
        }
        Command::Probe { .. } => {
            let probed: ProbeServiceResult = from_value(result, "probe_service")?;
            print_probe_result(&probed, out).ok();
        }
        Command::Diagnose { .. } => {
            let report: DiagnosisReport = from_value(result, "diagnose")?;
            print_diagnose(&report, out).ok();
        }
        Command::Diag => {
            let diag: DiagnosticsResult = from_value(result, "get_diagnostics")?;
            print_diag(&diag, out).ok();
        }
        Command::Report => {
            let report: ExportReportResult = from_value(result, "export_report")?;
            writeln!(out, "Отчёт сохранён: {}", report.path).ok();
        }
        Command::TelegramStatus => {
            let status: perehod_common::TelegramStateResult =
                from_value(result, "telegram.status")?;
            writeln!(out, "Telegram: {}", telegram_state_ru(&status.state)).ok();
        }
        Command::TelegramConnect | Command::TelegramDisconnect => {
            let status: perehod_common::TelegramStateResult = from_value(result, "telegram")?;
            writeln!(out, "Telegram: {}", telegram_state_ru(&status.state)).ok();
        }
        Command::TelegramLink => {
            let link: TelegramGetLinkResult = from_value(result, "telegram.get_link")?;
            writeln!(out, "Порт: {}", link.port).ok();
            writeln!(out, "Ссылка: {}", link.link).ok();
        }
        Command::ProxyImport(_) | Command::ProxyRefresh(_) => {
            let view: perehod_common::ProxySubscriptionResult = from_value(result, "subscription")?;
            let v = view.view;
            writeln!(
                out,
                "Подписка «{}»: серверов {}, пропущено {}",
                v.display_name,
                v.servers_count,
                v.skipped.len()
            )
            .ok();
            writeln!(out, "Источник: {}", v.masked_source).ok();
            for server in &v.servers {
                writeln!(
                    out,
                    "  {:<8} {:<10} {:<8} {}",
                    server.tag, server.protocol, server.transport, server.name
                )
                .ok();
            }
            for skipped in &v.skipped {
                writeln!(out, "  пропущен #{}: {:?}", skipped.index, skipped.reason).ok();
            }
        }
        Command::ProxyRemove(_) => {
            let ok: OkResult = from_value(result, "proxy.remove_subscription")?;
            writeln!(out, "Подписка удалена: {}", ok.ok).ok();
        }
        Command::UpdatesCheck => {
            let check: perehod_common::UpdatesCheckResult = from_value(result, "updates.check")?;
            if check.available {
                writeln!(
                    out,
                    "Доступно обновление: {}",
                    check.version.as_deref().unwrap_or("?")
                )
                .ok();
            } else {
                writeln!(out, "Обновлений нет").ok();
            }
        }
        Command::UpdatesApply => {
            let ok: OkResult = from_value(result, "updates.apply")?;
            writeln!(out, "Обновление применено: {}", ok.ok).ok();
        }
        Command::Stop => {
            let ok: OkResult = from_value(result, "stop_daemon")?;
            writeln!(out, "Демон остановлен: {}", ok.ok).ok();
        }
        Command::Version | Command::Help => {}
    }
    Ok(())
}

/// Точка входа CLI: разбор аргументов, подключение к pipe, выполнение.
pub fn run<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(error) => {
            let _ = writeln!(err, "perehod-ctl: {error}");
            let _ = writeln!(err, "{USAGE}");
            return error.exit_code();
        }
    };
    if matches!(options.command, Command::Version | Command::Help) {
        let mut client = PipeCtlClient::new(options.pipe_name.clone());
        return match run_with(&mut client, &options, out) {
            Ok(()) => 0,
            Err(error) => {
                let _ = writeln!(err, "perehod-ctl: {error}");
                error.exit_code()
            }
        };
    }
    let mut client = PipeCtlClient::new(options.pipe_name.clone());
    match run_with(&mut client, &options, out) {
        Ok(()) => 0,
        Err(error) => {
            if options.json {
                let _ = writeln!(out, "{}", error.to_json());
            } else {
                let _ = writeln!(err, "perehod-ctl: {error}");
            }
            error.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, CtlError> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn parse_basic_commands() {
        assert_eq!(parse(&[]).unwrap().command, Command::Help);
        assert_eq!(parse(&["--version"]).unwrap().command, Command::Version);
        assert_eq!(parse(&["status"]).unwrap().command, Command::Status);
        assert_eq!(parse(&["state"]).unwrap().command, Command::Status);
        assert_eq!(parse(&["hello"]).unwrap().command, Command::Hello);
        assert_eq!(
            parse(&["mode", "auto"]).unwrap().command,
            Command::Mode(Mode::Auto)
        );
        assert_eq!(
            parse(&["mode", "dpi"]).unwrap().command,
            Command::Mode(Mode::Dpi)
        );
        assert_eq!(
            parse(&["mode", "off"]).unwrap().command,
            Command::Mode(Mode::Off)
        );
        assert_eq!(parse(&["pause", "30"]).unwrap().command, Command::Pause(30));
        assert_eq!(parse(&["resume"]).unwrap().command, Command::Pause(0));
        assert_eq!(parse(&["diag"]).unwrap().command, Command::Diag);
        assert_eq!(parse(&["report"]).unwrap().command, Command::Report);
        assert_eq!(parse(&["stop"]).unwrap().command, Command::Stop);
        assert_eq!(
            parse(&["probe", "youtube"]).unwrap().command,
            Command::Probe {
                id: "youtube".into()
            }
        );
        assert_eq!(
            parse(&["pick"]).unwrap().command,
            Command::Pick { services: vec![] }
        );
        assert_eq!(parse(&["cancel"]).unwrap().command, Command::Cancel);
    }

    #[test]
    fn parse_global_flags() {
        let options = parse(&[
            "--pipe-name",
            "perehod-test",
            "--json",
            "--timeout=7",
            "status",
        ])
        .unwrap();
        assert_eq!(options.pipe_name, "perehod-test");
        assert!(options.json);
        assert_eq!(options.timeout, Some(Duration::from_secs(7)));
        assert_eq!(options.command, Command::Status);

        let options = parse(&["--pipe-name=custom", "hello"]).unwrap();
        assert_eq!(options.pipe_name, "custom");
        assert!(!options.json);
    }

    #[test]
    fn parse_service_command() {
        let options = parse(&["service", "youtube", "--enable", "--route", "vpn"]).unwrap();
        assert_eq!(
            options.command,
            Command::Service {
                id: "youtube".into(),
                enabled: Some(true),
                route: Some(ServiceRoute::Vpn),
            }
        );
        let options = parse(&["service", "youtube", "--disable"]).unwrap();
        assert_eq!(
            options.command,
            Command::Service {
                id: "youtube".into(),
                enabled: Some(false),
                route: None,
            }
        );
        assert!(parse(&["service", "youtube"]).is_err());
        assert!(parse(&["service", "--enable"]).is_err());
        assert!(parse(&["service", "youtube", "--route", "bad"]).is_err());
    }

    #[test]
    fn parse_telegram_proxy_updates() {
        assert_eq!(
            parse(&["telegram", "status"]).unwrap().command,
            Command::TelegramStatus
        );
        assert_eq!(
            parse(&["telegram", "link"]).unwrap().command,
            Command::TelegramLink
        );
        assert_eq!(
            parse(&["proxy", "import", "--file", r"C:\tmp\key.txt"])
                .unwrap()
                .command,
            Command::ProxyImport(ImportSource::File(PathBuf::from(r"C:\tmp\key.txt")))
        );
        assert_eq!(
            parse(&["proxy", "refresh"]).unwrap().command,
            Command::ProxyRefresh(None)
        );
        assert_eq!(
            parse(&["proxy", "remove", "sub-1"]).unwrap().command,
            Command::ProxyRemove(Some("sub-1".into()))
        );
        assert_eq!(
            parse(&["updates", "check"]).unwrap().command,
            Command::UpdatesCheck
        );
        assert!(parse(&["proxy", "import"]).is_err());
        assert!(parse(&["telegram", "bad"]).is_err());
    }

    #[test]
    fn parse_errors() {
        assert!(matches!(parse(&["--nope"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["mode"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["mode", "bad"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["probe"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["pause", "abc"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["status", "extra"]), Err(CtlError::Cli(_))));
        assert!(matches!(parse(&["cancel", "extra"]), Err(CtlError::Cli(_))));
        assert!(matches!(
            parse(&["--timeout", "0", "status"]),
            Err(CtlError::Cli(_))
        ));
    }

    #[test]
    fn classify_subscription_inputs() {
        assert_eq!(
            classify_subscription_input("  https://sub.example.com/token  ").unwrap(),
            SubscriptionInput::SubscriptionUrl("https://sub.example.com/token".into())
        );
        assert_eq!(
            classify_subscription_input("incy://crypt1/AAAA").unwrap(),
            SubscriptionInput::IncyKey("incy://crypt1/AAAA".into())
        );
        assert_eq!(
            classify_subscription_input("{\"outbounds\":[]}").unwrap(),
            SubscriptionInput::SingBoxJson("{\"outbounds\":[]}".into())
        );
        assert_eq!(
            classify_subscription_input("vless://a@b:443\r\nhysteria2://c@d:443\n").unwrap(),
            SubscriptionInput::Links(vec!["vless://a@b:443".into(), "hysteria2://c@d:443".into()])
        );
        assert!(classify_subscription_input("   ").is_err());
        assert!(classify_subscription_input("hello world").is_err());
    }

    fn sample_state() -> GetStateResult {
        GetStateResult {
            core_state: CoreState::Active,
            mode: Mode::Auto,
            services: vec![ServiceStateView {
                id: "youtube".into(),
                enabled: true,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Dpi {
                    strategy_id: "general".into(),
                },
            }],
            health: perehod_common::HealthSummary {
                healthy: true,
                last_check_at: Some("2026-12-27T10:00:00Z".into()),
                last_failure: None,
                ..Default::default()
            },
            telegram: perehod_common::TelegramStatusView {
                state: perehod_common::TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: perehod_common::SubscriptionStatusView {
                configured: false,
                display_name: None,
                masked_source: None,
                updated_at: None,
                servers_count: 0,
            },
            quic_policy: Default::default(),
            pick: None,
        }
    }

    struct MockTransport {
        responses: Vec<Result<Value, CtlError>>,
        calls: Vec<(String, Value, Duration)>,
    }

    impl CtlTransport for MockTransport {
        fn request(
            &mut self,
            method: &str,
            params: Value,
            timeout: Duration,
        ) -> Result<Value, CtlError> {
            self.calls.push((method.to_owned(), params, timeout));
            if self.responses.is_empty() {
                return Err(CtlError::Io("нет заготовленного ответа".into()));
            }
            self.responses.remove(0)
        }
    }

    #[test]
    fn run_status_human() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(sample_state()).unwrap())],
            calls: vec![],
        };
        let mut out = Vec::new();
        let options = parse(&["status"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("активно"), "{text}");
        assert!(text.contains("авто"), "{text}");
        assert!(text.contains("youtube"), "{text}");
        assert!(text.contains("DPI (general)"), "{text}");
        assert!(text.contains("не настроена"), "{text}");
        assert_eq!(transport.calls[0].0, methods::GET_STATE);
    }

    #[test]
    fn run_mode_and_json() {
        let state = StateResult {
            state: CoreState::Active,
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&state).unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "mode", "dpi"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["state"]["state"], "active");
        let (method, params, _) = &transport.calls[0];
        assert_eq!(method, methods::SET_MODE);
        assert_eq!(params["mode"], "dpi");
    }

    #[test]
    fn run_daemon_error_is_reported() {
        let mut transport = MockTransport {
            responses: vec![Err(CtlError::Daemon {
                code: "not_available".into(),
                message: "Telegram-мост будет доступен в M2".into(),
                detail_code: None,
            })],
            calls: vec![],
        };
        let options = parse(&["telegram", "connect"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("not_available"));
    }

    #[test]
    fn run_status_shows_running_pick_progress() {
        let mut state = sample_state();
        state.pick = Some(PickProgress {
            job_id: "job-1".into(),
            state: PickProgressState::Running,
            candidate_id: Some("general-simple-fake".into()),
            candidate_index: 3,
            candidate_total: 8,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".into()),
            probe_name: Some("web".into()),
            started_at: "2026-12-28T10:00:00Z".into(),
            finished_at: None,
            message: None,
        });
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(state).unwrap())],
            calls: vec![],
        };
        let mut out = Vec::new();
        let options = parse(&["status"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("Подбор: кандидат 3/8, проба youtube/web, прогон 1/2"),
            "{text}"
        );
        assert!(text.contains("general-simple-fake"), "{text}");

        let mut state = sample_state();
        state.pick = Some(PickProgress {
            job_id: "job-1".into(),
            state: PickProgressState::Done,
            message: Some("выбрана стратегия «general»".into()),
            ..PickProgress::default()
        });
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(state).unwrap())],
            calls: vec![],
        };
        let mut out = Vec::new();
        let options = parse(&["status"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Подбор: завершён"), "{text}");
        assert!(text.contains("general"), "{text}");
    }

    #[test]
    fn run_cancel_calls_cancel_pick_and_prints_result() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(PickCancelResult {
                cancelled: true,
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["cancel"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].0, methods::CANCEL_PICK);
        assert_eq!(transport.calls[0].1, json!({}));
        assert!(String::from_utf8(out).unwrap().contains("отменён"));

        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(PickCancelResult {
                cancelled: false,
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["cancel"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].0, methods::CANCEL_PICK);
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("Активного подбора нет"));
    }

    #[test]
    fn run_pick_sends_services_and_parses_job() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(PickStrategyResult {
                job_id: "job-7".into(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["pick"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("job-7"));
        assert_eq!(transport.calls[0].0, methods::PICK_STRATEGY);
        assert!(transport.calls[0].1["services"].is_null());
    }

    #[test]
    fn pick_services_flag_sends_list() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(PickStrategyResult {
                job_id: "job-1".into(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["pick", "--services", "youtube, discord"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(
            transport.calls[0].1["services"],
            json!(["youtube", "discord"])
        );
        assert!(String::from_utf8(out).unwrap().contains("job-1"));
        assert!(parse(&["pick", "--services", " , "]).is_err());
    }

    #[test]
    fn run_probe_uses_long_timeout() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(ProbeServiceResult {
                result: ProbeResult::Ok {
                    latency_ms: 120,
                    mbps: None,
                    timings: None,
                },
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["probe", "youtube"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("OK 120 мс"));
        assert_eq!(transport.calls[0].2, Duration::from_secs(90));
    }

    #[test]
    fn run_service_update_and_report_and_diag() {
        let mut out = Vec::new();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(SetServiceResult {
                service: ServiceStateView {
                    id: "discord".into(),
                    enabled: false,
                    route: ServiceRoute::Direct,
                    runtime: ServiceRuntime::Disabled,
                },
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["service", "discord", "--disable", "--route", "direct"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].0, methods::SET_SERVICE);
        assert_eq!(transport.calls[0].1["enabled"], false);
        assert_eq!(transport.calls[0].1["route"], "direct");
        assert!(String::from_utf8(out).unwrap().contains("discord"));

        let mut out = Vec::new();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(ExportReportResult {
                path: r"C:\ProgramData\Perehod\reports\report.zip".into(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["report"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("report.zip"));

        let mut out = Vec::new();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(DiagnosticsResult {
                last_probes: vec![],
                engine_status: perehod_common::EngineStatus::default(),
                netguard_snapshot_summary: Some("timestamps=enabled".into()),
                preflight_warnings: Vec::new(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["diag"]).unwrap();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("timestamps=enabled"));
    }

    #[test]
    fn run_stop_sends_confirm() {
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(OkResult { ok: true }).unwrap())],
            calls: vec![],
        };
        let options = parse(&["stop"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].0, methods::STOP_DAEMON);
        assert_eq!(transport.calls[0].1["confirm"], true);
    }

    fn sample_diagnose_report() -> DiagnosisReport {
        DiagnosisReport::from_verdict(
            "diag-1",
            "service:youtube",
            "service",
            Some("2026-12-31T10:00:00Z".into()),
            "2026-12-31T10:00:02Z",
            perehod_common::RouteSnapshot::default(),
            vec![perehod_common::DiagnosisStep {
                id: "l0_link".into(),
                title: "Локальная сеть и шлюз".into(),
                status: perehod_common::StepStatus::Pass,
                class: None,
                detail: "активные интерфейсы: Wi-Fi".into(),
                latency_ms: Some(3),
            }],
            perehod_common::BlockerClass::OkDirect,
            vec![],
            Some(perehod_common::HttpTimings {
                dns_ms: Some(4),
                total_ms: Some(80),
                http_version: Some("2".into()),
                ..perehod_common::HttpTimings::default()
            }),
        )
    }

    #[test]
    fn parse_diagnose_service_and_url() {
        assert_eq!(
            parse(&["diagnose", "youtube"]).unwrap().command,
            Command::Diagnose {
                target: "youtube".into()
            }
        );
        assert_eq!(
            parse(&["diagnose", "https://example.com/path?x=1"])
                .unwrap()
                .command,
            Command::Diagnose {
                target: "https://example.com/path?x=1".into()
            }
        );
        assert!(parse(&["diagnose"]).is_err());
        assert!(parse(&["diagnose", "example.com"]).is_err());
        assert!(parse(&["diagnose", "YouTube"]).is_err());
        assert!(parse(&["diagnose", "youtube", "extra"]).is_err());
        assert!(parse(&["diagnose", "https://example.com/a b"]).is_err());
        let help = parse(&["--help"]).unwrap();
        assert_eq!(help.command, Command::Help);
        assert!(USAGE.contains("diagnose <service|url>"));
    }

    #[test]
    fn run_diagnose_human_json_and_params() {
        let report = sample_diagnose_report();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&report).unwrap())],
            calls: vec![],
        };
        let options = parse(&["diagnose", "youtube"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Диагностика: service:youtube"), "{text}");
        assert!(text.contains("[OK] Локальная сеть и шлюз"), "{text}");
        assert!(text.contains("Вердикт: Работает (ok_direct)"), "{text}");
        assert!(text.contains("Рекомендации:"), "{text}");
        assert!(text.contains("TTFB") || text.contains("DNS 4 мс"), "{text}");
        let (method, params, timeout) = &transport.calls[0];
        assert_eq!(method, methods::DIAGNOSE);
        assert_eq!(params["service"], "youtube");
        assert!(params.get("url").is_none());
        assert_eq!(*timeout, Duration::from_secs(20));

        // URL → поле url, без service; --json отдаёт объект ok/result.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&report).unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "diagnose", "https://example.com/"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let (method, params, _) = &transport.calls[0];
        assert_eq!(method, methods::DIAGNOSE);
        assert_eq!(params["url"], "https://example.com/");
        assert!(params.get("service").is_none());
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["verdict"], "ok_direct");
    }

    #[test]
    fn parse_response_params_handles_ok_and_error() {
        let ok = parse_response_params(json!({"ok": true, "result": {"x": 1}})).unwrap();
        assert_eq!(ok["x"], 1);
        let error = parse_response_params(json!({
            "ok": false,
            "error": {"code": "not_available", "message": "M2"}
        }))
        .unwrap_err();
        match error {
            CtlError::Daemon { code, message, .. } => {
                assert_eq!(code, "not_available");
                assert_eq!(message, "M2");
            }
            other => panic!("ожидалась ошибка службы, получено {other}"),
        }
    }
}
