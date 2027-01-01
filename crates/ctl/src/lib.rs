//! CLI `perehod-ctl` — управление службой `perehod-daemon` через named pipe.
//!
//! Библиотечная часть отделяет разбор аргументов и форматирование от
//! транспорта ([`CtlTransport`]), чтобы тестировать команды без реальной
//! службы (mock-транспорт) и с реальным named pipe.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use perehod_common::ipc::{events, methods};
use perehod_common::redact::redact_text;
use perehod_common::{
    AppFilterMode, AppFilterSetParams, AppFilterSetResult, AppFilterStatusResult, ClientKind,
    CompareResult, CoreState, DiagnoseParams, DiagnosisReport, DiagnosticsResult,
    DnsBenchmarkParams, DnsBenchmarkResult, DnsDisableParams, DnsEnableParams, DnsFlushParams,
    DnsFlushResult, DnsPoisonCheckParams, DnsPoisonCheckResult, DnsStatusResult, DnsStatusView,
    EmptyParams, Envelope, EnvelopeKind, ErrorBody, ExportReportResult, GetStateResult,
    HelloParams, HelloResult, Ipv6Mode, Ipv6SetPolicyParams, Ipv6StatusView, MeasurementKind,
    MeasurementRunSummary, MetricsCompareParams, MetricsErrorEvent, MetricsGetStateResult,
    MetricsHistoryParams, MetricsHistoryResult, MetricsProgressEvent, MetricsResultEvent,
    MetricsRunParams, MetricsRunResult, MetricsSuite, MobileExportResult, Mode, OkResult,
    OptimizeApplyParams, OptimizeApplyResult, OptimizeOutcome, OptimizePlanParams,
    OptimizePlanResult, OptimizeRecord, OptimizeRecordParams, OptimizeRecordResult, OptimizeState,
    OptimizeStatusResult, PassportErrorEvent, PassportExportFormat, PassportExportParams,
    PassportExportResult, PassportGetResult, PassportProgressEvent, PassportResultEvent,
    PassportScanParams, PassportScanResult, PauseParams, PickCancelParams, PickCancelResult,
    PickProgress, PickProgressState, PickStrategyParams, PickStrategyResult, PingSeries,
    ProbeResult, ProbeServiceParams, ProbeServiceResult, ScenarioApplyResult, ScenarioIdParams,
    ScenarioPreview, ScenarioPreviewResult, ScenariosListResult, ServiceRoute, ServiceRuntime,
    ServiceStateView, SetModeParams, SetServiceParams, SetServiceResult, StateResult,
    StopDaemonParams, StrategyFragmentsResult, StrategyPreviewParams, StrategyPreviewResult,
    StrategyRecipe, StrategyRecomposeParams, StrategyRecomposeResult, SubscribeParams,
    SubscribeTopic, SubscriptionInput, TelegramGetLinkParams, TelegramGetLinkResult, PIPE_NAME,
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
  --timeout <sec>      таймаут ожидания ответа (по умолчанию 15 с; probe — 90 с; diagnose — 20 с;
                       measure — 35/80/30/30/25/30/40 с по набору; ping — 30 с; dns bench — 25 с;
                       passport scan — 70 с (--fast) / 150 с (полный))

Команды:
  hello                         проверить связь со службой
  status                        состояние ядра, режим, сервисы, здоровье
  mode <auto|dpi|off>           переключить режим
  service <id> [--enable|--disable] [--route auto|dpi|vpn|direct|telegram]
                                изменить настройки сервиса
  scenario list                 список сценариев и текущий/предыдущий
  scenario preview <id>         предпросмотр изменений сценария
  scenario apply <id>           применить сценарий (сервисы, режим, QUIC, Telegram)
  strategy fragments            список фрагментов правил (конструктор стратегий)
  strategy preview <recipe.json|json>
                                предпросмотр композиции по рецепту (файл или JSON)
  strategy recompose [--targets youtube,discord]
                                пересобрать стратегию из фрагментов, дождаться итога
  pick [--services a,b]         подобрать и включить стратегию (в фоне)
  cancel                        отменить активный подбор стратегии (режим не меняется)
  probe <service_id>            выполнить пробы сервиса
  diagnose <service|url>        пошаговая диагностика «Почему не работает» (L0–L8)
  metrics [state|history [N]|compare <a> <b>]  (или --history [N] / --compare <a> <b>)
                                замеры: последний, история, сравнение «до/после»
  measure <quick|full|ping|speed|dns|route|ab>
                                запустить замер (metrics.run), дождаться результата и напечатать итог
  optimize measure --quick|--full
                                быстрый/полный замер (алиас measure quick|full)
  optimize plan [--run <id>]    предложения оптимизации по последнему/указанному замеру
  optimize apply <proposal-id> --yes
                                применить предложение (без --yes — код 2)
  optimize keep <record-id>     оставить применённое изменение
  optimize rollback <record-id> вернуть настройки как было
  optimize status               последняя/ожидающая запись оптимизации
  ping <host> [--port <p>] [--count <n>]
                                пинг цели (host, host:port или http(s)://…), первая серия PingSeries
  dns bench                     DNS-бенчмарк (системный резолвер и DoH-провайдеры)
  dns status                    статус DNS-щита (состояние, кэш, подмена)
  dns enable [--upstreams google,cloudflare] [--prefer-ipv4 youtube.com,discord.com]
                                включить DNS-щит (локальный DoH-резолвер 127.0.0.1)
  dns disable                   выключить DNS-щит и вернуть прежние DNS
  dns flush                     очистить кэш DNS-щита
  dns poison-check              проверить подмену DNS (системный vs DoH)
  dns benchmark                 DNS-бенчмарк через службу (dns.benchmark)
  ipv6 status                   статус IPv6 в сети и политики AAAA (ipv6.status)
  ipv6 policy <auto|system|prefer-ipv4> [--domains a,b]
                                задать IPv6-политику (prefer_ipv4 — через DNS-щит)
  passport scan [--fast] [--include-custom]
                                построить «Интернет-паспорт» сети и дождаться итога
  passport show                 последний паспорт текущей сети (отчёт и история)
  passport export [--format json|txt] [--out <file>]
                                экспортировать последний паспорт (без секретов)
  pause <minutes>               пауза (0 — снять паузу)
  diag                          диагностика (движки, последние пробы)
  report                        собрать отчёт (zip) и показать путь
  telegram <status|connect|disconnect|link>
  proxy import --file <path>    импортировать подписку (URL/incy://…/JSON/ссылки)
  proxy refresh [id]            обновить подписку
  proxy remove [id]             удалить подписку
  mobile export [--out <file>] [--force]
                                экспортировать мобильный профиль sing-box
                                (perehod-mobile.json; содержит секреты подписки;
                                без --force существующий файл не перезаписывается)
  app-filter status             статус per-app фильтра DPI (поддержка winws2, режим, процессы)
  app-filter list               список пресетов приложений (игры, браузеры, Telegram, свой)
  app-filter set [--enable|--disable] [--mode exclude|only]
                 [--preset <id>] [--processes a.exe,b.exe]
                                задать фильтр приложений (исключить из DPI / только выбранные)
  updates <check|apply>         проверка/установка обновлений
  stop                          остановить демон (в консольном режиме; служба — sc stop)

Коды выхода: 0 — успех; 1 — ошибка выполнения; 2 — неверные аргументы/BadRequest;
3 — конфликт (идёт задача) или нет связи со службой; 4 — откат не удался
(RollbackFailed) или ошибка протокола.
";

/// Предупреждение при экспорте мобильного профиля (файл содержит секреты подписки).
pub const MOBILE_EXPORT_WARNING: &str = "Файл содержит секреты подписки (UUID/пароли/ключи) — не пересылайте его третьим лицам. Импортируйте его в sing-box (Android/iOS) как локальный профиль.";
/// Имя файла мобильного профиля по умолчанию (создаётся в текущем каталоге).
pub const MOBILE_EXPORT_DEFAULT_FILENAME: &str = "perehod-mobile.json";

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
    /// Операция выполнена, но итог записи — `RollbackFailed` (код выхода 4).
    #[error("{0}")]
    Unconfirmed(String),
    /// Ошибка записи файла (экспорт профиля и т.п.).
    #[error("{0}")]
    File(String),
}

impl CtlError {
    /// Код выхода процесса для данного класса ошибок.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Cli(_) => 2,
            Self::Connect(_) => 3,
            Self::Io(_) => 3,
            Self::Protocol(_) => 4,
            Self::Daemon { code, .. } => match code.as_str() {
                "conflict" => 3,
                "bad_request" => 2,
                _ => 1,
            },
            Self::Unconfirmed(_) => 4,
            Self::File(_) => 1,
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
    /// `scenario list` — список сценариев и текущий/предыдущий.
    ScenarioList,
    /// `scenario preview <id>` — предпросмотр изменений сценария.
    ScenarioPreview {
        /// Идентификатор сценария.
        id: String,
    },
    /// `scenario apply <id>` — применить сценарий.
    ScenarioApply {
        /// Идентификатор сценария.
        id: String,
    },
    /// `strategy fragments` — библиотека фрагментов правил.
    StrategyFragments,
    /// `strategy preview <recipe.json|json>` — предпросмотр композиции.
    StrategyPreview {
        /// Путь к JSON-файлу рецепта или inline JSON.
        source: String,
    },
    /// `strategy recompose [--targets ...]` — пересборка стратегии в фоне.
    StrategyRecompose {
        /// Целевые сервисы (пусто — все активные не-protected).
        targets: Vec<String>,
    },
    /// `app-filter status` — статус per-app фильтра DPI.
    AppFilterStatus,
    /// `app-filter list` — список пресетов приложений.
    AppFilterList,
    /// `app-filter set ...` — изменение фильтра приложений.
    AppFilterSet {
        /// Новое значение `enabled`.
        enabled: Option<bool>,
        /// Новый режим (`exclude`/`only`).
        mode: Option<AppFilterMode>,
        /// Новый список процессов (заменяет текущий).
        processes: Option<Vec<String>>,
        /// Идентификатор пресета приложений.
        preset_id: Option<String>,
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
    /// `metrics [state]` — последний замер и оценка качества.
    MetricsState,
    /// `metrics history [N]` — история замеров.
    MetricsHistory {
        /// Лимит последних запусков (1..=500; `None` — по умолчанию 50).
        limit: Option<u32>,
    },
    /// `metrics compare <a> <b>` — сравнение двух замеров.
    MetricsCompare {
        /// Первый запуск (id или `latest`).
        a: String,
        /// Второй запуск (id или `latest`).
        b: String,
    },
    /// `measure <suite>` / `optimize measure --quick|--full`.
    Measure {
        /// Набор замера.
        suite: MetricsSuite,
    },
    /// `optimize plan [--run <id>]`.
    OptimizePlan {
        /// Идентификатор замера (`None` — последний).
        run_id: Option<String>,
    },
    /// `optimize apply <proposal-id> --yes`.
    OptimizeApply {
        /// Идентификатор предложения из текущего плана.
        proposal_id: String,
    },
    /// `optimize keep <record-id>`.
    OptimizeKeep {
        /// Идентификатор записи оптимизации.
        record_id: String,
    },
    /// `optimize rollback <record-id>`.
    OptimizeRollback {
        /// Идентификатор записи оптимизации.
        record_id: String,
    },
    /// `optimize status`.
    OptimizeStatus,
    /// `ping <host> [--port <p>] [--count <n>]`.
    Ping {
        /// Хост/IP/URL цели (или `host:port`).
        host: String,
        /// TCP-порт (для `--port`).
        port: Option<u16>,
        /// Число замеров 1..=20.
        count: Option<u32>,
    },
    /// `dns bench` (metrics.run с набором `dns`).
    DnsBench,
    /// `dns status` — статус DNS-щита.
    DnsStatus,
    /// `dns enable [--upstreams ...] [--prefer-ipv4 ...]`.
    DnsEnable {
        /// Апстримы DoH (id из seed).
        upstreams: Option<Vec<String>>,
        /// Домены AAAA-политики (IPv4-first).
        prefer_ipv4: Option<Vec<String>>,
    },
    /// `dns disable`.
    DnsDisable,
    /// `dns flush`.
    DnsFlush,
    /// `dns poison-check`.
    DnsPoisonCheck,
    /// `dns benchmark` — синхронный DNS-бенчмарк через `dns.benchmark`.
    DnsBenchmark,
    /// `ipv6 status` — статус IPv6 и политики AAAA.
    Ipv6Status,
    /// `ipv6 policy <auto|system|prefer-ipv4> [--domains a,b]`.
    Ipv6SetPolicy {
        /// Новый режим политики.
        mode: Ipv6Mode,
        /// Доп. домены для prefer_ipv4 (`None` — не менять).
        domains: Option<Vec<String>>,
    },
    /// `passport scan [--fast] [--include-custom]`.
    PassportScan {
        /// Быстрый режим (сокращённый набор целей/таймауты).
        fast: bool,
        /// Включить цели из «Моих сайтов».
        include_custom: bool,
    },
    /// `passport show` — последний паспорт текущей сети и история.
    PassportShow,
    /// `passport export [--format json|txt] [--out <file>]`.
    PassportExport {
        /// Формат экспорта.
        format: PassportExportFormat,
        /// Куда сохранить (если не задано — stdout).
        out: Option<PathBuf>,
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
    /// `mobile export [--out <file>] [--force]`.
    MobileExport {
        /// Куда записать профиль (`None` — `perehod-mobile.json` в текущем каталоге).
        out: Option<PathBuf>,
        /// Перезаписать существующий файл.
        force: bool,
    },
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
    let mut metrics_history_flag = false;
    let mut metrics_compare_flag = false;
    let mut ping_port: Option<u16> = None;
    let mut ping_count: Option<u32> = None;
    let mut optimize_quick = false;
    let mut optimize_full = false;
    let mut optimize_yes = false;
    let mut optimize_run: Option<String> = None;
    let mut mobile_out: Option<PathBuf> = None;
    let mut mobile_force = false;
    let mut passport_fast = false;
    let mut passport_include_custom = false;
    let mut passport_format: Option<PassportExportFormat> = None;
    let mut strategy_targets: Option<Vec<String>> = None;
    let mut dns_upstreams: Option<Vec<String>> = None;
    let mut dns_prefer_ipv4: Option<Vec<String>> = None;
    let mut ipv6_domains: Option<Vec<String>> = None;
    let mut app_filter_mode: Option<AppFilterMode> = None;
    let mut app_filter_processes: Option<Vec<String>> = None;
    let mut app_filter_preset: Option<String> = None;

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
                let list = parse_service_list(&value, "--services")?;
                pick_services = Some(list);
            }
            "--targets" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--targets")?,
                };
                strategy_targets = Some(parse_service_list(&value, "--targets")?);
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
            "--history" => {
                if inline.is_some() {
                    return Err(CtlError::Cli(
                        "--history не принимает значения: лимит указывается аргументом (metrics --history 10)".to_owned(),
                    ));
                }
                metrics_history_flag = true;
            }
            "--compare" => {
                if inline.is_some() {
                    return Err(CtlError::Cli(
                        "--compare не принимает значения: укажите id двумя аргументами (metrics --compare a b)".to_owned(),
                    ));
                }
                metrics_compare_flag = true;
            }
            "--port" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--port")?,
                };
                let port: u16 = value.parse().map_err(|_| {
                    CtlError::Cli(format!(
                        "--port: ожидается целое число 1..=65535, получено «{value}»"
                    ))
                })?;
                if port == 0 {
                    return Err(CtlError::Cli(
                        "--port должен быть в диапазоне 1..=65535".to_owned(),
                    ));
                }
                ping_port = Some(port);
            }
            "--count" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--count")?,
                };
                let count: u32 = value.parse().map_err(|_| {
                    CtlError::Cli(format!(
                        "--count: ожидается целое число 1..=20, получено «{value}»"
                    ))
                })?;
                if !(1..=20).contains(&count) {
                    return Err(CtlError::Cli(
                        "--count должен быть в диапазоне 1..=20".to_owned(),
                    ));
                }
                ping_count = Some(count);
            }
            "--quick" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--quick не принимает значения".to_owned()));
                }
                optimize_quick = true;
            }
            "--full" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--full не принимает значения".to_owned()));
                }
                optimize_full = true;
            }
            "--yes" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--yes не принимает значения".to_owned()));
                }
                optimize_yes = true;
            }
            "--run" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--run")?,
                };
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(CtlError::Cli("--run: укажите id замера".to_owned()));
                }
                optimize_run = Some(trimmed.to_owned());
            }
            "--out" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--out")?,
                };
                if value.trim().is_empty() {
                    return Err(CtlError::Cli("--out не должен быть пустым".to_owned()));
                }
                mobile_out = Some(PathBuf::from(value));
            }
            "--force" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--force не принимает значения".to_owned()));
                }
                mobile_force = true;
            }
            "--upstreams" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--upstreams")?,
                };
                dns_upstreams = Some(parse_dns_upstreams(&value)?);
            }
            "--prefer-ipv4" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--prefer-ipv4")?,
                };
                dns_prefer_ipv4 = Some(parse_dns_domains(&value, "--prefer-ipv4")?);
            }
            "--domains" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--domains")?,
                };
                ipv6_domains = Some(parse_ipv6_domains(&value, "--domains")?);
            }
            "--fast" => {
                if inline.is_some() {
                    return Err(CtlError::Cli("--fast не принимает значения".to_owned()));
                }
                passport_fast = true;
            }
            "--include-custom" => {
                if inline.is_some() {
                    return Err(CtlError::Cli(
                        "--include-custom не принимает значения".to_owned(),
                    ));
                }
                passport_include_custom = true;
            }
            "--format" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--format")?,
                };
                let format = PassportExportFormat::parse(&value).ok_or_else(|| {
                    CtlError::Cli(format!(
                        "--format: неизвестный формат «{value}» (ожидается json или txt)"
                    ))
                })?;
                passport_format = Some(format);
            }
            "--mode" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--mode")?,
                };
                let mode = AppFilterMode::parse(&value).ok_or_else(|| {
                    CtlError::Cli(format!(
                        "--mode: неизвестный режим «{value}» (ожидается exclude или only)"
                    ))
                })?;
                app_filter_mode = Some(mode);
            }
            "--preset" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--preset")?,
                };
                let trimmed = value.trim();
                if !perehod_common::is_valid_preset_id(trimmed) {
                    return Err(CtlError::Cli(format!(
                        "--preset: некорректный id пресета «{trimmed}» (ожидается [a-z0-9-]+)"
                    )));
                }
                app_filter_preset = Some(trimmed.to_owned());
            }
            "--processes" => {
                let value = match inline {
                    Some(value) => value,
                    None => require_value(&mut iter, "--processes")?,
                };
                let mut processes = Vec::new();
                for item in value.split(',') {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    processes.push(trimmed.to_owned());
                }
                if processes.is_empty() {
                    return Err(CtlError::Cli(
                        "--processes: укажите хотя бы один процесс (например, cs2.exe)".to_owned(),
                    ));
                }
                app_filter_processes = Some(processes);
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
        "scenario" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: scenario <list|preview|apply> [id]".to_owned(),
                ));
            };
            let sub_args = &rest[1..];
            match sub.as_str() {
                "list" => {
                    ensure_no_args(sub_args, "scenario list")?;
                    Command::ScenarioList
                }
                "preview" | "apply" => {
                    let label = if sub == "preview" {
                        "scenario preview"
                    } else {
                        "scenario apply"
                    };
                    ensure_max_args(sub_args, 1, label)?;
                    let Some(id) = sub_args.first() else {
                        return Err(CtlError::Cli(format!("использование: {label} <id>")));
                    };
                    let id = id.trim();
                    if !perehod_common::is_valid_service_id(id) {
                        return Err(CtlError::Cli(format!(
                            "{label}: некорректный id сценария «{id}» (ожидается [a-z0-9-]+)"
                        )));
                    }
                    if sub == "preview" {
                        Command::ScenarioPreview { id: id.to_owned() }
                    } else {
                        Command::ScenarioApply { id: id.to_owned() }
                    }
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "scenario: неизвестная подкоманда «{other}» (list, preview, apply)"
                    )))
                }
            }
        }
        "app-filter" | "appfilter" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: app-filter <status|list|set> [опции]".to_owned(),
                ));
            };
            let sub_args = &rest[1..];
            match sub.as_str() {
                "status" => {
                    ensure_no_args(sub_args, "app-filter status")?;
                    Command::AppFilterStatus
                }
                "list" => {
                    ensure_no_args(sub_args, "app-filter list")?;
                    Command::AppFilterList
                }
                "set" => {
                    ensure_no_args(sub_args, "app-filter set")?;
                    if service_enable.is_none()
                        && app_filter_mode.is_none()
                        && app_filter_processes.is_none()
                        && app_filter_preset.is_none()
                    {
                        return Err(CtlError::Cli(
                            "app-filter set: укажите --enable/--disable, --mode, --preset или --processes"
                                .to_owned(),
                        ));
                    }
                    Command::AppFilterSet {
                        enabled: service_enable,
                        mode: app_filter_mode,
                        processes: app_filter_processes.clone(),
                        preset_id: app_filter_preset.clone(),
                    }
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "app-filter: неизвестная подкоманда «{other}» (status, list, set)"
                    )))
                }
            }
        }
        "strategy" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: strategy <fragments|preview|recompose>".to_owned(),
                ));
            };
            let sub_args = &rest[1..];
            match sub.as_str() {
                "fragments" => {
                    ensure_no_args(sub_args, "strategy fragments")?;
                    Command::StrategyFragments
                }
                "preview" => {
                    ensure_max_args(sub_args, 1, "strategy preview")?;
                    let Some(source) = sub_args.first() else {
                        return Err(CtlError::Cli(
                            "использование: strategy preview <recipe.json|json>".to_owned(),
                        ));
                    };
                    if source.trim().is_empty() {
                        return Err(CtlError::Cli(
                            "strategy preview: пустой путь/JSON рецепта".to_owned(),
                        ));
                    }
                    Command::StrategyPreview {
                        source: source.clone(),
                    }
                }
                "recompose" => {
                    ensure_no_args(sub_args, "strategy recompose")?;
                    Command::StrategyRecompose {
                        targets: strategy_targets.clone().unwrap_or_default(),
                    }
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "strategy: неизвестная подкоманда «{other}» (fragments, preview, recompose)"
                    )))
                }
            }
        }
        "pick" => {
            ensure_no_args(&rest, "pick")?;
            Command::Pick {
                services: pick_services.clone().unwrap_or_default(),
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
        "metrics" => {
            if metrics_history_flag && metrics_compare_flag {
                return Err(CtlError::Cli(
                    "metrics: укажите что-то одно — --history или --compare".to_owned(),
                ));
            }
            if metrics_history_flag {
                ensure_max_args(&rest, 1, "metrics --history")?;
                let limit = parse_metrics_history_limit(rest.first().map(String::as_str))?;
                Command::MetricsHistory { limit }
            } else if metrics_compare_flag {
                let (a, b) = parse_metrics_compare_args(&rest, "metrics --compare")?;
                Command::MetricsCompare { a, b }
            } else {
                match rest.first().map(String::as_str) {
                    None => Command::MetricsState,
                    Some("state") => {
                        ensure_no_args(&rest[1..], "metrics state")?;
                        Command::MetricsState
                    }
                    Some("history") => {
                        let args = &rest[1..];
                        ensure_max_args(args, 1, "metrics history")?;
                        let limit = parse_metrics_history_limit(args.first().map(String::as_str))?;
                        Command::MetricsHistory { limit }
                    }
                    Some("compare") => {
                        let (a, b) = parse_metrics_compare_args(&rest[1..], "metrics compare")?;
                        Command::MetricsCompare { a, b }
                    }
                    Some(other) => {
                        return Err(CtlError::Cli(format!(
                            "metrics: неизвестная подкоманда «{other}» (state, history, compare)"
                        )))
                    }
                }
            }
        }
        "measure" => {
            let Some(raw) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: measure <quick|full|ping|speed|dns|route|ab>".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "measure")?;
            let suite = MetricsSuite::parse(raw).ok_or_else(|| {
                CtlError::Cli(format!(
                    "measure: неизвестный набор «{raw}» (quick, full, ping, speed, dns, route, ab)"
                ))
            })?;
            Command::Measure { suite }
        }
        "optimize" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: optimize <measure|plan|apply|keep|rollback|status>".to_owned(),
                ));
            };
            let sub_args = &rest[1..];
            match sub.as_str() {
                "measure" => {
                    ensure_max_args(sub_args, 0, "optimize measure")?;
                    let suite = match (optimize_quick, optimize_full) {
                        (true, true) => {
                            return Err(CtlError::Cli(
                                "optimize measure: укажите что-то одно — --quick или --full"
                                    .to_owned(),
                            ));
                        }
                        (true, false) => MetricsSuite::Quick,
                        (false, true) => MetricsSuite::Full,
                        (false, false) => {
                            return Err(CtlError::Cli(
                                "optimize measure: укажите --quick или --full".to_owned(),
                            ));
                        }
                    };
                    Command::Measure { suite }
                }
                "plan" => {
                    ensure_no_args(sub_args, "optimize plan")?;
                    Command::OptimizePlan {
                        run_id: optimize_run.clone(),
                    }
                }
                "apply" => {
                    ensure_max_args(sub_args, 1, "optimize apply")?;
                    let Some(id) = sub_args.first() else {
                        return Err(CtlError::Cli(
                            "использование: optimize apply <proposal-id> --yes".to_owned(),
                        ));
                    };
                    let id = id.trim();
                    if id.is_empty()
                        || id.len() > 128
                        || id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                    {
                        return Err(CtlError::Cli(
                            "optimize apply: некорректный proposal-id".to_owned(),
                        ));
                    }
                    if !optimize_yes {
                        return Err(CtlError::Cli(
                            "optimize apply: подтвердите применение флагом --yes".to_owned(),
                        ));
                    }
                    Command::OptimizeApply {
                        proposal_id: id.to_owned(),
                    }
                }
                "keep" | "rollback" => {
                    let label = if sub == "keep" {
                        "optimize keep"
                    } else {
                        "optimize rollback"
                    };
                    ensure_max_args(sub_args, 1, label)?;
                    let Some(id) = sub_args.first() else {
                        return Err(CtlError::Cli(format!(
                            "использование: {label} <record-id>"
                        )));
                    };
                    let id = id.trim();
                    if id.is_empty()
                        || id.len() > 128
                        || id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                    {
                        return Err(CtlError::Cli(format!(
                            "{label}: некорректный record-id"
                        )));
                    }
                    if sub == "keep" {
                        Command::OptimizeKeep {
                            record_id: id.to_owned(),
                        }
                    } else {
                        Command::OptimizeRollback {
                            record_id: id.to_owned(),
                        }
                    }
                }
                "status" => {
                    ensure_no_args(sub_args, "optimize status")?;
                    Command::OptimizeStatus
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "optimize: неизвестная подкоманда «{other}» (measure, plan, apply, keep, rollback, status)"
                    )))
                }
            }
        }
        "ping" => {
            let Some(host) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: ping <host> [--port <p>] [--count <n>]".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "ping")?;
            let host = host.trim();
            if host.is_empty()
                || host.chars().count() > 255
                || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(CtlError::Cli(format!(
                    "ping: некорректный хост «{host}» (ожидается host, host:port или http(s)://…)"
                )));
            }
            if ping_port.is_some() {
                if host.starts_with("http://") || host.starts_with("https://") {
                    return Err(CtlError::Cli(
                        "ping: --port несовместим с URL (указывайте порт в URL)".to_owned(),
                    ));
                }
                if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
                    return Err(CtlError::Cli(
                        "ping: хост уже содержит порт или некорректный IPv6-адрес (используйте [ipv6]:port)"
                            .to_owned(),
                    ));
                }
            }
            Command::Ping {
                host: host.to_owned(),
                port: ping_port,
                count: ping_count,
            }
        }
        "dns" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: dns <status|enable|disable|flush|poison-check|benchmark|bench>"
                        .to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "dns")?;
            match sub.as_str() {
                "bench" => Command::DnsBench,
                "status" => Command::DnsStatus,
                "enable" => Command::DnsEnable {
                    upstreams: dns_upstreams.take(),
                    prefer_ipv4: dns_prefer_ipv4.take(),
                },
                "disable" => Command::DnsDisable,
                "flush" => Command::DnsFlush,
                "poison-check" | "poison_check" => Command::DnsPoisonCheck,
                "benchmark" => Command::DnsBenchmark,
                other => {
                    return Err(CtlError::Cli(format!(
                        "dns: неизвестная подкоманда «{other}» (status, enable, disable, flush, poison-check, benchmark, bench)"
                    )))
                }
            }
        }
        "ipv6" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: ipv6 <status|policy>".to_owned(),
                ));
            };
            match sub.as_str() {
                "status" => {
                    ensure_no_args(&rest[1..], "ipv6 status")?;
                    if ipv6_domains.is_some() {
                        return Err(CtlError::Cli(
                            "опция --domains допустима только для ipv6 policy".to_owned(),
                        ));
                    }
                    Command::Ipv6Status
                }
                "policy" => {
                    ensure_max_args(&rest[1..], 1, "ipv6 policy")?;
                    let Some(raw_mode) = rest.get(1) else {
                        return Err(CtlError::Cli(
                            "использование: ipv6 policy <auto|system|prefer-ipv4> [--domains a,b]"
                                .to_owned(),
                        ));
                    };
                    let mode = parse_ipv6_mode(raw_mode)?;
                    Command::Ipv6SetPolicy {
                        mode,
                        domains: ipv6_domains.take(),
                    }
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "ipv6: неизвестная подкоманда «{other}» (status, policy)"
                    )))
                }
            }
        }
        "passport" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: passport <scan|show|export>".to_owned(),
                ));
            };
            let sub_args = &rest[1..];
            match sub.as_str() {
                "scan" => {
                    ensure_no_args(sub_args, "passport scan")?;
                    Command::PassportScan {
                        fast: passport_fast,
                        include_custom: passport_include_custom,
                    }
                }
                "show" => {
                    ensure_no_args(sub_args, "passport show")?;
                    Command::PassportShow
                }
                "export" => {
                    ensure_no_args(sub_args, "passport export")?;
                    Command::PassportExport {
                        format: passport_format.unwrap_or_default(),
                        out: mobile_out.clone(),
                    }
                }
                other => {
                    return Err(CtlError::Cli(format!(
                        "passport: неизвестная подкоманда «{other}» (scan, show, export)"
                    )))
                }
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
        "mobile" => {
            let Some(sub) = rest.first() else {
                return Err(CtlError::Cli(
                    "использование: mobile export [--out <file>] [--force]".to_owned(),
                ));
            };
            ensure_max_args(&rest[1..], 0, "mobile")?;
            if sub != "export" {
                return Err(CtlError::Cli(format!(
                    "mobile: неизвестная подкоманда «{sub}» (export)"
                )));
            }
            Command::MobileExport {
                out: mobile_out.clone(),
                force: mobile_force,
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
    if (ping_port.is_some() || ping_count.is_some()) && head != "ping" {
        return Err(CtlError::Cli(
            "опции --port и --count допустимы только для команды ping".to_owned(),
        ));
    }
    if (optimize_quick || optimize_full)
        && (head != "optimize" || !matches!(command, Command::Measure { .. }))
    {
        return Err(CtlError::Cli(
            "опции --quick и --full допустимы только для optimize measure".to_owned(),
        ));
    }
    if optimize_yes && !matches!(command, Command::OptimizeApply { .. }) {
        return Err(CtlError::Cli(
            "опция --yes допустима только для optimize apply".to_owned(),
        ));
    }
    if optimize_run.is_some() && !matches!(command, Command::OptimizePlan { .. }) {
        return Err(CtlError::Cli(
            "опция --run допустима только для optimize plan".to_owned(),
        ));
    }
    if mobile_force && !matches!(command, Command::MobileExport { .. }) {
        return Err(CtlError::Cli(
            "опция --force допустима только для mobile export".to_owned(),
        ));
    }
    if mobile_out.is_some()
        && !matches!(
            command,
            Command::MobileExport { .. } | Command::PassportExport { .. }
        )
    {
        return Err(CtlError::Cli(
            "опция --out допустима только для mobile export и passport export".to_owned(),
        ));
    }
    if (passport_fast || passport_include_custom)
        && !matches!(command, Command::PassportScan { .. })
    {
        return Err(CtlError::Cli(
            "опции --fast и --include-custom допустимы только для passport scan".to_owned(),
        ));
    }
    if passport_format.is_some() && !matches!(command, Command::PassportExport { .. }) {
        return Err(CtlError::Cli(
            "опция --format допустима только для passport export".to_owned(),
        ));
    }
    if strategy_targets.is_some() && !matches!(command, Command::StrategyRecompose { .. }) {
        return Err(CtlError::Cli(
            "опция --targets допустима только для strategy recompose".to_owned(),
        ));
    }
    if pick_services.is_some() && !matches!(command, Command::Pick { .. }) {
        return Err(CtlError::Cli(
            "опция --services допустима только для pick".to_owned(),
        ));
    }
    if (dns_upstreams.is_some() || dns_prefer_ipv4.is_some())
        && !matches!(command, Command::DnsEnable { .. })
    {
        return Err(CtlError::Cli(
            "опции --upstreams и --prefer-ipv4 допустимы только для dns enable".to_owned(),
        ));
    }
    if ipv6_domains.is_some() && !matches!(command, Command::Ipv6SetPolicy { .. }) {
        return Err(CtlError::Cli(
            "опция --domains допустима только для ipv6 policy".to_owned(),
        ));
    }
    options.command = command;
    Ok(options)
}

fn parse_ipv6_mode(value: &str) -> Result<Ipv6Mode, CtlError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Ipv6Mode::Auto),
        "system" => Ok(Ipv6Mode::System),
        "prefer-ipv4" | "prefer_ipv4" => Ok(Ipv6Mode::PreferIpv4),
        other => Err(CtlError::Cli(format!(
            "ipv6 policy: неизвестный режим «{other}» (ожидается auto, system или prefer-ipv4)"
        ))),
    }
}

fn parse_ipv6_domains(value: &str, flag: &str) -> Result<Vec<String>, CtlError> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    parse_dns_domains(value, flag)
}

fn parse_dns_upstreams(value: &str) -> Result<Vec<String>, CtlError> {
    let mut out: Vec<String> = Vec::new();
    for raw in value.split(',') {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() {
            return Err(CtlError::Cli(
                "--upstreams: пустой идентификатор провайдера".to_owned(),
            ));
        }
        if id.len() > 32
            || id.starts_with('-')
            || !id
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '_')
        {
            return Err(CtlError::Cli(format!(
                "--upstreams: некорректный идентификатор провайдера «{id}»"
            )));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.is_empty() {
        return Err(CtlError::Cli(
            "--upstreams: укажите хотя бы одного провайдера".to_owned(),
        ));
    }
    Ok(out)
}

fn parse_dns_domains(value: &str, flag: &str) -> Result<Vec<String>, CtlError> {
    let mut out: Vec<String> = Vec::new();
    for raw in value.split(',') {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || domain.len() > 253 || domain.parse::<std::net::IpAddr>().is_ok() {
            return Err(CtlError::Cli(format!(
                "{flag}: некорректный домен «{}»",
                raw.trim()
            )));
        }
        let valid = domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        });
        if !valid {
            return Err(CtlError::Cli(format!(
                "{flag}: некорректный домен «{}»",
                raw.trim()
            )));
        }
        if !out.contains(&domain) {
            out.push(domain);
        }
    }
    if out.is_empty() {
        return Err(CtlError::Cli(format!("{flag}: укажите хотя бы один домен")));
    }
    Ok(out)
}

fn parse_service_list(value: &str, flag: &str) -> Result<Vec<String>, CtlError> {
    let list: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    if list.is_empty() {
        return Err(CtlError::Cli(format!(
            "{flag}: укажите список идентификаторов через запятую"
        )));
    }
    for item in &list {
        if !perehod_common::is_valid_service_id(item) {
            return Err(CtlError::Cli(format!(
                "{flag}: некорректный id сервиса «{item}» (ожидается [a-z0-9-]+)"
            )));
        }
    }
    Ok(list)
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

fn parse_metrics_history_limit(raw: Option<&str>) -> Result<Option<u32>, CtlError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let value: u32 = raw.parse().map_err(|_| {
        CtlError::Cli(format!(
            "metrics history: ожидается целое число 1..=500, получено «{raw}»"
        ))
    })?;
    if !(1..=500).contains(&value) {
        return Err(CtlError::Cli(
            "metrics history: лимит должен быть в диапазоне 1..=500".to_owned(),
        ));
    }
    Ok(Some(value))
}

fn parse_metrics_compare_args(
    args: &[String],
    command: &str,
) -> Result<(String, String), CtlError> {
    if args.len() != 2 {
        return Err(CtlError::Cli(format!(
            "использование: {command} <a> <b> (id запусков или latest)"
        )));
    }
    if args.iter().any(|value| value.trim().is_empty()) {
        return Err(CtlError::Cli(
            "metrics compare: идентификаторы не должны быть пустыми".to_owned(),
        ));
    }
    Ok((args[0].clone(), args[1].clone()))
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

    /// Ожидает следующее событие (любое) в течение `timeout`; возвращает
    /// `(method, params)`. Используется потоковыми командами (`metrics.run`).
    fn wait_event(&mut self, timeout: Duration) -> Result<(String, Value), CtlError> {
        let _ = timeout;
        Err(CtlError::Protocol(
            "транспорт не поддерживает ожидание событий".to_owned(),
        ))
    }

    /// Сбрасывает накопленные события перед новым потоковым запросом.
    fn clear_pending_events(&mut self) {}
}

/// Реализация транспорта поверх named pipe (`perehod-win`).
pub struct PipeCtlClient {
    pipe_name: String,
    client: Option<PipeClient>,
    next_id: u64,
    pending_events: VecDeque<(String, Value)>,
}

impl PipeCtlClient {
    /// Создаёт клиент (подключение — лениво при первом запросе).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            client: None,
            next_id: 0,
            pending_events: VecDeque::new(),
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
        self.ensure_connected()?
            .send_line(&line)
            .map_err(|error| CtlError::Io(error.to_string()))?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(CtlError::Io("таймаут ожидания ответа службы".to_owned()));
            }
            let line = self
                .ensure_connected()?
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
                // События копим, чтобы потоковые команды не теряли их, если
                // они пришли раньше ответа на запрос (`metrics.result` и т.п.).
                self.pending_events
                    .push_back((incoming.method, incoming.params));
                continue;
            }
            if incoming.kind != EnvelopeKind::Resp || incoming.id != id {
                continue;
            }
            return parse_response_params(incoming.params);
        }
    }

    fn wait_event(&mut self, timeout: Duration) -> Result<(String, Value), CtlError> {
        if let Some(event) = self.pending_events.pop_front() {
            return Ok(event);
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(CtlError::Io("таймаут ожидания события службы".to_owned()));
            }
            let line = {
                let client = self.ensure_connected()?;
                client
                    .recv_line(remaining)
                    .map_err(|error| CtlError::Io(error.to_string()))?
            };
            let Some(line) = line else {
                return Err(CtlError::Io("таймаут ожидания события службы".to_owned()));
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
                return Ok((incoming.method, incoming.params));
            }
        }
    }

    fn clear_pending_events(&mut self) {
        self.pending_events.clear();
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
    if let Some(ipv6) = &state.ipv6 {
        writeln!(
            out,
            "IPv6: {} · политика: {} (через DNS-щит: {}) · домены: {}",
            ipv6_working_ru(ipv6.working),
            ipv6_effective_mode_ru(ipv6.effective_mode),
            if ipv6.dns_shield_enabled {
                "вкл"
            } else {
                "выкл"
            },
            ipv6.prefer_ipv4_domains.len()
        )?;
    }
    Ok(())
}

fn scenario_services_text(ids: &[String]) -> String {
    if ids.is_empty() {
        "—".to_owned()
    } else {
        ids.join(", ")
    }
}

fn quic_policy_ru(policy: perehod_common::QuicPolicy) -> &'static str {
    match policy {
        perehod_common::QuicPolicy::Fake => "fake (подмена)",
        perehod_common::QuicPolicy::BlockUdp443 => "block_udp443 (блокировать UDP/443)",
    }
}

fn scenario_name_for(list: &ScenariosListResult, id: &str) -> String {
    list.scenarios
        .iter()
        .find(|scenario| scenario.id == id)
        .map(|scenario| format!("{} ({id})", scenario.name))
        .unwrap_or_else(|| id.to_owned())
}

fn print_scenarios_list(list: &ScenariosListResult, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Текущий сценарий: {}",
        scenario_name_for(list, &list.current)
    )?;
    match &list.previous {
        Some(previous) => writeln!(
            out,
            "Предыдущий сценарий: {}",
            scenario_name_for(list, previous)
        )?,
        None => writeln!(out, "Предыдущий сценарий: —")?,
    }
    writeln!(out, "Сценарии:")?;
    if list.scenarios.is_empty() {
        writeln!(out, "  (нет)")?;
        return Ok(());
    }
    for scenario in &list.scenarios {
        let marker = if scenario.id == list.current {
            "*"
        } else {
            " "
        };
        writeln!(
            out,
            "  {marker} {} ({}) — {}",
            scenario.name, scenario.id, scenario.description
        )?;
        writeln!(
            out,
            "     режим: {}; сервисы: {}; Telegram: {}; QUIC: {}",
            mode_ru(scenario.mode),
            scenario_services_text(&scenario.enabled_services),
            if scenario.telegram_enabled {
                "вкл"
            } else {
                "выкл"
            },
            quic_policy_ru(scenario.quic_policy)
        )?;
    }
    Ok(())
}

fn print_scenario_preview_details(
    preview: &ScenarioPreview,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    if let Some(change) = &preview.scenario_change {
        writeln!(out, "Смена сценария: {} → {}", change.from, change.to)?;
    }
    if let Some(change) = &preview.mode_change {
        writeln!(
            out,
            "Режим: {} → {}",
            mode_ru(change.from),
            mode_ru(change.to)
        )?;
    } else {
        writeln!(out, "Режим: {}", mode_ru(preview.scenario.mode))?;
    }
    writeln!(
        out,
        "Будут включены: {}",
        scenario_services_text(&preview.services_enable)
    )?;
    writeln!(
        out,
        "Будут выключены: {}",
        scenario_services_text(&preview.services_disable)
    )?;
    let telegram = match preview.telegram_enabled_change {
        Some(true) => "включится",
        Some(false) => "выключится",
        None => "без изменений",
    };
    writeln!(out, "Telegram: {telegram}")?;
    let quic = match &preview.quic_policy_change {
        Some(change) => format!(
            "{} → {}",
            quic_policy_ru(change.from),
            quic_policy_ru(change.to)
        ),
        None => "без изменений".to_owned(),
    };
    writeln!(out, "QUIC: {quic}")?;
    if let Some(change) = &preview.app_filter_change {
        if change.to.enabled {
            writeln!(
                out,
                "Фильтр приложений: включится ({}; процессов: {})",
                app_filter_mode_ru(change.to.mode),
                change.to.processes.len()
            )?;
        } else {
            writeln!(out, "Фильтр приложений: выключится")?;
        }
    }
    writeln!(out, "{}", preview.preserved_note)?;
    for note in &preview.notes {
        writeln!(out, "Примечание: {note}")?;
    }
    for recommendation in &preview.recommendations {
        writeln!(out, "Рекомендация: {recommendation}")?;
    }
    Ok(())
}

fn print_scenario_preview(preview: &ScenarioPreview, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Сценарий: {} ({}) — {}",
        preview.scenario.name, preview.scenario.id, preview.scenario.description
    )?;
    print_scenario_preview_details(preview, out)
}

fn print_scenario_apply(applied: &ScenarioApplyResult, out: &mut dyn Write) -> std::io::Result<()> {
    if applied.changed {
        writeln!(
            out,
            "Сценарий применён: {} ({})",
            applied.preview.scenario.name, applied.current
        )?;
    } else {
        writeln!(
            out,
            "Сценарий уже применён: {} ({}) — изменений нет",
            applied.preview.scenario.name, applied.current
        )?;
    }
    writeln!(out, "Текущий сценарий: {}", applied.current)?;
    match &applied.previous {
        Some(previous) => writeln!(out, "Предыдущий сценарий: {previous}")?,
        None => writeln!(out, "Предыдущий сценарий: —")?,
    }
    if applied.changed {
        writeln!(out, "Изменения:")?;
        print_scenario_preview_details(&applied.preview, out)?;
    }
    Ok(())
}

fn app_filter_mode_ru(mode: AppFilterMode) -> &'static str {
    match mode {
        AppFilterMode::Exclude => "исключить из обхода DPI",
        AppFilterMode::Only => "только выбранные приложения",
    }
}

fn print_app_filter_status(
    status: &AppFilterStatusResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    if status.supported {
        match &status.engine_version {
            Some(version) => writeln!(out, "Фильтр приложений: поддерживается (winws2 {version})")?,
            None => writeln!(out, "Фильтр приложений: поддерживается")?,
        }
    } else {
        writeln!(
            out,
            "Фильтр приложений: не поддерживается — движок winws2 не поддерживает applist, обновите движки"
        )?;
    }
    writeln!(
        out,
        "Состояние: {} · режим: {} · процессов: {}",
        if status.enabled {
            "включён"
        } else {
            "выключен"
        },
        app_filter_mode_ru(status.mode),
        status.processes.len()
    )?;
    if !status.processes.is_empty() {
        writeln!(out, "Процессы: {}", status.processes.join(", "))?;
    }
    Ok(())
}

fn print_app_filter_presets(
    status: &AppFilterStatusResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    writeln!(out, "Пресеты приложений ({}):", status.presets.len())?;
    for preset in &status.presets {
        if preset.processes.is_empty() {
            writeln!(
                out,
                "  {} ({}): пустой список — укажите свои процессы",
                preset.name, preset.id
            )?;
        } else {
            writeln!(
                out,
                "  {} ({}): {}",
                preset.name,
                preset.id,
                preset.processes.join(", ")
            )?;
        }
    }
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
            if let Some(score) = pick.score {
                match pick.score_v2 {
                    Some(score_v2) => {
                        parts.push(format!("score {score:.3}, score_v2 {score_v2:.3}"));
                    }
                    None => parts.push(format!("score {score:.3}")),
                }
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

fn measurement_kind_ru(kind: MeasurementKind) -> &'static str {
    match kind {
        MeasurementKind::Quick => "быстрая проверка",
        MeasurementKind::Full => "полная",
        MeasurementKind::PingOnly => "только пинг",
        MeasurementKind::SpeedOnly => "только скорость",
        MeasurementKind::DnsOnly => "только DNS",
        MeasurementKind::RouteOnly => "только маршрут",
        MeasurementKind::AbCompare => "сравнение A/B",
    }
}

fn print_metrics_state(state: &MetricsGetStateResult, out: &mut dyn Write) -> std::io::Result<()> {
    let Some(run) = &state.latest else {
        writeln!(out, "Замеров пока нет")?;
        return Ok(());
    };
    writeln!(
        out,
        "Последний замер: {} ({}, {})",
        run.id,
        run.at,
        measurement_kind_ru(run.kind)
    )?;
    let quality = state.quality.as_ref().or(run.quality.as_ref());
    if let Some(quality) = quality {
        writeln!(out, "Оценка качества: {:.1}/10", quality.total)?;
        let c = &quality.components;
        let mut parts: Vec<String> = Vec::new();
        if let Some(value) = c.ping {
            parts.push(format!("пинг {:.0}%", value * 100.0));
        }
        if let Some(value) = c.jitter {
            parts.push(format!("джиттер {:.0}%", value * 100.0));
        }
        if let Some(value) = c.speed {
            parts.push(format!("скорость {:.0}%", value * 100.0));
        }
        if let Some(value) = c.stability {
            parts.push(format!("стабильность {:.0}%", value * 100.0));
        }
        if !parts.is_empty() {
            writeln!(out, "  Составляющие: {}", parts.join(", "))?;
        }
    }
    print_run_body(run, out)
}

fn print_run_body(run: &MeasurementRunSummary, out: &mut dyn Write) -> std::io::Result<()> {
    if !run.ping.is_empty() {
        writeln!(out, "Пинг ({}):", run.ping.len())?;
        for series in &run.ping {
            writeln!(
                out,
                "  {:<20} {:<3} p50 {:.1} мс, avg {:.1} мс, p95 {:.1} мс, джиттер {:.1} мс, потери {:.1}% ({}/{})",
                series.target,
                series.family.as_str(),
                series.rtt_ms.p50,
                series.rtt_ms.avg,
                series.rtt_ms.p95,
                series.jitter_ms,
                series.loss_pct,
                series.recv,
                series.sent
            )?;
        }
    }
    if let Some(speed) = &run.speed {
        let up = speed
            .up_mbps
            .map(|value| format!("{value:.1}"))
            .unwrap_or_else(|| "—".to_owned());
        if speed.endpoint.is_empty() {
            writeln!(
                out,
                "Скорость: ↓ {:.1} Мбит/с, ↑ {} Мбит/с",
                speed.down_mbps, up
            )?;
        } else {
            writeln!(
                out,
                "Скорость: ↓ {:.1} Мбит/с, ↑ {} Мбит/с (эндпоинт: {})",
                speed.down_mbps, up, speed.endpoint
            )?;
        }
        if let Some(delta) = speed.bufferbloat_delta_ms {
            let grade = speed
                .grade
                .map(|grade| format!(", grade {}", grade.as_str()))
                .unwrap_or_default();
            writeln!(out, "  Bufferbloat: {delta:+.1} мс{grade}")?;
        }
    }
    if !run.dns.is_empty() {
        writeln!(out, "DNS ({}):", run.dns.len())?;
        print_dns_entries(&run.dns, out)?;
    }
    if let Some(mtu) = &run.mtu {
        let iface = mtu
            .iface_mtu
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".to_owned());
        let recommended = mtu
            .recommended
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".to_owned());
        writeln!(out, "MTU: интерфейс {iface}, рекомендуется {recommended}")?;
        for (target, pmtu) in &mtu.pmtu_by_target {
            writeln!(out, "  {target}: {pmtu}")?;
        }
    }
    if let Some(trace) = &run.trace {
        writeln!(
            out,
            "Маршрут до {} ({} хопов)",
            trace.target,
            trace.hops.len()
        )?;
        if let Some(note) = &trace.note {
            writeln!(out, "  {note}")?;
        }
        for hop in trace.hops.iter().take(32) {
            let addr = hop.addr.as_deref().unwrap_or("*");
            let rtt = hop
                .rtt_ms
                .map(|value| format!("{value:.1} мс"))
                .unwrap_or_else(|| "—".to_owned());
            writeln!(out, "  {:>3}  {:<16} {}", hop.ttl, addr, rtt)?;
        }
    }
    for note in &run.notes {
        writeln!(out, "  ! {note}")?;
    }
    Ok(())
}

fn print_dns_entries(
    entries: &[perehod_common::DnsBenchEntry],
    out: &mut dyn Write,
) -> std::io::Result<()> {
    for entry in entries {
        let p50 = entry
            .p50_ms
            .map(|value| format!("{value:.1} мс"))
            .unwrap_or_else(|| "—".to_owned());
        let status = if entry.ok { "OK" } else { "FAIL" };
        let mut flags: Vec<&str> = Vec::new();
        if entry.mismatch {
            flags.push("не совпадает");
        }
        if entry.spoof_suspect {
            flags.push("подмена?");
        }
        if let Some(error) = entry.error.as_deref() {
            flags.push(error);
        }
        let flags = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join("; "))
        };
        writeln!(
            out,
            "  {:<24} {:<6} {:<4} p50 {}{flags}",
            entry.resolver,
            entry.kind.as_str(),
            status,
            p50
        )?;
    }
    Ok(())
}

fn print_measured_run(run: &MeasurementRunSummary, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Замер {} завершён: {} ({})",
        run.id,
        measurement_kind_ru(run.kind),
        run.at
    )?;
    print_run_body(run, out)
}

fn print_ping_series(host: &str, series: &PingSeries, out: &mut dyn Write) -> std::io::Result<()> {
    let transport = series.kind.as_deref().unwrap_or("—");
    writeln!(
        out,
        "Пинг {host} ({transport}, {}): min {:.1} мс, avg {:.1} мс, p50 {:.1} мс, p95 {:.1} мс, джиттер {:.1} мс, потери {:.1}% ({}/{})",
        series.family.as_str(),
        series.rtt_ms.min,
        series.rtt_ms.avg,
        series.rtt_ms.p50,
        series.rtt_ms.p95,
        series.jitter_ms,
        series.loss_pct,
        series.recv,
        series.sent
    )
}

fn measurement_stage_ru(stage: &str) -> &str {
    match stage {
        "ping" => "пинг",
        "speed" => "скорость",
        "dns" => "DNS",
        "mtu" => "MTU",
        "route" => "маршрут",
        "quality" => "качество",
        "done" => "готово",
        "error" => "ошибка",
        other => other,
    }
}

fn print_json_result<T: serde::Serialize>(result: &T, out: &mut dyn Write) {
    let text = serde_json::to_string_pretty(&json!({"ok": true, "result": result}))
        .unwrap_or_else(|_| "{\"ok\":true}".to_owned());
    writeln!(out, "{text}").ok();
}

fn metrics_event_timeout(options: &Options) -> Duration {
    command_timeout(options)
}

fn run_and_wait_metrics<C: CtlTransport>(
    client: &mut C,
    params: MetricsRunParams,
    timeout: Duration,
    json_output: bool,
    out: &mut dyn Write,
) -> Result<MeasurementRunSummary, CtlError> {
    client.clear_pending_events();
    client.request(
        methods::SUBSCRIBE,
        json!(SubscribeParams {
            topics: vec![SubscribeTopic::Metrics],
        }),
        timeout,
    )?;
    let result = client.request(methods::METRICS_RUN, json!(params), timeout)?;
    let started: MetricsRunResult = from_value(result, "metrics.run")?;
    let job_id = started.job_id;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CtlError::Io(
                "таймаут ожидания результата замера".to_owned(),
            ));
        }
        let (method, payload) = client.wait_event(remaining)?;
        match method.as_str() {
            events::METRICS_PROGRESS => {
                if let Ok(progress) = serde_json::from_value::<MetricsProgressEvent>(payload) {
                    if progress.job_id == job_id && !json_output {
                        let _ = writeln!(
                            out,
                            "  {} — {}%",
                            measurement_stage_ru(&progress.stage),
                            progress.percent
                        );
                    }
                }
            }
            events::METRICS_RESULT => {
                let event: MetricsResultEvent = from_value(payload, "metrics.result")?;
                return Ok(event.run);
            }
            events::METRICS_ERROR => {
                let event: MetricsErrorEvent = from_value(payload, "metrics.error")?;
                if event.job_id == job_id || event.job_id.is_empty() {
                    return Err(CtlError::Daemon {
                        code: "metrics_failed".to_owned(),
                        message: event.message,
                        detail_code: None,
                    });
                }
            }
            _ => {}
        }
    }
}

fn run_measure<C: CtlTransport>(
    client: &mut C,
    suite: MetricsSuite,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = metrics_event_timeout(options);
    let run = run_and_wait_metrics(
        client,
        MetricsRunParams {
            suite,
            targets: None,
            samples: None,
        },
        timeout,
        options.json,
        out,
    )?;
    if options.json {
        print_json_result(&run, out);
    } else {
        print_measured_run(&run, out).ok();
    }
    Ok(())
}

fn ping_target_string(host: &str, port: Option<u16>) -> String {
    match port {
        None => host.to_owned(),
        Some(port) => {
            if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

fn run_ping<C: CtlTransport>(
    client: &mut C,
    host: &str,
    port: Option<u16>,
    count: Option<u32>,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = metrics_event_timeout(options);
    let target = ping_target_string(host, port);
    let run = run_and_wait_metrics(
        client,
        MetricsRunParams {
            suite: MetricsSuite::Ping,
            targets: Some(vec![target]),
            samples: count,
        },
        timeout,
        options.json,
        out,
    )?;
    let series = run
        .ping
        .iter()
        .find(|series| series.target == "custom-1")
        .or_else(|| run.ping.first())
        .cloned()
        .ok_or_else(|| CtlError::Daemon {
            code: "no_data".to_owned(),
            message: "замер пинга не вернул ни одной серии".to_owned(),
            detail_code: None,
        })?;
    if options.json {
        print_json_result(&series, out);
    } else {
        print_ping_series(host, &series, out).ok();
    }
    Ok(())
}

fn run_dns_benchmark_ipc<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = command_timeout(options);
    let result = client.request(
        methods::DNS_BENCHMARK,
        json!(DnsBenchmarkParams {}),
        timeout,
    )?;
    if options.json {
        print_json_result(&result, out);
        return Ok(());
    }
    let bench: DnsBenchmarkResult = from_value(result, "dns.benchmark")?;
    writeln!(
        out,
        "DNS-бенчмарк (dns.benchmark): {} записей:",
        bench.entries.len()
    )
    .ok();
    print_dns_entries(&bench.entries, out).ok();
    Ok(())
}

fn print_passport_get(result: &PassportGetResult, out: &mut dyn Write) -> std::io::Result<()> {
    match &result.report {
        Some(report) => {
            write!(out, "{}", perehod_common::render_passport_txt(report))?;
        }
        None => {
            writeln!(
                out,
                "Паспорт для текущей сети ещё не построен — выполните: perehod-ctl passport scan"
            )?;
        }
    }
    if !result.history.is_empty() {
        writeln!(out)?;
        writeln!(out, "История паспортов сети ({}):", result.history.len())?;
        for entry in &result.history {
            writeln!(
                out,
                "  {} — {} — {} — работает {}, DPI {}, IP-блок {}, IPv6 {}",
                entry.id,
                entry.generated_at,
                if entry.fast {
                    "быстрый"
                } else {
                    "полный"
                },
                entry.summary.direct_ok,
                entry.summary.dpi_bypass,
                entry.summary.blocked_ip,
                entry.summary.broken_ipv6
            )?;
        }
    }
    Ok(())
}

fn run_passport_scan<C: CtlTransport>(
    client: &mut C,
    fast: bool,
    include_custom: bool,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = command_timeout(options);
    client.clear_pending_events();
    client.request(
        methods::SUBSCRIBE,
        json!(SubscribeParams {
            topics: vec![SubscribeTopic::Passport],
        }),
        timeout,
    )?;
    let result = client.request(
        methods::PASSPORT_SCAN,
        json!(PassportScanParams {
            include_custom,
            fast,
        }),
        timeout,
    )?;
    let started: PassportScanResult = from_value(result, "passport.scan")?;
    let job_id = started.job_id;
    if !options.json {
        let _ = writeln!(
            out,
            "Паспорт сети: проверяем цели ({})…",
            if fast {
                "быстрый режим"
            } else {
                "полный режим"
            }
        );
    }
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CtlError::Io(
                "таймаут ожидания результата паспорта".to_owned(),
            ));
        }
        let (method, payload) = client.wait_event(remaining)?;
        match method.as_str() {
            events::PASSPORT_PROGRESS => {
                if let Ok(progress) = serde_json::from_value::<PassportProgressEvent>(payload) {
                    if progress.job_id == job_id && !options.json {
                        let _ = writeln!(
                            out,
                            "  {} — {}/{} ({}%)",
                            passport_stage_ru(&progress.stage),
                            progress.done,
                            progress.total,
                            progress.percent
                        );
                    }
                }
            }
            events::PASSPORT_RESULT => {
                let event: PassportResultEvent = from_value(payload, "passport.result")?;
                if options.json {
                    print_json_result(&event.report, out);
                } else {
                    write!(
                        out,
                        "{}",
                        perehod_common::render_passport_txt(&event.report)
                    )
                    .ok();
                }
                return Ok(());
            }
            events::PASSPORT_ERROR => {
                let event: PassportErrorEvent = from_value(payload, "passport.error")?;
                if event.job_id == job_id || event.job_id.is_empty() {
                    return Err(CtlError::Daemon {
                        code: "passport_failed".to_owned(),
                        message: event.message,
                        detail_code: None,
                    });
                }
            }
            _ => {}
        }
    }
}

fn passport_stage_ru(stage: &str) -> &str {
    match stage {
        "classify" => "классификация целей",
        "done" => "готово",
        "error" => "ошибка",
        other => other,
    }
}

fn run_passport_export<C: CtlTransport>(
    client: &mut C,
    format: PassportExportFormat,
    out_path: Option<&Path>,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = command_timeout(options);
    let result = client.request(
        methods::PASSPORT_EXPORT,
        json!(PassportExportParams { format }),
        timeout,
    )?;
    let export: PassportExportResult = from_value(result, "passport.export")?;
    match out_path {
        Some(path) => {
            write_secret_file_atomic(path, &export.content)?;
            if options.json {
                print_json_result(
                    &json!({
                        "path": path.display().to_string(),
                        "format": export.format,
                        "filename": export.filename,
                        "bytes": export.content.len(),
                    }),
                    out,
                );
            } else {
                let _ = writeln!(
                    out,
                    "Паспорт сохранён: {} ({}, {} байт)",
                    path.display(),
                    export.format,
                    export.content.len()
                );
            }
        }
        None => {
            write!(out, "{}", export.content).ok();
            if !export.content.ends_with('\n') {
                writeln!(out).ok();
            }
        }
    }
    Ok(())
}

fn print_poison_result(
    result: &perehod_common::PoisonCheckResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let verdict = if result.spoofed {
        "обнаружена подмена DNS".to_owned()
    } else if result.mismatches > 0 {
        format!(
            "подмена не обнаружена (расхождений с DoH: {} — информационно)",
            result.mismatches
        )
    } else if result.error.is_some() {
        "проверка не завершена".to_owned()
    } else {
        "подмена не обнаружена (ответы совпадают с DoH)".to_owned()
    };
    writeln!(out, "Проверка подмены: {verdict} ({})", result.checked_at)?;
    for detail in &result.details {
        writeln!(out, "  - {detail}")?;
    }
    if let Some(error) = &result.error {
        writeln!(out, "  ошибка: {error}")?;
    }
    Ok(())
}

fn dns_state_ru(state: perehod_common::DnsShieldState) -> &'static str {
    match state {
        perehod_common::DnsShieldState::Off => "выключен",
        perehod_common::DnsShieldState::Starting => "запускается",
        perehod_common::DnsShieldState::Running => "работает",
        perehod_common::DnsShieldState::Degraded => "работает с системным резолвером (деградация)",
        perehod_common::DnsShieldState::Error => "ошибка",
    }
}

fn ipv6_mode_ru(mode: Ipv6Mode) -> &'static str {
    match mode {
        Ipv6Mode::Auto => "авто",
        Ipv6Mode::System => "системный",
        Ipv6Mode::PreferIpv4 => "prefer_ipv4",
    }
}

fn ipv6_effective_mode_ru(mode: perehod_common::Ipv6EffectiveMode) -> &'static str {
    match mode {
        perehod_common::Ipv6EffectiveMode::System => "system",
        perehod_common::Ipv6EffectiveMode::PreferIpv4 => "prefer_ipv4",
    }
}

fn ipv6_working_ru(working: Option<bool>) -> &'static str {
    match working {
        Some(true) => "работает",
        Some(false) => "сломан (Teredo/global без связи)",
        None => "не обнаружен / не проверялся",
    }
}

fn print_ipv6_status(status: &Ipv6StatusView, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "IPv6 в сети: {} (глобальный адрес: {})",
        ipv6_working_ru(status.working),
        if status.global { "есть" } else { "нет" }
    )?;
    writeln!(
        out,
        "Политика: {} (эффективно: {})",
        ipv6_mode_ru(status.mode),
        ipv6_effective_mode_ru(status.effective_mode)
    )?;
    writeln!(
        out,
        "DNS-щит: {}",
        if status.dns_shield_enabled {
            "включён"
        } else {
            "выключен"
        }
    )?;
    if status.prefer_ipv4_domains.is_empty() {
        writeln!(out, "Домены AAAA-политики: —")?;
    } else {
        writeln!(
            out,
            "Домены AAAA-политики ({}): {}",
            status.prefer_ipv4_domains.len(),
            status.prefer_ipv4_domains.join(", ")
        )?;
    }
    if let Some(hint) = &status.hint {
        writeln!(out, "Подсказка: {hint}")?;
    }
    Ok(())
}

fn print_dns_status(status: &DnsStatusView, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "DNS-щит: {} ({})",
        if status.enabled {
            "включён"
        } else {
            "выключен"
        },
        dns_state_ru(status.state)
    )?;
    if let Some(addr) = &status.listen_addr {
        writeln!(out, "  Адрес резолвера: {addr}")?;
    }
    writeln!(
        out,
        "  Апстримы: {}",
        if status.upstreams.is_empty() {
            "—".to_owned()
        } else {
            status.upstreams.join(", ")
        }
    )?;
    writeln!(
        out,
        "  Кэш: записей {} · попаданий {} · промахов {}",
        status.cache_entries, status.cache_hits, status.cache_misses
    )?;
    if !status.prefer_ipv4_domains.is_empty() {
        writeln!(
            out,
            "  IPv4-first домены: {}",
            status.prefer_ipv4_domains.join(", ")
        )?;
    }
    if let Some(poison) = &status.poison {
        print_poison_result(poison, out)?;
    }
    if let Some(error) = &status.last_error {
        writeln!(out, "  Ошибка: {error}")?;
    }
    Ok(())
}

fn run_dns_bench<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = metrics_event_timeout(options);
    let run = run_and_wait_metrics(
        client,
        MetricsRunParams {
            suite: MetricsSuite::Dns,
            targets: None,
            samples: None,
        },
        timeout,
        options.json,
        out,
    )?;
    if options.json {
        print_json_result(&run, out);
    } else {
        writeln!(out, "DNS-бенчмарк завершён ({} записей):", run.dns.len()).ok();
        print_dns_entries(&run.dns, out).ok();
        for note in &run.notes {
            writeln!(out, "  ! {note}").ok();
        }
    }
    Ok(())
}

fn print_metrics_history(
    history: &MetricsHistoryResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    if history.runs.is_empty() {
        writeln!(out, "Замеров нет")?;
        return Ok(());
    }
    writeln!(out, "История замеров ({}):", history.runs.len())?;
    for run in &history.runs {
        let mut parts: Vec<String> = vec![
            run.id.clone(),
            run.at.clone(),
            measurement_kind_ru(run.kind).to_owned(),
        ];
        if let Some(quality) = &run.quality {
            parts.push(format!("оценка {:.1}/10", quality.total));
        }
        if let Some(series) = run.ping.first() {
            parts.push(format!("пинг p50 {:.1} мс", series.rtt_ms.p50));
        }
        if let Some(speed) = &run.speed {
            parts.push(format!("скорость ↓ {:.1} Мбит/с", speed.down_mbps));
        }
        writeln!(out, "  {}", parts.join(" | "))?;
    }
    Ok(())
}

fn print_metrics_compare(result: &CompareResult, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Вердикт: {} ({})",
        result.verdict.title_ru(),
        result.verdict.as_str()
    )?;
    writeln!(out, "{}", result.summary)?;
    let delta = &result.delta;
    let mut rows: Vec<String> = Vec::new();
    if let Some(value) = delta.ping_p50_ms {
        rows.push(format!("пинг p50 {value:+.1} мс"));
    }
    if let Some(value) = delta.ping_p95_ms {
        rows.push(format!("пинг p95 {value:+.1} мс"));
    }
    if let Some(value) = delta.jitter_ms {
        rows.push(format!("джиттер {value:+.1} мс"));
    }
    if let Some(value) = delta.loss_pct {
        rows.push(format!("потери {value:+.1} п.п."));
    }
    if let Some(value) = delta.down_mbps {
        rows.push(format!("скорость ↓ {value:+.1} Мбит/с"));
    }
    if let Some(value) = delta.up_mbps {
        rows.push(format!("скорость ↑ {value:+.1} Мбит/с"));
    }
    if let Some(value) = delta.bufferbloat_delta_ms {
        rows.push(format!("bufferbloat {value:+.1} мс"));
    }
    if let Some(value) = delta.quality {
        rows.push(format!("оценка {value:+.2}"));
    }
    if !rows.is_empty() {
        writeln!(out, "Изменения (b − a): {}", rows.join(", "))?;
    }
    Ok(())
}

fn optimize_state_ru(state: OptimizeState) -> &'static str {
    match state {
        OptimizeState::Applying => "применяется",
        OptimizeState::PendingKeep => "ждёт подтверждения",
        OptimizeState::Kept => "оставлено",
        OptimizeState::RolledBack => "откачено",
        OptimizeState::RollbackFailed => "откат не удался",
    }
}

fn optimize_outcome_ru(outcome: OptimizeOutcome) -> &'static str {
    match outcome {
        OptimizeOutcome::Kept => "оставлено",
        OptimizeOutcome::RolledBackNoEffect => "эффект не подтверждён — откачено",
        OptimizeOutcome::RolledBackError => "ошибка применения — откачено",
        OptimizeOutcome::RollbackFailed => "откат не удался",
        OptimizeOutcome::RolledBackTimeout => "таймаут — откачено",
        OptimizeOutcome::RolledBackByUser => "возвращено вручную",
    }
}

fn print_optimize_plan(result: &OptimizePlanResult, out: &mut dyn Write) -> std::io::Result<()> {
    if result.proposals.is_empty() {
        writeln!(out, "Рекомендаций нет — всё в порядке.")?;
        return Ok(());
    }
    writeln!(out, "Предложения оптимизации ({}):", result.proposals.len())?;
    for proposal in &result.proposals {
        writeln!(
            out,
            "  {} — {} [{}] (риск: {}, обратимо: {})",
            proposal.id,
            proposal.title,
            proposal.kind,
            proposal.risk.title_ru(),
            if proposal.reversible {
                "да"
            } else {
                "нет"
            }
        )?;
        writeln!(out, "    Причина: {}", proposal.reason)?;
        writeln!(out, "    Ожидаемый эффект: {}", proposal.expected_effect)?;
    }
    Ok(())
}

fn print_optimize_record(record: &OptimizeRecord, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Запись {}: {} [{}]",
        record.id, record.proposal.title, record.proposal.kind
    )?;
    writeln!(
        out,
        "  Состояние: {} ({})",
        optimize_state_ru(record.state),
        record.state
    )?;
    if let Some(outcome) = record.outcome {
        writeln!(
            out,
            "  Исход: {} ({})",
            optimize_outcome_ru(outcome),
            outcome
        )?;
    }
    if let Some(rollback_at) = &record.rollback_at {
        writeln!(out, "  Оставить до: {rollback_at}")?;
    }
    if let Some(confirmed) = record.effect_confirmed {
        writeln!(
            out,
            "  Эффект подтверждён: {}",
            if confirmed { "да" } else { "нет" }
        )?;
    }
    if let Some(summary) = &record.effect_summary {
        writeln!(out, "  Оценка эффекта: {summary}")?;
    }
    if let Some(after_run) = &record.after_run_id {
        writeln!(out, "  Проверочный замер: {after_run}")?;
    }
    if let Some(finished_at) = &record.finished_at {
        writeln!(out, "  Завершено: {finished_at}")?;
    }
    if let Some(error) = &record.error {
        writeln!(out, "  Ошибка: {error}")?;
    }
    Ok(())
}

fn print_optimize_status(
    status: &OptimizeStatusResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    match (&status.record, &status.pending) {
        (None, None) => {
            writeln!(out, "Записей оптимизации нет")?;
        }
        (Some(record), pending) => {
            print_optimize_record(record, out)?;
            if let Some(pending) = pending {
                if pending.id != record.id {
                    writeln!(out, "Ожидающая запись:")?;
                    print_optimize_record(pending, out)?;
                }
            }
        }
        (None, Some(pending)) => {
            writeln!(out, "Ожидающая запись:")?;
            print_optimize_record(pending, out)?;
        }
    }
    Ok(())
}

/// Итог записи `RollbackFailed` → код выхода 4 (остальные исходы — 0, детали в JSON/выводе).
fn check_optimize_record_outcome(record: &OptimizeRecord) -> Result<(), CtlError> {
    if record.state == OptimizeState::RollbackFailed
        || record.outcome == Some(OptimizeOutcome::RollbackFailed)
    {
        return Err(CtlError::Unconfirmed(format!(
            "оптимизация {}: откат не удался{}",
            record.id,
            record
                .error
                .as_deref()
                .map(|error| format!(" ({error})"))
                .unwrap_or_default()
        )));
    }
    Ok(())
}

fn command_timeout(options: &Options) -> Duration {
    if let Some(timeout) = options.timeout {
        return timeout;
    }
    match &options.command {
        Command::Probe { .. } => Duration::from_secs(90),
        Command::Diagnose { .. } => Duration::from_secs(20),
        Command::Report => Duration::from_secs(30),
        Command::Measure { suite } => Duration::from_secs(match suite {
            MetricsSuite::Quick => 35,
            MetricsSuite::Full => 80,
            MetricsSuite::Ping => 30,
            MetricsSuite::Speed => 30,
            MetricsSuite::Dns => 25,
            MetricsSuite::Route => 30,
            MetricsSuite::Ab => 40,
        }),
        Command::Ping { .. } => Duration::from_secs(30),
        Command::DnsBench | Command::DnsBenchmark => Duration::from_secs(25),
        Command::StrategyRecompose { .. } => Duration::from_secs(60),
        Command::PassportScan { fast, .. } => Duration::from_secs(if *fast { 70 } else { 150 }),
        _ => Duration::from_secs(15),
    }
}

fn write_secret_file_atomic(path: &Path, content: &str) -> Result<(), CtlError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                CtlError::File(format!(
                    "не удалось создать каталог {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(MOBILE_EXPORT_DEFAULT_FILENAME);
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}-{n}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
        .map_err(|error| CtlError::File(format!("не удалось записать {}: {error}", path.display())))
}

fn run_mobile_export<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    requested_out: Option<&Path>,
    force: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CtlError> {
    let target = requested_out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(MOBILE_EXPORT_DEFAULT_FILENAME));
    if target.exists() && !force {
        return Err(CtlError::Cli(format!(
            "файл {} уже существует — укажите --force для перезаписи",
            target.display()
        )));
    }
    let timeout = command_timeout(options);
    let result = client.request(
        methods::MOBILE_EXPORT_PROFILE,
        json!(EmptyParams {}),
        timeout,
    )?;
    let export: MobileExportResult = from_value(result, "mobile.export_profile")?;
    write_secret_file_atomic(&target, &export.config_json)?;
    let _ = writeln!(err, "{MOBILE_EXPORT_WARNING}");
    let filename = target
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .unwrap_or_else(|| export.filename.clone());
    if options.json {
        // Только метаданные: config_json (секреты) в stdout не печатается.
        print_json_result(
            &json!({
                "path": target.display().to_string(),
                "filename": filename,
                "servers_count": export.servers_count,
                "proxy_domains_count": export.proxy_domains_count,
            }),
            out,
        );
    } else {
        let _ = writeln!(out, "Мобильный профиль сохранён: {}", target.display());
        let _ = writeln!(
            out,
            "Серверов: {}, proxy-доменов: {}",
            export.servers_count, export.proxy_domains_count
        );
    }
    Ok(())
}

/// Загружает `StrategyRecipe` из inline JSON или файла по пути.
pub fn load_strategy_recipe(source: &str) -> Result<StrategyRecipe, CtlError> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err(CtlError::Cli(
            "strategy preview: пустой путь/JSON рецепта".to_owned(),
        ));
    }
    let text = if trimmed.starts_with('{') {
        trimmed.to_owned()
    } else {
        fs::read_to_string(trimmed).map_err(|error| {
            CtlError::Cli(format!(
                "strategy preview: не удалось прочитать файл «{trimmed}»: {error}"
            ))
        })?
    };
    serde_json::from_str::<StrategyRecipe>(&text).map_err(|error| {
        CtlError::Cli(format!(
            "strategy preview: некорректный JSON рецепта: {error}"
        ))
    })
}

fn priority_ru(priority: perehod_common::FragmentPriority) -> &'static str {
    match priority {
        perehod_common::FragmentPriority::High => "high",
        perehod_common::FragmentPriority::Normal => "normal",
        perehod_common::FragmentPriority::Low => "low",
    }
}

fn print_strategy_fragments(
    result: &StrategyFragmentsResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    writeln!(out, "Фрагменты правил: {}", result.fragments.len())?;
    for fragment in &result.fragments {
        writeln!(
            out,
            "  [{}] {} — {}",
            priority_ru(fragment.priority),
            fragment.id,
            fragment.title
        )?;
        writeln!(
            out,
            "     сервисы: {}; теги: {}; источник: {}",
            if fragment.for_services.is_empty() {
                "—".to_owned()
            } else {
                fragment.for_services.join(", ")
            },
            if fragment.tags.is_empty() {
                "—".to_owned()
            } else {
                fragment.tags.join(", ")
            },
            fragment.provenance
        )?;
    }
    Ok(())
}

fn print_strategy_preview(
    preview: &StrategyPreviewResult,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    writeln!(out, "Профиль: {}", preview.profile_id)?;
    writeln!(out, "Название: {}", preview.profile.title)?;
    writeln!(
        out,
        "Сервисы: {}",
        if preview.profile.for_services.is_empty() {
            "—".to_owned()
        } else {
            preview.profile.for_services.join(", ")
        }
    )?;
    writeln!(
        out,
        "Фрагменты ({}): {}",
        preview.fragment_ids.len(),
        if preview.fragment_ids.is_empty() {
            "—".to_owned()
        } else {
            preview.fragment_ids.join(", ")
        }
    )?;
    match preview.best_score_v2.filter(|value| value.is_finite()) {
        Some(score) => writeln!(out, "score_v2 из истории: {score:.2}")?,
        None => writeln!(out, "score_v2 из истории: —")?,
    }
    if preview.warnings.is_empty() {
        writeln!(out, "Предупреждения: нет")?;
    } else {
        writeln!(out, "Предупреждения ({}):", preview.warnings.len())?;
        for warning in &preview.warnings {
            writeln!(out, "  - {warning}")?;
        }
    }
    writeln!(out, "Аргументы winws2 ({}):", preview.argv.len())?;
    for arg in preview.argv.iter().take(20) {
        writeln!(out, "  {arg}")?;
    }
    if preview.argv.len() > 20 {
        writeln!(out, "  … ещё {}", preview.argv.len() - 20)?;
    }
    Ok(())
}

fn pick_state_snake(state: PickProgressState) -> &'static str {
    match state {
        PickProgressState::Running => "running",
        PickProgressState::Done => "done",
        PickProgressState::Cancelled => "cancelled",
        PickProgressState::Failed => "failed",
    }
}

fn active_strategy_from_state(state: &GetStateResult) -> Option<String> {
    state
        .services
        .iter()
        .filter(|service| service.enabled)
        .find_map(|service| match &service.runtime {
            ServiceRuntime::Dpi { strategy_id } if !strategy_id.trim().is_empty() => {
                Some(strategy_id.trim().to_owned())
            }
            _ => None,
        })
        .or_else(|| {
            state
                .strategy_composition
                .as_ref()
                .and_then(|composition| composition.strategy_id.clone())
        })
}

fn run_strategy_recompose<C: CtlTransport>(
    client: &mut C,
    targets: &[String],
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let timeout = command_timeout(options);
    let params = StrategyRecomposeParams {
        targets: if targets.is_empty() {
            None
        } else {
            Some(targets.to_vec())
        },
    };
    let result = client.request(methods::STRATEGY_RECOMPOSE, json!(params), timeout)?;
    let started: StrategyRecomposeResult = from_value(result, "strategy.recompose")?;
    let job_id = started.job_id;
    if !options.json {
        writeln!(
            out,
            "Пересборка стратегии запущена (job {job_id}), ожидаем завершения…"
        )
        .ok();
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut last_progress = String::new();
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CtlError::Io(
                "таймаут ожидания пересборки стратегии".to_owned(),
            ));
        }
        let request_timeout = remaining.min(Duration::from_secs(15));
        let state_value =
            client.request(methods::GET_STATE, json!(EmptyParams {}), request_timeout)?;
        let state: GetStateResult = from_value(state_value, "get_state")?;
        if let Some(pick) = state.pick.as_ref().filter(|pick| pick.job_id == job_id) {
            if pick.state == PickProgressState::Running {
                if !options.json {
                    let line = pick_progress_ru(pick);
                    if line != last_progress {
                        writeln!(out, "{line}").ok();
                        last_progress = line;
                    }
                }
            } else {
                let strategy_id = pick
                    .candidate_id
                    .clone()
                    .or_else(|| active_strategy_from_state(&state));
                if pick.state == PickProgressState::Done {
                    if options.json {
                        print_json_result(
                            &json!({
                                "job_id": job_id,
                                "state": pick_state_snake(pick.state),
                                "message": pick.message,
                                "strategy_id": strategy_id,
                                "score": pick.score,
                                "score_v2": pick.score_v2,
                                "composition": state.strategy_composition,
                            }),
                            out,
                        );
                    } else {
                        writeln!(out, "{}", pick_progress_ru(pick)).ok();
                        if let Some(strategy) = &strategy_id {
                            writeln!(out, "Активная стратегия: {strategy}").ok();
                        }
                        if let Some(composition) = &state.strategy_composition {
                            writeln!(
                                out,
                                "Состав: {}",
                                if composition.fragments.is_empty() {
                                    "—".to_owned()
                                } else {
                                    composition.fragments.join(", ")
                                }
                            )
                            .ok();
                        }
                    }
                    return Ok(());
                }
                let code = if pick.state == PickProgressState::Cancelled {
                    "recompose_cancelled"
                } else {
                    "recompose_failed"
                };
                let message = pick.message.clone().unwrap_or_else(|| match pick.state {
                    PickProgressState::Cancelled => "пересборка стратегии отменена".to_owned(),
                    _ => "пересборка стратегии не удалась".to_owned(),
                });
                return Err(CtlError::Daemon {
                    code: code.to_owned(),
                    message,
                    detail_code: None,
                });
            }
        }
        let sleep = deadline
            .saturating_duration_since(std::time::Instant::now())
            .min(Duration::from_millis(250));
        if sleep.is_zero() {
            return Err(CtlError::Io(
                "таймаут ожидания пересборки стратегии".to_owned(),
            ));
        }
        std::thread::sleep(sleep);
    }
}

/// Выполняет команду через переданный транспорт и печатает результат
/// (без отдельного потока stderr; предупреждения уходят в переданный `out`).
///
/// Возвращает `Ok(())` при успехе; при ошибке службы/транспорта — `Err`.
pub fn run_with<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let mut sink = std::io::sink();
    run_with_io(client, options, out, &mut sink)
}

/// Как [`run_with`], но с отдельным потоком `err` для предупреждений
/// (например, предупреждение об экспорте профиля с секретами).
pub fn run_with_io<C: CtlTransport>(
    client: &mut C,
    options: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CtlError> {
    if matches!(options.command, Command::Version) {
        writeln!(out, "perehod-ctl {}", env!("CARGO_PKG_VERSION")).ok();
        return Ok(());
    }
    if matches!(options.command, Command::Help) {
        write!(out, "{USAGE}").ok();
        return Ok(());
    }
    match &options.command {
        Command::Measure { suite } => return run_measure(client, *suite, options, out),
        Command::Ping { host, port, count } => {
            return run_ping(client, host, *port, *count, options, out);
        }
        Command::DnsBench => return run_dns_bench(client, options, out),
        Command::DnsBenchmark => return run_dns_benchmark_ipc(client, options, out),
        Command::MobileExport { out: target, force } => {
            return run_mobile_export(client, options, target.as_deref(), *force, out, err);
        }
        Command::StrategyRecompose { targets } => {
            return run_strategy_recompose(client, targets, options, out);
        }
        Command::PassportScan {
            fast,
            include_custom,
        } => {
            return run_passport_scan(client, *fast, *include_custom, options, out);
        }
        Command::PassportExport {
            format,
            out: out_path,
        } => {
            return run_passport_export(client, *format, out_path.as_deref(), options, out);
        }
        _ => {}
    }
    let timeout = command_timeout(options);
    let (method, params): (&str, Value) = match &options.command {
        Command::Version | Command::Help => unreachable!("обработаны выше"),
        Command::Measure { .. }
        | Command::Ping { .. }
        | Command::DnsBench
        | Command::DnsBenchmark
        | Command::MobileExport { .. }
        | Command::StrategyRecompose { .. }
        | Command::PassportScan { .. }
        | Command::PassportExport { .. } => {
            unreachable!("обработаны выше")
        }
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
        Command::ScenarioList => (methods::SCENARIOS_LIST, json!(EmptyParams {})),
        Command::ScenarioPreview { id } => (
            methods::SCENARIOS_PREVIEW,
            json!(ScenarioIdParams { id: id.clone() }),
        ),
        Command::ScenarioApply { id } => (
            methods::SCENARIOS_APPLY,
            json!(ScenarioIdParams { id: id.clone() }),
        ),
        Command::StrategyFragments => (
            methods::STRATEGY_FRAGMENTS,
            json!(perehod_common::StrategyFragmentsParams {}),
        ),
        Command::AppFilterStatus | Command::AppFilterList => {
            (methods::APP_FILTER_STATUS, json!(EmptyParams {}))
        }
        Command::AppFilterSet {
            enabled,
            mode,
            processes,
            preset_id,
        } => (
            methods::APP_FILTER_SET,
            json!(AppFilterSetParams {
                enabled: *enabled,
                mode: *mode,
                processes: processes.clone(),
                preset_id: preset_id.clone(),
            }),
        ),
        Command::StrategyPreview { source } => (
            methods::STRATEGY_PREVIEW,
            json!(StrategyPreviewParams {
                recipe: load_strategy_recipe(source)?,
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
        Command::MetricsState => (methods::METRICS_GET_STATE, json!(EmptyParams {})),
        Command::MetricsHistory { limit } => (
            methods::METRICS_HISTORY,
            json!(MetricsHistoryParams {
                kind: None,
                limit: *limit,
            }),
        ),
        Command::MetricsCompare { a, b } => (
            methods::METRICS_COMPARE,
            json!(MetricsCompareParams {
                a: a.clone(),
                b: b.clone(),
            }),
        ),
        Command::OptimizePlan { run_id } => (
            methods::OPTIMIZE_PLAN,
            json!(OptimizePlanParams {
                run_id: run_id.clone(),
            }),
        ),
        Command::OptimizeApply { proposal_id } => (
            methods::OPTIMIZE_APPLY,
            json!(OptimizeApplyParams {
                proposal_id: proposal_id.clone(),
                confirm: true,
            }),
        ),
        Command::OptimizeKeep { record_id } => (
            methods::OPTIMIZE_KEEP,
            json!(OptimizeRecordParams {
                record_id: record_id.clone(),
            }),
        ),
        Command::OptimizeRollback { record_id } => (
            methods::OPTIMIZE_ROLLBACK,
            json!(OptimizeRecordParams {
                record_id: record_id.clone(),
            }),
        ),
        Command::OptimizeStatus => (methods::OPTIMIZE_STATUS, json!(EmptyParams {})),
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
        Command::Ipv6Status => (methods::IPV6_STATUS, json!(EmptyParams {})),
        Command::Ipv6SetPolicy { mode, domains } => (
            methods::IPV6_SET_POLICY,
            json!(Ipv6SetPolicyParams {
                mode: *mode,
                domains: domains.clone(),
            }),
        ),
        Command::DnsStatus => (methods::DNS_STATUS, json!(EmptyParams {})),
        Command::DnsEnable {
            upstreams,
            prefer_ipv4,
        } => (
            methods::DNS_ENABLE,
            json!(DnsEnableParams {
                upstreams: upstreams.clone(),
                prefer_ipv4_domains: prefer_ipv4.clone(),
            }),
        ),
        Command::DnsDisable => (methods::DNS_DISABLE, json!(DnsDisableParams {})),
        Command::DnsFlush => (methods::DNS_FLUSH, json!(DnsFlushParams {})),
        Command::DnsPoisonCheck => (methods::DNS_POISON_CHECK, json!(DnsPoisonCheckParams {})),
        Command::PassportShow => (methods::PASSPORT_GET, json!(EmptyParams {})),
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
        match &options.command {
            Command::OptimizeApply { .. } => {
                let applied: OptimizeApplyResult = from_value(result, "optimize.apply")?;
                check_optimize_record_outcome(&applied.record)?;
            }
            Command::OptimizeKeep { .. } | Command::OptimizeRollback { .. } => {
                let updated: OptimizeRecordResult = from_value(result, "optimize.keep/rollback")?;
                check_optimize_record_outcome(&updated.record)?;
            }
            _ => {}
        }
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
        Command::ScenarioList => {
            let list: ScenariosListResult = from_value(result, "scenarios.list")?;
            print_scenarios_list(&list, out).ok();
        }
        Command::ScenarioPreview { .. } => {
            let preview: ScenarioPreviewResult = from_value(result, "scenarios.preview")?;
            print_scenario_preview(&preview.preview, out).ok();
        }
        Command::ScenarioApply { .. } => {
            let applied: ScenarioApplyResult = from_value(result, "scenarios.apply")?;
            print_scenario_apply(&applied, out).ok();
        }
        Command::StrategyFragments => {
            let fragments: StrategyFragmentsResult = from_value(result, "strategy.fragments")?;
            print_strategy_fragments(&fragments, out).ok();
        }
        Command::AppFilterStatus => {
            let status: AppFilterStatusResult = from_value(result, "app_filter.status")?;
            print_app_filter_status(&status, out).ok();
        }
        Command::AppFilterList => {
            let status: AppFilterStatusResult = from_value(result, "app_filter.status")?;
            print_app_filter_presets(&status, out).ok();
        }
        Command::AppFilterSet { .. } => {
            let set: AppFilterSetResult = from_value(result, "app_filter.set")?;
            print_app_filter_status(&set.status, out).ok();
        }
        Command::StrategyPreview { .. } => {
            let preview: StrategyPreviewResult = from_value(result, "strategy.preview")?;
            print_strategy_preview(&preview, out).ok();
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
        Command::MetricsState => {
            let state: MetricsGetStateResult = from_value(result, "metrics.get_state")?;
            print_metrics_state(&state, out).ok();
        }
        Command::MetricsHistory { .. } => {
            let history: MetricsHistoryResult = from_value(result, "metrics.history")?;
            print_metrics_history(&history, out).ok();
        }
        Command::MetricsCompare { .. } => {
            let comparison: CompareResult = from_value(result, "metrics.compare")?;
            print_metrics_compare(&comparison, out).ok();
        }
        Command::OptimizePlan { .. } => {
            let plan: OptimizePlanResult = from_value(result, "optimize.plan")?;
            print_optimize_plan(&plan, out).ok();
        }
        Command::OptimizeApply { .. } => {
            let applied: OptimizeApplyResult = from_value(result, "optimize.apply")?;
            print_optimize_record(&applied.record, out).ok();
            if let Some(rollback_at) = &applied.rollback_at {
                writeln!(out, "Оставить до: {rollback_at}").ok();
            }
            check_optimize_record_outcome(&applied.record)?;
        }
        Command::OptimizeKeep { .. } | Command::OptimizeRollback { .. } => {
            let updated: OptimizeRecordResult = from_value(result, "optimize.keep/rollback")?;
            print_optimize_record(&updated.record, out).ok();
            check_optimize_record_outcome(&updated.record)?;
        }
        Command::OptimizeStatus => {
            let status: OptimizeStatusResult = from_value(result, "optimize.status")?;
            print_optimize_status(&status, out).ok();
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
        Command::Ipv6Status => {
            let status: Ipv6StatusView = from_value(result, "ipv6.status")?;
            print_ipv6_status(&status, out).ok();
        }
        Command::Ipv6SetPolicy { .. } => {
            let status: Ipv6StatusView = from_value(result, "ipv6.set_policy")?;
            print_ipv6_status(&status, out).ok();
        }
        Command::DnsStatus => {
            let status: DnsStatusView = from_value(result, "dns.status")?;
            print_dns_status(&status, out).ok();
        }
        Command::DnsEnable { .. } | Command::DnsDisable => {
            let updated: DnsStatusResult = from_value(result, "dns.status")?;
            print_dns_status(&updated.status, out).ok();
        }
        Command::DnsFlush => {
            let flushed: DnsFlushResult = from_value(result, "dns.flush")?;
            if flushed.cleared {
                writeln!(out, "Кэш DNS-щита очищен").ok();
            } else {
                writeln!(out, "DNS-щит выключен — кэш не очищался").ok();
            }
        }
        Command::DnsPoisonCheck => {
            let checked: DnsPoisonCheckResult = from_value(result, "dns.poison_check")?;
            print_poison_result(&checked.result, out).ok();
        }
        Command::PassportShow => {
            let passport: PassportGetResult = from_value(result, "passport.get")?;
            print_passport_get(&passport, out).ok();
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
        Command::Measure { .. } | Command::Ping { .. } | Command::DnsBench => {}
        Command::DnsBenchmark => {}
        Command::MobileExport { .. } => {}
        Command::StrategyRecompose { .. } => {}
        Command::PassportScan { .. } | Command::PassportExport { .. } => {}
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
        return match run_with_io(&mut client, &options, out, err) {
            Ok(()) => 0,
            Err(error) => {
                let _ = writeln!(err, "perehod-ctl: {error}");
                error.exit_code()
            }
        };
    }
    let mut client = PipeCtlClient::new(options.pipe_name.clone());
    match run_with_io(&mut client, &options, out, err) {
        Ok(()) => 0,
        Err(error) => {
            if options.json {
                // Для Unconfirmed JSON-результат уже напечатан в run_with;
                // повторно ошибку не выводим, только код выхода 4.
                if !matches!(error, CtlError::Unconfirmed(_)) {
                    let _ = writeln!(out, "{}", error.to_json());
                }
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
    use perehod_common::MeasurementRunSummary;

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

    fn sample_scenario_view(id: &str, name: &str) -> perehod_common::ScenarioView {
        perehod_common::ScenarioView {
            id: id.to_owned(),
            name: name.to_owned(),
            description: "Описание сценария".to_owned(),
            mode: if id == "direct" {
                Mode::Off
            } else {
                Mode::Auto
            },
            enabled_services: if id == "streaming" {
                vec!["youtube".into(), "twitch".into(), "spotify".into()]
            } else {
                vec!["youtube".into(), "discord".into()]
            },
            telegram_enabled: id != "streaming",
            quic_policy: perehod_common::QuicPolicy::Fake,
            is_direct: id == "direct",
            notes: vec!["После применения проверьте скорость и буферизацию.".to_owned()],
            recommendations: vec!["Рекомендация сценария".to_owned()],
        }
    }

    fn sample_scenario_preview() -> perehod_common::ScenarioPreview {
        perehod_common::ScenarioPreview {
            scenario: sample_scenario_view("streaming", "Стриминг"),
            mode_change: None,
            services_enable: vec!["spotify".into(), "twitch".into()],
            services_disable: vec!["discord".into()],
            telegram_enabled_change: Some(false),
            quic_policy_change: None,
            scenario_change: Some(perehod_common::ScenarioChange {
                from: "auto".into(),
                to: "streaming".into(),
            }),
            app_filter_change: None,
            preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
            notes: vec!["Заметка сценария".into()],
            recommendations: vec!["Рекомендация сценария".into()],
        }
    }

    #[test]
    fn parse_scenario_commands_and_bad_args() {
        assert_eq!(
            parse(&["scenario", "list"]).unwrap().command,
            Command::ScenarioList
        );
        assert_eq!(
            parse(&["scenario", "preview", "streaming"])
                .unwrap()
                .command,
            Command::ScenarioPreview {
                id: "streaming".into()
            }
        );
        assert_eq!(
            parse(&["scenario", "apply", "direct"]).unwrap().command,
            Command::ScenarioApply {
                id: "direct".into()
            }
        );
        assert!(USAGE.contains("scenario list"));
        assert!(USAGE.contains("scenario preview <id>"));
        assert!(USAGE.contains("scenario apply <id>"));
        for args in [
            &["scenario"][..],
            &["scenario", "bogus"][..],
            &["scenario", "preview"][..],
            &["scenario", "apply"][..],
            &["scenario", "preview", "Bad ID"][..],
            &["scenario", "list", "extra"][..],
            &["scenario", "apply", "auto", "extra"][..],
            &["scenario", "preview", "auto", "extra"][..],
        ] {
            assert!(
                matches!(parse(args), Err(CtlError::Cli(_))),
                "args={args:?}"
            );
        }
        // Коды ошибок: NotFound → 1, BadRequest → 2, Conflict → 3.
        assert_eq!(
            CtlError::Daemon {
                code: "not_found".into(),
                message: "сценарий «x» не найден".into(),
                detail_code: None,
            }
            .exit_code(),
            1
        );
        assert_eq!(
            CtlError::Daemon {
                code: "bad_request".into(),
                message: "плохие параметры".into(),
                detail_code: None,
            }
            .exit_code(),
            2
        );
        assert_eq!(
            CtlError::Daemon {
                code: "conflict".into(),
                message: "занято".into(),
                detail_code: None,
            }
            .exit_code(),
            3
        );
    }

    #[test]
    fn run_scenario_list_preview_apply_human_and_json() {
        let list = perehod_common::ScenariosListResult {
            scenarios: vec![
                sample_scenario_view("auto", "Авто"),
                sample_scenario_view("streaming", "Стриминг"),
            ],
            current: "auto".into(),
            previous: None,
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&list).unwrap())],
            calls: vec![],
        };
        let options = parse(&["scenario", "list"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Текущий сценарий: Авто (auto)"), "{text}");
        assert!(text.contains("Предыдущий сценарий: —"), "{text}");
        assert!(text.contains("* Авто (auto)"), "{text}");
        assert!(text.contains("Стриминг (streaming)"), "{text}");
        assert_eq!(transport.calls[0].0, methods::SCENARIOS_LIST);
        assert_eq!(transport.calls[0].1, json!({}));

        let preview = sample_scenario_preview();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(
                perehod_common::ScenarioPreviewResult {
                    preview: preview.clone(),
                },
            )
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["scenario", "preview", "streaming"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Сценарий: Стриминг (streaming)"), "{text}");
        assert!(text.contains("Будут включены: spotify, twitch"), "{text}");
        assert!(text.contains("Будут выключены: discord"), "{text}");
        assert!(
            text.contains("Ваши сайты, подписка и секреты не изменятся."),
            "{text}"
        );
        assert!(
            text.contains("Рекомендация: Рекомендация сценария"),
            "{text}"
        );
        assert_eq!(transport.calls[0].0, methods::SCENARIOS_PREVIEW);
        assert_eq!(transport.calls[0].1, json!({"id": "streaming"}));

        let applied = perehod_common::ScenarioApplyResult {
            current: "streaming".into(),
            previous: None,
            changed: true,
            preview: preview.clone(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&applied).unwrap())],
            calls: vec![],
        };
        let options = parse(&["scenario", "apply", "streaming"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("Сценарий применён: Стриминг (streaming)"),
            "{text}"
        );
        assert!(text.contains("Текущий сценарий: streaming"), "{text}");
        assert_eq!(transport.calls[0].0, methods::SCENARIOS_APPLY);
        assert_eq!(transport.calls[0].1, json!({"id": "streaming"}));

        // --json отдаёт полный результат как есть.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&applied).unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "scenario", "apply", "streaming"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["current"], "streaming");
        assert_eq!(parsed["result"]["changed"], true);
        assert_eq!(parsed["result"]["preview"]["scenario"]["id"], "streaming");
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
                incidents_recent: Vec::new(),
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
    fn parse_metrics_commands() {
        assert_eq!(parse(&["metrics"]).unwrap().command, Command::MetricsState);
        assert_eq!(
            parse(&["metrics", "state"]).unwrap().command,
            Command::MetricsState
        );
        assert_eq!(
            parse(&["metrics", "history"]).unwrap().command,
            Command::MetricsHistory { limit: None }
        );
        assert_eq!(
            parse(&["metrics", "history", "10"]).unwrap().command,
            Command::MetricsHistory { limit: Some(10) }
        );
        assert_eq!(
            parse(&["metrics", "compare", "run-1", "latest"])
                .unwrap()
                .command,
            Command::MetricsCompare {
                a: "run-1".into(),
                b: "latest".into(),
            }
        );
        assert!(parse(&["metrics", "history", "0"]).is_err());
        assert!(parse(&["metrics", "history", "501"]).is_err());
        assert!(parse(&["metrics", "history", "abc"]).is_err());
        assert!(parse(&["metrics", "history", "1", "extra"]).is_err());
        assert!(parse(&["metrics", "compare", "run-1"]).is_err());
        assert!(parse(&["metrics", "compare", "run-1", "run-2", "extra"]).is_err());
        assert!(parse(&["metrics", "compare", " ", "latest"]).is_err());
        assert!(parse(&["metrics", "state", "extra"]).is_err());
        assert!(parse(&["metrics", "bad"]).is_err());
        assert!(USAGE.contains("metrics"));

        // Флаговый вариант: metrics --history [N] / metrics --compare a b.
        assert_eq!(
            parse(&["metrics", "--history"]).unwrap().command,
            Command::MetricsHistory { limit: None }
        );
        assert_eq!(
            parse(&["metrics", "--history", "7"]).unwrap().command,
            Command::MetricsHistory { limit: Some(7) }
        );
        assert_eq!(
            parse(&["--json", "metrics", "--compare", "a", "b"])
                .unwrap()
                .command,
            Command::MetricsCompare {
                a: "a".into(),
                b: "b".into(),
            }
        );
        assert!(parse(&["metrics", "--history", "0"]).is_err());
        assert!(parse(&["metrics", "--history", "--compare"]).is_err());
        assert!(parse(&["metrics", "--history=5"]).is_err());
        assert!(parse(&["metrics", "--compare", "a"]).is_err());
        assert!(parse(&["metrics", "--compare=", "a"]).is_err());
    }

    fn sample_metrics_run() -> MeasurementRunSummary {
        let mut run =
            MeasurementRunSummary::new(MeasurementKind::Full, "2026-12-31T10:00:00Z", "np-1");
        run.id = "run-1".into();
        run.ping.push(perehod_common::PingSeries {
            target: "youtube.com".into(),
            family: perehod_common::ProbeFamily::V4,
            sent: 10,
            recv: 10,
            loss_pct: 0.0,
            rtt_ms: perehod_common::PingRtt {
                min: 20.0,
                avg: 27.0,
                p50: 26.0,
                p95: 35.0,
                max: 40.0,
            },
            jitter_ms: 2.5,
            buckets_ms: Vec::new(),
            ..perehod_common::PingSeries::default()
        });
        run.speed = Some(perehod_common::SpeedResult {
            down_mbps: 62.5,
            up_mbps: Some(12.0),
            bufferbloat_delta_ms: Some(2.0),
            grade: Some(perehod_common::BufferbloatGrade::A),
            endpoint: "speed.cloudflare.com".into(),
            ..perehod_common::SpeedResult::default()
        });
        run.quality = Some(perehod_common::QualityScore {
            total: 7.8,
            components: perehod_common::QualityComponents {
                ping: Some(0.74),
                jitter: Some(0.9167),
                speed: Some(0.625),
                stability: Some(1.0),
            },
        });
        run
    }

    #[test]
    fn run_metrics_state_history_and_compare() {
        let run = sample_metrics_run();
        let state = MetricsGetStateResult {
            latest: Some(run.clone()),
            quality: run.quality.clone(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&state).unwrap())],
            calls: vec![],
        };
        let options = parse(&["metrics"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Последний замер: run-1"), "{text}");
        assert!(text.contains("Оценка качества: 7.8/10"), "{text}");
        assert!(text.contains("youtube.com"), "{text}");
        assert!(text.contains("Скорость: ↓ 62.5 Мбит/с"), "{text}");
        assert!(text.contains("Bufferbloat: +2.0 мс, grade A"), "{text}");
        assert_eq!(transport.calls[0].0, methods::METRICS_GET_STATE);
        assert_eq!(transport.calls[0].1, json!({}));

        // Пустое состояние.
        let mut transport = MockTransport {
            responses: vec![Ok(
                serde_json::to_value(MetricsGetStateResult::default()).unwrap()
            )],
            calls: vec![],
        };
        let options = parse(&["metrics", "state"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("Замеров пока нет"));

        // История с лимитом.
        let history = MetricsHistoryResult { runs: vec![run] };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&history).unwrap())],
            calls: vec![],
        };
        let options = parse(&["metrics", "history", "5"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("История замеров (1)"), "{text}");
        assert!(text.contains("run-1"), "{text}");
        assert!(text.contains("оценка 7.8/10"), "{text}");
        assert_eq!(transport.calls[0].0, methods::METRICS_HISTORY);
        assert_eq!(transport.calls[0].1["limit"], 5);
        assert!(transport.calls[0].1.get("kind").is_none());

        // Сравнение.
        let comparison = CompareResult {
            delta: perehod_common::CompareDelta {
                ping_p50_ms: Some(-8.0),
                down_mbps: Some(15.0),
                ..perehod_common::CompareDelta::default()
            },
            verdict: perehod_common::CompareVerdict::Better,
            summary: "Стало лучше: пинг p50 -8.0 мс.".into(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&comparison).unwrap())],
            calls: vec![],
        };
        let options = parse(&["metrics", "compare", "run-1", "latest"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Вердикт: стало лучше (better)"), "{text}");
        assert!(text.contains("Стало лучше: пинг p50 -8.0 мс."), "{text}");
        assert!(text.contains("пинг p50 -8.0 мс"), "{text}");
        assert_eq!(transport.calls[0].0, methods::METRICS_COMPARE);
        assert_eq!(transport.calls[0].1, json!({"a": "run-1", "b": "latest"}));
    }

    #[test]
    fn parse_dns_shield_commands_and_flags() {
        assert_eq!(
            parse(&["dns", "status"]).unwrap().command,
            Command::DnsStatus
        );
        assert_eq!(
            parse(&["dns", "enable"]).unwrap().command,
            Command::DnsEnable {
                upstreams: None,
                prefer_ipv4: None
            }
        );
        assert_eq!(
            parse(&[
                "dns",
                "enable",
                "--upstreams",
                "google,cloudflare",
                "--prefer-ipv4",
                "YouTube.com,discord.com"
            ])
            .unwrap()
            .command,
            Command::DnsEnable {
                upstreams: Some(vec!["google".into(), "cloudflare".into()]),
                prefer_ipv4: Some(vec!["youtube.com".into(), "discord.com".into()]),
            }
        );
        assert_eq!(
            parse(&["dns", "enable", "--upstreams=cloudflare"])
                .unwrap()
                .command,
            Command::DnsEnable {
                upstreams: Some(vec!["cloudflare".into()]),
                prefer_ipv4: None,
            }
        );
        assert_eq!(
            parse(&["dns", "disable"]).unwrap().command,
            Command::DnsDisable
        );
        assert_eq!(parse(&["dns", "flush"]).unwrap().command, Command::DnsFlush);
        assert_eq!(
            parse(&["dns", "poison-check"]).unwrap().command,
            Command::DnsPoisonCheck
        );
        assert_eq!(
            parse(&["dns", "benchmark"]).unwrap().command,
            Command::DnsBenchmark
        );
        assert_eq!(parse(&["dns", "bench"]).unwrap().command, Command::DnsBench);
        for bad in [
            &["dns"][..],
            &["dns", "bogus"][..],
            &["dns", "status", "extra"][..],
            &["dns", "enable", "--upstreams", ""][..],
            &["dns", "enable", "--upstreams", "Bad Id"][..],
            &["dns", "enable", "--prefer-ipv4", "1.1.1.1"][..],
            &["dns", "enable", "--prefer-ipv4", "bad domain"][..],
            &["dns", "status", "--upstreams", "google"][..],
            &["dns", "bench", "--prefer-ipv4", "youtube.com"][..],
        ] {
            assert!(matches!(parse(bad), Err(CtlError::Cli(_))), "args={bad:?}");
        }
        for needle in [
            "dns status",
            "dns enable",
            "dns disable",
            "dns flush",
            "dns poison-check",
            "dns benchmark",
        ] {
            assert!(USAGE.contains(needle), "нет строки {needle}");
        }
    }

    fn sample_dns_status(enabled: bool) -> DnsStatusView {
        DnsStatusView {
            enabled,
            state: if enabled {
                perehod_common::DnsShieldState::Running
            } else {
                perehod_common::DnsShieldState::Off
            },
            listen_addr: enabled.then(|| "127.0.0.1:53".to_owned()),
            upstreams: vec!["google".into(), "cloudflare".into()],
            cache_entries: 12,
            cache_hits: 40,
            cache_misses: 7,
            prefer_ipv4_domains: vec!["youtube.com".into()],
            poison: Some(perehod_common::PoisonCheckResult {
                checked_at: "2026-12-31T10:00:00Z".into(),
                spoofed: false,
                mismatches: 0,
                details: Vec::new(),
                error: None,
            }),
            last_error: None,
            ipv6_mode: None,
        }
    }

    #[test]
    fn run_dns_shield_commands_human_and_json() {
        // dns status (human).
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(sample_dns_status(true)).unwrap())],
            calls: vec![],
        };
        let options = parse(&["dns", "status"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("DNS-щит: включён"), "{text}");
        assert!(text.contains("работает"), "{text}");
        assert!(text.contains("127.0.0.1:53"), "{text}");
        assert!(text.contains("google, cloudflare"), "{text}");
        assert!(text.contains("записей 12"), "{text}");
        assert!(text.contains("youtube.com"), "{text}");
        assert!(text.contains("подмена не обнаружена"), "{text}");
        assert_eq!(transport.calls[0].0, methods::DNS_STATUS);
        assert_eq!(transport.calls[0].1, json!({}));

        // dns enable (human) с параметрами.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(DnsStatusResult {
                status: sample_dns_status(true),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "dns",
            "enable",
            "--upstreams",
            "cloudflare",
            "--prefer-ipv4",
            "youtube.com",
        ])
        .unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("DNS-щит: включён"), "{text}");
        assert_eq!(transport.calls[0].0, methods::DNS_ENABLE);
        assert_eq!(transport.calls[0].1["upstreams"], json!(["cloudflare"]));
        assert_eq!(
            transport.calls[0].1["prefer_ipv4_domains"],
            json!(["youtube.com"])
        );

        // dns disable (json).
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(DnsStatusResult {
                status: sample_dns_status(false),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "dns", "disable"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["status"]["state"], json!("off"));
        assert_eq!(transport.calls[0].0, methods::DNS_DISABLE);

        // dns flush.
        let mut transport = MockTransport {
            responses: vec![Ok(
                serde_json::to_value(DnsFlushResult { cleared: true }).unwrap()
            )],
            calls: vec![],
        };
        let options = parse(&["dns", "flush"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("очищен"), "{text}");
        assert_eq!(transport.calls[0].0, methods::DNS_FLUSH);

        // dns poison-check (спуф).
        let mut status = sample_dns_status(false);
        status.poison = Some(perehod_common::PoisonCheckResult {
            checked_at: "2026-12-31T10:00:00Z".into(),
            spoofed: true,
            mismatches: 1,
            details: vec!["youtube.com: системный DNS вернул подменный адрес".into()],
            error: None,
        });
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(DnsPoisonCheckResult {
                result: status.poison.clone().unwrap(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["dns", "poison-check"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("обнаружена подмена DNS"), "{text}");
        assert!(text.contains("подменный адрес"), "{text}");
        assert_eq!(transport.calls[0].0, methods::DNS_POISON_CHECK);

        // dns benchmark (human) — отдельный метод, без events/metrics.
        let bench = DnsBenchmarkResult {
            entries: sample_dns_run().dns,
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&bench).unwrap())],
            calls: vec![],
        };
        let options = parse(&["dns", "benchmark"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("dns.google"), "{text}");
        assert_eq!(transport.calls[0].0, methods::DNS_BENCHMARK);
        assert_eq!(
            transport.calls[0].2,
            Duration::from_secs(25),
            "таймаут dns.benchmark"
        );

        // Ошибка службы для dns.enable → код 1 и сообщение в теле.
        let mut transport = MockTransport {
            responses: vec![Err(CtlError::Daemon {
                code: "internal".into(),
                message: "не удалось занять порт".into(),
                detail_code: None,
            })],
            calls: vec![],
        };
        let options = parse(&["dns", "enable"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    fn parse_measure_ping_dns_and_optimize_commands() {
        for (name, suite) in [
            ("quick", MetricsSuite::Quick),
            ("full", MetricsSuite::Full),
            ("ping", MetricsSuite::Ping),
            ("speed", MetricsSuite::Speed),
            ("dns", MetricsSuite::Dns),
            ("route", MetricsSuite::Route),
            ("ab", MetricsSuite::Ab),
        ] {
            assert_eq!(
                parse(&["measure", name]).unwrap().command,
                Command::Measure { suite }
            );
        }
        assert_eq!(
            parse(&["optimize", "measure", "--quick"]).unwrap().command,
            Command::Measure {
                suite: MetricsSuite::Quick
            }
        );
        assert_eq!(
            parse(&["optimize", "measure", "--full"]).unwrap().command,
            Command::Measure {
                suite: MetricsSuite::Full
            }
        );
        assert!(parse(&["measure"]).is_err());
        assert!(parse(&["measure", "bad"]).is_err());
        assert!(parse(&["measure", "quick", "extra"]).is_err());
        assert!(parse(&["measure", "quick", "--quick"]).is_err());
        assert!(parse(&["measure", "quick", "--full"]).is_err());
        assert!(parse(&["optimize"]).is_err());
        assert!(parse(&["optimize", "bad"]).is_err());
        assert!(parse(&["optimize", "measure"]).is_err());
        assert!(parse(&["optimize", "measure", "--quick", "--full"]).is_err());
        assert!(parse(&["optimize", "measure", "--quick", "extra"]).is_err());

        assert_eq!(
            parse(&["ping", "example.com"]).unwrap().command,
            Command::Ping {
                host: "example.com".into(),
                port: None,
                count: None,
            }
        );
        assert_eq!(
            parse(&["ping", "example.com", "--port", "8443", "--count", "5"])
                .unwrap()
                .command,
            Command::Ping {
                host: "example.com".into(),
                port: Some(8443),
                count: Some(5),
            }
        );
        assert_eq!(
            parse(&["ping", "2001:db8::1", "--port=443"])
                .unwrap()
                .command,
            Command::Ping {
                host: "2001:db8::1".into(),
                port: Some(443),
                count: None,
            }
        );
        assert!(parse(&["ping"]).is_err());
        assert!(parse(&["ping", "example.com", "extra"]).is_err());
        assert!(parse(&["ping", "example.com", "--port", "0"]).is_err());
        assert!(parse(&["ping", "example.com", "--port", "abc"]).is_err());
        assert!(parse(&["ping", "example.com", "--count", "0"]).is_err());
        assert!(parse(&["ping", "example.com", "--count", "21"]).is_err());
        assert!(parse(&["ping", "example.com", "--count", "x"]).is_err());
        assert!(parse(&["ping", "https://example.com/", "--port", "443"]).is_err());
        assert!(parse(&["ping", "example.com:443", "--port", "443"]).is_err());
        assert!(parse(&["ping", "bad host"]).is_err());
        assert!(parse(&["status", "--port", "443"]).is_err());
        assert!(parse(&["status", "--quick"]).is_err());

        assert_eq!(parse(&["dns", "bench"]).unwrap().command, Command::DnsBench);
        assert!(parse(&["dns"]).is_err());
        assert!(parse(&["dns", "bad"]).is_err());
        assert!(parse(&["dns", "bench", "extra"]).is_err());
        assert!(parse(&["dns", "bench", "--count", "3"]).is_err());

        assert!(USAGE.contains("measure <quick|full|ping|speed|dns|route|ab>"));
        assert!(USAGE.contains("optimize measure --quick|--full"));
        assert!(USAGE.contains("ping <host> [--port <p>] [--count <n>]"));
        assert!(USAGE.contains("dns bench"));
    }

    struct EventMockTransport {
        responses: Vec<Result<Value, CtlError>>,
        events: VecDeque<(String, Value)>,
        calls: Vec<(String, Value, Duration)>,
        event_waits: usize,
    }

    impl EventMockTransport {
        fn new(responses: Vec<Result<Value, CtlError>>, events: Vec<(&str, Value)>) -> Self {
            Self {
                responses,
                events: events
                    .into_iter()
                    .map(|(method, params)| (method.to_owned(), params))
                    .collect(),
                calls: Vec::new(),
                event_waits: 0,
            }
        }
    }

    impl CtlTransport for EventMockTransport {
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

        fn wait_event(&mut self, _timeout: Duration) -> Result<(String, Value), CtlError> {
            self.event_waits += 1;
            self.events
                .pop_front()
                .ok_or_else(|| CtlError::Io("нет заготовленного события".into()))
        }
    }

    fn scripted_measure_transport(
        job_id: &str,
        _run: &MeasurementRunSummary,
        events: Vec<(&str, Value)>,
    ) -> EventMockTransport {
        EventMockTransport::new(
            vec![
                Ok(serde_json::to_value(OkResult::ok()).unwrap()),
                Ok(serde_json::to_value(MetricsRunResult {
                    job_id: job_id.to_owned(),
                })
                .unwrap()),
            ],
            events,
        )
    }

    #[test]
    fn run_measure_waits_for_events_and_prints_human_or_json() {
        let run = sample_metrics_run();
        let job_id = "metrics-1-1";
        let events = vec![
            (
                events::METRICS_PROGRESS,
                serde_json::to_value(MetricsProgressEvent {
                    job_id: job_id.into(),
                    stage: "ping".into(),
                    percent: 5,
                })
                .unwrap(),
            ),
            (
                events::METRICS_PROGRESS,
                serde_json::to_value(MetricsProgressEvent {
                    job_id: "other-job".into(),
                    stage: "dns".into(),
                    percent: 50,
                })
                .unwrap(),
            ),
            (
                events::METRICS_RESULT,
                serde_json::to_value(MetricsResultEvent { run: run.clone() }).unwrap(),
            ),
        ];

        // Человекочитаемый вывод + прогресс + таймаут quick = 35 с.
        let mut transport = scripted_measure_transport(job_id, &run, events.clone());
        let options = parse(&["measure", "quick"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("пинг — 5%"), "{text}");
        assert!(!text.contains("other-job"), "{text}");
        assert!(text.contains("Замер run-1 завершён"), "{text}");
        assert!(text.contains("Пинг (1):"), "{text}");
        assert!(text.contains("Скорость: ↓ 62.5 Мбит/с"), "{text}");
        assert_eq!(transport.calls[0].0, methods::SUBSCRIBE);
        assert_eq!(transport.calls[0].1, json!({"topics": ["metrics"]}));
        assert_eq!(transport.calls[0].2, Duration::from_secs(35));
        assert_eq!(transport.calls[1].0, methods::METRICS_RUN);
        assert_eq!(transport.calls[1].1, json!({"suite": "quick"}));
        assert_eq!(transport.calls[1].2, Duration::from_secs(35));
        assert_eq!(transport.event_waits, 3);

        // --json: только JSON-результат (без строк прогресса).
        let mut transport = scripted_measure_transport(job_id, &run, events);
        let options = parse(&["--json", "measure", "quick"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["id"], "run-1");
        assert_eq!(parsed["result"]["kind"], "full");
        assert_eq!(parsed["result"]["ping"][0]["target"], "youtube.com");
        assert!(!text.contains("пинг — 5%"), "{text}");

        // Алиас optimize measure --full → таймаут 80 с и params suite=full.
        let mut transport = scripted_measure_transport(
            job_id,
            &run,
            vec![(
                events::METRICS_RESULT,
                serde_json::to_value(MetricsResultEvent { run: run.clone() }).unwrap(),
            )],
        );
        let options = parse(&["optimize", "measure", "--full"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].2, Duration::from_secs(80));
        assert_eq!(transport.calls[1].1, json!({"suite": "full"}));
    }

    #[test]
    fn run_measure_reports_metrics_error_event() {
        let run = sample_metrics_run();
        let mut transport = scripted_measure_transport(
            "metrics-2-1",
            &run,
            vec![(
                events::METRICS_ERROR,
                serde_json::to_value(MetricsErrorEvent {
                    job_id: "metrics-2-1".into(),
                    message: "mock: сбой этапа dns".into(),
                })
                .unwrap(),
            )],
        );
        let options = parse(&["measure", "quick"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        match &error {
            CtlError::Daemon { code, message, .. } => {
                assert_eq!(code, "metrics_failed");
                assert!(message.contains("сбой этапа dns"), "{message}");
            }
            other => panic!("ожидалась ошибка службы, получено {other}"),
        }
        assert_eq!(error.exit_code(), 1);
    }

    fn sample_ping_run(p50: f64) -> MeasurementRunSummary {
        let mut run =
            MeasurementRunSummary::new(MeasurementKind::PingOnly, "2026-12-31T10:00:00Z", "np-1");
        run.id = "run-ping-1".into();
        run.ping.push(PingSeries {
            target: "custom-1".into(),
            kind: Some("tcp".into()),
            family: perehod_common::ProbeFamily::V4,
            sent: 5,
            recv: 5,
            loss_pct: 0.0,
            rtt_ms: perehod_common::PingRtt {
                min: 20.0,
                avg: 27.0,
                p50,
                p95: 35.0,
                max: 40.0,
            },
            jitter_ms: 2.5,
            buckets_ms: Vec::new(),
        });
        run.ping.push(PingSeries {
            target: "gateway".into(),
            ..PingSeries::default()
        });
        run
    }

    #[test]
    fn run_ping_prints_first_custom_series_and_json() {
        let run = sample_ping_run(26.0);
        let result_event = || {
            vec![(
                events::METRICS_RESULT,
                serde_json::to_value(MetricsResultEvent { run: run.clone() }).unwrap(),
            )]
        };
        let mut transport = scripted_measure_transport("metrics-3-1", &run, result_event());
        let options = parse(&["ping", "example.com", "--port", "8443", "--count", "5"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Пинг example.com (tcp, v4)"), "{text}");
        assert!(text.contains("min 20.0 мс"), "{text}");
        assert!(text.contains("avg 27.0 мс"), "{text}");
        assert!(text.contains("p50 26.0 мс"), "{text}");
        assert!(text.contains("p95 35.0 мс"), "{text}");
        assert!(text.contains("джиттер 2.5 мс"), "{text}");
        assert!(text.contains("потери 0.0% (5/5)"), "{text}");
        assert_eq!(
            transport.calls[1].1,
            json!({"suite": "ping", "targets": ["example.com:8443"], "samples": 5})
        );
        assert_eq!(transport.calls[0].2, Duration::from_secs(30));

        // JSON: первая серия PingSeries.
        let mut transport = scripted_measure_transport("metrics-3-2", &run, result_event());
        let options = parse(&["--json", "ping", "example.com"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["target"], "custom-1");
        assert_eq!(parsed["result"]["rtt_ms"]["p50"], 26.0);
        assert_eq!(parsed["result"]["jitter_ms"], 2.5);
        assert_eq!(parsed["result"]["loss_pct"], 0.0);
        assert_eq!(
            transport.calls[1].1,
            json!({"suite": "ping", "targets": ["example.com"]})
        );

        // IPv6 + --port → [ipv6]:port.
        let mut transport = scripted_measure_transport("metrics-3-3", &run, result_event());
        let options = parse(&["ping", "2001:db8::1", "--port", "443", "--count", "1"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(
            transport.calls[1].1,
            json!({"suite": "ping", "targets": ["[2001:db8::1]:443"], "samples": 1})
        );
        assert_eq!(transport.calls[0].2, Duration::from_secs(30));
    }

    fn sample_dns_run() -> MeasurementRunSummary {
        let mut run =
            MeasurementRunSummary::new(MeasurementKind::DnsOnly, "2026-12-31T10:00:00Z", "np-1");
        run.id = "run-dns-1".into();
        run.dns = vec![
            perehod_common::DnsBenchEntry {
                resolver: "system".into(),
                kind: perehod_common::DnsResolverKind::System,
                p50_ms: Some(15.0),
                p95_ms: Some(20.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: None,
            },
            perehod_common::DnsBenchEntry {
                resolver: "dns.google".into(),
                kind: perehod_common::DnsResolverKind::Doh,
                p50_ms: Some(22.0),
                p95_ms: Some(28.0),
                ok: true,
                mismatch: false,
                spoof_suspect: false,
                error: None,
            },
            perehod_common::DnsBenchEntry {
                resolver: "cloudflare-dns.com".into(),
                kind: perehod_common::DnsResolverKind::Doh,
                ok: false,
                mismatch: false,
                spoof_suspect: false,
                error: Some("таймаут".into()),
                ..perehod_common::DnsBenchEntry::default()
            },
            perehod_common::DnsBenchEntry {
                resolver: "dns.quad9.net".into(),
                kind: perehod_common::DnsResolverKind::Doh,
                p50_ms: Some(30.0),
                p95_ms: Some(35.0),
                ok: true,
                mismatch: true,
                spoof_suspect: false,
                error: None,
            },
        ];
        run.notes = vec!["DNS cloudflare-dns.com: таймаут".into()];
        run
    }

    #[test]
    fn run_dns_bench_prints_table_and_full_run_json() {
        let run = sample_dns_run();
        let events = || {
            vec![(
                events::METRICS_RESULT,
                serde_json::to_value(MetricsResultEvent { run: run.clone() }).unwrap(),
            )]
        };
        let mut transport = scripted_measure_transport("metrics-4-1", &run, events());
        let options = parse(&["dns", "bench"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("DNS-бенчмарк завершён (4 записей):"),
            "{text}"
        );
        assert!(text.contains("system"), "{text}");
        assert!(text.contains("dns.google"), "{text}");
        assert!(text.contains("cloudflare-dns.com"), "{text}");
        assert!(text.contains("таймаут"), "{text}");
        assert!(text.contains("dns.quad9.net"), "{text}");
        assert!(text.contains("не совпадает"), "{text}");
        assert!(text.contains("! DNS cloudflare-dns.com: таймаут"), "{text}");
        assert_eq!(transport.calls[1].1, json!({"suite": "dns"}));
        assert_eq!(transport.calls[0].2, Duration::from_secs(25));

        let mut transport = scripted_measure_transport("metrics-4-2", &run, events());
        let options = parse(&["--json", "dns", "bench"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["id"], "run-dns-1");
        assert_eq!(parsed["result"]["dns"].as_array().unwrap().len(), 4);
        assert_eq!(parsed["result"]["dns"][1]["resolver"], "dns.google");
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

    fn sample_optimize_proposal() -> perehod_common::OptimizeProposal {
        perehod_common::OptimizeProposal {
            id: "prop-run-1-1".into(),
            kind: perehod_common::OptimizeProposalKind::QuicPolicy,
            title: "Переключить QUIC на TCP".into(),
            reason: "YouTube p50 620 мс при QUIC fake".into(),
            expected_effect: "YouTube через TCP быстрее".into(),
            risk: perehod_common::RiskLevel::Low,
            reversible: true,
            requires_confirm: false,
            before: json!({"quic_policy": "fake"}),
            action: perehod_common::OptimizeAction::SetQuicPolicy {
                policy: perehod_common::QuicPolicy::BlockUdp443,
            },
        }
    }

    fn sample_optimize_record(
        id: &str,
        state: OptimizeState,
        outcome: Option<OptimizeOutcome>,
    ) -> OptimizeRecord {
        OptimizeRecord {
            id: id.into(),
            proposal: sample_optimize_proposal(),
            before_run_id: "run-1".into(),
            after_run_id: Some("run-2".into()),
            state,
            outcome,
            applied_at: "2026-12-31T10:00:00Z".into(),
            rollback_at: Some("2026-12-31T10:01:00Z".into()),
            finished_at: Some("2026-12-31T10:00:30Z".into()),
            error: None,
            effect_confirmed: Some(true),
            effect_summary: Some("YouTube p50 620.0 → 300.0 мс".into()),
        }
    }

    #[test]
    fn parse_optimize_commands_flags_and_usage() {
        assert_eq!(
            parse(&["optimize", "plan"]).unwrap().command,
            Command::OptimizePlan { run_id: None }
        );
        assert_eq!(
            parse(&["optimize", "plan", "--run", "run-1"])
                .unwrap()
                .command,
            Command::OptimizePlan {
                run_id: Some("run-1".into())
            }
        );
        assert_eq!(
            parse(&["optimize", "plan", "--run=run-2"]).unwrap().command,
            Command::OptimizePlan {
                run_id: Some("run-2".into())
            }
        );
        assert_eq!(
            parse(&["optimize", "apply", "prop-run-1-1", "--yes"])
                .unwrap()
                .command,
            Command::OptimizeApply {
                proposal_id: "prop-run-1-1".into()
            }
        );
        assert_eq!(
            parse(&["optimize", "keep", "opt-1-1"]).unwrap().command,
            Command::OptimizeKeep {
                record_id: "opt-1-1".into()
            }
        );
        assert_eq!(
            parse(&["optimize", "rollback", "opt-1-1"]).unwrap().command,
            Command::OptimizeRollback {
                record_id: "opt-1-1".into()
            }
        );
        assert_eq!(
            parse(&["optimize", "status"]).unwrap().command,
            Command::OptimizeStatus
        );

        // Без --yes apply — ошибка аргументов (код 2) с подсказкой.
        let error = parse(&["optimize", "apply", "prop-1"]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("--yes"), "{error}");
        assert!(parse(&["optimize", "apply", "prop-1", "--yes", "extra"]).is_err());
        assert!(parse(&["optimize", "apply", "--yes"]).is_err());
        assert!(parse(&["optimize", "plan", "extra"]).is_err());
        assert!(parse(&["optimize", "plan", "--yes"]).is_err());
        assert!(parse(&["optimize", "plan", "--quick"]).is_err());
        assert!(parse(&["optimize", "apply", "prop-1", "--yes", "--run", "r"]).is_err());
        assert!(parse(&["optimize", "keep"]).is_err());
        assert!(parse(&["optimize", "rollback"]).is_err());
        assert!(parse(&["optimize", "status", "--yes"]).is_err());
        assert!(parse(&["optimize", "status", "--run", "r"]).is_err());
        assert!(parse(&["optimize", "unknown"]).is_err());
        assert!(parse(&["--yes", "status"]).is_err());
        assert!(parse(&["--run", "r", "status"]).is_err());
        assert!(parse(&["optimize", "measure", "--quick"]).is_ok());
        assert!(parse(&["optimize", "measure", "--full"]).is_ok());

        for needle in [
            "optimize plan [--run <id>]",
            "optimize apply <proposal-id> --yes",
            "optimize keep <record-id>",
            "optimize rollback <record-id>",
            "optimize status",
            "Коды выхода",
        ] {
            assert!(USAGE.contains(needle), "нет «{needle}» в USAGE");
        }
    }

    #[test]
    fn run_optimize_plan_apply_status_human_and_json() {
        // plan (human)
        let result = OptimizePlanResult {
            proposals: vec![sample_optimize_proposal()],
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&result).unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "plan"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("prop-run-1-1"), "{text}");
        assert!(text.contains("Переключить QUIC на TCP"), "{text}");
        assert!(text.contains("quic_policy"), "{text}");
        assert!(text.contains("Низкий"), "{text}");
        assert!(text.contains("Причина: YouTube p50 620"), "{text}");
        assert!(
            text.contains("Ожидаемый эффект: YouTube через TCP"),
            "{text}"
        );
        assert_eq!(transport.calls[0].0, methods::OPTIMIZE_PLAN);
        assert_eq!(transport.calls[0].1, json!({}));

        // plan --run --json
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&result).unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "optimize", "plan", "--run", "run-7"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["proposals"][0]["id"], "prop-run-1-1");
        assert_eq!(transport.calls[0].1, json!({"run_id": "run-7"}));

        // apply --yes (human)
        let record = sample_optimize_record("opt-1-1", OptimizeState::PendingKeep, None);
        let apply_result = OptimizeApplyResult {
            record: record.clone(),
            rollback_at: record.rollback_at.clone(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&apply_result).unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "apply", "prop-run-1-1", "--yes"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("opt-1-1"), "{text}");
        assert!(text.contains("ждёт подтверждения"), "{text}");
        assert!(text.contains("Оставить до: 2026-12-31T10:01:00Z"), "{text}");
        assert!(text.contains("Эффект подтверждён: да"), "{text}");
        assert_eq!(transport.calls[0].0, methods::OPTIMIZE_APPLY);
        assert_eq!(
            transport.calls[0].1,
            json!({"proposal_id": "prop-run-1-1", "confirm": true})
        );

        // keep / rollback / status: методы, params, человекочитаемый вывод.
        let kept =
            sample_optimize_record("opt-1-1", OptimizeState::Kept, Some(OptimizeOutcome::Kept));
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(OptimizeRecordResult {
                record: kept.clone(),
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "keep", "opt-1-1"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("оставлено"), "{text}");
        assert_eq!(transport.calls[0].0, methods::OPTIMIZE_KEEP);
        assert_eq!(transport.calls[0].1, json!({"record_id": "opt-1-1"}));

        let rolled = sample_optimize_record(
            "opt-1-1",
            OptimizeState::RolledBack,
            Some(OptimizeOutcome::RolledBackByUser),
        );
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(OptimizeRecordResult {
                record: rolled,
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "rollback", "opt-1-1"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("откачено"), "{text}");
        assert!(text.contains("возвращено вручную"), "{text}");
        assert_eq!(transport.calls[0].0, methods::OPTIMIZE_ROLLBACK);
        assert_eq!(transport.calls[0].1, json!({"record_id": "opt-1-1"}));

        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(OptimizeStatusResult {
                record: Some(kept),
                pending: None,
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "status"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("opt-1-1"), "{text}");
        assert_eq!(transport.calls[0].0, methods::OPTIMIZE_STATUS);
        assert_eq!(transport.calls[0].1, json!({}));
    }

    #[test]
    fn optimize_exit_codes_for_conflict_bad_request_and_rollback_failed() {
        // Conflict → 3, BadRequest → 2, остальные ошибки Daemon → 1.
        let conflict = CtlError::Daemon {
            code: "conflict".into(),
            message: "идёт проверка".into(),
            detail_code: None,
        };
        assert_eq!(conflict.exit_code(), 3);
        let bad = CtlError::Daemon {
            code: "bad_request".into(),
            message: "требуется подтверждение".into(),
            detail_code: None,
        };
        assert_eq!(bad.exit_code(), 2);
        let other = CtlError::Daemon {
            code: "not_found".into(),
            message: "нет".into(),
            detail_code: None,
        };
        assert_eq!(other.exit_code(), 1);

        // RollbackFailed в результате apply/keep/rollback → Err(Unconfirmed) с кодом 4.
        let mut failed = sample_optimize_record(
            "opt-1-1",
            OptimizeState::RollbackFailed,
            Some(OptimizeOutcome::RollbackFailed),
        );
        failed.error = Some("сбой отката".into());
        let apply_result = OptimizeApplyResult {
            record: failed.clone(),
            rollback_at: None,
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&apply_result).unwrap())],
            calls: vec![],
        };
        let options = parse(&["optimize", "apply", "prop-run-1-1", "--yes"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 4);
        assert!(error.to_string().contains("откат не удался"), "{error}");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("откат не удался"), "{text}");

        // --json при RollbackFailed: JSON результата напечатан, код 4.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(OptimizeRecordResult {
                record: failed,
            })
            .unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "optimize", "rollback", "opt-1-1"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 4);
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["record"]["state"], "rollback_failed");
    }

    #[test]
    fn parse_mobile_export_command_and_errors() {
        assert_eq!(
            parse(&["mobile", "export"]).unwrap().command,
            Command::MobileExport {
                out: None,
                force: false,
            }
        );
        assert_eq!(
            parse(&[
                "mobile",
                "export",
                "--out",
                "profiles/mobile.json",
                "--force"
            ])
            .unwrap()
            .command,
            Command::MobileExport {
                out: Some(PathBuf::from("profiles/mobile.json")),
                force: true,
            }
        );
        assert_eq!(
            parse(&["--json", "mobile", "export", "--out=file.json"])
                .unwrap()
                .command,
            Command::MobileExport {
                out: Some(PathBuf::from("file.json")),
                force: false,
            }
        );
        for bad in [
            &["mobile"][..],
            &["mobile", "bad"][..],
            &["mobile", "export", "extra"][..],
            &["mobile", "export", "--out"][..],
            &["mobile", "export", "--out="][..],
            &["mobile", "export", "--out", "  "][..],
            &["mobile", "export", "--force=1"][..],
            &["status", "--out", "x"][..],
            &["status", "--force"][..],
            &["proxy", "remove", "--force"][..],
        ] {
            assert!(parse(bad).is_err(), "ожидалась ошибка CLI для {bad:?}");
        }
        assert!(USAGE.contains("mobile export [--out <file>] [--force]"));
        assert!(USAGE.contains("содержит секреты подписки"));
    }

    fn mobile_export_fixture() -> MobileExportResult {
        MobileExportResult {
            config_json: r#"{"outbounds":[{"type":"vless","tag":"srv-001","uuid":"cccccccc-1111-2222-3333-444444444444"}]}"#.into(),
            filename: MOBILE_EXPORT_DEFAULT_FILENAME.into(),
            servers_count: 2,
            proxy_domains_count: 9,
        }
    }

    #[test]
    fn run_mobile_export_writes_file_prints_warning_and_hides_secrets_in_json() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("perehod-ctl-mobile-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let secret = "cccccccc-1111-2222-3333-444444444444";

        // Человекочитаемый вывод: файл записан атомарно, предупреждение в stderr.
        let target = dir.join("perehod-mobile.json");
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(mobile_export_fixture()).unwrap())],
            calls: vec![],
        };
        let options = parse(&["mobile", "export", "--out", target.to_str().unwrap()]).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_with_io(&mut transport, &options, &mut out, &mut err).unwrap();
        assert_eq!(transport.calls.len(), 1);
        assert_eq!(transport.calls[0].0, methods::MOBILE_EXPORT_PROFILE);
        assert_eq!(transport.calls[0].1, json!({}));
        let stdout = String::from_utf8(out).unwrap();
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("Файл содержит секреты подписки"),
            "{stderr}"
        );
        assert!(stderr.contains("sing-box (Android/iOS)"), "{stderr}");
        assert!(stdout.contains("Мобильный профиль сохранён"), "{stdout}");
        assert!(stdout.contains("Серверов: 2, proxy-доменов: 9"), "{stdout}");
        assert!(!stdout.contains(secret), "{stdout}");
        let written = fs::read_to_string(&target).unwrap();
        assert_eq!(written, mobile_export_fixture().config_json);
        // Временные файлы не остались.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // --json: в stdout только метаданные (без config_json/секретов), предупреждение в stderr.
        let json_target = dir.join("meta.json");
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(mobile_export_fixture()).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "--json",
            "mobile",
            "export",
            "--out",
            json_target.to_str().unwrap(),
        ])
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_with_io(&mut transport, &options, &mut out, &mut err).unwrap();
        let stdout = String::from_utf8(out).unwrap();
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("Файл содержит секреты подписки"),
            "{stderr}"
        );
        assert!(!stdout.contains(secret), "секрет в stdout: {stdout}");
        assert!(!stdout.contains("config_json"), "{stdout}");
        assert!(!stdout.contains("outbounds"), "{stdout}");
        let parsed: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["path"], json_target.to_str().unwrap());
        assert_eq!(parsed["result"]["filename"], "meta.json");
        assert_eq!(parsed["result"]["servers_count"], 2);
        assert_eq!(parsed["result"]["proxy_domains_count"], 9);
        assert_eq!(
            fs::read_to_string(&json_target).unwrap(),
            mobile_export_fixture().config_json
        );
        assert!(stderr.contains("Файл содержит секреты"));

        // Существующий файл без --force не перезаписывается (код 2, запрос не отправляется).
        let existing = dir.join("existing.json");
        fs::write(&existing, "old-content").unwrap();
        let mut transport = MockTransport {
            responses: vec![],
            calls: vec![],
        };
        let options = parse(&["mobile", "export", "--out", existing.to_str().unwrap()]).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = run_with_io(&mut transport, &options, &mut out, &mut err).unwrap_err();
        assert!(matches!(error, CtlError::Cli(_)), "{error:?}");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("--force"), "{error}");
        assert!(transport.calls.is_empty());
        assert_eq!(fs::read_to_string(&existing).unwrap(), "old-content");

        // С --force перезаписывает.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(mobile_export_fixture()).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "mobile",
            "export",
            "--out",
            existing.to_str().unwrap(),
            "--force",
        ])
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_with_io(&mut transport, &options, &mut out, &mut err).unwrap();
        assert_eq!(
            fs::read_to_string(&existing).unwrap(),
            mobile_export_fixture().config_json
        );
        assert_eq!(transport.calls.len(), 1);

        // Ошибка службы (нет подписки) → файл не создаётся, ошибка пробрасывается.
        let missing_target = dir.join("missing.json");
        let mut transport = MockTransport {
            responses: vec![Err(CtlError::Daemon {
                code: "bad_request".into(),
                message: "подписка не настроена — импортируйте подписку в Настройках".into(),
                detail_code: None,
            })],
            calls: vec![],
        };
        let options = parse(&[
            "mobile",
            "export",
            "--out",
            missing_target.to_str().unwrap(),
        ])
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = run_with_io(&mut transport, &options, &mut out, &mut err).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("подписка не настроена"));
        assert!(!missing_target.exists());

        // Ошибка записи файла → CtlError::File (код выхода 1).
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(mobile_export_fixture()).unwrap())],
            calls: vec![],
        };
        let dir_target = dir.join("is-dir");
        fs::create_dir_all(&dir_target).unwrap();
        let options = parse(&[
            "mobile",
            "export",
            "--out",
            dir_target.to_str().unwrap(),
            "--force",
        ])
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = run_with_io(&mut transport, &options, &mut out, &mut err).unwrap_err();
        assert!(matches!(error, CtlError::File(_)), "{error:?}");
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("не удалось"), "{error}");
        // Целевой каталог не пострадал.
        assert!(dir_target.is_dir());

        let _ = fs::remove_dir_all(&dir);
    }

    fn sample_strategy_fragment() -> perehod_common::FragmentView {
        perehod_common::FragmentView {
            id: "youtube-tls-zero-multidisorder".into(),
            title: "YouTube: TLS zero multidisorder".into(),
            description: "Описание фрагмента".into(),
            priority: perehod_common::FragmentPriority::High,
            tags: vec!["youtube".into(), "tls".into()],
            for_services: vec!["youtube".into()],
            provenance: "seed:general (Flowseal zapret 2.0.0)".into(),
        }
    }

    fn sample_preview_result() -> StrategyPreviewResult {
        let profile = perehod_common::StrategyProfile {
            id: "composed-12345678".into(),
            engine: "winws2".into(),
            title: "Композиция: youtube".into(),
            for_services: vec!["youtube".into()],
            isp_hints: vec![],
            capture: perehod_common::CaptureSpec {
                tcp_out: vec![perehod_common::PortSpec::Port(443)],
                udp_out: vec![],
            },
            filters: vec![],
            raw_args: None,
            schema_version: 2,
            app_filter: None,
        };
        StrategyPreviewResult {
            profile_id: profile.id.clone(),
            profile,
            fragment_ids: vec!["youtube-tls-zero-multidisorder".into()],
            warnings: vec!["сервис «discord» не содержит фрагментов — пропущен".into()],
            argv: vec![
                r"C:\ProgramData\Perehod\engines\zapret\2.0.0\winws2.exe".into(),
                "--wf-tcp-out=443".into(),
            ],
            best_score_v2: Some(0.87),
        }
    }

    fn state_with_recompose_pick(
        job_id: &str,
        state: PickProgressState,
        message: &str,
    ) -> GetStateResult {
        let mut snapshot = sample_state();
        snapshot.pick = Some(PickProgress {
            job_id: job_id.to_owned(),
            state,
            candidate_id: if state == PickProgressState::Done {
                Some("composed-12345678".into())
            } else {
                Some("composed-abcdef12".into())
            },
            candidate_index: 1,
            candidate_total: 2,
            run: 1,
            runs_total: 2,
            service_id: None,
            probe_name: None,
            started_at: "2026-12-31T10:00:00Z".into(),
            finished_at: if state == PickProgressState::Running {
                None
            } else {
                Some("2026-12-31T10:00:09Z".into())
            },
            message: Some(message.to_owned()),
            score: Some(0.9),
            score_v2: Some(0.87),
        });
        if state == PickProgressState::Done {
            snapshot.services[0].runtime = ServiceRuntime::Dpi {
                strategy_id: "composed-12345678".into(),
            };
            snapshot.strategy_composition = Some(perehod_common::StrategyCompositionView {
                strategy_id: Some("composed-12345678".into()),
                fragments: vec!["youtube-tls-zero-multidisorder".into()],
                recipe_id: Some("composed-12345678".into()),
                warnings: vec![],
            });
        }
        snapshot
    }

    #[test]
    fn parse_strategy_commands_and_errors() {
        assert_eq!(
            parse(&["strategy", "fragments"]).unwrap().command,
            Command::StrategyFragments
        );
        assert_eq!(
            parse(&["strategy", "preview", "recipe.json"])
                .unwrap()
                .command,
            Command::StrategyPreview {
                source: "recipe.json".into()
            }
        );
        let inline = r#"{"per_service":{"youtube":[{"fragment_id":"f"}]}}"#;
        assert_eq!(
            parse(&["strategy", "preview", inline]).unwrap().command,
            Command::StrategyPreview {
                source: inline.into()
            }
        );
        assert_eq!(
            parse(&["strategy", "recompose"]).unwrap().command,
            Command::StrategyRecompose { targets: vec![] }
        );
        assert_eq!(
            parse(&["strategy", "recompose", "--targets", "youtube,discord"])
                .unwrap()
                .command,
            Command::StrategyRecompose {
                targets: vec!["youtube".into(), "discord".into()]
            }
        );
        assert_eq!(
            parse(&["strategy", "recompose", "--targets=youtube"])
                .unwrap()
                .command,
            Command::StrategyRecompose {
                targets: vec!["youtube".into()]
            }
        );
        assert!(USAGE.contains("strategy fragments"));
        assert!(USAGE.contains("strategy preview <recipe.json|json>"));
        assert!(USAGE.contains("strategy recompose [--targets"));
        for args in [
            &["strategy"][..],
            &["strategy", "bogus"][..],
            &["strategy", "preview"][..],
            &["strategy", "fragments", "extra"][..],
            &["strategy", "recompose", "youtube"][..],
            &["strategy", "preview", "a.json", "extra"][..],
            &["strategy", "recompose", "--targets", " , "][..],
            &["strategy", "recompose", "--targets", "Bad ID"][..],
            &["strategy", "fragments", "--targets", "youtube"][..],
            &["pick", "--targets", "youtube"][..],
        ] {
            assert!(
                matches!(parse(args), Err(CtlError::Cli(_))),
                "args={args:?}"
            );
        }
    }

    #[test]
    fn run_strategy_fragments_and_preview_human_and_json() {
        let fragments = StrategyFragmentsResult {
            fragments: vec![sample_strategy_fragment()],
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&fragments).unwrap())],
            calls: vec![],
        };
        let options = parse(&["strategy", "fragments"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Фрагменты правил: 1"), "{text}");
        assert!(
            text.contains("[high] youtube-tls-zero-multidisorder"),
            "{text}"
        );
        assert!(text.contains("YouTube: TLS zero multidisorder"), "{text}");
        assert!(text.contains("источник: seed:general"), "{text}");
        assert_eq!(transport.calls[0].0, methods::STRATEGY_FRAGMENTS);

        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&fragments).unwrap())],
            calls: vec![],
        };
        let options = parse(&["--json", "strategy", "fragments"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(
            parsed["result"]["fragments"][0]["id"],
            fragments.fragments[0].id
        );
        assert_eq!(parsed["result"]["fragments"][0]["priority"], "high");

        // Предпросмотр inline JSON.
        let preview = sample_preview_result();
        let recipe =
            r#"{"per_service":{"youtube":[{"fragment_id":"youtube-tls-zero-multidisorder"}]}}"#;
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&preview).unwrap())],
            calls: vec![],
        };
        let options = parse(&["strategy", "preview", recipe]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Профиль: composed-12345678"), "{text}");
        assert!(text.contains("youtube-tls-zero-multidisorder"), "{text}");
        assert!(text.contains("Предупреждения (1)"), "{text}");
        assert!(text.contains("score_v2 из истории: 0.87"), "{text}");
        assert!(text.contains("--wf-tcp-out=443"), "{text}");
        assert_eq!(transport.calls[0].0, methods::STRATEGY_PREVIEW);
        assert_eq!(
            transport.calls[0].1["recipe"]["per_service"]["youtube"][0]["fragment_id"],
            "youtube-tls-zero-multidisorder"
        );

        // Предпросмотр из файла + --json.
        let dir = std::env::temp_dir().join(format!("perehod-ctl-recipe-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let recipe_path = dir.join("recipe.json");
        fs::write(&recipe_path, recipe).unwrap();
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&preview).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "--json",
            "strategy",
            "preview",
            recipe_path.to_str().unwrap(),
        ])
        .unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["profile_id"], "composed-12345678");
        assert_eq!(parsed["result"]["best_score_v2"], 0.87);

        // Ошибки загрузки рецепта: отсутствующий файл и битый JSON.
        let mut transport = MockTransport {
            responses: vec![],
            calls: vec![],
        };
        let options = parse(&["strategy", "preview", "no-such-recipe-file.json"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert!(matches!(error, CtlError::Cli(_)));
        assert_eq!(error.exit_code(), 2);

        let options = parse(&["strategy", "preview", "{broken"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert!(matches!(error, CtlError::Cli(_)));
        assert!(error.to_string().contains("некорректный JSON рецепта"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_strategy_recompose_waits_for_pick_and_prints_result() {
        let job_id = "job-42";
        let running = state_with_recompose_pick(
            job_id,
            PickProgressState::Running,
            "проверяем кандидата composed-abcdef12",
        );
        let done = state_with_recompose_pick(
            job_id,
            PickProgressState::Done,
            "выбрана стратегия composed-12345678",
        );

        // Человекочитаемый вывод + ожидание (running → done).
        let mut transport = MockTransport {
            responses: vec![
                Ok(serde_json::to_value(StrategyRecomposeResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
                Ok(serde_json::to_value(&running).unwrap()),
                Ok(serde_json::to_value(&done).unwrap()),
            ],
            calls: vec![],
        };
        let options = parse(&["strategy", "recompose", "--targets", "youtube,discord"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("Пересборка стратегии запущена (job job-42)"),
            "{text}"
        );
        assert!(
            text.contains("Активная стратегия: composed-12345678"),
            "{text}"
        );
        assert!(
            text.contains("Состав: youtube-tls-zero-multidisorder"),
            "{text}"
        );
        assert_eq!(transport.calls.len(), 3);
        assert_eq!(transport.calls[0].0, methods::STRATEGY_RECOMPOSE);
        assert_eq!(
            transport.calls[0].1["targets"],
            json!(["youtube", "discord"])
        );
        assert_eq!(transport.calls[1].0, methods::GET_STATE);
        assert_eq!(transport.calls[2].0, methods::GET_STATE);

        // --json: только итоговый JSON (без строк прогресса).
        let mut transport = MockTransport {
            responses: vec![
                Ok(serde_json::to_value(StrategyRecomposeResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
                Ok(serde_json::to_value(&done).unwrap()),
            ],
            calls: vec![],
        };
        let options = parse(&["--json", "strategy", "recompose"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["job_id"], job_id);
        assert_eq!(parsed["result"]["state"], "done");
        assert_eq!(parsed["result"]["strategy_id"], "composed-12345678");
        assert_eq!(
            parsed["result"]["composition"]["fragments"][0],
            "youtube-tls-zero-multidisorder"
        );
        assert!(!text.contains("Пересборка стратегии запущена"), "{text}");
        assert!(transport.calls[0].1["targets"].is_null());

        // Провал пересборки → ошибка службы с кодом выхода 1.
        let failed = state_with_recompose_pick(
            job_id,
            PickProgressState::Failed,
            "все кандидаты провалились",
        );
        let mut transport = MockTransport {
            responses: vec![
                Ok(serde_json::to_value(StrategyRecomposeResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
                Ok(serde_json::to_value(&failed).unwrap()),
            ],
            calls: vec![],
        };
        let options = parse(&["strategy", "recompose"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        match &error {
            CtlError::Daemon { code, message, .. } => {
                assert_eq!(code, "recompose_failed");
                assert!(message.contains("провалились"), "{message}");
            }
            other => panic!("ожидалась ошибка службы: {other}"),
        }
    }

    fn sample_passport_report() -> perehod_common::PassportReport {
        perehod_common::PassportReport {
            schema_version: 1,
            id: "passport-1".into(),
            generated_at: "2026-12-31T10:00:00Z".into(),
            network_profile_id: "np-1".into(),
            network_label: Some("Wi-Fi Home".into()),
            fast: true,
            summary: perehod_common::PassportSummary {
                direct_ok: 1,
                blocked_ip: 1,
                total: 2,
                ..Default::default()
            },
            targets: vec![perehod_common::PassportTargetReport {
                id: "instagram-web".into(),
                name: "Instagram".into(),
                service_id: Some("instagram".into()),
                custom: false,
                target: "www.instagram.com".into(),
                blocker: perehod_common::BlockerClass::IpBlocked,
                verdict: perehod_common::PassportVerdict::IpBlocked,
                note_ru: "Сервер недоступен по IP — DPI не поможет".into(),
                latency_ms: None,
                evidence_short: None,
            }],
            recommendations: vec!["Нужен резервный туннель".into()],
            notes: vec![],
        }
    }

    #[test]
    fn parse_passport_commands_and_usage() {
        assert_eq!(
            parse(&["passport", "scan"]).unwrap().command,
            Command::PassportScan {
                fast: false,
                include_custom: false,
            }
        );
        assert_eq!(
            parse(&["passport", "scan", "--fast", "--include-custom"])
                .unwrap()
                .command,
            Command::PassportScan {
                fast: true,
                include_custom: true,
            }
        );
        assert_eq!(
            parse(&["passport", "show"]).unwrap().command,
            Command::PassportShow
        );
        assert_eq!(
            parse(&["passport", "export"]).unwrap().command,
            Command::PassportExport {
                format: PassportExportFormat::Json,
                out: None,
            }
        );
        assert_eq!(
            parse(&[
                "passport",
                "export",
                "--format",
                "txt",
                "--out",
                r"C:\tmp\passport.txt",
            ])
            .unwrap()
            .command,
            Command::PassportExport {
                format: PassportExportFormat::Txt,
                out: Some(PathBuf::from(r"C:\tmp\passport.txt")),
            }
        );
        assert!(parse(&["passport"]).is_err());
        assert!(parse(&["passport", "bad"]).is_err());
        assert!(parse(&["passport", "scan", "--format", "txt"]).is_err());
        assert!(parse(&["passport", "export", "--format", "pdf"]).is_err());
        assert!(parse(&["passport", "show", "--fast"]).is_err());
        assert!(parse(&["passport", "show", "--out", "x"]).is_err());
        assert!(parse(&["status", "--include-custom"]).is_err());
        assert!(parse(&["passport", "scan", "extra"]).is_err());
        assert!(USAGE.contains("passport scan [--fast] [--include-custom]"));
        assert!(USAGE.contains("passport show"));
        assert!(USAGE.contains("passport export [--format json|txt] [--out <file>]"));
    }

    #[test]
    fn run_passport_scan_waits_for_events_and_prints_report() {
        let report = sample_passport_report();
        let job_id = "passport-1-1";
        let events = vec![
            (
                events::PASSPORT_PROGRESS,
                serde_json::to_value(PassportProgressEvent {
                    job_id: job_id.into(),
                    stage: "classify".into(),
                    done: 1,
                    total: 2,
                    percent: 50,
                })
                .unwrap(),
            ),
            (
                events::PASSPORT_PROGRESS,
                serde_json::to_value(PassportProgressEvent {
                    job_id: "other-job".into(),
                    stage: "classify".into(),
                    done: 2,
                    total: 2,
                    percent: 100,
                })
                .unwrap(),
            ),
            (
                events::PASSPORT_RESULT,
                serde_json::to_value(PassportResultEvent {
                    report: report.clone(),
                })
                .unwrap(),
            ),
        ];
        let mut transport = EventMockTransport::new(
            vec![
                Ok(serde_json::to_value(OkResult::ok()).unwrap()),
                Ok(serde_json::to_value(PassportScanResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
            ],
            events.clone(),
        );
        let options = parse(&["passport", "scan", "--fast"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("классификация целей — 1/2 (50%)"), "{text}");
        assert!(!text.contains("other-job"), "{text}");
        assert!(text.contains("Паспорт сети Perehod"), "{text}");
        assert!(text.contains("Instagram"), "{text}");
        assert_eq!(transport.calls[0].0, methods::SUBSCRIBE);
        assert_eq!(transport.calls[0].1, json!({"topics": ["passport"]}));
        assert_eq!(transport.calls[0].2, Duration::from_secs(70));
        assert_eq!(transport.calls[1].0, methods::PASSPORT_SCAN);
        assert_eq!(transport.calls[1].1["fast"], true);
        assert_eq!(transport.calls[1].2, Duration::from_secs(70));

        // Полный режим: таймаут 150 с, --json печатает только отчёт.
        let mut transport = EventMockTransport::new(
            vec![
                Ok(serde_json::to_value(OkResult::ok()).unwrap()),
                Ok(serde_json::to_value(PassportScanResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
            ],
            vec![(
                events::PASSPORT_RESULT,
                serde_json::to_value(PassportResultEvent {
                    report: report.clone(),
                })
                .unwrap(),
            )],
        );
        let options = parse(&["--json", "passport", "scan", "--include-custom"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["id"], "passport-1");
        assert!(!text.contains("проверяем цели"), "{text}");
        assert_eq!(transport.calls[0].2, Duration::from_secs(150));
        assert_eq!(transport.calls[1].1["include_custom"], true);

        // Событие ошибки → ошибка службы с кодом passport_failed.
        let mut transport = EventMockTransport::new(
            vec![
                Ok(serde_json::to_value(OkResult::ok()).unwrap()),
                Ok(serde_json::to_value(PassportScanResult {
                    job_id: job_id.into(),
                })
                .unwrap()),
            ],
            vec![(
                events::PASSPORT_ERROR,
                serde_json::to_value(PassportErrorEvent {
                    job_id: job_id.into(),
                    message: "mock: не удалось сохранить паспорт".into(),
                })
                .unwrap(),
            )],
        );
        let options = parse(&["passport", "scan", "--fast"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        match &error {
            CtlError::Daemon { code, message, .. } => {
                assert_eq!(code, "passport_failed");
                assert!(message.contains("не удалось сохранить"), "{message}");
            }
            other => panic!("ожидалась ошибка службы: {other}"),
        }
    }

    #[test]
    fn run_passport_show_and_export_to_stdout_and_file() {
        let report = sample_passport_report();
        let get = PassportGetResult {
            report: Some(report.clone()),
            history: vec![report.history_entry()],
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&get).unwrap())],
            calls: vec![],
        };
        let options = parse(&["passport", "show"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Паспорт сети Perehod"), "{text}");
        assert!(text.contains("Wi-Fi Home (np-1)"), "{text}");
        assert!(text.contains("История паспортов сети (1)"), "{text}");
        assert_eq!(transport.calls[0].0, methods::PASSPORT_GET);

        let mut transport = MockTransport {
            responses: vec![Ok(
                serde_json::to_value(PassportGetResult::default()).unwrap()
            )],
            calls: vec![],
        };
        let options = parse(&["passport", "show"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("ещё не построен"));

        // Экспорт в stdout (txt) — без обёртки.
        let export = PassportExportResult {
            format: PassportExportFormat::Txt,
            content: "Паспорт сети Perehod\nЦели: Instagram\n".into(),
            filename: "passport-1.txt".into(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&export).unwrap())],
            calls: vec![],
        };
        let options = parse(&["passport", "export", "--format", "txt"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "Паспорт сети Perehod\nЦели: Instagram\n");
        assert_eq!(transport.calls[0].0, methods::PASSPORT_EXPORT);
        assert_eq!(transport.calls[0].1, json!({"format": "txt"}));

        // Экспорт в файл (--out) + JSON-сводка.
        let target = std::env::temp_dir().join(format!(
            "perehod-ctl-passport-export-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&target);
        let export_json = PassportExportResult {
            format: PassportExportFormat::Json,
            content: "{\"schema_version\":1}\n".into(),
            filename: "passport-1.json".into(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&export_json).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "--json",
            "passport",
            "export",
            "--out",
            target.to_str().unwrap(),
        ])
        .unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["format"], "json");
        assert_eq!(parsed["result"]["filename"], "passport-1.json");
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "{\"schema_version\":1}\n"
        );
        assert_eq!(transport.calls[0].0, methods::PASSPORT_EXPORT);
        assert_eq!(transport.calls[0].1, json!({"format": "json"}));
        let _ = fs::remove_file(&target);
    }

    fn sample_ipv6_status() -> Ipv6StatusView {
        Ipv6StatusView {
            global: true,
            working: Some(false),
            mode: Ipv6Mode::Auto,
            effective_mode: perehod_common::Ipv6EffectiveMode::PreferIpv4,
            prefer_ipv4_domains: vec!["youtube.com".into(), "discord.com".into()],
            dns_shield_enabled: false,
            hint: Some(perehod_common::IPV6_DNS_SHIELD_HINT.to_owned()),
        }
    }

    #[test]
    fn parse_and_run_ipv6_commands() {
        assert_eq!(
            parse(&["ipv6", "status"]).unwrap().command,
            Command::Ipv6Status
        );
        assert_eq!(
            parse(&["ipv6", "policy", "auto"]).unwrap().command,
            Command::Ipv6SetPolicy {
                mode: Ipv6Mode::Auto,
                domains: None
            }
        );
        assert_eq!(
            parse(&[
                "ipv6",
                "policy",
                "prefer-ipv4",
                "--domains",
                "YouTube.com, discord.com"
            ])
            .unwrap()
            .command,
            Command::Ipv6SetPolicy {
                mode: Ipv6Mode::PreferIpv4,
                domains: Some(vec!["youtube.com".into(), "discord.com".into()]),
            }
        );
        assert_eq!(
            parse(&["ipv6", "policy", "prefer_ipv4"]).unwrap().command,
            Command::Ipv6SetPolicy {
                mode: Ipv6Mode::PreferIpv4,
                domains: None
            }
        );
        assert_eq!(
            parse(&["ipv6", "policy", "system", "--domains", ""])
                .unwrap()
                .command,
            Command::Ipv6SetPolicy {
                mode: Ipv6Mode::System,
                domains: Some(vec![]),
            }
        );
        for bad in [
            &["ipv6"][..],
            &["ipv6", "bogus"][..],
            &["ipv6", "status", "extra"][..],
            &["ipv6", "status", "--domains", "youtube.com"][..],
            &["ipv6", "policy"][..],
            &["ipv6", "policy", "bogus"][..],
            &["ipv6", "policy", "auto", "--domains", "1.1.1.1"][..],
            &["ipv6", "policy", "auto", "--domains", "bad domain"][..],
            &["ipv6", "policy", "auto", "extra"][..],
            &["status", "--domains", "youtube.com"][..],
        ] {
            assert!(matches!(parse(bad), Err(CtlError::Cli(_))), "args={bad:?}");
        }
        for needle in [
            "ipv6 status",
            "ipv6 policy <auto|system|prefer-ipv4> [--domains a,b]",
        ] {
            assert!(USAGE.contains(needle), "нет строки {needle}");
        }

        // ipv6 status (human).
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(sample_ipv6_status()).unwrap())],
            calls: vec![],
        };
        let options = parse(&["ipv6", "status"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.contains("IPv6 в сети: сломан"), "{text}");
        assert!(
            text.contains("Политика: авто (эффективно: prefer_ipv4)"),
            "{text}"
        );
        assert!(text.contains("DNS-щит: выключен"), "{text}");
        assert!(
            text.contains("Домены AAAA-политики (2): youtube.com, discord.com"),
            "{text}"
        );
        assert!(
            text.contains(perehod_common::IPV6_DNS_SHIELD_HINT),
            "{text}"
        );
        assert_eq!(transport.calls[0].0, methods::IPV6_STATUS);
        assert_eq!(transport.calls[0].1, json!({}));

        // ipv6 policy --json.
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(sample_ipv6_status()).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "--json",
            "ipv6",
            "policy",
            "prefer-ipv4",
            "--domains",
            "youtube.com",
        ])
        .unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["result"]["effective_mode"], json!("prefer_ipv4"));
        assert_eq!(transport.calls[0].0, methods::IPV6_SET_POLICY);
        assert_eq!(
            transport.calls[0].1,
            json!({"mode": "prefer_ipv4", "domains": ["youtube.com"]})
        );

        // Ошибка BadRequest → код 2.
        let mut transport = MockTransport {
            responses: vec![Err(CtlError::Daemon {
                code: "bad_request".into(),
                message: "некорректный домен".into(),
                detail_code: None,
            })],
            calls: vec![],
        };
        let options = parse(&["ipv6", "policy", "system"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    fn sample_app_filter_status() -> AppFilterStatusResult {
        AppFilterStatusResult {
            supported: true,
            engine_version: Some("1.0.9".into()),
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".into(), "dota2.exe".into()],
            presets: vec![
                perehod_common::AppFilterPresetView {
                    id: "games".into(),
                    name: "Игры".into(),
                    processes: vec!["cs2.exe".into(), "dota2.exe".into()],
                },
                perehod_common::AppFilterPresetView {
                    id: "custom".into(),
                    name: "Свой список".into(),
                    processes: vec![],
                },
            ],
        }
    }

    #[test]
    fn parse_app_filter_commands_and_errors() {
        assert!(USAGE.contains("app-filter status"));
        assert!(USAGE.contains("app-filter set"));
        assert_eq!(
            parse(&["app-filter", "status"]).unwrap().command,
            Command::AppFilterStatus
        );
        assert_eq!(
            parse(&["app-filter", "list"]).unwrap().command,
            Command::AppFilterList
        );
        assert_eq!(
            parse(&[
                "app-filter",
                "set",
                "--enable",
                "--preset",
                "games",
                "--mode",
                "exclude",
                "--processes",
                "cs2.exe, dota2.exe"
            ])
            .unwrap()
            .command,
            Command::AppFilterSet {
                enabled: Some(true),
                mode: Some(AppFilterMode::Exclude),
                processes: Some(vec!["cs2.exe".into(), "dota2.exe".into()]),
                preset_id: Some("games".into()),
            }
        );
        assert_eq!(
            parse(&["app-filter", "set", "--disable"]).unwrap().command,
            Command::AppFilterSet {
                enabled: Some(false),
                mode: None,
                processes: None,
                preset_id: None,
            }
        );
        assert!(parse(&["app-filter"]).is_err());
        assert!(parse(&["app-filter", "nope"]).is_err());
        assert!(parse(&["app-filter", "set"]).is_err());
        assert!(parse(&["app-filter", "set", "--mode", "bogus"]).is_err());
        assert!(parse(&["app-filter", "set", "--preset", "Bad ID"]).is_err());
        assert!(parse(&["app-filter", "set", "--processes", " , "]).is_err());
        assert!(parse(&["app-filter", "status", "extra"]).is_err());
    }

    #[test]
    fn run_app_filter_status_list_and_set() {
        let status = sample_app_filter_status();

        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&status).unwrap())],
            calls: vec![],
        };
        let options = parse(&["app-filter", "status"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("поддерживается (winws2 1.0.9)"), "{text}");
        assert!(text.contains("включён"), "{text}");
        assert!(text.contains("cs2.exe, dota2.exe"), "{text}");
        assert_eq!(transport.calls[0].0, methods::APP_FILTER_STATUS);

        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&status).unwrap())],
            calls: vec![],
        };
        let options = parse(&["app-filter", "list"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Пресеты приложений (2)"), "{text}");
        assert!(text.contains("Игры (games): cs2.exe, dota2.exe"), "{text}");
        assert!(text.contains("Свой список (custom)"), "{text}");
        assert_eq!(transport.calls[0].0, methods::APP_FILTER_STATUS);

        let set_result = AppFilterSetResult {
            status: status.clone(),
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&set_result).unwrap())],
            calls: vec![],
        };
        let options = parse(&[
            "app-filter",
            "set",
            "--enable",
            "--mode",
            "only",
            "--preset",
            "games",
        ])
        .unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        assert_eq!(transport.calls[0].0, methods::APP_FILTER_SET);
        assert_eq!(
            transport.calls[0].1,
            json!({
                "enabled": true,
                "mode": "only",
                "preset_id": "games"
            })
        );
        assert!(String::from_utf8(out).unwrap().contains("поддерживается"));

        // Неподдерживаемый движок и BadRequest от службы.
        let unsupported = AppFilterStatusResult {
            supported: false,
            engine_version: None,
            enabled: false,
            mode: AppFilterMode::Exclude,
            processes: vec![],
            presets: vec![],
        };
        let mut transport = MockTransport {
            responses: vec![Ok(serde_json::to_value(&unsupported).unwrap())],
            calls: vec![],
        };
        let options = parse(&["app-filter", "status"]).unwrap();
        let mut out = Vec::new();
        run_with(&mut transport, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("не поддерживается"), "{text}");
        assert!(text.contains("обновите движки"), "{text}");

        let mut transport = MockTransport {
            responses: vec![Err(CtlError::Daemon {
                code: "bad_request".into(),
                message: "движок winws2 не поддерживает фильтр приложений — обновите движки".into(),
                detail_code: None,
            })],
            calls: vec![],
        };
        let options = parse(&["app-filter", "set", "--enable", "--preset", "games"]).unwrap();
        let mut out = Vec::new();
        let error = run_with(&mut transport, &options, &mut out).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("не поддерживает"));
    }
}
