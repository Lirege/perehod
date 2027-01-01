//! Чистая модель представления экранов Perehod UI (без egui и WinAPI).
//!
//! Преобразует `GetStateResult`, события и элементы состояния в русские
//! подписи, строки и цвета статуса; тестируется без открытия окна.

use perehod_common::{
    AppFilterMode, AppFilterStatusResult, BlockerClass, BufferbloatGrade, CompareDelta,
    CompareVerdict, CoreState, CustomSiteKind, CustomSitePreset, DiagnosisReport, DiagnosisStep,
    DnsBenchEntry, DnsResolverKind, DnsShieldState, DnsStatusView, EngineProcessStatus,
    EngineStatus, FragmentPriority, FragmentView, GetStateResult, HealthSummary,
    IncidentSummaryView, Ipv6EffectiveMode, Ipv6Mode, Ipv6StatusView, LogLevel, MeasurementKind,
    MeasurementRunSummary, MetricsJobState, MetricsJobView, MetricsRouteSnapshot, MetricsSuite,
    Mode, OptimizeOutcome, OptimizeProposal, OptimizeProposalKind, OptimizeRecord, OptimizeState,
    PickProgress, PickProgressState, PingSeries, PoisonCheckResult, ProbeClass, ProbeFamily,
    ProbeRecord, ProbeResult, QualityScore, QuicPolicy, RiskLevel, ScenarioApplyResult,
    ScenarioPreview, ScenarioView, ServiceRoute, ServiceRuntime, ServiceStateView, SpeedResult,
    StepStatus, StrategyCompositionView, StrategyPreviewResult, SubscriptionStatusView,
    SuggestedAction, TelegramBridgeState, TelegramCfHealth, TelegramCfHostCheck, TelegramCfVerdict,
    TelegramClientStats, TelegramSmartStatus, TelegramStatusView, ToastLevel, TraceHop,
    MAX_METRICS_TARGETS, PING_BUCKET_COUNT, PING_BUCKET_UPPER_MS,
};

use crate::home_model::{CheckStatus, OnboardingProbeResult, SiteCheckState};
use crate::model::{ConnectionState, LogEntry};
use crate::settings::ThemeMode;

/// Авторская подпись приложения (используется в интерфейсе, окне и `--version`).
pub const AUTHOR_CREDIT: &str = "by Lirege";
/// Название продукта для заголовков и блока «О программе».
pub const PRODUCT_NAME: &str = "Perehod — Переход";
/// Версия UI-приложения (из `Cargo.toml`).
pub const UI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Заголовок группы своих сайтов и приложений на экране «Сервисы».
pub const CUSTOM_SITES_GROUP_TITLE: &str = "Мои сайты и приложения";
/// Пояснение группы своих сайтов и приложений.
pub const CUSTOM_SITES_GROUP_HINT: &str = "Домены добавляются в hostlist DPI (list-general-user.txt) и работают при любой активной стратегии; если обход выключен — трафик идёт напрямую.";
/// Текст пустого списка своих сайтов и приложений.
pub const CUSTOM_SITES_EMPTY_TEXT: &str =
    "Пока нет своих сайтов — добавьте сайт или приложение, чтобы обходить его через DPI";
/// Подсказка под полем доменов в форме добавления своего сайта/приложения.
pub const CUSTOM_SITE_DOMAINS_HELPER: &str = "Укажите домены сайта или приложения — обход работает по домену (SNI). Поддомены покрываются автоматически. Для приложения подойдут домены его сервера/сайта (например, для Discord: discord.com, discord.gg, discordapp.com).";
/// Подпись к переключателю автозапуска в настройках.
pub const AUTOSTART_CAPTION: &str =
    "Служба и обход запускаются автоматически при включении ПК; окно открывается в трее";
/// Пояснение, что служба продолжает работать после закрытия окна.
pub const SERVICE_BACKGROUND_NOTE: &str =
    "Служба Perehod работает в фоне; обход и Telegram продолжат работать после закрытия окна.";
/// Предупреждение о секрете в ссылке Telegram.
pub const TELEGRAM_SECRET_WARNING: &str = "Ссылка содержит секрет — не пересылайте её посторонним.";
/// Подсказка, если не удалось открыть Telegram по ссылке.
pub const TELEGRAM_OPEN_FAILURE_HINT: &str =
    "Скопируйте ссылку и вставьте в Telegram → Настройки → Продвинутые → Прокси.";
/// Пояснение под переключателем политики QUIC в настройках.
pub const QUIC_POLICY_HELP: &str = "Fake — подмена QUIC Initial; Блокировать UDP/443 — QUIC отключается, браузер переходит на TCP (медиа/YouTube может стать медленнее).";

/// Смысловой цвет статуса (зелёный/жёлтый/серый/красный).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusColor {
    /// Норма (активный обход, успешная проба, подключено).
    Green,
    /// Внимание/переключение (пауза, подбор, деградация).
    Yellow,
    /// Выключено/нет данных/служба недоступна.
    Gray,
    /// Ошибка/нужна проверка (аварийный режим, провал).
    Red,
}

impl StatusColor {
    /// RGB-цвет для egui и программной отрисовки иконки трея.
    pub fn rgb(self) -> [u8; 3] {
        match self {
            Self::Green => [34, 197, 94],
            Self::Yellow => [245, 158, 11],
            Self::Gray => [100, 116, 139],
            Self::Red => [239, 68, 68],
        }
    }

    /// RGBA-цвет (непрозрачный).
    pub fn rgba(self) -> [u8; 4] {
        let [r, g, b] = self.rgb();
        [r, g, b, 255]
    }

    /// Короткое русское описание цвета (для подсказок/тестов).
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Green => "норма",
            Self::Yellow => "внимание",
            Self::Gray => "выключено",
            Self::Red => "ошибка",
        }
    }
}

/// Вкладка основного окна.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Tab {
    /// Статус и основные действия.
    #[default]
    Status,
    /// Оптимизация: замеры, рекомендации, история.
    Optimize,
    /// Карточки сервисов.
    Services,
    /// Telegram-мост (заглушка M1, экран зарезервирован для M2).
    Telegram,
    /// Пробы, журнал, отчёт.
    Diagnostics,
    /// Подписка, QUIC, пауза, автозапуск.
    Settings,
}

impl Tab {
    /// Все вкладки в порядке отображения.
    pub const ALL: [Tab; 6] = [
        Tab::Status,
        Tab::Optimize,
        Tab::Services,
        Tab::Telegram,
        Tab::Diagnostics,
        Tab::Settings,
    ];

    /// Русский заголовок вкладки.
    pub fn title(self) -> &'static str {
        match self {
            Self::Status => "Главная",
            Self::Optimize => "Оптимизация",
            Self::Services => "Сервисы",
            Self::Telegram => "Telegram",
            Self::Diagnostics => "Диагностика",
            Self::Settings => "Настройки",
        }
    }
}

/// Заголовок раздела «Главная» (`Tab::Status`).
pub const HOME_TITLE: &str = "Главная";
/// Подзаголовок раздела «Главная».
pub const HOME_SUBTITLE: &str = "Что сейчас с интернетом";
/// Обязательная honesty-строка на Главной.
pub const HOME_HONESTY_LINE: &str =
    "Защита доступа: обход блокировок. Это не VPN-анонимность: обычный трафик идёт напрямую.";
/// Текст, когда замеров связи ещё не было.
pub const HOME_NO_MEASUREMENTS: &str = "Пока не измеряли";
/// Размер компактного окна 360×132.
pub const COMPACT_SIZE: [f32; 2] = [360.0, 132.0];
/// Минимальный размер полного окна.
pub const FULL_MIN_SIZE: [f32; 2] = [880.0, 580.0];
/// Размер полного окна по умолчанию (если прежний неизвестен).
pub const FULL_DEFAULT_SIZE: [f32; 2] = [1060.0, 720.0];

/// Заголовок состояния без службы (требуется по брифу).
pub const SERVICE_UNAVAILABLE_TEXT: &str = "Служба недоступна — запустите perehod-daemon";
/// Подсказка про установку/запуск службы.
pub const SERVICE_INSTALL_HINT: &str =
    "Установка и запуск службы: scripts\\install.ps1 (от имени администратора)";

/// Цвет индикатора состояния ядра.
pub fn status_color(state: &CoreState) -> StatusColor {
    match state {
        CoreState::Active => StatusColor::Green,
        CoreState::Paused { .. } => StatusColor::Yellow,
        CoreState::Off => StatusColor::Gray,
        CoreState::SafeMode => StatusColor::Red,
    }
}

/// Крупный статус для экрана «Статус» и подсказки трея.
pub fn status_headline(connection: &ConnectionState, snapshot: Option<&GetStateResult>) -> String {
    match connection {
        ConnectionState::Connecting => "Подключение к службе…".to_owned(),
        ConnectionState::Disconnected { .. } => SERVICE_UNAVAILABLE_TEXT.to_owned(),
        ConnectionState::Connected => match snapshot {
            None => "Ожидание состояния службы…".to_owned(),
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Off => "Обход выключен".to_owned(),
                CoreState::Active => "Обход активен".to_owned(),
                CoreState::Paused { until, .. } => {
                    format!("Пауза до {}", format_rfc3339_time(until))
                }
                CoreState::SafeMode => "Аварийный режим — обход выключен".to_owned(),
            },
        },
    }
}

/// Подпись состояния подключения к службе.
pub fn connection_label(connection: &ConnectionState) -> &'static str {
    match connection {
        ConnectionState::Connecting => "Подключение…",
        ConnectionState::Connected => "Служба подключена",
        ConnectionState::Disconnected { .. } => "Служба недоступна",
    }
}

/// Цвет индикатора подключения к службе.
pub fn connection_color(connection: &ConnectionState) -> StatusColor {
    match connection {
        ConnectionState::Connecting => StatusColor::Yellow,
        ConnectionState::Connected => StatusColor::Green,
        ConnectionState::Disconnected { .. } => StatusColor::Gray,
    }
}

/// Цвет иконки трея по подключению и снимку состояния.
pub fn tray_status_color(
    connection: &ConnectionState,
    snapshot: Option<&GetStateResult>,
) -> StatusColor {
    match connection {
        ConnectionState::Connecting => StatusColor::Yellow,
        ConnectionState::Disconnected { .. } => StatusColor::Gray,
        ConnectionState::Connected => match snapshot {
            None => StatusColor::Yellow,
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Off => StatusColor::Gray,
                CoreState::Paused { .. } => StatusColor::Yellow,
                CoreState::SafeMode => StatusColor::Red,
                CoreState::Active => {
                    if health_is_green(&snapshot.health) {
                        StatusColor::Green
                    } else {
                        StatusColor::Yellow
                    }
                }
            },
        },
    }
}

/// Русская подпись режима.
pub fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Auto => "Авто",
        Mode::Dpi => "Только DPI",
        Mode::Off => "Выкл",
    }
}

/// Русская подпись маршрута сервиса.
pub fn route_label(route: ServiceRoute) -> &'static str {
    match route {
        ServiceRoute::Auto => "Авто",
        ServiceRoute::Dpi => "DPI",
        ServiceRoute::Vpn => "VPN",
        ServiceRoute::Direct => "Напрямую",
        ServiceRoute::Telegram => "Telegram-мост",
    }
}

/// Человекочитаемое название сервиса по id (неизвестные id показываются как есть).
pub fn service_title(id: &str) -> String {
    match id {
        "youtube" => "YouTube".to_owned(),
        "discord" => "Discord".to_owned(),
        "opencode" => "OpenCode".to_owned(),
        "github" => "GitHub".to_owned(),
        "yandex" => "Яндекс".to_owned(),
        "gosuslugi" => "Госуслуги".to_owned(),
        "steam" => "Steam".to_owned(),
        "telegram" => "Telegram".to_owned(),
        "instagram" => "Instagram".to_owned(),
        "facebook" => "Facebook".to_owned(),
        "whatsapp" => "WhatsApp".to_owned(),
        "x" => "X (Twitter)".to_owned(),
        "spotify" => "Spotify".to_owned(),
        "twitch" => "Twitch".to_owned(),
        "openai" => "ChatGPT / OpenAI".to_owned(),
        "anthropic" => "Claude / Anthropic".to_owned(),
        "linkedin" => "LinkedIn".to_owned(),
        "reddit" => "Reddit".to_owned(),
        "proton" => "Proton".to_owned(),
        other => other.to_owned(),
    }
}

/// Группа сервиса на экране «Сервисы».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceGroup {
    /// Основные сервисы, для которых Perehod подбирает обход (YouTube, Discord).
    Main,
    /// Контрольные сервисы: всегда идут напрямую и проверяются при любой стратегии.
    Control,
    /// Остальной каталог (по умолчанию выключен).
    Catalog,
}

/// Группа сервиса по его идентификатору.
pub fn service_group(id: &str) -> ServiceGroup {
    match id {
        "youtube" | "discord" => ServiceGroup::Main,
        "opencode" | "github" | "yandex" | "gosuslugi" | "steam" => ServiceGroup::Control,
        _ => ServiceGroup::Catalog,
    }
}

/// Русский заголовок группы сервисов.
pub fn service_group_title(group: ServiceGroup) -> &'static str {
    match group {
        ServiceGroup::Main => "Основные",
        ServiceGroup::Control => "Контрольные",
        ServiceGroup::Catalog => "Каталог",
    }
}

/// Короткое пояснение группы сервисов для экрана «Сервисы».
pub fn service_group_hint(group: ServiceGroup) -> &'static str {
    match group {
        ServiceGroup::Main => "Сайты и приложения, для которых Perehod подбирает обход.",
        ServiceGroup::Control => {
            "Всегда идут напрямую и проверяются при любой стратегии — подтверждают, что обычный интернет работает."
        }
        ServiceGroup::Catalog => {
            "Дополнительные сервисы — включайте только те, что действительно блокируются."
        }
    }
}

/// Крупный заголовок состояния для hero-карточки и шапки экрана.
pub fn hero_title(connection: &ConnectionState, snapshot: Option<&GetStateResult>) -> String {
    match connection {
        ConnectionState::Connecting => "Подключение к службе…".to_owned(),
        ConnectionState::Disconnected { .. } => "Служба недоступна".to_owned(),
        ConnectionState::Connected => match snapshot {
            None => "Ожидание данных…".to_owned(),
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Active => "Защита активна".to_owned(),
                CoreState::Paused { .. } => "Пауза".to_owned(),
                CoreState::SafeMode => "Безопасный режим".to_owned(),
                CoreState::Off => {
                    if snapshot.mode == Mode::Off {
                        "Выключено".to_owned()
                    } else {
                        "Только напрямую".to_owned()
                    }
                }
            },
        },
    }
}

/// Короткая подпись статуса для pill в шапке экрана.
pub fn header_status_label(
    connection: &ConnectionState,
    snapshot: Option<&GetStateResult>,
) -> String {
    match connection {
        ConnectionState::Connecting => "Подключение…".to_owned(),
        ConnectionState::Disconnected { .. } => "Служба недоступна".to_owned(),
        ConnectionState::Connected => match snapshot {
            None => "Ожидание данных…".to_owned(),
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Active => "Защита активна".to_owned(),
                CoreState::Paused { .. } => "Пауза".to_owned(),
                CoreState::SafeMode => "Безопасный режим".to_owned(),
                CoreState::Off => {
                    if snapshot.mode == Mode::Off {
                        "Выключено".to_owned()
                    } else {
                        "Только напрямую".to_owned()
                    }
                }
            },
        },
    }
}

/// Пояснение под крупным заголовком: что сейчас происходит с трафиком.
pub fn hero_subtitle(connection: &ConnectionState, snapshot: Option<&GetStateResult>) -> String {
    match connection {
        ConnectionState::Connecting => {
            "Устанавливаем связь со службой perehod-daemon…".to_owned()
        }
        ConnectionState::Disconnected { .. } => {
            "Служба не отвечает, поэтому обход сейчас не работает. Обычный интернет при этом доступен."
                .to_owned()
        }
        ConnectionState::Connected => match snapshot {
            None => "Получаем состояние от службы…".to_owned(),
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Active => {
                    if health_is_green(&snapshot.health) {
                        if snapshot.mode == Mode::Dpi {
                            "Трафик защищён: активен DPI-обход (режим «Только DPI», без VPN)."
                                .to_owned()
                        } else if snapshot.subscription.configured {
                            "Трафик защищён: DPI-обход и VPN-фолбэк работают автоматически."
                                .to_owned()
                        } else {
                            "Трафик защищён: DPI-обход активен · VPN-фолбэк не настроен."
                                .to_owned()
                        }
                    } else {
                        "Обход включён, но последняя проверка нашла проблему — попробуйте подобрать стратегию заново."
                            .to_owned()
                    }
                }
                CoreState::Paused { until, .. } => format!(
                    "Обход временно приостановлен до {} — интернет работает напрямую.",
                    format_rfc3339_time(until)
                ),
                CoreState::SafeMode => {
                    "Обход остановлен из-за сбоя, интернет работает напрямую. Загляните в «Диагностику»."
                        .to_owned()
                }
                CoreState::Off => {
                    if snapshot.mode == Mode::Off {
                        "Обход выключен — весь трафик идёт напрямую. Включите «Авто» или нажмите «Подобрать и включить»."
                            .to_owned()
                    } else {
                        "Весь трафик идёт напрямую, без обхода. Нажмите «Подобрать и включить», чтобы включить защиту."
                            .to_owned()
                    }
                }
            },
        },
    }
}

/// Короткое пояснение режима работы для метрики/подписи.
pub fn mode_description(mode: Mode) -> &'static str {
    match mode {
        Mode::Auto => "DPI + VPN-фолбэк",
        Mode::Dpi => "только DPI, без VPN",
        Mode::Off => "без обхода",
    }
}

/// Короткий заголовок здоровья для метрики.
pub fn health_headline(health: &HealthSummary) -> String {
    if health.healthy {
        "В норме".to_owned()
    } else if health.last_check_at.is_none() && health.last_failure.is_none() {
        "Нет проверок".to_owned()
    } else {
        "Есть сбой".to_owned()
    }
}

/// Подробность здоровья: последний сбой и время проверки.
pub fn health_detail(health: &HealthSummary) -> String {
    let mut parts = Vec::new();
    if let Some(class) = health.last_failure {
        parts.push(format!("сбой: {}", probe_class_label(class)));
    }
    if let Some(at) = health.last_check_at.as_deref() {
        let time = format_rfc3339_time(at);
        if time != "—" {
            parts.push(format!("проверка {time}"));
        }
    }
    if parts.is_empty() {
        "Проверок ещё не было".to_owned()
    } else {
        parts.join(" · ")
    }
}

/// Активная стратегия/маршрут для метрики на экране «Статус».
pub fn active_strategy_label(snapshot: &GetStateResult) -> String {
    for service in snapshot.services.iter().filter(|service| service.enabled) {
        match &service.runtime {
            ServiceRuntime::Dpi { strategy_id } if !strategy_id.trim().is_empty() => {
                return format!("DPI · {}", strategy_id.trim());
            }
            ServiceRuntime::Proxy { group } if !group.trim().is_empty() => {
                return format!("VPN · {}", group.trim());
            }
            _ => {}
        }
    }
    let any_enabled = snapshot.services.iter().any(|service| service.enabled);
    if any_enabled {
        "Напрямую".to_owned()
    } else if snapshot.services.is_empty() {
        "—".to_owned()
    } else {
        "Нет активных".to_owned()
    }
}

/// Подпись к метрике стратегии: сколько сервисов включено.
pub fn active_services_hint(snapshot: &GetStateResult) -> String {
    if snapshot.services.is_empty() {
        return "нет данных о сервисах".to_owned();
    }
    let enabled = snapshot
        .services
        .iter()
        .filter(|service| service.enabled)
        .count();
    format!("включено {enabled} из {}", snapshot.services.len())
}

/// Все ли включённые сервисы идут напрямую (или включённых нет).
pub fn all_routes_direct(snapshot: &GetStateResult) -> bool {
    snapshot
        .services
        .iter()
        .filter(|service| service.enabled)
        .all(|service| matches!(service.runtime, ServiceRuntime::Direct))
}

/// Подпись runtime-состояния сервиса.
pub fn runtime_label(runtime: &ServiceRuntime) -> String {
    match runtime {
        ServiceRuntime::Disabled => "Выключен".to_owned(),
        ServiceRuntime::Direct => "Напрямую".to_owned(),
        ServiceRuntime::Probing => "Проверка…".to_owned(),
        ServiceRuntime::Dpi { strategy_id } => {
            if strategy_id.trim().is_empty() {
                "DPI".to_owned()
            } else {
                format!("DPI ({strategy_id})")
            }
        }
        ServiceRuntime::Proxy { group } => {
            if group.trim().is_empty() {
                "VPN".to_owned()
            } else {
                format!("VPN ({group})")
            }
        }
        ServiceRuntime::TelegramBridge => "Telegram-мост".to_owned(),
        ServiceRuntime::Degraded => "Деградация".to_owned(),
        ServiceRuntime::Failed { reason } => {
            if reason.trim().is_empty() {
                "Ошибка".to_owned()
            } else {
                format!("Ошибка: {reason}")
            }
        }
    }
}

/// Цвет runtime-состояния сервиса.
pub fn runtime_color(runtime: &ServiceRuntime) -> StatusColor {
    match runtime {
        ServiceRuntime::Disabled => StatusColor::Gray,
        ServiceRuntime::Direct
        | ServiceRuntime::Dpi { .. }
        | ServiceRuntime::Proxy { .. }
        | ServiceRuntime::TelegramBridge => StatusColor::Green,
        ServiceRuntime::Probing | ServiceRuntime::Degraded => StatusColor::Yellow,
        ServiceRuntime::Failed { .. } => StatusColor::Red,
    }
}

/// Цвет статуса сервиса с учётом флага `enabled`.
pub fn service_status_color(service: &ServiceStateView) -> StatusColor {
    if service.enabled {
        runtime_color(&service.runtime)
    } else {
        StatusColor::Gray
    }
}

/// Строка сервиса для списка активных маршрутов: имя, статус/стратегия, маршрут.
pub fn service_summary(service: &ServiceStateView) -> String {
    let state = if service.enabled {
        runtime_label(&service.runtime)
    } else {
        "Выключен".to_owned()
    };
    format!(
        "{}: {} · маршрут {}",
        service_title(&service.id),
        state,
        route_label(service.route)
    )
}

/// Строки активных (включённых) сервисов для экрана «Статус».
pub fn active_service_summaries(snapshot: &GetStateResult) -> Vec<String> {
    snapshot
        .services
        .iter()
        .filter(|service| service.enabled)
        .map(service_summary)
        .collect()
}

/// Человекочитаемая строка прогресса автоподбора стратегии.
///
/// Для `Running`: «Подбираем: стратегия 3 из 8 (id) · проба YouTube / web · прогон 1 из 2»
/// (части показываются, только если известны). Для `Done` возвращает итоговое
/// `message` или «Подбор завершён», для `Cancelled` — «Подбор отменён»,
/// для `Failed` — «Не удалось подобрать: …».
pub fn pick_progress_line(pick: &PickProgress) -> String {
    match pick.state {
        PickProgressState::Running => {
            let mut parts = Vec::new();
            let candidate_id = pick
                .candidate_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty());
            if pick.candidate_total > 0 {
                let mut candidate = format!(
                    "стратегия {} из {}",
                    pick.candidate_index.min(pick.candidate_total),
                    pick.candidate_total
                );
                if let Some(id) = candidate_id {
                    candidate.push_str(&format!(" ({id})"));
                }
                parts.push(candidate);
            } else if let Some(id) = candidate_id {
                parts.push(format!("стратегия {id}"));
            }
            let service = pick
                .service_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(service_title);
            let probe = pick
                .probe_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty());
            match (service, probe) {
                (Some(service), Some(probe)) => parts.push(format!("проба {service} / {probe}")),
                (Some(service), None) => parts.push(format!("проба {service}")),
                (None, Some(probe)) => parts.push(format!("проба {probe}")),
                (None, None) => {}
            }
            if pick.run > 0 && pick.runs_total > 0 {
                parts.push(format!(
                    "прогон {} из {}",
                    pick.run.min(pick.runs_total),
                    pick.runs_total
                ));
            }
            if parts.is_empty() {
                "Подбираем стратегии…".to_owned()
            } else {
                format!("Подбираем: {}", parts.join(" · "))
            }
        }
        PickProgressState::Done => pick
            .message
            .as_deref()
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "Подбор завершён".to_owned()),
        PickProgressState::Cancelled => "Подбор отменён".to_owned(),
        PickProgressState::Failed => match pick
            .message
            .as_deref()
            .map(str::trim)
            .filter(|message| !message.is_empty())
        {
            Some(message) => format!("Не удалось подобрать: {message}"),
            None => "Не удалось подобрать стратегию".to_owned(),
        },
    }
}

/// Доля выполнения автоподбора (`0.0..=1.0`) для прогресс-бара.
///
/// Считается как `(candidate_index - 1 + run / runs_total) / candidate_total`;
/// для `Done` всегда `1.0`, при отсутствии данных о кандидатах — `0.0`.
/// Для `Cancelled`/`Failed` возвращает достигнутую долю (без скачка к 1.0).
pub fn pick_progress_fraction(pick: &PickProgress) -> f32 {
    if pick.state == PickProgressState::Done {
        return 1.0;
    }
    if pick.candidate_total == 0 {
        return 0.0;
    }
    let completed = pick.candidate_index.saturating_sub(1) as f32;
    let run_fraction = if pick.runs_total > 0 {
        (f32::from(pick.run) / f32::from(pick.runs_total)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ((completed + run_fraction) / pick.candidate_total as f32).clamp(0.0, 1.0)
}

/// Цвет индикатора состояния подбора.
pub fn pick_state_color(state: PickProgressState) -> StatusColor {
    match state {
        PickProgressState::Running => StatusColor::Yellow,
        PickProgressState::Done => StatusColor::Green,
        PickProgressState::Cancelled => StatusColor::Gray,
        PickProgressState::Failed => StatusColor::Red,
    }
}

/// Текст и уровень уведомления о завершении подбора (одно на задачу).
pub fn pick_completion_notice(pick: &PickProgress) -> (ToastLevel, String) {
    match pick.state {
        PickProgressState::Done => {
            let message = pick
                .message
                .as_deref()
                .map(str::trim)
                .filter(|message| !message.is_empty());
            let text = match message {
                Some(message) => format!("Подбор завершён: {message}"),
                None => "Подбор завершён".to_owned(),
            };
            (ToastLevel::Info, text)
        }
        PickProgressState::Cancelled => (ToastLevel::Info, "Подбор отменён".to_owned()),
        PickProgressState::Failed => (ToastLevel::Error, pick_progress_line(pick)),
        PickProgressState::Running => (ToastLevel::Info, pick_progress_line(pick)),
    }
}

/// Русская подпись класса сбоя пробы.
pub fn probe_class_label(class: ProbeClass) -> &'static str {
    match class {
        ProbeClass::Dns => "DNS",
        ProbeClass::TcpReset => "сброс TCP",
        ProbeClass::Timeout => "таймаут",
        ProbeClass::Tls => "ошибка TLS",
        ProbeClass::Http => "HTTP-ошибка",
        ProbeClass::Throttled => "низкая скорость",
        ProbeClass::Udp => "нет ответа UDP",
        ProbeClass::Engine => "движок недоступен",
        _ => "неизвестная ошибка",
    }
}

/// Подпись результата пробы (успех/сбой/неизвестно, задержка, скорость).
pub fn probe_result_label(result: &ProbeResult) -> String {
    match result {
        ProbeResult::Ok {
            latency_ms, mbps, ..
        } => match mbps {
            Some(mbps) if mbps.is_finite() => {
                format!("Успех · {latency_ms} мс · {mbps:.1} Мбит/с")
            }
            _ => format!("Успех · {latency_ms} мс"),
        },
        ProbeResult::Fail { class, latency_ms } => {
            format!("Сбой: {} · {latency_ms} мс", probe_class_label(*class))
        }
        ProbeResult::Unknown => "Нет данных".to_owned(),
    }
}

/// Цвет результата пробы.
pub fn probe_result_color(result: &ProbeResult) -> StatusColor {
    match result {
        ProbeResult::Ok { .. } => StatusColor::Green,
        ProbeResult::Fail { .. } => StatusColor::Red,
        ProbeResult::Unknown => StatusColor::Gray,
    }
}

/// Форматирует время из RFC3339-строки как `ЧЧ:ММ:СС` (без пересчёта часового пояса).
///
/// Если строка не похожа на RFC3339 — возвращает её как есть; пустую строку — `—`.
pub fn format_rfc3339_time(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "—".to_owned();
    }
    let time_part = trimmed
        .split_once(['T', 't', ' '])
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let bytes = time_part.as_bytes();
    if bytes.len() >= 8
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2] == b':'
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && bytes[5] == b':'
        && bytes[6].is_ascii_digit()
        && bytes[7].is_ascii_digit()
    {
        time_part[..8].to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Строка последней пробы для списка диагностики.
pub fn format_probe_record(record: &ProbeRecord) -> String {
    let mut parts = vec![
        service_title(&record.service_id),
        record.probe.clone(),
        probe_result_label(&record.result),
    ];
    if let Some(at) = record.at.as_deref() {
        let time = format_rfc3339_time(at);
        if time != "—" {
            parts.push(time);
        }
    }
    parts.join(" · ")
}

/// Короткая подпись уровня журнала.
pub fn log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
    }
}

/// Цвет уровня журнала.
pub fn log_level_color(level: LogLevel) -> StatusColor {
    match level {
        LogLevel::Debug => StatusColor::Gray,
        LogLevel::Info => StatusColor::Green,
        LogLevel::Warn => StatusColor::Yellow,
        LogLevel::Error => StatusColor::Red,
    }
}

/// Строка записи журнала: `[LEVEL] target: message`.
pub fn format_log_entry(entry: &LogEntry) -> String {
    format!(
        "[{}] {}: {}",
        log_level_label(entry.level),
        entry.target,
        entry.message
    )
}

/// Подпись уровня уведомления.
pub fn toast_level_label(level: ToastLevel) -> &'static str {
    match level {
        ToastLevel::Info => "Информация",
        ToastLevel::Warn => "Предупреждение",
        ToastLevel::Error => "Ошибка",
    }
}

/// Цвет уровня уведомления.
pub fn toast_level_color(level: ToastLevel) -> StatusColor {
    match level {
        ToastLevel::Info => StatusColor::Green,
        ToastLevel::Warn => StatusColor::Yellow,
        ToastLevel::Error => StatusColor::Red,
    }
}

fn health_is_green(health: &HealthSummary) -> bool {
    health.healthy || (health.last_check_at.is_none() && health.last_failure.is_none())
}

/// Цвет индикатора здоровья.
pub fn health_color(health: &HealthSummary) -> StatusColor {
    if health.healthy {
        StatusColor::Green
    } else if health.last_check_at.is_none() && health.last_failure.is_none() {
        StatusColor::Gray
    } else {
        StatusColor::Yellow
    }
}

/// Текстовая сводка здоровья для экрана «Статус».
pub fn health_summary(health: &HealthSummary) -> String {
    if health.last_check_at.is_none() && health.last_failure.is_none() && !health.healthy {
        return "Проверок здоровья ещё не было".to_owned();
    }
    let base = if health.healthy {
        "Всё в порядке".to_owned()
    } else if let Some(class) = health.last_failure {
        format!("Есть сбои: {}", probe_class_label(class))
    } else {
        "Обнаружены проблемы".to_owned()
    };
    match health
        .last_check_at
        .as_deref()
        .map(format_rfc3339_time)
        .filter(|time| time != "—")
    {
        Some(time) => format!("{base} (проверка: {time})"),
        None => base,
    }
}

/// Подпись состояния Telegram-моста.
pub fn telegram_state_label(state: &TelegramBridgeState) -> String {
    match state {
        TelegramBridgeState::Stopped => "Остановлен".to_owned(),
        TelegramBridgeState::Starting => "Запускается…".to_owned(),
        TelegramBridgeState::Running { port, .. } => format!("Работает (порт {port})"),
        TelegramBridgeState::Degraded { reason } => {
            if reason.trim().is_empty() {
                "Деградация".to_owned()
            } else {
                format!("Деградация: {reason}")
            }
        }
        TelegramBridgeState::Stopping => "Останавливается…".to_owned(),
        TelegramBridgeState::Failed { reason } => {
            if reason.trim().is_empty() {
                "Ошибка".to_owned()
            } else {
                format!("Ошибка: {reason}")
            }
        }
    }
}

/// Цвет состояния Telegram-моста.
pub fn telegram_color(state: &TelegramBridgeState) -> StatusColor {
    match state {
        TelegramBridgeState::Stopped => StatusColor::Gray,
        TelegramBridgeState::Starting | TelegramBridgeState::Stopping => StatusColor::Yellow,
        TelegramBridgeState::Running { .. } => StatusColor::Green,
        TelegramBridgeState::Degraded { .. } => StatusColor::Yellow,
        TelegramBridgeState::Failed { .. } => StatusColor::Red,
    }
}

/// Сводка Telegram для экрана (без ссылки и секрета).
pub fn telegram_status_text(status: &TelegramStatusView) -> String {
    format!(
        "{} · порт {} · {}",
        telegram_state_label(&status.state),
        status.port,
        if status.secret_configured {
            "секрет сохранён"
        } else {
            "секрет не настроен"
        }
    )
}

/// Короткий заголовок состояния Telegram-моста для hero-карточки.
///
/// В отличие от [`telegram_state_label`] не добавляет префикс «Ошибка:» —
/// причина показывается отдельной строкой ([`telegram_reason`]).
pub fn telegram_hero_label(state: &TelegramBridgeState) -> String {
    match state {
        TelegramBridgeState::Stopped => "Остановлен".to_owned(),
        TelegramBridgeState::Starting => "Запускается…".to_owned(),
        TelegramBridgeState::Running { .. } => "Работает".to_owned(),
        TelegramBridgeState::Degraded { .. } => "Работает нестабильно".to_owned(),
        TelegramBridgeState::Stopping => "Останавливается…".to_owned(),
        TelegramBridgeState::Failed { .. } => "Мост не запущен".to_owned(),
    }
}

/// Причина сбоя/деградации Telegram-моста без служебного префикса.
pub fn telegram_reason(state: &TelegramBridgeState) -> Option<&str> {
    match state {
        TelegramBridgeState::Failed { reason } | TelegramBridgeState::Degraded { reason } => {
            let trimmed = reason.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        _ => None,
    }
}

/// Мета-строка Telegram-моста без повторения состояния: порт и секрет.
pub fn telegram_meta_line(status: &TelegramStatusView) -> String {
    format!(
        "порт {} · {}",
        status.port,
        if status.secret_configured {
            "секрет сохранён"
        } else {
            "секрет не сохранён"
        }
    )
}

/// Сводка подписки для экрана «Настройки» (только маска, без секрета).
pub fn subscription_summary(subscription: &SubscriptionStatusView) -> String {
    if !subscription.configured {
        return "Подписка не настроена".to_owned();
    }
    let name = subscription
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Подписка");
    let source = subscription
        .masked_source
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("••••");
    let mut summary = format!(
        "{name} · {source} · серверов: {}",
        subscription.servers_count
    );
    if let Some(updated) = subscription.updated_at.as_deref() {
        let time = format_rfc3339_time(updated);
        if time != "—" {
            summary.push_str(&format!(" · обновлено {time}"));
        }
    }
    summary
}

/// Подпись политики QUIC.
pub fn quic_policy_label(policy: QuicPolicy) -> &'static str {
    match policy {
        QuicPolicy::Fake => "Fake QUIC (подмена)",
        QuicPolicy::BlockUdp443 => "Блокировать UDP/443",
    }
}

/// Текст успешного toast после смены политики QUIC.
pub fn quic_policy_changed_notice(policy: QuicPolicy) -> String {
    format!(
        "Политика QUIC изменена: {}. Если обход активен, стратегия перезапускается — прогресс появится на экране «Статус».",
        quic_policy_label(policy)
    )
}

/// Форматирует байты в B/KB/MB/GB (для KB/MB/GB — один знак после запятой).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.1} GB", value / GB)
    } else if value >= MB {
        format!("{:.1} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Подробная строка безопасной статистики клиента Telegram (без секретов).
pub fn telegram_client_stats_line(stats: &TelegramClientStats) -> String {
    format!(
        "всего: {} · активно: {} · CF: {} · пул: {} · H2: {} · ошибок: {} · ↑{} ↓{}",
        stats.total,
        stats.active,
        stats.cf,
        stats.ws,
        stats.h2,
        stats.err,
        format_bytes(stats.up_bytes),
        format_bytes(stats.down_bytes),
    )
}

/// Статус подключения Telegram Desktop по безопасной статистике `proxy.log`.
///
/// Для состояния не `Running` возвращает прежний статус моста (без клиентской
/// строки); экран Telegram показывает клиентский индикатор только при `Running`.
pub fn telegram_client_status(status: &TelegramStatusView) -> (String, StatusColor) {
    if !matches!(status.state, TelegramBridgeState::Running { .. }) {
        return (
            telegram_hero_label(&status.state),
            telegram_color(&status.state),
        );
    }
    let stats = status.client_stats.as_ref();
    let bad = stats.map(|stats| stats.bad).unwrap_or(0);
    if !status.client_seen {
        return (
            "Мост работает · Telegram ещё не подключался — нажмите „Открыть в Telegram“ или скопируйте ссылку"
                .to_owned(),
            StatusColor::Yellow,
        );
    }
    if bad > 0 {
        return (
            format!(
                "Telegram подключался, но есть ошибки секрета (bad={bad}) — откройте ссылку заново"
            ),
            StatusColor::Yellow,
        );
    }
    let active = stats.map(|stats| stats.active).unwrap_or(0);
    if active == 0 {
        return (
            "Telegram подключался · сейчас активных соединений нет".to_owned(),
            StatusColor::Green,
        );
    }
    let cf = stats.map(|stats| stats.cf).unwrap_or(0);
    (
        format!("Telegram подключён · активных соединений: {active} · через Cloudflare: {cf}"),
        StatusColor::Green,
    )
}

/// Русская подпись типа своей записи («Сайт» / «Приложение»).
pub fn custom_site_kind_label(kind: CustomSiteKind) -> &'static str {
    match kind {
        CustomSiteKind::Site => "Сайт",
        CustomSiteKind::App => "Приложение",
    }
}

/// Короткий бейдж типа своей записи («сайт» / «приложение»).
pub fn custom_site_kind_badge(kind: CustomSiteKind) -> &'static str {
    match kind {
        CustomSiteKind::Site => "сайт",
        CustomSiteKind::App => "приложение",
    }
}

/// Домены своей записи одной строкой через запятую.
pub fn custom_site_domains_summary(domains: &[String]) -> String {
    domains.join(", ")
}

/// Счётчик своих записей для плашки группы: «X из Y».
pub fn custom_sites_counter_label(enabled: usize, total: usize) -> String {
    format!("{enabled} из {total}")
}

/// Текст toast об успешном добавлении своего сайта/приложения.
pub fn custom_site_added_notice(kind: CustomSiteKind, name: &str) -> String {
    let name = name.trim();
    match kind {
        CustomSiteKind::Site => format!("Сайт «{name}» добавлен — применяется к DPI"),
        CustomSiteKind::App => format!("Приложение «{name}» добавлено — применяется к DPI"),
    }
}

/// Текст toast об успешном изменении своей записи.
pub fn custom_site_updated_notice(kind: CustomSiteKind, name: &str) -> String {
    let name = name.trim();
    match kind {
        CustomSiteKind::Site => format!("Сайт «{name}» изменён — применяется к DPI"),
        CustomSiteKind::App => format!("Приложение «{name}» изменено — применяется к DPI"),
    }
}

/// Сводка отчёта импорта своих сайтов: «Добавлено N, пропущено M».
pub fn custom_site_import_report_summary(added: u32, skipped: u32) -> String {
    format!("Добавлено {added}, пропущено {skipped}")
}

/// Подсказка пользователю по вердикту диагностики после провала пробы своего
/// сайта/приложения. `None` — вердикт не требует отдельной подсказки.
pub fn custom_site_block_hint(class: BlockerClass) -> Option<String> {
    match class {
        BlockerClass::IpBlocked => Some(
            "Домен добавлен, но сервер заблокирован по IP — DPI по имени не поможет; нужен резервный туннель (WARP/VPN)"
                .to_owned(),
        ),
        BlockerClass::SniReset | BlockerClass::SniTimeout => Some(
            "Похоже на блокировку по имени (SNI): Perehod обходит через DPI — проверьте, что обход включён"
                .to_owned(),
        ),
        BlockerClass::DnsFailure | BlockerClass::DnsSpoofed => Some(
            "Проблема с DNS: проверьте DNS-серверы или включите DNS-щит".to_owned(),
        ),
        BlockerClass::GeoOrAuth => Some(
            "Сайт сам ограничивает доступ (гео/авторизация) — это не блокировка DPI".to_owned(),
        ),
        BlockerClass::NoInternet => {
            Some("Нет связи с интернетом — проверьте Wi-Fi/кабель".to_owned())
        }
        BlockerClass::EngineFailed => {
            Some("Движок обхода не запущен — включите обход и повторите проверку".to_owned())
        }
        BlockerClass::CaptivePortal => {
            Some("Похоже, Wi-Fi требует входа через страницу портала".to_owned())
        }
        BlockerClass::TlsBlocked => Some(
            "TLS-соединение не устанавливается (сертификат/перехват) — проверьте антивирус/прокси"
                .to_owned(),
        ),
        BlockerClass::QuicBlocked => Some(
            "TCP работает, но QUIC блокируется — включите политику QUIC «block_udp443»".to_owned(),
        ),
        BlockerClass::Ipv6Broken => Some("IPv6 в этой сети не работает, IPv4 работает".to_owned()),
        BlockerClass::Throttled => {
            Some("Соединение работает, но скорость ниже порога".to_owned())
        }
        BlockerClass::OkDirect => None,
        BlockerClass::Unknown => {
            Some("Не удалось однозначно определить причину — откройте «Диагностику»".to_owned())
        }
    }
}

/// JSON-данные пресета в формате `custom_sites.import`
/// (`{"schema_version":1,"sites":[{name,kind,domains,enabled}]}`).
pub fn custom_site_preset_import_json(preset: &CustomSitePreset) -> String {
    let kind = match preset.kind {
        CustomSiteKind::Site => "site",
        CustomSiteKind::App => "app",
    };
    let payload = serde_json::json!({
        "schema_version": 1,
        "sites": [{
            "name": preset.name,
            "kind": kind,
            "domains": preset.domains,
            "enabled": true
        }]
    });
    serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{\"schema_version\":1,\"sites\":[]}".to_owned())
}

/// Короткая сводка последней ручной пробы своего сайта/приложения.
pub fn custom_site_probe_summary(record: &ProbeRecord) -> String {
    let time = record
        .at
        .as_deref()
        .map(format_rfc3339_time)
        .filter(|time| time != "—");
    match time {
        Some(time) => format!("{} · {time}", probe_result_label(&record.result)),
        None => format!("{} · только что", probe_result_label(&record.result)),
    }
}

/// Подпись режима темы для сегментов в настройках.
pub fn theme_mode_label(mode: ThemeMode) -> &'static str {
    mode.label_ru()
}

/// Пояснение под переключателем темы (для «Системной» — какая тема определилась).
pub fn theme_mode_description(mode: ThemeMode, system_is_light: bool) -> String {
    match mode {
        ThemeMode::Dark => "Используется тёмная тема".to_owned(),
        ThemeMode::Light => "Используется светлая тема".to_owned(),
        ThemeMode::System => {
            if system_is_light {
                "Системная: сейчас в Windows светлая тема".to_owned()
            } else {
                "Системная: сейчас в Windows тёмная тема".to_owned()
            }
        }
    }
}

/// Можно ли нажать «Подключить» для Telegram-моста (Stopped/Failed/Degraded).
pub fn telegram_can_connect(state: &TelegramBridgeState) -> bool {
    matches!(
        state,
        TelegramBridgeState::Stopped
            | TelegramBridgeState::Failed { .. }
            | TelegramBridgeState::Degraded { .. }
    )
}

/// Можно ли нажать «Отключить» для Telegram-моста (Running/Degraded/Starting/Failed).
pub fn telegram_can_disconnect(state: &TelegramBridgeState) -> bool {
    matches!(
        state,
        TelegramBridgeState::Running { .. }
            | TelegramBridgeState::Degraded { .. }
            | TelegramBridgeState::Starting
            | TelegramBridgeState::Failed { .. }
    )
}

/// Доступна ли кнопка «Показать ссылку» (только когда мост запущен).
pub fn telegram_can_show_link(state: &TelegramBridgeState) -> bool {
    matches!(state, TelegramBridgeState::Running { .. })
}

fn engine_line(label: &str, status: Option<&EngineProcessStatus>) -> String {
    let Some(status) = status else {
        return format!("{label}: нет данных");
    };
    let mut line = if status.running {
        format!("{label}: работает")
    } else {
        format!("{label}: не запущен")
    };
    if let Some(pid) = status.pid {
        if status.running {
            line.push_str(&format!(", PID {pid}"));
        }
    }
    if let Some(version) = status.version.as_deref().filter(|v| !v.trim().is_empty()) {
        line.push_str(&format!(", версия {version}"));
    }
    if let Some(detail) = status.detail.as_deref().filter(|d| !d.trim().is_empty()) {
        line.push_str(&format!(" — {detail}"));
    }
    line
}

/// Строки статусов движков для экрана «Диагностика».
pub fn engine_status_lines(status: &EngineStatus) -> Vec<String> {
    vec![
        engine_line("DPI (winws2)", status.dpi.as_ref()),
        engine_line("VPN (sing-box)", status.proxy.as_ref()),
        engine_line("Telegram (tg-ws-proxy)", status.telegram.as_ref()),
    ]
}

/// Цвет индикатора движка для экрана «Диагностика».
pub fn engine_color(status: Option<&EngineProcessStatus>) -> StatusColor {
    match status {
        Some(status) if status.running => StatusColor::Green,
        Some(status)
            if status
                .detail
                .as_deref()
                .is_some_and(|detail| !detail.trim().is_empty()) =>
        {
            StatusColor::Yellow
        }
        _ => StatusColor::Gray,
    }
}

fn engine_detail(status: Option<&EngineProcessStatus>) -> String {
    let Some(status) = status else {
        return "нет данных".to_owned();
    };
    let mut parts = Vec::new();
    parts.push(if status.running {
        "работает".to_owned()
    } else {
        "не запущен".to_owned()
    });
    if let Some(pid) = status.pid {
        if status.running {
            parts.push(format!("PID {pid}"));
        }
    }
    if let Some(version) = status.version.as_deref().filter(|v| !v.trim().is_empty()) {
        parts.push(format!("версия {version}"));
    }
    if let Some(detail) = status.detail.as_deref().filter(|d| !d.trim().is_empty()) {
        parts.push(detail.to_owned());
    }
    parts.join(" · ")
}

/// Строки движков для диагностики: `(название, описание, цвет индикатора)`.
pub fn engine_status_entries(status: &EngineStatus) -> Vec<(String, String, StatusColor)> {
    vec![
        (
            "DPI (winws2)".to_owned(),
            engine_detail(status.dpi.as_ref()),
            engine_color(status.dpi.as_ref()),
        ),
        (
            "VPN (sing-box)".to_owned(),
            engine_detail(status.proxy.as_ref()),
            engine_color(status.proxy.as_ref()),
        ),
        (
            "Telegram (tg-ws-proxy)".to_owned(),
            engine_detail(status.telegram.as_ref()),
            engine_color(status.telegram.as_ref()),
        ),
    ]
}

/// Понятная подсказка пользователю при сбое Telegram-моста.
///
/// Если движок не установлен (`reason` содержит «не установлен»), возвращает
/// инструкцию по установке через `install.cmd` или `perehod-daemon`.
pub fn telegram_failure_help(reason: &str) -> String {
    let lower = reason.to_lowercase();
    if lower.contains("не установлен") || lower.contains("not installed") {
        "Запустите install.cmd при наличии интернета или команду perehod-daemon --install-engines --only tg-ws-proxy."
            .to_owned()
    } else if lower.contains("порт") || lower.contains("port") || lower.contains("занят") {
        "Похоже, порт уже занят другой программой. Закройте её или перезапустите службу и попробуйте снова."
            .to_owned()
    } else if lower.contains("не запущен") || lower.contains("failed") {
        "Проверьте, что файлы движка на месте, и попробуйте подключить мост ещё раз.".to_owned()
    } else {
        "Попробуйте отключить и снова подключить мост. Если ошибка повторится, загляните в «Диагностику»."
            .to_owned()
    }
}

// ---------------------------------------------------------------------------
// Вкладка «Оптимизация» (M6.1): чистые функции подписей, форматирования,
// геометрии графиков и состояний записи оптимизации.
// ---------------------------------------------------------------------------

/// Максимум своих целей пинга (совпадает с `MAX_METRICS_TARGETS`).
pub const OPTIMIZE_MAX_CUSTOM_TARGETS: usize = MAX_METRICS_TARGETS;
/// Максимальная длина строки своей цели (как `MAX_TARGET_HOST_CHARS`).
pub const OPTIMIZE_MAX_TARGET_CHARS: usize = 255;
/// Заголовок вкладки «Оптимизация».
pub const OPTIMIZE_TITLE: &str = "Оптимизация";
/// Подзаголовок вкладки «Оптимизация».
pub const OPTIMIZE_SUBTITLE: &str =
    "Замеряем честно: пинг, скорость, DNS, маршрут. Меняем только то, что реально помогло";
/// Подпись под кнопками hero-блока.
pub const OPTIMIZE_HERO_CAPTION: &str = "Измерение идёт через текущий маршрут (обход/резерв). Ничего не меняем без вашего подтверждения";
/// Сноска блока «Пинг и стабильность».
pub const OPTIMIZE_PING_FOOTNOTE: &str = "ICMP может ограничиваться сетью; тогда показываем TCP/HTTP-задержку и помечаем транспорт. Потери при числе замеров меньше 4 не показательны.";
/// Сноска блока «Скорость интернета».
pub const OPTIMIZE_SPEED_FOOTNOTE: &str = "Результат зависит от сервера замера и загрузки канала; сравнивайте на одной сети и одном маршруте.";
/// Честная оговорка про мини-визуализацию скорости.
pub const OPTIMIZE_SPEED_CHART_NOTE: &str = "Backend хранит только итог замера, без точек по времени — показаны итоговые скорости и шкала bufferbloat.";
/// Предупреждение перед замером скорости (подтверждение трафика).
pub const OPTIMIZE_SPEED_WARNING: &str = "Замер скачает около 10 МБ и отправит около 2.5 МБ, затем измерит задержку под нагрузкой (обычно 10–15 секунд). На мобильной или лимитной сети расходуйте трафик осторожно.";
/// Подсказка про DNS-щит рядом с лучшим DoH-сервером.
pub const OPTIMIZE_DNS_GUARD_HINT: &str = "можно включить DNS-щит с этим сервером";
/// Предупреждение о смене системного DNS при включении DNS-щита.
pub const OPTIMIZE_DNS_SHIELD_WARNING: &str = "DNS-щит меняет системный DNS на 127.0.0.1 — локальный DoH-резолвер. При выключении, остановке службы или сбое прежние DNS будут возвращены автоматически (NetGuard).";
/// Заголовок модалки подтверждения включения DNS-щита.
pub const OPTIMIZE_DNS_CONFIRM_TITLE: &str = "Включить DNS-щит?";
/// Подтверждение включения DNS-щита.
pub const OPTIMIZE_DNS_CONFIRM_ACTION: &str = "Включить DNS-щит";
/// Отмена модалки включения DNS-щита.
pub const OPTIMIZE_DNS_CONFIRM_CANCEL: &str = "Отмена";
/// Текст «всё в порядке» в блоке рекомендаций.
pub const OPTIMIZE_ALL_GOOD: &str =
    "Всё в порядке. Можно проверить снова после смены сети или настроек.";
/// Текст-заглушка для WARP (M6.3).
pub const OPTIMIZE_WARP_NOTE: &str = "WARP: появится позже (M6.3) — в этой версии недоступен.";
/// Строка про IP-блокировки в блоке резервного туннеля.
pub const OPTIMIZE_IP_BLOCK_NOTE: &str = "Instagram / Facebook: при блокировке по IP обход по имени не поможет — нужен резерв (WARP или подписка).";
/// Текст, когда нет данных для сравнения кандидатов стратегии.
pub const OPTIMIZE_NO_CANDIDATES: &str = "Пока нет данных для сравнения кандидатов.";
/// Текст про score_v2, если подбора ещё не было.
pub const OPTIMIZE_NO_SCORE_V2: &str = "score_v2 появится после подбора стратегии.";

/// Абзац про автооптимизацию (честное описание поведения).
pub const OPTIMIZE_AUTO_NOTE: &str = "Автооптимизация применяет одно безопасное изменение с низким риском за раз: после проверочного замера вы сможете оставить его или вернуть как было, затем применить следующее. Изменения со средним и высоким риском — только отдельным подтверждением в карточке.";

/// Форматирует RTT/джиттер/задержку в миллисекундах (`38 мс`, `3.5 мс`, `—`).
pub fn format_ms(ms: f64) -> String {
    if !ms.is_finite() {
        return "—".to_owned();
    }
    if ms.abs() < 10.0 {
        format!("{ms:.1} мс")
    } else {
        format!("{ms:.0} мс")
    }
}

/// Форматирует потери в процентах; при числе замеров меньше 4 помечает
/// «мало данных» (процент не считается значимым, §5.3).
pub fn format_loss(loss_pct: f64, sent: u32) -> String {
    if sent == 0 || !loss_pct.is_finite() {
        return "—".to_owned();
    }
    let clamped = loss_pct.clamp(0.0, 100.0);
    let pct = if clamped == 0.0 || clamped >= 10.0 {
        format!("{clamped:.0}%")
    } else {
        format!("{clamped:.1}%")
    };
    if sent < 4 {
        format!("{pct} (мало данных)")
    } else {
        pct
    }
}

/// Форматирует скорость в Мбит/с (`62.5 Мбит/с`, `120 Мбит/с`, `—`).
pub fn format_speed_mbps(mbps: f64) -> String {
    if !mbps.is_finite() || mbps < 0.0 {
        return "—".to_owned();
    }
    if mbps >= 100.0 {
        format!("{mbps:.0} Мбит/с")
    } else {
        format!("{mbps:.1} Мбит/с")
    }
}

/// Буква оценки bufferbloat (`A`–`F`) или `—`.
pub fn format_grade(grade: Option<BufferbloatGrade>) -> &'static str {
    grade.map(|grade| grade.as_str()).unwrap_or("—")
}

/// Строка bufferbloat: «прибавка под нагрузкой +X мс (grade B)».
pub fn bufferbloat_line(speed: &SpeedResult) -> String {
    let Some(delta) = speed.bufferbloat_delta_ms.filter(|value| value.is_finite()) else {
        return "прибавка задержки под нагрузкой не измерялась".to_owned();
    };
    let sign = if delta >= 0.0 { "+" } else { "" };
    format!(
        "прибавка под нагрузкой {sign}{delta:.0} мс (grade {})",
        format_grade(speed.grade)
    )
}

/// Длительность замера скорости в секундах/миллисекундах.
pub fn format_speed_duration(duration_ms: u64) -> String {
    if duration_ms == 0 {
        "—".to_owned()
    } else if duration_ms < 1000 {
        format!("{duration_ms} мс")
    } else {
        format!("{:.1} с", duration_ms as f64 / 1000.0)
    }
}

/// Оценка качества соединения `X.X / 10` или `—`.
pub fn quality_score_label(quality: Option<&QualityScore>) -> String {
    match quality.filter(|score| score.total.is_finite()) {
        Some(score) => format!("{:.1} / 10", score.total.clamp(0.0, 10.0)),
        None => "—".to_owned(),
    }
}

/// Человеческое имя цели пинга.
pub fn target_display_name(target: &str, custom_targets: &[String]) -> String {
    match target {
        "gateway" => "Шлюз".to_owned(),
        "dns" => "DNS".to_owned(),
        "youtube" => "YouTube".to_owned(),
        "discord" => "Discord".to_owned(),
        "twitch" => "Twitch".to_owned(),
        "steam" => "Steam".to_owned(),
        "google" => "Google".to_owned(),
        "cloudflare" => "Cloudflare".to_owned(),
        other => match custom_target_index(other) {
            Some(index) => match custom_targets.get(index) {
                Some(host) if !host.trim().is_empty() => {
                    format!("Своя цель {} ({})", index + 1, host.trim())
                }
                _ => format!("Своя цель {}", index + 1),
            },
            None => other.to_owned(),
        },
    }
}

/// Индекс пользовательской цели `custom-N` (с нуля), если это она.
pub fn custom_target_index(target: &str) -> Option<usize> {
    let rest = target.strip_prefix("custom-")?;
    let number: usize = rest.parse().ok()?;
    if number == 0 {
        None
    } else {
        Some(number - 1)
    }
}

/// Хост для монитора/пинга по идентификатору цели (для `metrics.run targets`).
///
/// `gateway` не поддерживается: шлюз измеряется только seed-целью, а не
/// пользовательской целью. Неизвестные цели без соответствия возвращают `None`.
pub fn target_monitor_host(target: &str, custom_targets: &[String]) -> Option<String> {
    match target {
        "dns" => Some("1.1.1.1".to_owned()),
        "youtube" => Some("www.youtube.com:443".to_owned()),
        "discord" => Some("discord.com:443".to_owned()),
        "twitch" => Some("www.twitch.tv:443".to_owned()),
        "steam" => Some("store.steampowered.com:443".to_owned()),
        "google" => Some("www.google.com:443".to_owned()),
        "cloudflare" => Some("1.1.1.1:443".to_owned()),
        other => custom_target_index(other).and_then(|index| custom_targets.get(index).cloned()),
    }
}

/// Список целей для монитора: `(id, человеческое имя)` из последнего замера.
///
/// Если замеров нет или в них нет подходящих целей — предлагается YouTube.
pub fn monitor_targets(
    run: Option<&MeasurementRunSummary>,
    custom_targets: &[String],
) -> Vec<(String, String)> {
    let mut items: Vec<(String, String)> = Vec::new();
    if let Some(run) = run {
        for series in &run.ping {
            if target_monitor_host(&series.target, custom_targets).is_some()
                && !items.iter().any(|(id, _)| id == &series.target)
            {
                items.push((
                    series.target.clone(),
                    target_display_name(&series.target, custom_targets),
                ));
            }
        }
    }
    if items.is_empty() {
        items.push(("youtube".to_owned(), "YouTube".to_owned()));
    }
    items
}

/// Человеческое имя DNS-резолвера.
pub fn dns_resolver_name(resolver: &str) -> String {
    let trimmed = resolver.trim();
    let lower = trimmed.to_lowercase();
    if lower == "system" || lower == "системный" {
        "Системный".to_owned()
    } else if lower.contains("google") || matches!(trimmed, "8.8.8.8" | "8.8.4.4" | "dns.google") {
        "Google".to_owned()
    } else if lower.contains("cloudflare")
        || matches!(trimmed, "1.1.1.1" | "1.0.0.1" | "cloudflare-dns.com")
    {
        "Cloudflare".to_owned()
    } else if lower.contains("quad9") || matches!(trimmed, "9.9.9.9" | "149.112.112.112") {
        "Quad9".to_owned()
    } else if trimmed.is_empty() {
        "—".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Русская подпись типа DNS-резолвера.
pub fn dns_kind_label(kind: DnsResolverKind) -> &'static str {
    match kind {
        DnsResolverKind::System => "Системный",
        DnsResolverKind::Doh => "DoH",
        DnsResolverKind::Dot => "DoT",
    }
}

/// Подпись совпадения/подмены DNS-ответов.
pub fn dns_match_label(entry: &DnsBenchEntry) -> &'static str {
    if entry.spoof_suspect {
        "подмена?"
    } else if entry.mismatch {
        "отличается"
    } else if entry.ok {
        "совпадает"
    } else {
        "—"
    }
}

/// Цвет подписи совпадения/подмены DNS.
pub fn dns_match_color(entry: &DnsBenchEntry) -> StatusColor {
    if entry.spoof_suspect {
        StatusColor::Red
    } else if entry.mismatch {
        StatusColor::Yellow
    } else if entry.ok {
        StatusColor::Green
    } else {
        StatusColor::Gray
    }
}

/// Подпись успеха DNS-резолвера (`✓ успех` / `✗ ошибка`).
pub fn dns_success_label(entry: &DnsBenchEntry) -> &'static str {
    if entry.ok {
        "✓ успех"
    } else {
        "✗ ошибка"
    }
}

/// Медиана DNS-ответа или `—`.
pub fn dns_p50_label(entry: &DnsBenchEntry) -> String {
    entry
        .p50_ms
        .map(format_ms)
        .unwrap_or_else(|| "—".to_owned())
}

/// Текст вердикта DNS-записи (ошибка, подмена, отличие или норма).
pub fn dns_verdict_text(entry: &DnsBenchEntry) -> String {
    if let Some(error) = entry
        .error
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        return error.to_owned();
    }
    if entry.spoof_suspect {
        "подозрение на подмену DNS".to_owned()
    } else if entry.mismatch {
        "ответы отличаются от эталона".to_owned()
    } else if entry.ok {
        "норма".to_owned()
    } else {
        "нет ответа".to_owned()
    }
}

/// Цвет вердикта DNS-записи.
pub fn dns_verdict_color(entry: &DnsBenchEntry) -> StatusColor {
    let has_error = entry
        .error
        .as_deref()
        .is_some_and(|error| !error.trim().is_empty());
    if entry.spoof_suspect || has_error {
        StatusColor::Red
    } else if entry.mismatch || !entry.ok {
        StatusColor::Yellow
    } else {
        StatusColor::Green
    }
}

/// Лучший p50 DNS среди успешных резолверов; иначе p50 системного.
pub fn best_dns_p50(entries: &[DnsBenchEntry]) -> Option<f64> {
    let best_ok = entries
        .iter()
        .filter(|entry| entry.ok)
        .filter_map(|entry| entry.p50_ms)
        .filter(|value| value.is_finite() && *value >= 0.0)
        .fold(None::<f64>, |acc, value| {
            Some(acc.map_or(value, |cur| cur.min(value)))
        });
    if best_ok.is_some() {
        return best_ok;
    }
    entries
        .iter()
        .find(|entry| entry.kind == DnsResolverKind::System)
        .and_then(|entry| entry.p50_ms)
        .filter(|value| value.is_finite() && *value >= 0.0)
}

/// Подсказка «Лучший: <имя>, <p50>; можно включить DNS-щит…».
pub fn best_dns_hint(entries: &[DnsBenchEntry]) -> Option<String> {
    let best = entries
        .iter()
        .filter(|entry| entry.kind != DnsResolverKind::System && entry.ok)
        .filter_map(|entry| {
            let p50 = entry.p50_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
            Some((entry, p50))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))?;
    Some(format!(
        "Лучший: {}, {}; {}.",
        dns_resolver_name(&best.0.resolver),
        format_ms(best.1),
        OPTIMIZE_DNS_GUARD_HINT
    ))
}

/// Идентификатор DoH-провайдера из seed по имени резолвера бенчмарка.
pub fn dns_provider_id(resolver: &str) -> Option<&'static str> {
    let lower = resolver.trim().to_ascii_lowercase();
    if lower.contains("google") || matches!(lower.as_str(), "8.8.8.8" | "8.8.4.4") {
        Some("google")
    } else if lower.contains("cloudflare")
        || matches!(lower.as_str(), "1.1.1.1" | "1.0.0.1" | "cloudflare-dns.com")
    {
        Some("cloudflare")
    } else if lower.contains("quad9") || matches!(lower.as_str(), "9.9.9.9" | "149.112.112.112") {
        Some("quad9")
    } else {
        None
    }
}

/// Порядок апстримов для кнопки «Включить DNS-щит с лучшим сервером»:
/// лучший по `latest.dns` DoH-провайдер первым, затем второй из пары
/// `google`/`cloudflare` как резерв. `None` — данных нет (дефолт daemon).
pub fn best_dns_upstream_order(entries: &[DnsBenchEntry]) -> Option<Vec<String>> {
    let best = entries
        .iter()
        .filter(|entry| entry.kind != DnsResolverKind::System && entry.ok)
        .filter_map(|entry| {
            let p50 = entry.p50_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
            let id = dns_provider_id(&entry.resolver)?;
            Some((id, p50))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))?;
    let mut order = vec![best.0.to_owned()];
    for fallback in ["google", "cloudflare"] {
        if fallback != best.0 && !order.iter().any(|id| id == fallback) {
            order.push(fallback.to_owned());
        }
    }
    Some(order)
}

/// Человеческое имя состояния DNS-щита.
pub fn dns_state_label(state: DnsShieldState) -> &'static str {
    match state {
        DnsShieldState::Off => "выключен",
        DnsShieldState::Starting => "запускается",
        DnsShieldState::Running => "работает",
        DnsShieldState::Degraded => "деградация (системный резолвер)",
        DnsShieldState::Error => "ошибка",
    }
}

/// Цвет состояния DNS-щита.
pub fn dns_state_color(state: DnsShieldState) -> StatusColor {
    match state {
        DnsShieldState::Off => StatusColor::Gray,
        DnsShieldState::Starting => StatusColor::Yellow,
        DnsShieldState::Running => StatusColor::Green,
        DnsShieldState::Degraded => StatusColor::Yellow,
        DnsShieldState::Error => StatusColor::Red,
    }
}

/// Подпись апстримов DNS-щита (`Google, Cloudflare`).
pub fn dns_upstreams_label(upstreams: &[String]) -> String {
    if upstreams.is_empty() {
        return "—".to_owned();
    }
    upstreams
        .iter()
        .map(|id| dns_resolver_name(id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Пилюля текущего резолвера в блоке DNS: текст и цвет.
pub fn dns_shield_pill(status: Option<&DnsStatusView>) -> (String, StatusColor) {
    match status {
        Some(status) if status.enabled => (
            format!(
                "Текущий резолвер: DNS-щит: {}",
                dns_upstreams_label(&status.upstreams)
            ),
            dns_state_color(status.state),
        ),
        _ => (
            "Текущий резолвер: Системный DNS".to_owned(),
            StatusColor::Gray,
        ),
    }
}

/// Строка состояния DNS-щита (адрес резолвера/ошибка).
pub fn dns_shield_status_line(status: Option<&DnsStatusView>) -> String {
    let Some(status) = status else {
        return "DNS-щит выключен — используется системный DNS.".to_owned();
    };
    let mut text = format!("DNS-щит: {}", dns_state_label(status.state));
    if let Some(addr) = status.listen_addr.as_deref() {
        text.push_str(&format!(" · {addr}"));
    }
    if let Some(error) = status
        .last_error
        .as_deref()
        .filter(|e| !e.trim().is_empty())
    {
        text.push_str(&format!(" · ошибка: {error}"));
    }
    text
}

/// Строка статистики кэша DNS-щита.
pub fn dns_cache_line(status: &DnsStatusView) -> String {
    format!(
        "Кэш: записей {} · попаданий {} · промахов {}",
        status.cache_entries, status.cache_hits, status.cache_misses
    )
}

/// Короткий вердикт проверки подмены DNS (для тоста/строки).
pub fn dns_poison_short(result: &PoisonCheckResult) -> String {
    if result.spoofed {
        "Подмена DNS обнаружена: системный DNS отвечает подменными адресами".to_owned()
    } else if let Some(error) = result.error.as_deref().filter(|e| !e.trim().is_empty()) {
        format!("Проверка подмены не завершена: {error}")
    } else if result.mismatches > 0 {
        format!(
            "Подмена DNS не обнаружена; отличия от DoH: {} (информационно)",
            result.mismatches
        )
    } else {
        "Подмена DNS не обнаружена: ответы совпадают с DoH".to_owned()
    }
}

/// Вердикт проверки подмены DNS для строки статуса: текст и цвет.
pub fn dns_poison_line(result: &PoisonCheckResult) -> (String, StatusColor) {
    if result.spoofed {
        (
            "Подмена DNS обнаружена: системный DNS отвечает подменными адресами.".to_owned(),
            StatusColor::Red,
        )
    } else if let Some(error) = result.error.as_deref().filter(|e| !e.trim().is_empty()) {
        (
            format!("Проверка подмены не завершена: {error}"),
            StatusColor::Yellow,
        )
    } else if result.mismatches > 0 {
        (
            format!(
                "Подмена DNS не обнаружена; ответы отличаются от DoH: {} (информационно).",
                result.mismatches
            ),
            StatusColor::Yellow,
        )
    } else {
        (
            "Подмена DNS не обнаружена: ответы системного DNS совпадают с DoH.".to_owned(),
            StatusColor::Green,
        )
    }
}

/// Подсказка про DNS-щит для AAAA-политики IPv6.
pub const IPV6_DNS_HINT: &str = perehod_common::IPV6_DNS_SHIELD_HINT;

/// Название режима IPv6-политики для переключателя (Авто/Системный/Prefer IPv4).
pub fn ipv6_mode_label(mode: Ipv6Mode) -> &'static str {
    match mode {
        Ipv6Mode::Auto => "Авто",
        Ipv6Mode::System => "Системный",
        Ipv6Mode::PreferIpv4 => "Prefer IPv4",
    }
}

/// Строковое имя эффективного IPv6-режима (`system`/`prefer_ipv4`).
pub fn ipv6_effective_mode_label(mode: Ipv6EffectiveMode) -> &'static str {
    mode.as_str()
}

/// Человеческое описание состояния IPv6 в сети.
pub fn ipv6_working_label(status: &Ipv6StatusView) -> &'static str {
    match status.working {
        Some(true) => "работает",
        Some(false) => "сломан (Teredo/global без связи)",
        None if status.global => "не проверялся",
        None => "не обнаружен",
    }
}

/// Иконка статуса IPv6 (иконка + текст, не только цвет).
pub fn ipv6_status_icon(status: Option<&Ipv6StatusView>) -> &'static str {
    match status {
        Some(status) if status.working == Some(true) => "✓",
        Some(status) if status.working == Some(false) => "⚠",
        Some(_) => "•",
        None => "?",
    }
}

/// Цвет статуса IPv6.
pub fn ipv6_status_color(status: Option<&Ipv6StatusView>) -> StatusColor {
    match status {
        Some(status) if status.working == Some(true) => StatusColor::Green,
        Some(status) if status.working == Some(false) => StatusColor::Yellow,
        _ => StatusColor::Gray,
    }
}

/// Компактная строка статуса IPv6:
/// «IPv6: сломан (Teredo/global без связи) · политика: prefer_ipv4
/// (через DNS-щит: выкл) · домены: N».
pub fn ipv6_status_line(status: Option<&Ipv6StatusView>) -> String {
    let Some(status) = status else {
        return "IPv6: данные не загружены — нажмите «Обновить».".to_owned();
    };
    format!(
        "IPv6: {} · политика: {} (через DNS-щит: {}) · домены: {}",
        ipv6_working_label(status),
        ipv6_effective_mode_label(status.effective_mode),
        if status.dns_shield_enabled {
            "вкл"
        } else {
            "выкл"
        },
        status.prefer_ipv4_domains.len()
    )
}

/// Пилюля статуса IPv6: иконка + текст (не только цвет).
pub fn ipv6_status_pill(status: Option<&Ipv6StatusView>) -> (String, StatusColor) {
    let icon = ipv6_status_icon(status);
    let label = match status {
        Some(status) => ipv6_working_label(status),
        None => "нет данных",
    };
    (format!("{icon} {label}"), ipv6_status_color(status))
}

/// Подсказка для блока IPv6: из статуса или «включите DNS-щит…», когда
/// AAAA-политика активна, а DNS-щит выключен.
pub fn ipv6_hint_line(status: &Ipv6StatusView) -> Option<String> {
    status.hint.clone().or_else(|| {
        (!status.dns_shield_enabled && !status.prefer_ipv4_domains.is_empty())
            .then(|| IPV6_DNS_HINT.to_owned())
    })
}

/// Текст тоста после смены IPv6-политики.
pub fn ipv6_policy_changed_notice(status: &Ipv6StatusView) -> String {
    format!(
        "Политика IPv6: {} (эффективно: {})",
        ipv6_mode_label(status.mode),
        ipv6_effective_mode_label(status.effective_mode)
    )
}

/// Итог проверки подмены DNS по данным бенчмарка.
pub fn dns_spoof_verdict(entries: &[DnsBenchEntry]) -> Option<(String, StatusColor)> {
    let system = entries.iter().find(|entry| {
        entry.kind == DnsResolverKind::System || entry.resolver.eq_ignore_ascii_case("system")
    });
    let has_ok_doh = entries
        .iter()
        .any(|entry| entry.kind != DnsResolverKind::System && entry.ok);
    match system {
        Some(system) if system.spoof_suspect => Some((
            "Подмена DNS обнаружена: системный DNS отвечает иначе, чем DoH.".to_owned(),
            StatusColor::Red,
        )),
        Some(system) if system.ok && !system.mismatch && has_ok_doh => Some((
            "Подмена DNS не обнаружена: ответы системного DNS совпадают с DoH.".to_owned(),
            StatusColor::Green,
        )),
        Some(system) if system.mismatch => Some((
            "Подмена DNS обнаружена: системный DNS отличается от большинства DoH.".to_owned(),
            StatusColor::Red,
        )),
        Some(_) => None,
        None if entries.iter().any(|entry| entry.spoof_suspect) => Some((
            "Обнаружено подозрение на подмену DNS.".to_owned(),
            StatusColor::Red,
        )),
        None => None,
    }
}

/// Метка маршрута из снимка замера (`DPI` / `Резерв` / `Напрямую`).
pub fn route_snapshot_label(route: &MetricsRouteSnapshot) -> &'static str {
    if route.backup.is_some() {
        "Резерв"
    } else if route.dpi {
        "DPI"
    } else {
        "Напрямую"
    }
}

/// Семейство IP для чипа таблицы пинга.
pub fn family_label(family: ProbeFamily) -> &'static str {
    match family {
        ProbeFamily::Any => "любой",
        ProbeFamily::V4 => "IPv4",
        ProbeFamily::V6 => "IPv6",
    }
}

/// Транспорт пробы (`ICMP`/`TCP`/`HTTP`) или `—`.
pub fn transport_label(kind: Option<&str>) -> String {
    match kind.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => value.to_uppercase(),
        None => "—".to_owned(),
    }
}

/// Серия пинга до YouTube, если в ней есть ответы.
pub fn youtube_ping_series(run: &MeasurementRunSummary) -> Option<&PingSeries> {
    run.ping
        .iter()
        .find(|series| series.target == "youtube" && series.recv > 0)
}

/// p50 до YouTube из последнего замера (для hero-блока).
pub fn hero_ping_p50(run: &MeasurementRunSummary) -> Option<f64> {
    youtube_ping_series(run)
        .map(|series| series.rtt_ms.p50)
        .filter(|value| value.is_finite() && *value >= 0.0)
}

/// Скорость скачивания из последнего замера (для hero-блока).
pub fn hero_speed_down(run: &MeasurementRunSummary) -> Option<f64> {
    run.speed
        .as_ref()
        .map(|speed| speed.down_mbps)
        .filter(|value| value.is_finite() && *value >= 0.0)
}

/// Лучший/системный p50 DNS из последнего замера (для hero-блока).
pub fn hero_dns_p50(run: &MeasurementRunSummary) -> Option<f64> {
    best_dns_p50(&run.dns)
}

/// Предупреждение о плохом качестве серии пинга (текст, не только цвет).
pub fn ping_quality_flag(series: &PingSeries) -> Option<&'static str> {
    if series.sent == 0 {
        return None;
    }
    if series.recv == 0 {
        return Some("нет ответа");
    }
    if series.sent >= 4 && series.loss_pct.is_finite() && series.loss_pct >= 5.0 {
        return Some("потери");
    }
    if series.rtt_ms.p95.is_finite()
        && series.rtt_ms.avg.is_finite()
        && (series.rtt_ms.p95 >= 200.0 || series.rtt_ms.avg >= 150.0)
    {
        return Some("высокий пинг");
    }
    None
}

/// Подпись интервала 24-бакетной гистограммы RTT (`10–15 мс`, `≥1500 мс`).
pub fn bucket_range_label(index: usize) -> String {
    if index >= PING_BUCKET_COUNT {
        return "—".to_owned();
    }
    if index == PING_BUCKET_COUNT - 1 {
        return "≥1500 мс".to_owned();
    }
    let lower = if index == 0 {
        0
    } else {
        PING_BUCKET_UPPER_MS[index - 1]
    };
    format!("{lower}–{} мс", PING_BUCKET_UPPER_MS[index])
}

/// Нормализует 24 бакета `buckets_ms` в высоты столбиков спарклайна `[0, height]`.
///
/// Пустой вход, `height ≤ 0` или нечисловой `height` → пустой вектор; все нули →
/// нули; больше [`PING_BUCKET_COUNT`] значений обрезается до 24.
pub fn sparkline_heights(buckets: &[u16], height: f32) -> Vec<f32> {
    if buckets.is_empty() || !height.is_finite() || height <= 0.0 {
        return Vec::new();
    }
    let count = buckets.len().min(PING_BUCKET_COUNT);
    let height = height.min(1_000_000.0);
    let max = buckets[..count].iter().copied().max().unwrap_or(0);
    if max == 0 {
        return vec![0.0; count];
    }
    buckets[..count]
        .iter()
        .map(|&value| (f32::from(value) / f32::from(max) * height).clamp(0.0, height))
        .collect()
}

/// Текстовая альтернатива спарклайну (для AccessKit/подписи под графиком).
pub fn sparkline_summary(buckets: &[u16]) -> String {
    let count = buckets.len().min(PING_BUCKET_COUNT);
    if count == 0 {
        return "нет данных гистограммы".to_owned();
    }
    let mut peak = 0usize;
    let mut peak_value = 0u16;
    let mut non_zero = 0usize;
    for (index, &value) in buckets[..count].iter().enumerate() {
        if value > 0 {
            non_zero += 1;
            if value >= peak_value {
                peak_value = value;
                peak = index;
            }
        }
    }
    if peak_value == 0 {
        return "нет данных гистограммы".to_owned();
    }
    format!(
        "Гистограмма RTT: {non_zero} из {count} интервалов, пик — {} ({peak_value} замеров)",
        bucket_range_label(peak)
    )
}

/// Точки для линейного графика RTT в координатах `[0, width] × [0, height]`.
///
/// Нечисловые/отрицательные значения отбрасываются; при одном значении точка
/// ставится по центру; при равных значениях линия идёт по середине высоты.
pub fn line_chart_points(values: &[f32], width: f32, height: f32) -> Vec<(f32, f32)> {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return Vec::new();
    }
    let points: Vec<f32> = values
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .map(|value| value.max(0.0))
        .collect();
    if points.is_empty() {
        return Vec::new();
    }
    let min = points.iter().copied().fold(f32::INFINITY, f32::min);
    let max = points.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let span = max - min;
    let count = points.len();
    points
        .iter()
        .enumerate()
        .map(|(index, &value)| {
            let x = if count <= 1 {
                width / 2.0
            } else {
                width * index as f32 / (count - 1) as f32
            };
            let y = if span <= f32::EPSILON {
                height / 2.0
            } else {
                height * (1.0 - (value - min) / span)
            };
            (x.clamp(0.0, width), y.clamp(0.0, height))
        })
        .collect()
}

/// Доля шкалы `[0, 1]` для полосы скорости/нагрузки.
pub fn bar_fraction(value: f64, max: f64) -> f32 {
    if !value.is_finite() || !max.is_finite() || max <= 0.0 || value <= 0.0 {
        return 0.0;
    }
    ((value / max) as f32).clamp(0.0, 1.0)
}

/// RTT из результата монитора (цель передаётся как одна пользовательская цель →
/// серия `custom-1`; запасной вариант — последняя серия).
pub fn monitor_rtt_from_run(run: &MeasurementRunSummary) -> Option<f64> {
    let series = run
        .ping
        .iter()
        .find(|series| series.target == "custom-1")
        .or_else(|| run.ping.last())?;
    if series.recv == 0 || !series.rtt_ms.p50.is_finite() {
        return None;
    }
    Some(series.rtt_ms.p50.max(0.0))
}

/// Форматирует дату-время RFC3339 как `ДД.ММ.ГГГГ ЧЧ:ММ` (как хранит служба, UTC).
pub fn format_rfc3339_datetime(value: &str) -> String {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 16
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && (bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ')
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
    {
        return format!(
            "{}.{}.{} {}",
            &trimmed[8..10],
            &trimmed[5..7],
            &trimmed[0..4],
            &trimmed[11..16]
        );
    }
    if trimmed.is_empty() {
        "—".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Разбирает RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) в секунды Unix.
///
/// Допускаются суффикс `Z`/`z` или его отсутствие; смещения часовых поясов и
/// дробные секунды не поддерживаются (возвращается `None`).
pub fn parse_rfc3339_utc_secs(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let core = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .unwrap_or(trimmed);
    let bytes = core.as_bytes();
    if bytes.len() != 19 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let mut acc = 0i64;
        for &byte in &bytes[range] {
            if !byte.is_ascii_digit() {
                return None;
            }
            acc = acc * 10 + i64::from(byte - b'0');
        }
        Some(acc)
    };
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Сколько секунд осталось до авто-отката (`rollback_at − now`); может быть ≤ 0.
pub fn rollback_remaining_secs(rollback_at: &str, now_secs: i64) -> Option<i64> {
    parse_rfc3339_utc_secs(rollback_at).map(|deadline| deadline - now_secs)
}

/// Формат обратного отсчёта `MM:SS` (отрицательное значение → `0:00`).
pub fn format_countdown(seconds: i64) -> String {
    let clamped = seconds.max(0);
    format!("{}:{:02}", clamped / 60, clamped % 60)
}

/// Форматирует длительность в секундах (`9 с`, `1 мин 5 с`).
pub fn format_duration_secs(seconds: i64) -> String {
    if seconds < 0 {
        return "—".to_owned();
    }
    if seconds < 60 {
        format!("{seconds} с")
    } else if seconds < 3600 {
        format!("{} мин {} с", seconds / 60, seconds % 60)
    } else {
        format!("{} ч {} мин", seconds / 3600, (seconds % 3600) / 60)
    }
}

/// Представление записи оптимизации для UI (плашка состояния/кнопки/отсчёт).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizeRecordView {
    /// Смысловой цвет плашки.
    pub tone: StatusColor,
    /// Заголовок состояния.
    pub title: String,
    /// Пояснение/причина (эффект, ошибка, что делаем).
    pub detail: String,
    /// Показывать ли спиннер (идёт применение/проверка).
    pub spinner: bool,
    /// Показывать ли кнопки «Оставить» / «Вернуть как было».
    pub show_actions: bool,
    /// Подпись кнопки отката с обратным отсчётом.
    pub rollback_label: Option<String>,
    /// Истекло ли время на «Оставить» (запись скоро откатится сама).
    pub rollback_expired: bool,
}

/// Строит представление записи оптимизации для текущего времени (секунды Unix).
pub fn optimize_record_view(record: &OptimizeRecord, now_secs: i64) -> OptimizeRecordView {
    let effect_summary = record
        .effect_summary
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);
    let error_text = record
        .error
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);
    match record.state {
        OptimizeState::Applying => OptimizeRecordView {
            tone: StatusColor::Yellow,
            title: "Проверяем эффект…".to_owned(),
            detail: effect_summary.unwrap_or_else(|| {
                "Применяем изменение и делаем контрольный замер — обычно это занимает до 15 секунд."
                    .to_owned()
            }),
            spinner: true,
            show_actions: false,
            rollback_label: None,
            rollback_expired: false,
        },
        OptimizeState::PendingKeep => match record.effect_confirmed {
            Some(true) => {
                let remaining = record
                    .rollback_at
                    .as_deref()
                    .and_then(|at| rollback_remaining_secs(at, now_secs));
                let (rollback_label, expired) = match remaining {
                    Some(seconds) if seconds > 0 => (
                        Some(format!(
                            "Вернуть как было (осталось {})",
                            format_countdown(seconds)
                        )),
                        false,
                    ),
                    Some(_) => (Some("Вернуть как было (время истекло)".to_owned()), true),
                    None => (Some("Вернуть как было".to_owned()), false),
                };
                OptimizeRecordView {
                    tone: StatusColor::Green,
                    title: "Эффект подтверждён".to_owned(),
                    detail: effect_summary.unwrap_or_else(|| {
                        "Изменение улучшило целевую метрику. Оставьте его или верните как было."
                            .to_owned()
                    }),
                    spinner: false,
                    show_actions: true,
                    rollback_label,
                    rollback_expired: expired,
                }
            }
            Some(false) => OptimizeRecordView {
                tone: StatusColor::Yellow,
                title: "Эффект не подтверждён".to_owned(),
                detail: effect_summary.unwrap_or_else(|| {
                    "Изменение не улучшило целевую метрику — настройки будут возвращены.".to_owned()
                }),
                spinner: false,
                show_actions: false,
                rollback_label: None,
                rollback_expired: false,
            },
            None => OptimizeRecordView {
                tone: StatusColor::Yellow,
                title: "Проверяем эффект…".to_owned(),
                detail: effect_summary.unwrap_or_else(|| {
                    "Идёт контрольный замер: сравниваем метрики «до» и «после».".to_owned()
                }),
                spinner: true,
                show_actions: false,
                rollback_label: None,
                rollback_expired: false,
            },
        },
        OptimizeState::Kept => OptimizeRecordView {
            tone: StatusColor::Green,
            title: "Изменение оставлено".to_owned(),
            detail: effect_summary
                .unwrap_or_else(|| "Эффект подтверждён, настройки сохранены.".to_owned()),
            spinner: false,
            show_actions: false,
            rollback_label: None,
            rollback_expired: false,
        },
        OptimizeState::RolledBack => {
            let (tone, title) = match record.outcome {
                Some(OptimizeOutcome::RolledBackNoEffect) => (
                    StatusColor::Yellow,
                    "Эффект не подтверждён, настройки возвращены",
                ),
                Some(OptimizeOutcome::RolledBackTimeout) => (
                    StatusColor::Yellow,
                    "Время на подтверждение истекло — настройки возвращены",
                ),
                Some(OptimizeOutcome::RolledBackByUser) => {
                    (StatusColor::Gray, "Настройки возвращены")
                }
                Some(OptimizeOutcome::RollbackFailed) => {
                    (StatusColor::Red, "Не удалось вернуть настройки")
                }
                Some(OptimizeOutcome::RolledBackError) | Some(OptimizeOutcome::Kept) | None => (
                    StatusColor::Yellow,
                    "Не удалось применить изменение — настройки возвращены",
                ),
            };
            let detail = match record.outcome {
                Some(OptimizeOutcome::RolledBackByUser) => {
                    "Вы вернули изменение вручную.".to_owned()
                }
                Some(OptimizeOutcome::RolledBackTimeout) => effect_summary.unwrap_or_else(|| {
                    "Изменение не было оставлено вовремя — вернули как было.".to_owned()
                }),
                Some(OptimizeOutcome::RolledBackNoEffect) => effect_summary.unwrap_or_else(|| {
                    "Изменение не дало подтверждённого эффекта — вернули как было.".to_owned()
                }),
                _ => error_text.or(effect_summary).unwrap_or_else(|| {
                    "Применение не удалось, исходные настройки восстановлены.".to_owned()
                }),
            };
            OptimizeRecordView {
                tone,
                title: title.to_owned(),
                detail,
                spinner: false,
                show_actions: false,
                rollback_label: None,
                rollback_expired: false,
            }
        }
        OptimizeState::RollbackFailed => OptimizeRecordView {
            tone: StatusColor::Red,
            title: "Не удалось вернуть настройки".to_owned(),
            detail: error_text.unwrap_or_else(|| {
                "Проверьте сеть и верните настройки вручную или повторите попытку.".to_owned()
            }),
            spinner: false,
            show_actions: false,
            rollback_label: None,
            rollback_expired: false,
        },
    }
}

/// Пилюля статуса в шапке вкладки «Оптимизация».
///
/// Приоритет: идёт измерение → ошибка/провал отката → ожидает решения
/// (pending/применение) → есть рекомендации → всё в порядке.
pub fn optimize_header_pill(
    proposals: usize,
    metrics_running: bool,
    optimize_pending: bool,
    failure: bool,
) -> (String, StatusColor) {
    if metrics_running {
        ("Идёт измерение…".to_owned(), StatusColor::Yellow)
    } else if failure {
        ("Есть замечания".to_owned(), StatusColor::Red)
    } else if optimize_pending {
        ("Есть замечания".to_owned(), StatusColor::Yellow)
    } else if proposals > 0 {
        (
            format!("Есть рекомендации {proposals}"),
            StatusColor::Yellow,
        )
    } else {
        ("Всё в порядке".to_owned(), StatusColor::Green)
    }
}

/// Подпись вида предложения оптимизации.
pub fn proposal_kind_label(kind: OptimizeProposalKind) -> &'static str {
    match kind {
        OptimizeProposalKind::QuicPolicy => "QUIC",
        OptimizeProposalKind::Strategy => "Стратегия",
        OptimizeProposalKind::Mtu => "MTU",
        OptimizeProposalKind::TcpDefaults => "TCP",
        OptimizeProposalKind::DnsGuard => "DNS-щит",
        OptimizeProposalKind::PreferIpv4 => "IPv4",
        OptimizeProposalKind::Server => "Сервер",
        OptimizeProposalKind::GameExclude => "Игры",
        OptimizeProposalKind::QosGame => "QoS",
    }
}

/// Цвет уровня риска предложения.
pub fn proposal_risk_color(risk: RiskLevel) -> StatusColor {
    match risk {
        RiskLevel::Low => StatusColor::Green,
        RiskLevel::Medium => StatusColor::Yellow,
        RiskLevel::High => StatusColor::Red,
    }
}

/// Требует ли предложение модального подтверждения с чекбоксом «Понимаю риск».
pub fn proposal_needs_modal(proposal: &OptimizeProposal) -> bool {
    proposal.risk != RiskLevel::Low || proposal.requires_confirm
}

/// Поддерживается ли действие предложения в M6.1 (иначе кнопка не работает).
pub fn proposal_supported(proposal: &OptimizeProposal) -> bool {
    proposal.action.is_supported_m61()
}

/// Подпись риска для карточки: «Риск: Низкий» + символ (не только цвет).
pub fn proposal_risk_label(risk: RiskLevel) -> String {
    let icon = match risk {
        RiskLevel::Low => "●",
        RiskLevel::Medium => "▲",
        RiskLevel::High => "⚠",
    };
    format!("{icon} Риск: {}", risk.title_ru())
}

/// Подпись обратимости предложения.
pub fn proposal_reversible_label(reversible: bool) -> &'static str {
    if reversible {
        "обратимо"
    } else {
        "необратимо"
    }
}

/// Подпись вида замера для истории.
pub fn history_kind_label(kind: MeasurementKind) -> &'static str {
    match kind {
        MeasurementKind::Quick => "Быстрая",
        MeasurementKind::Full => "Полная",
        MeasurementKind::PingOnly => "Пинг",
        MeasurementKind::SpeedOnly => "Скорость",
        MeasurementKind::DnsOnly => "DNS",
        MeasurementKind::RouteOnly => "Маршрут",
        MeasurementKind::AbCompare => "Сравнение",
    }
}

/// p50 пинга для строки истории: YouTube, иначе первая серия с ответами.
pub fn history_ping_label(run: &MeasurementRunSummary) -> String {
    if let Some(series) = youtube_ping_series(run) {
        return format_ms(series.rtt_ms.p50);
    }
    match run
        .ping
        .iter()
        .find(|series| series.recv > 0 && series.rtt_ms.p50.is_finite())
    {
        Some(series) => format_ms(series.rtt_ms.p50),
        None => "—".to_owned(),
    }
}

/// Скорость скачивания для строки истории.
pub fn history_speed_label(run: &MeasurementRunSummary) -> String {
    match hero_speed_down(run) {
        Some(mbps) => format_speed_mbps(mbps),
        None => "—".to_owned(),
    }
}

/// Оценка качества для строки истории (`7.8` или `—`).
pub fn history_quality_label(run: &MeasurementRunSummary) -> String {
    match run.quality.as_ref().filter(|score| score.total.is_finite()) {
        Some(score) => format!("{:.1}", score.total.clamp(0.0, 10.0)),
        None => "—".to_owned(),
    }
}

/// Строка дельты сравнения замеров (подпись, значение, цвет).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareDeltaLine {
    /// Подпись метрики.
    pub label: String,
    /// Форматированная разница со знаком.
    pub value: String,
    /// Цвет по направлению изменения (зелёный — лучше, красный — хуже).
    pub color: StatusColor,
}

fn format_delta(delta: f64, decimals: usize, unit: &str) -> String {
    if !delta.is_finite() {
        return "—".to_owned();
    }
    let eps = 0.5 * 10f64.powi(-(decimals as i32));
    if delta.abs() < eps {
        return format!("0 {unit}");
    }
    let text = match decimals {
        0 => format!("{delta:+.0}"),
        1 => format!("{delta:+.1}"),
        _ => format!("{delta:+.2}"),
    };
    format!("{text} {unit}")
}

fn delta_color(delta: f64, lower_is_better: bool) -> StatusColor {
    if !delta.is_finite() || delta == 0.0 {
        return StatusColor::Gray;
    }
    let better = if lower_is_better {
        delta < 0.0
    } else {
        delta > 0.0
    };
    if better {
        StatusColor::Green
    } else {
        StatusColor::Red
    }
}

/// Строки diff-карточки сравнения двух замеров (`b − a`).
pub fn compare_delta_lines(delta: &CompareDelta) -> Vec<CompareDeltaLine> {
    let mut lines = Vec::new();
    let mut push = |label: &str, value: Option<f64>, decimals: usize, unit: &str, lower: bool| {
        if let Some(value) = value {
            lines.push(CompareDeltaLine {
                label: label.to_owned(),
                value: format_delta(value, decimals, unit),
                color: delta_color(value, lower),
            });
        }
    };
    push("Пинг p50", delta.ping_p50_ms, 1, "мс", true);
    push("Пинг p95", delta.ping_p95_ms, 1, "мс", true);
    push("Джиттер", delta.jitter_ms, 1, "мс", true);
    push("Потери", delta.loss_pct, 1, "п.п.", true);
    push("Скорость скачивания", delta.down_mbps, 1, "Мбит/с", false);
    push("Скорость отдачи", delta.up_mbps, 1, "Мбит/с", false);
    push(
        "Прибавка под нагрузкой",
        delta.bufferbloat_delta_ms,
        0,
        "мс",
        true,
    );
    push("Оценка качества", delta.quality, 1, "балла", false);
    lines
}

/// Цвет вердикта сравнения.
pub fn compare_verdict_color(verdict: CompareVerdict) -> StatusColor {
    match verdict {
        CompareVerdict::Better => StatusColor::Green,
        CompareVerdict::Worse => StatusColor::Red,
        CompareVerdict::Same => StatusColor::Gray,
    }
}

/// Заголовок вердикта сравнения.
pub fn compare_verdict_title(verdict: CompareVerdict) -> &'static str {
    match verdict {
        CompareVerdict::Better => "Стало лучше",
        CompareVerdict::Worse => "Стало хуже",
        CompareVerdict::Same => "Без изменений",
    }
}

/// Русская подпись этапа замера (`ping` → «Пинг»).
pub fn metrics_stage_label(stage: &str) -> String {
    match stage.trim().to_lowercase().as_str() {
        "" => "Проверка".to_owned(),
        "ping" => "Пинг".to_owned(),
        "speed" => "Скорость".to_owned(),
        "dns" => "DNS".to_owned(),
        "mtu" => "MTU".to_owned(),
        "route" => "Маршрут".to_owned(),
        "quality" => "Оценка качества".to_owned(),
        "done" => "Готово".to_owned(),
        "error" => "Ошибка".to_owned(),
        other => other.to_owned(),
    }
}

/// Подпись набора замера.
pub fn metrics_suite_label(suite: MetricsSuite) -> &'static str {
    match suite {
        MetricsSuite::Quick => "Быстрая проверка",
        MetricsSuite::Full => "Полное измерение",
        MetricsSuite::Ping => "Проверка пинга",
        MetricsSuite::Speed => "Проверка скорости",
        MetricsSuite::Dns => "Проверка DNS",
        MetricsSuite::Route => "Трассировка маршрута",
        MetricsSuite::Ab => "Сравнение с эталоном",
    }
}

/// Строка прогресса замера: «Полное измерение: Пинг… 35%».
pub fn metrics_progress_line(
    suite: Option<MetricsSuite>,
    stage: Option<&str>,
    percent: u8,
) -> String {
    let stage_text = metrics_stage_label(stage.unwrap_or(""));
    let percent = percent.min(100);
    match suite {
        Some(suite) => format!("{}: {stage_text}… {percent}%", metrics_suite_label(suite)),
        None => format!("{stage_text}… {percent}%"),
    }
}

/// Идёт ли фоновая задача замера.
pub fn metrics_job_running(job: Option<&MetricsJobView>) -> bool {
    job.is_some_and(|job| job.state == MetricsJobState::Running)
}

/// Строки состава активной стратегии (человеческие названия из кэша фрагментов,
/// иначе сам id).
pub fn composition_fragment_lines(
    composition: &StrategyCompositionView,
    fragments: &[FragmentView],
) -> Vec<String> {
    composition
        .fragments
        .iter()
        .map(
            |id| match fragments.iter().find(|fragment| &fragment.id == id) {
                Some(fragment) => format!("{} ({id})", fragment.title),
                None => id.clone(),
            },
        )
        .collect()
}

/// Идентификаторы сервисов для конструктора стратегии: все не-protected сервисы
/// из снимка состояния (защищённые DPI-композиции запрещены).
pub fn builder_service_ids(snapshot: &GetStateResult) -> Vec<String> {
    let protected: Vec<String> = perehod_common::seed_services()
        .into_iter()
        .filter(|service| service.policy.protected)
        .map(|service| service.id)
        .collect();
    snapshot
        .services
        .iter()
        .map(|service| service.id.clone())
        .filter(|id| !protected.iter().any(|protected| protected == id))
        .collect()
}

/// Сервисы, выбранные в конструкторе по умолчанию: включённые не-protected
/// с маршрутом Авто/DPI.
pub fn default_builder_services(snapshot: &GetStateResult) -> Vec<String> {
    let allowed = builder_service_ids(snapshot);
    snapshot
        .services
        .iter()
        .filter(|service| service.enabled)
        .filter(|service| matches!(service.route, ServiceRoute::Auto | ServiceRoute::Dpi))
        .map(|service| service.id.clone())
        .filter(|id| allowed.iter().any(|allowed| allowed == id))
        .collect()
}

/// Применим ли фрагмент к сервису (по `for_services`/`tags` или общий `general`).
pub fn fragment_applies_to_service(fragment: &FragmentView, service: &str) -> bool {
    fragment.for_services.iter().any(|item| item == service)
        || fragment.tags.iter().any(|tag| tag == service)
        || fragment.tags.iter().any(|tag| tag == "general")
}

fn fragment_priority_rank(priority: FragmentPriority) -> u8 {
    match priority {
        FragmentPriority::High => 0,
        FragmentPriority::Normal => 1,
        FragmentPriority::Low => 2,
    }
}

/// Фрагменты, применимые к сервису, в детерминированном порядке
/// (приоритет high → normal → low, затем id).
pub fn fragments_for_service<'a>(
    fragments: &'a [FragmentView],
    service: &str,
) -> Vec<&'a FragmentView> {
    let mut result: Vec<&FragmentView> = fragments
        .iter()
        .filter(|fragment| fragment_applies_to_service(fragment, service))
        .collect();
    result.sort_by(|left, right| {
        fragment_priority_rank(left.priority)
            .cmp(&fragment_priority_rank(right.priority))
            .then_with(|| left.id.cmp(&right.id))
    });
    result
}

/// Первые `limit` строк argv предпросмотра (для компактного отображения).
pub fn preview_argv_preview(argv: &[String], limit: usize) -> Vec<String> {
    argv.iter().take(limit).cloned().collect()
}

/// Подпись приоритета фрагмента (`high`/`normal`/`low`).
pub fn fragment_priority_label(priority: FragmentPriority) -> &'static str {
    priority.as_str()
}

/// Сводка предпросмотра композиции для модалки: профиль/фрагменты/предупреждения.
pub fn strategy_preview_summary(preview: &StrategyPreviewResult) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("Профиль: {}", preview.profile_id));
    parts.push(format!("Фрагментов: {}", preview.fragment_ids.len()));
    parts.push(format!("Предупреждений: {}", preview.warnings.len()));
    if let Some(score) = preview.best_score_v2.filter(|value| value.is_finite()) {
        parts.push(format!("score_v2: {score:.2}"));
    }
    parts.join(" · ")
}

/// Сводка стратегии для блока «Стратегия обхода».
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StrategySummary {
    /// Активная стратегия DPI (первый включённый сервис с runtime `Dpi`).
    pub strategy: Option<String>,
    /// Сколько включённых сервисов идут через DPI.
    pub dpi_services: usize,
    /// Сколько сервисов включено.
    pub enabled_services: usize,
    /// `score_v2` последнего подбора (если есть).
    pub score_v2: Option<f64>,
    /// Длительность последнего завершённого подбора.
    pub pick_duration: Option<String>,
    /// Идёт ли подбор сейчас.
    pub pick_running: bool,
    /// Строка сравнения кандидатов последнего подбора (если есть данные).
    pub candidates_line: Option<String>,
}

/// Собирает сводку стратегии из снимка состояния.
pub fn strategy_summary(snapshot: Option<&GetStateResult>) -> StrategySummary {
    let Some(snapshot) = snapshot else {
        return StrategySummary::default();
    };
    let mut strategy: Option<String> = None;
    let mut dpi_services = 0usize;
    let mut enabled_services = 0usize;
    for service in snapshot.services.iter().filter(|service| service.enabled) {
        enabled_services += 1;
        if let ServiceRuntime::Dpi { strategy_id } = &service.runtime {
            dpi_services += 1;
            if strategy.is_none() && !strategy_id.trim().is_empty() {
                strategy = Some(strategy_id.trim().to_owned());
            }
        }
    }
    let pick = snapshot.pick.as_ref();
    let pick_running = pick.is_some_and(|progress| progress.state == PickProgressState::Running);
    let score_v2 = pick
        .and_then(|progress| progress.score_v2)
        .filter(|value| value.is_finite());
    let pick_duration = pick.and_then(pick_duration_text);
    let candidates_line = pick.and_then(candidate_comparison_line);
    StrategySummary {
        strategy,
        dpi_services,
        enabled_services,
        score_v2,
        pick_duration,
        pick_running,
        candidates_line,
    }
}

/// Длительность последнего завершённого подбора по `started_at`/`finished_at`.
pub fn pick_duration_text(pick: &PickProgress) -> Option<String> {
    if pick.state == PickProgressState::Running {
        return None;
    }
    let started = parse_rfc3339_utc_secs(&pick.started_at)?;
    let finished = parse_rfc3339_utc_secs(pick.finished_at.as_deref()?)?;
    Some(format_duration_secs((finished - started).max(0)))
}

/// Строка «Сравнить кандидатов» по последнему подбору (если есть `score_v2`).
pub fn candidate_comparison_line(pick: &PickProgress) -> Option<String> {
    let score_v2 = pick.score_v2.filter(|value| value.is_finite())?;
    let mut line = format!(
        "Последний подбор: кандидатов {} · score_v2 {:.2}",
        pick.candidate_total, score_v2
    );
    if let Some(score) = pick.score.filter(|value| value.is_finite()) {
        line.push_str(&format!(" · старая оценка {:.2}", score));
    }
    Some(line)
}

/// Статус подписки для блока «Резервный туннель и серверы».
pub fn subscription_status_line(subscription: &SubscriptionStatusView) -> String {
    if !subscription.configured {
        return "Подписка не настроена — VPN-фолбэк недоступен.".to_owned();
    }
    let name = subscription
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            subscription
                .masked_source
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .unwrap_or("подписка");
    format!("Подписка настроена: {name}")
}

/// Строка хопа трассировки: `(TTL, адрес, RTT, потери)`.
pub fn trace_row(hop: &TraceHop) -> (String, String, String, String) {
    let ttl = hop.ttl.to_string();
    let addr = hop
        .addr
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| "*".to_owned());
    let rtt = hop.rtt_ms.map(format_ms).unwrap_or_else(|| "—".to_owned());
    let loss = hop
        .loss_pct
        .filter(|value| value.is_finite())
        .map(|value| format!("{:.0}%", value.clamp(0.0, 100.0)))
        .unwrap_or_else(|| "—".to_owned());
    (ttl, addr, rtt, loss)
}

/// Проверяет и нормализует строку своей цели пинга.
pub fn validate_custom_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Введите адрес цели — например, example.com, example.com:443 или https://example.com/"
                .to_owned(),
        );
    }
    if trimmed.chars().count() > OPTIMIZE_MAX_TARGET_CHARS {
        return Err(format!(
            "Адрес цели длиннее {OPTIMIZE_MAX_TARGET_CHARS} символов"
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("Адрес цели не должен содержать пробелы или управляющие символы".to_owned());
    }
    Ok(trimmed.to_owned())
}

// ---------------------------------------------------------------------------
// Главная (M6.1): hero-состояние, сценарии, чипы сервисов, «Проверка сайтов»,
// компактный вид, онбординг, экспорт для телефона.
// ---------------------------------------------------------------------------

/// Действие большой кнопки/тумблера hero-карточки и компактного вида.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeroAction {
    /// Действие недоступно (нет связи/подбор).
    None,
    /// Остановить защиту (`set_mode off`, один клик).
    Stop,
    /// Включить защиту (`set_mode auto`).
    Start,
    /// Снять паузу (`pause 0`).
    ResumePause,
    /// Отменить активный подбор (`cancel_pick`).
    CancelPick,
}

/// Готовое состояние hero-карточки Главной.
#[derive(Debug, Clone, PartialEq)]
pub struct HomeHeroState {
    /// Цвет акцента карточки.
    pub color: StatusColor,
    /// Крупный заголовок.
    pub title: String,
    /// Подзаголовок (что происходит с трафиком).
    pub subtitle: String,
    /// Действие большой кнопки.
    pub action: HeroAction,
    /// Подпись большой кнопки.
    pub action_label: String,
    /// Показывать ли кнопку «Почему?» (аварийный режим).
    pub why_visible: bool,
    /// Процент подбора (если известен).
    pub pick_percent: Option<u8>,
    /// Идёт ли отмена подбора.
    pub cancel_requested: bool,
}

/// Склоняет список имён по-русски: «YouTube, Discord и Telegram».
pub fn join_names_ru(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} и {second}"),
        many => {
            let (last, rest) = many.split_last().unwrap_or((&many[0], &[]));
            format!("{} и {last}", rest.join(", "))
        }
    }
}

/// Включённые не-контрольные сервисы, которые сейчас работают через обход.
pub fn active_non_control_services(snapshot: &GetStateResult) -> Vec<String> {
    snapshot
        .services
        .iter()
        .filter(|service| service.enabled && service_group(&service.id) != ServiceGroup::Control)
        .map(|service| service_title(&service.id))
        .collect()
}

/// Подзаголовок активной защиты: какие сервисы работают.
pub fn hero_active_summary(snapshot: &GetStateResult) -> String {
    let names = active_non_control_services(snapshot);
    if names.is_empty() {
        "Обход включён, но сервисы для обхода не выбраны.".to_owned()
    } else {
        format!("{} работают через обход.", join_names_ru(&names))
    }
}

/// Считает hero-состояние Главной (чистая функция, тестируется без окна).
pub fn home_hero(
    connection: &ConnectionState,
    snapshot: Option<&GetStateResult>,
    pick: Option<&PickProgress>,
    pick_running: bool,
    cancel_requested: bool,
) -> HomeHeroState {
    let base = |color, title: &str, subtitle: &str, action, label: &str| HomeHeroState {
        color,
        title: title.to_owned(),
        subtitle: subtitle.to_owned(),
        action,
        action_label: label.to_owned(),
        why_visible: false,
        pick_percent: None,
        cancel_requested,
    };
    match connection {
        ConnectionState::Connecting => base(
            StatusColor::Yellow,
            "Подключение к службе…",
            "Устанавливаем связь со службой perehod-daemon…",
            HeroAction::None,
            "Подключение…",
        ),
        ConnectionState::Disconnected { .. } => base(
            StatusColor::Gray,
            "Служба недоступна",
            "Обход сейчас не работает. Обычный интернет при этом доступен.",
            HeroAction::None,
            "Включить защиту",
        ),
        ConnectionState::Connected => {
            let Some(snapshot) = snapshot else {
                return base(
                    StatusColor::Yellow,
                    "Ожидание данных…",
                    "Получаем состояние от службы…",
                    HeroAction::None,
                    "Включить защиту",
                );
            };
            if pick_running {
                let percent = pick
                    .filter(|progress| progress.state == PickProgressState::Running)
                    .map(|progress| {
                        (pick_progress_fraction(progress) * 100.0)
                            .clamp(0.0, 100.0)
                            .round() as u8
                    });
                let subtitle = match percent {
                    Some(percent) => format!("Подбираем правило… {percent}%"),
                    None => "Подбираем правило…".to_owned(),
                };
                return HomeHeroState {
                    color: StatusColor::Yellow,
                    title: "Защита включена · проверяем…".to_owned(),
                    subtitle,
                    action: if cancel_requested {
                        HeroAction::None
                    } else {
                        HeroAction::CancelPick
                    },
                    action_label: if cancel_requested {
                        "Отмена…".to_owned()
                    } else {
                        "Отменить".to_owned()
                    },
                    why_visible: false,
                    pick_percent: percent,
                    cancel_requested,
                };
            }
            match &snapshot.core_state {
                CoreState::SafeMode => HomeHeroState {
                    why_visible: true,
                    ..base(
                        StatusColor::Red,
                        "Аварийный режим: обход остановлен, проверьте сеть",
                        "Обход остановлен из-за сбоя, интернет работает напрямую.",
                        HeroAction::Start,
                        "Включить защиту",
                    )
                },
                CoreState::Paused { until, .. } => base(
                    StatusColor::Yellow,
                    &format!("Защита на паузе до {}", format_rfc3339_time(until)),
                    "Интернет идёт напрямую; защита включится сама.",
                    HeroAction::ResumePause,
                    "Снять паузу",
                ),
                CoreState::Active => {
                    let healthy = health_is_green(&snapshot.health);
                    if healthy {
                        base(
                            StatusColor::Green,
                            "Защита включена",
                            &hero_active_summary(snapshot),
                            HeroAction::Stop,
                            "Остановить защиту",
                        )
                    } else {
                        base(
                            StatusColor::Yellow,
                            "Защита включена · есть замечания",
                            "Последняя проверка нашла проблему — загляните в Диагностику.",
                            HeroAction::Stop,
                            "Остановить защиту",
                        )
                    }
                }
                CoreState::Off => {
                    let subtitle = if snapshot.mode == Mode::Off {
                        "Обход отключён — весь трафик идёт напрямую."
                    } else {
                        "Обход ещё не запущен — нажмите «Включить защиту»."
                    };
                    base(
                        StatusColor::Gray,
                        "Защита выключена · интернет идёт напрямую",
                        subtitle,
                        HeroAction::Start,
                        "Включить защиту",
                    )
                }
            }
        }
    }
}

/// Название сценария по id: из списка `scenarios.list`, иначе встроенный fallback.
pub fn scenario_display_name(id: &str, scenarios: &[ScenarioView]) -> String {
    if let Some(scenario) = scenarios.iter().find(|scenario| scenario.id == id) {
        return scenario.name.clone();
    }
    match id {
        "auto" => "Авто".to_owned(),
        "games" => "Игры".to_owned(),
        "streaming" => "Стриминг".to_owned(),
        "telegram" => "Telegram".to_owned(),
        "work" => "Работа".to_owned(),
        "direct" => "Напрямую".to_owned(),
        other => other.to_owned(),
    }
}

/// Сводка предпросмотра сценария для модального окна.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioPreviewSummary {
    /// Итоговый режим (`auto`/`off`).
    pub mode: String,
    /// Telegram: вкл/выкл.
    pub telegram: String,
    /// Человеческая подпись политики QUIC.
    pub quic: String,
    /// Названия включаемых сервисов.
    pub enable: Vec<String>,
    /// Названия выключаемых сервисов.
    pub disable: Vec<String>,
    /// Строка изменения фильтра приложений (если сценарий его меняет).
    pub app_filter: Option<String>,
}

/// Готовит строки предпросмотра сценария из `ScenarioPreview`.
pub fn scenario_preview_summary(preview: &ScenarioPreview) -> ScenarioPreviewSummary {
    let mode = preview
        .mode_change
        .as_ref()
        .map(|change| change.to)
        .unwrap_or(preview.scenario.mode);
    let telegram = preview
        .telegram_enabled_change
        .unwrap_or(preview.scenario.telegram_enabled);
    let quic = preview
        .quic_policy_change
        .as_ref()
        .map(|change| change.to)
        .unwrap_or(preview.scenario.quic_policy);
    ScenarioPreviewSummary {
        mode: mode.as_str().to_owned(),
        telegram: if telegram { "вкл" } else { "выкл" }.to_owned(),
        quic: quic_policy_label(quic).to_owned(),
        enable: preview
            .services_enable
            .iter()
            .map(|id| service_title(id))
            .collect(),
        disable: preview
            .services_disable
            .iter()
            .map(|id| service_title(id))
            .collect(),
        app_filter: app_filter_preview_line(preview),
    }
}

/// Заголовок блока 7 вкладки «Оптимизация».
pub const GAME_BLOCK_TITLE: &str = "Игровой режим";
/// Честная пометка S5 (No-Go QoS) — тумблера QoS в UI нет.
pub const GAME_QOS_NOTE: &str = "QoS/DSCP не влияет на этой сети — не предлагается.";
/// Пояснение, если движок winws2 не поддерживает applist.
pub const APP_FILTER_UNSUPPORTED_NOTE: &str =
    "Движок winws2 не поддерживает фильтр приложений — обновите движки (нужен winws2 1.0.9 или новее).";
/// Пометка о сохранении античит-паузы.
pub const GAME_ANTICHEAT_NOTE: &str = "Античит-пауза сохраняется: при запуске Vanguard/FACEIT/ESEA обход приостанавливается автоматически.";
/// Подсказка про пинг-цель в блоке 2.
pub const GAME_PING_HINT: &str = "Проверить пинг до игровых серверов можно в блоке «Пинг и стабильность» (добавьте цель вручную).";
/// Описание сценария «Игры» в блоке 7.
pub const GAME_SCENARIO_HINT: &str =
    "Сценарий «Игры»: Discord через DPI, игровые процессы исключены из DPI, Telegram-мост выключен.";
/// Кнопка применения сценария «Игры».
pub const GAME_SCENARIO_BUTTON: &str = "Включить сценарий «Игры»";
/// Подпись тумблера «не трогать игры».
pub const APP_FILTER_GAMES_TOGGLE: &str = "Не трогать игры (исключить игровые процессы из DPI)";
/// Подпись поля своего списка процессов.
pub const APP_FILTER_CUSTOM_LABEL: &str =
    "Свой список процессов (через запятую, например cs2.exe, dota2.exe)";
/// Кнопка применения своего списка процессов.
pub const APP_FILTER_APPLY_CUSTOM: &str = "Применить список";
/// Ошибка пустого своего списка процессов.
pub const APP_FILTER_EMPTY_CUSTOM: &str = "Укажите хотя бы один процесс в формате name.exe";

/// Подпись режима фильтра приложений.
pub fn app_filter_mode_label(mode: AppFilterMode) -> &'static str {
    match mode {
        AppFilterMode::Exclude => "исключить из обхода DPI",
        AppFilterMode::Only => "только выбранные приложения",
    }
}

/// Краткая строка состояния per-app фильтра для блока «Игровой режим».
pub fn app_filter_status_line(status: Option<&AppFilterStatusResult>) -> String {
    match status {
        None => "Фильтр приложений: нет данных".to_owned(),
        Some(status) if !status.supported => {
            "Фильтр приложений: не поддерживается движком — обновите движки".to_owned()
        }
        Some(status) => format!(
            "Фильтр приложений: {} · {} · процессов: {}",
            if status.enabled {
                "включён"
            } else {
                "выключен"
            },
            app_filter_mode_label(status.mode),
            status.processes.len()
        ),
    }
}

/// Список процессов фильтра строкой (или «—»).
pub fn app_filter_processes_text(status: &AppFilterStatusResult) -> String {
    if status.processes.is_empty() {
        "—".to_owned()
    } else {
        status.processes.join(", ")
    }
}

/// Строка предпросмотра сценария про фильтр приложений (если меняется).
pub fn app_filter_preview_line(preview: &ScenarioPreview) -> Option<String> {
    let change = preview.app_filter_change.as_ref()?;
    if change.to.enabled {
        Some(format!(
            "включится — {} (процессов: {})",
            app_filter_mode_label(change.to.mode),
            change.to.processes.len()
        ))
    } else {
        Some("выключится".to_owned())
    }
}

#[cfg(test)]
mod app_filter_view_tests {
    use super::*;
    use perehod_common::{AppFilterChange, AppFilterConfig, AppFilterPresetView};

    fn status(supported: bool, enabled: bool, mode: AppFilterMode) -> AppFilterStatusResult {
        AppFilterStatusResult {
            supported,
            engine_version: Some("1.0.9".to_owned()),
            enabled,
            mode,
            processes: vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()],
            presets: vec![AppFilterPresetView {
                id: "games".to_owned(),
                name: "Игры".to_owned(),
                processes: vec!["cs2.exe".to_owned()],
            }],
        }
    }

    #[test]
    fn app_filter_status_lines_and_labels_are_honest() {
        assert!(app_filter_status_line(None).contains("нет данных"));
        let unsupported = status(false, false, AppFilterMode::Exclude);
        let line = app_filter_status_line(Some(&unsupported));
        assert!(line.contains("не поддерживается"), "{line}");
        assert!(line.contains("обновите движки"), "{line}");

        let enabled = status(true, true, AppFilterMode::Exclude);
        let line = app_filter_status_line(Some(&enabled));
        assert!(line.contains("включён"), "{line}");
        assert!(line.contains("исключить из обхода DPI"), "{line}");
        assert!(line.contains("процессов: 2"), "{line}");
        assert_eq!(app_filter_processes_text(&enabled), "cs2.exe, dota2.exe");

        let only = status(true, false, AppFilterMode::Only);
        let line = app_filter_status_line(Some(&only));
        assert!(line.contains("выключен"), "{line}");
        assert!(line.contains("только выбранные приложения"), "{line}");
        assert_eq!(
            app_filter_mode_label(AppFilterMode::Only),
            "только выбранные приложения"
        );
        assert_eq!(
            app_filter_mode_label(AppFilterMode::Exclude),
            "исключить из обхода DPI"
        );
        assert_eq!(
            app_filter_processes_text(&AppFilterStatusResult {
                processes: Vec::new(),
                ..enabled
            }),
            "—"
        );

        assert!(GAME_QOS_NOTE.contains("QoS/DSCP"));
        assert!(GAME_QOS_NOTE.contains("не предлагается"));
        assert!(APP_FILTER_UNSUPPORTED_NOTE.contains("обновите движки"));
        assert!(GAME_BLOCK_TITLE.contains("Игровой режим"));
    }

    #[test]
    fn scenario_preview_app_filter_line_on_enable_and_disable() {
        let view = |id: &str| ScenarioView {
            id: id.to_owned(),
            name: "Игры".to_owned(),
            description: "Описание".to_owned(),
            mode: Mode::Auto,
            enabled_services: vec!["discord".to_owned()],
            telegram_enabled: false,
            quic_policy: QuicPolicy::Fake,
            is_direct: false,
            notes: Vec::new(),
            recommendations: Vec::new(),
        };
        let base_preview = |change: Option<AppFilterChange>| ScenarioPreview {
            scenario: view("games"),
            mode_change: None,
            services_enable: Vec::new(),
            services_disable: Vec::new(),
            telegram_enabled_change: None,
            quic_policy_change: None,
            scenario_change: None,
            app_filter_change: change,
            preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
            notes: Vec::new(),
            recommendations: Vec::new(),
        };
        let on = AppFilterConfig {
            enabled: true,
            mode: AppFilterMode::Exclude,
            processes: vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()],
        };
        let enabled_line = app_filter_preview_line(&base_preview(Some(AppFilterChange {
            from: AppFilterConfig::default(),
            to: on.clone(),
        })))
        .expect("строка включения");
        assert!(enabled_line.contains("включится"), "{enabled_line}");
        assert!(enabled_line.contains("процессов: 2"), "{enabled_line}");
        assert!(
            enabled_line.contains("исключить из обхода DPI"),
            "{enabled_line}"
        );

        let disabled_line = app_filter_preview_line(&base_preview(Some(AppFilterChange {
            from: on,
            to: AppFilterConfig::default(),
        })))
        .expect("строка выключения");
        assert!(disabled_line.contains("выключится"), "{disabled_line}");
        assert!(app_filter_preview_line(&base_preview(None)).is_none());
    }
}

/// Текст тоста после `scenarios.apply` (применён / изменений нет).
pub fn scenario_apply_notice(result: &ScenarioApplyResult) -> String {
    let name = &result.preview.scenario.name;
    if result.changed {
        format!("Сценарий „{name}“ применён")
    } else {
        format!("Сценарий „{name}“ уже применён — изменений нет")
    }
}

/// Подпись сценария для кнопки «Вернуть <имя>».
pub fn scenario_return_label(previous_id: &str, scenarios: &[ScenarioView]) -> String {
    format!(
        "Вернуть «{}»",
        scenario_display_name(previous_id, scenarios)
    )
}

/// Текстовый статус чипа сервиса на Главной (иконка+подпись, не только цвет).
pub fn service_chip_status(service: &ServiceStateView) -> (String, StatusColor) {
    if !service.enabled {
        return ("выключен".to_owned(), StatusColor::Gray);
    }
    match &service.runtime {
        ServiceRuntime::Disabled => ("выключен".to_owned(), StatusColor::Gray),
        ServiceRuntime::Direct => ("напрямую".to_owned(), StatusColor::Green),
        ServiceRuntime::Dpi { .. } => ("через DPI".to_owned(), StatusColor::Green),
        ServiceRuntime::Proxy { .. } => ("резерв".to_owned(), StatusColor::Green),
        ServiceRuntime::TelegramBridge => ("через мост".to_owned(), StatusColor::Green),
        ServiceRuntime::Probing => ("проверяем…".to_owned(), StatusColor::Yellow),
        ServiceRuntime::Degraded => ("деградация".to_owned(), StatusColor::Yellow),
        ServiceRuntime::Failed { .. } => ("ошибка".to_owned(), StatusColor::Red),
    }
}

/// Контрольные (protected) сервисы в порядке строки «Обычный интернет».
pub const CONTROL_SERVICE_IDS: [&str; 5] = ["opencode", "github", "yandex", "gosuslugi", "steam"];

/// Строка контрольных сервисов: «Обычный интернет: OpenCode, GitHub, Яндекс,
/// Госуслуги, Steam — напрямую ✓».
pub fn control_services_line(snapshot: &GetStateResult) -> String {
    let present: Vec<&str> = CONTROL_SERVICE_IDS
        .iter()
        .copied()
        .filter(|id| {
            snapshot.services.is_empty()
                || snapshot
                    .services
                    .iter()
                    .any(|service| service.id == *id && service.enabled)
        })
        .collect();
    let ids = if present.is_empty() {
        CONTROL_SERVICE_IDS.to_vec()
    } else {
        present
    };
    let names: Vec<String> = ids.iter().map(|id| service_title(id)).collect();
    format!("Обычный интернет: {} — напрямую ✓", names.join(", "))
}

/// Подпись состояния строки «Проверки сайтов» (текст + цвет).
pub fn site_check_state_label(state: &SiteCheckState) -> (String, StatusColor) {
    match state {
        SiteCheckState::Idle => ("не проверялся".to_owned(), StatusColor::Gray),
        SiteCheckState::Checking => ("проверяем…".to_owned(), StatusColor::Yellow),
        SiteCheckState::Ok { latency_ms, mbps } => match mbps {
            Some(mbps) if mbps.is_finite() => (
                format!("OK · {latency_ms} мс · {mbps:.1} Мбит/с"),
                StatusColor::Green,
            ),
            _ => (format!("OK · {latency_ms} мс"), StatusColor::Green),
        },
        SiteCheckState::Failed {
            class: Some(class),
            latency_ms,
        } => (
            format!("Ошибка: {} · {latency_ms} мс", probe_class_label(*class)),
            StatusColor::Red,
        ),
        SiteCheckState::Failed { class: None, .. } => ("Нет данных".to_owned(), StatusColor::Red),
        SiteCheckState::Disabled => ("выключен".to_owned(), StatusColor::Gray),
        SiteCheckState::Error(message) => {
            let text = if message.trim().is_empty() {
                "Ошибка проверки".to_owned()
            } else {
                format!("Ошибка: {message}")
            };
            (text, StatusColor::Red)
        }
    }
}

/// Давность результата проверки: «только что», «N с назад», «N мин назад», «N ч назад».
pub fn freshness_label(elapsed_secs: Option<u64>) -> String {
    match elapsed_secs {
        None => "—".to_owned(),
        Some(secs) if secs <= 5 => "только что".to_owned(),
        Some(secs) if secs < 60 => format!("{secs} с назад"),
        Some(secs) if secs < 3600 => format!("{} мин назад", secs / 60),
        Some(secs) => format!("{} ч назад", secs / 3600),
    }
}

/// Строка Telegram в «Проверке сайтов» (мост/клиент из `get_state.telegram`).
pub fn telegram_site_check_line(snapshot: &GetStateResult) -> (String, StatusColor) {
    telegram_client_status(&snapshot.telegram)
}

/// Заголовок компактного вида (360×132).
pub fn compact_hero_text(
    connection: &ConnectionState,
    snapshot: Option<&GetStateResult>,
    pick_running: bool,
) -> (String, StatusColor) {
    if pick_running {
        return ("Подбираем правило…".to_owned(), StatusColor::Yellow);
    }
    match connection {
        ConnectionState::Connecting => ("Подключение…".to_owned(), StatusColor::Yellow),
        ConnectionState::Disconnected { .. } => ("Служба недоступна".to_owned(), StatusColor::Gray),
        ConnectionState::Connected => match snapshot {
            None => ("Ожидание данных…".to_owned(), StatusColor::Yellow),
            Some(snapshot) => match &snapshot.core_state {
                CoreState::Active => {
                    if health_is_green(&snapshot.health) {
                        ("Защита включена".to_owned(), StatusColor::Green)
                    } else {
                        (
                            "Защита включена · есть замечания".to_owned(),
                            StatusColor::Yellow,
                        )
                    }
                }
                CoreState::Paused { .. } => ("Пауза".to_owned(), StatusColor::Yellow),
                CoreState::SafeMode => ("Аварийный режим".to_owned(), StatusColor::Red),
                CoreState::Off => ("Защита выключена".to_owned(), StatusColor::Gray),
            },
        },
    }
}

/// Метрики компактного вида: пинг p50, скорость, оценка и мини-спарклайн (24 бакета).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CompactMetrics {
    /// p50 пинга YouTube (или первой серии), мс.
    pub ping_p50_ms: Option<f64>,
    /// Скорость скачивания, Мбит/с.
    pub down_mbps: Option<f64>,
    /// Оценка качества 0..10.
    pub quality_total: Option<f64>,
    /// Высоты столбиков спарклайна (24 бакета).
    pub sparkline_heights: Vec<f32>,
    /// Короткая строка метрик для отображения.
    pub summary: String,
}

fn primary_ping_series(run: &MeasurementRunSummary) -> Option<&PingSeries> {
    youtube_ping_series(run).or_else(|| {
        run.ping
            .iter()
            .find(|series| series.recv > 0)
            .or_else(|| run.ping.first())
    })
}

/// Считает метрики для компактного вида из последнего замера и оценки.
pub fn compact_metrics(
    latest: Option<&MeasurementRunSummary>,
    quality: Option<&QualityScore>,
) -> CompactMetrics {
    let Some(run) = latest else {
        return CompactMetrics {
            summary: HOME_NO_MEASUREMENTS.to_owned(),
            ..CompactMetrics::default()
        };
    };
    let ping_p50_ms = primary_ping_series(run).map(|series| series.rtt_ms.p50);
    let down_mbps = hero_speed_down(run);
    let quality_total = quality
        .map(|score| score.total)
        .or_else(|| run.quality.as_ref().map(|score| score.total));
    let sparkline_heights = primary_ping_series(run)
        .map(|series| sparkline_heights(&series.buckets_ms, 22.0))
        .unwrap_or_default();
    let mut parts = Vec::new();
    if let Some(ping) = ping_p50_ms {
        parts.push(format!("Ping {}", format_ms(ping)));
    }
    if let Some(down) = down_mbps {
        parts.push(format!("{down:.0} Мбит/с"));
    }
    if let Some(total) = quality_total {
        parts.push(format!("{total:.1}/10"));
    }
    let summary = if parts.is_empty() {
        HOME_NO_MEASUREMENTS.to_owned()
    } else {
        parts.join(" · ")
    };
    CompactMetrics {
        ping_p50_ms,
        down_mbps,
        quality_total,
        sparkline_heights,
        summary,
    }
}

/// Действие тумблера в компактном виде (вкл/выкл без подтверждения).
pub fn compact_toggle_action(
    connection: &ConnectionState,
    snapshot: Option<&GetStateResult>,
    pick_running: bool,
) -> HeroAction {
    if !connection.is_connected() || snapshot.is_none() || pick_running {
        return HeroAction::None;
    }
    let Some(snapshot) = snapshot else {
        return HeroAction::None;
    };
    match snapshot.core_state {
        CoreState::Active => HeroAction::Stop,
        CoreState::Paused { .. } => HeroAction::ResumePause,
        CoreState::Off | CoreState::SafeMode => HeroAction::Start,
    }
}

/// Человеческая подпись класса блокировки для сервиса в мастере/итогах.
pub fn onboarding_service_label(service: &str, class: BlockerClass) -> String {
    let title = service_title(service);
    let label = match class {
        BlockerClass::OkDirect => "работает".to_owned(),
        BlockerClass::DnsFailure => "DNS не отвечает".to_owned(),
        BlockerClass::DnsSpoofed => "DNS подменяется".to_owned(),
        BlockerClass::IpBlocked => "IP-блок (нужен резерв)".to_owned(),
        BlockerClass::SniReset | BlockerClass::SniTimeout => "SNI-блок".to_owned(),
        BlockerClass::TlsBlocked => "TLS-блок".to_owned(),
        BlockerClass::QuicBlocked => "QUIC блокируется".to_owned(),
        BlockerClass::Ipv6Broken => "сломан IPv6".to_owned(),
        BlockerClass::CaptivePortal => "нужен вход в Wi-Fi".to_owned(),
        BlockerClass::GeoOrAuth => "ограничение сервиса".to_owned(),
        BlockerClass::Throttled => "замедляется".to_owned(),
        BlockerClass::NoInternet => "нет интернета".to_owned(),
        BlockerClass::EngineFailed => "движок не запущен".to_owned(),
        BlockerClass::Unknown => "не удалось определить".to_owned(),
    };
    format!("{title}: {label}")
}

/// Цвет вердикта класса блокировки.
pub fn blocker_class_color(class: BlockerClass) -> StatusColor {
    match class {
        BlockerClass::OkDirect => StatusColor::Green,
        BlockerClass::NoInternet | BlockerClass::EngineFailed | BlockerClass::IpBlocked => {
            StatusColor::Red
        }
        BlockerClass::DnsFailure
        | BlockerClass::DnsSpoofed
        | BlockerClass::SniReset
        | BlockerClass::SniTimeout
        | BlockerClass::TlsBlocked
        | BlockerClass::QuicBlocked
        | BlockerClass::Ipv6Broken
        | BlockerClass::CaptivePortal
        | BlockerClass::GeoOrAuth
        | BlockerClass::Throttled
        | BlockerClass::Unknown => StatusColor::Yellow,
    }
}

/// Строка статуса проверки сервиса на шаге 2 мастера.
pub fn onboarding_check_line(service: &str, status: &CheckStatus) -> (String, StatusColor) {
    match status {
        CheckStatus::Idle => (
            format!("{}: ожидает проверки", service_title(service)),
            StatusColor::Gray,
        ),
        CheckStatus::Queued => (
            format!("{}: в очереди", service_title(service)),
            StatusColor::Gray,
        ),
        CheckStatus::Running => (
            format!("{}: проверяем…", service_title(service)),
            StatusColor::Yellow,
        ),
        CheckStatus::Done(report) => (
            onboarding_service_label(service, report.verdict),
            blocker_class_color(report.verdict),
        ),
        CheckStatus::Failed(_) => (
            format!("{}: не удалось проверить", service_title(service)),
            StatusColor::Yellow,
        ),
    }
}

fn step_status(report: &DiagnosisReport, id: &str) -> Option<StepStatus> {
    report
        .steps
        .iter()
        .find(|step| step.id == id)
        .map(|step| step.status)
}

/// Сводка «Интернет есть / нет связи» по отчётам `diagnose`.
pub fn onboarding_internet_status(
    reports: &[&DiagnosisReport],
    failed_checks: usize,
) -> (String, StatusColor) {
    if reports
        .iter()
        .any(|report| report.verdict != BlockerClass::NoInternet)
    {
        return ("Интернет есть".to_owned(), StatusColor::Green);
    }
    if !reports.is_empty() {
        return ("Нет связи с интернетом".to_owned(), StatusColor::Red);
    }
    if failed_checks > 0 {
        return (
            "Не удалось проверить интернет".to_owned(),
            StatusColor::Yellow,
        );
    }
    ("Ожидание проверки…".to_owned(), StatusColor::Gray)
}

/// Сводка «DNS: подменяется / в порядке / …».
pub fn onboarding_dns_status(reports: &[&DiagnosisReport]) -> (String, StatusColor) {
    if reports
        .iter()
        .any(|report| report.verdict == BlockerClass::DnsSpoofed)
    {
        return ("DNS: подменяется".to_owned(), StatusColor::Yellow);
    }
    if reports
        .iter()
        .any(|report| report.verdict == BlockerClass::DnsFailure)
        && reports
            .iter()
            .all(|report| report.verdict == BlockerClass::DnsFailure)
    {
        return ("DNS: не отвечает".to_owned(), StatusColor::Red);
    }
    let dns_ok = reports.iter().any(|report| {
        matches!(step_status(report, "l2_dns_system"), Some(StepStatus::Pass))
            || matches!(step_status(report, "l2_dns_doh"), Some(StepStatus::Pass))
    });
    if dns_ok {
        return ("DNS: в порядке".to_owned(), StatusColor::Green);
    }
    if reports.is_empty() {
        return ("DNS: не проверялся".to_owned(), StatusColor::Gray);
    }
    ("DNS: не удалось проверить".to_owned(), StatusColor::Yellow)
}

/// Сводка «IPv6: сломан / работает / нет AAAA / не проверялся».
pub fn onboarding_ipv6_status(reports: &[&DiagnosisReport]) -> (String, StatusColor) {
    if reports.iter().any(|report| {
        report.verdict == BlockerClass::Ipv6Broken
            || matches!(step_status(report, "l7_ipv6"), Some(StepStatus::Fail))
    }) {
        return ("IPv6: сломан".to_owned(), StatusColor::Yellow);
    }
    if reports
        .iter()
        .any(|report| matches!(step_status(report, "l7_ipv6"), Some(StepStatus::Pass)))
    {
        return ("IPv6: работает".to_owned(), StatusColor::Green);
    }
    let aaaa_missing = reports.iter().any(|report| {
        report.steps.iter().any(|step| {
            step.id == "l7_ipv6"
                && step.status == StepStatus::Skip
                && (step.detail.contains("AAAA") || step.detail.contains("IPv6 не используется"))
        })
    });
    if aaaa_missing {
        return ("IPv6: нет AAAA".to_owned(), StatusColor::Gray);
    }
    if reports.is_empty() {
        return ("IPv6: не проверялся".to_owned(), StatusColor::Gray);
    }
    ("IPv6: не проверялся".to_owned(), StatusColor::Gray)
}

/// Строки-предупреждения про IP-блокировки, которым нужен резервный туннель.
pub fn onboarding_ip_block_warnings(verdicts: &[(&str, Option<BlockerClass>)]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|(service, verdict)| {
            matches!(verdict, Some(BlockerClass::IpBlocked))
                && matches!(*service, "instagram" | "facebook")
        })
        .map(|(service, _)| {
            format!(
                "{}: нужен резервный туннель (WARP/подписка) — настроить позже в Настройках",
                service_title(service)
            )
        })
        .collect()
}

/// Итоговая строка шага 5 мастера: «Готово: YouTube, Discord и Telegram работают».
pub fn onboarding_result_line(probed: &[OnboardingProbeResult]) -> (String, StatusColor) {
    if probed.is_empty() {
        return ("Проверка не выполнялась".to_owned(), StatusColor::Gray);
    }
    let ok: Vec<String> = probed
        .iter()
        .filter(|entry| {
            entry.error.is_none() && matches!(entry.result, Some(ProbeResult::Ok { .. }))
        })
        .map(|entry| service_title(&entry.service))
        .collect();
    let failed: Vec<String> = probed
        .iter()
        .filter(|entry| {
            !(entry.error.is_none() && matches!(entry.result, Some(ProbeResult::Ok { .. })))
        })
        .map(|entry| service_title(&entry.service))
        .collect();
    if failed.is_empty() {
        (
            format!("Готово: {} работают", join_names_ru(&ok)),
            StatusColor::Green,
        )
    } else if !ok.is_empty() {
        (
            format!(
                "Работают: {}. Не прошли проверку: {}.",
                join_names_ru(&ok),
                join_names_ru(&failed)
            ),
            StatusColor::Yellow,
        )
    } else {
        (
            "Проверка не прошла — смотрите список ниже.".to_owned(),
            StatusColor::Red,
        )
    }
}

/// Строка результата одной итоговой пробы мастера.
pub fn onboarding_probe_line(entry: &OnboardingProbeResult) -> (String, StatusColor) {
    let title = service_title(&entry.service);
    match (&entry.result, &entry.error) {
        (_, Some(error)) => (
            format!("{title}: не удалось проверить ({error})"),
            StatusColor::Yellow,
        ),
        (Some(ProbeResult::Ok { latency_ms, .. }), _) => (
            format!("{title}: работает · {latency_ms} мс"),
            StatusColor::Green,
        ),
        (Some(ProbeResult::Fail { class, .. }), _) => (
            format!("{title}: ошибка — {}", probe_class_label(*class)),
            StatusColor::Red,
        ),
        (Some(ProbeResult::Unknown), _) | (None, None) => {
            (format!("{title}: нет данных"), StatusColor::Gray)
        }
    }
}

/// Тост об успешном экспорте профиля для телефона.
pub fn mobile_export_success_notice(path: &str) -> String {
    format!(
        "Профиль для телефона сохранён: {path}. {}",
        crate::mobile_export::MOBILE_EXPORT_INSTRUCTION
    )
}

/// Тост об ошибке экспорта профиля для телефона.
pub fn mobile_export_error_notice(message: &str) -> String {
    format!("Не удалось экспортировать профиль для телефона: {message}")
}

/// Всплывающая подсказка трея: «Perehod — Защита включена · YouTube, Discord».
pub fn tray_tooltip(connection: &ConnectionState, snapshot: Option<&GetStateResult>) -> String {
    match (connection, snapshot) {
        (ConnectionState::Connected, Some(snapshot))
            if matches!(snapshot.core_state, CoreState::Active) =>
        {
            let names = active_non_control_services(snapshot);
            if names.is_empty() {
                "Perehod — Защита включена".to_owned()
            } else {
                format!("Perehod — Защита включена · {}", names.join(", "))
            }
        }
        _ => format!("Perehod — {}", status_headline(connection, snapshot)),
    }
}

/// Человеческая запись в ленту «Последнее» при смене состояния ядра/режима.
pub fn state_change_event(
    old_core: &CoreState,
    old_mode: Mode,
    new_core: &CoreState,
    new_mode: Mode,
) -> String {
    match (old_core, new_core) {
        (CoreState::Active, CoreState::Off) => {
            "Обход остановлен — интернет идёт напрямую".to_owned()
        }
        (CoreState::Off, CoreState::Active)
        | (CoreState::SafeMode, CoreState::Active)
        | (CoreState::Paused { .. }, CoreState::Active) => "Защита включена".to_owned(),
        (_, CoreState::SafeMode) => "Аварийный режим: обход остановлен".to_owned(),
        (_, CoreState::Paused { until, .. }) => {
            format!("Пауза до {}", format_rfc3339_time(until))
        }
        _ if old_mode != new_mode => format!("Режим: {}", mode_label(new_mode)),
        _ => "Состояние защиты изменилось".to_owned(),
    }
}

/// Текст тоста после завершения замера «Проверка связи».
pub fn metrics_result_notice(run: &MeasurementRunSummary) -> String {
    let mut parts = Vec::new();
    if let Some(quality) = run
        .quality
        .as_ref()
        .map(|score| score.total)
        .filter(|total| total.is_finite())
    {
        parts.push(format!("оценка {quality:.1}/10"));
    }
    if let Some(ping) = primary_ping_series(run)
        .map(|series| series.rtt_ms.p50)
        .filter(|ping| ping.is_finite())
    {
        parts.push(format!("Ping {}", format_ms(ping)));
    }
    if let Some(down) = hero_speed_down(run).filter(|down| down.is_finite()) {
        parts.push(format!("{down:.0} Мбит/с"));
    }
    if parts.is_empty() {
        "Проверка связи завершена".to_owned()
    } else {
        format!("Проверка связи завершена: {}", parts.join(" · "))
    }
}

/// Событие ленты «Последнее» по терминальному состоянию оптимизации.
///
/// Возвращает `None` для промежуточных состояний (`Applying`/`PendingKeep`).
pub fn optimize_event_text(record: &OptimizeRecord) -> Option<(ToastLevel, String)> {
    let title = record.proposal.title.trim();
    let title = if title.is_empty() {
        "изменение"
    } else {
        title
    };
    match record.state {
        OptimizeState::Kept => Some((ToastLevel::Info, format!("Оптимизация оставлена: {title}"))),
        OptimizeState::RolledBack => match record.outcome {
            Some(OptimizeOutcome::RolledBackNoEffect) => Some((
                ToastLevel::Info,
                "Изменение не дало подтверждённого эффекта — вернули как было".to_owned(),
            )),
            Some(OptimizeOutcome::RolledBackByUser) => {
                Some((ToastLevel::Info, format!("Изменение отменено: {title}")))
            }
            Some(OptimizeOutcome::RolledBackTimeout) => Some((
                ToastLevel::Warn,
                "Изменение отменено автоматически: время подтверждения истекло".to_owned(),
            )),
            Some(OptimizeOutcome::RolledBackError) => Some((
                ToastLevel::Warn,
                format!("Изменение отменено из-за ошибки: {title}"),
            )),
            _ => Some((ToastLevel::Info, format!("Изменение отменено: {title}"))),
        },
        OptimizeState::RollbackFailed => Some((
            ToastLevel::Error,
            format!("Не удалось вернуть изменение: {title}"),
        )),
        OptimizeState::Applying | OptimizeState::PendingKeep => None,
    }
}

/// Событие ленты «Последнее» о результате пробы сервиса (только провал/ошибка).
pub fn probe_event_text(service_id: &str, result: &ProbeResult) -> Option<String> {
    match result {
        ProbeResult::Ok { .. } => None,
        other => Some(format!(
            "Проверка {}: {}",
            service_title(service_id),
            probe_result_label(other)
        )),
    }
}

// ---------------------------------------------------------------------------
// «Паспорт сети» (M6.2, T6.2.6): подписи, цвета, сводка и дисклеймер.
// ---------------------------------------------------------------------------

/// Обязательная подпись под паспортом сети (честность охвата).
pub const PASSPORT_DISCLAIMER: &str =
    "Паспорт — проверка выбранных целей (каталог + свои сайты), а не аудит всего интернета.";

/// Цвет вердикта паспорта (зелёный/жёлтый/серый/красный по смыслу).
pub fn passport_verdict_color(verdict: perehod_common::PassportVerdict) -> StatusColor {
    match verdict {
        perehod_common::PassportVerdict::Ok => StatusColor::Green,
        perehod_common::PassportVerdict::Blocked
        | perehod_common::PassportVerdict::Dns
        | perehod_common::PassportVerdict::Ipv6Broken => StatusColor::Yellow,
        perehod_common::PassportVerdict::IpBlocked => StatusColor::Red,
        perehod_common::PassportVerdict::Geo | perehod_common::PassportVerdict::Unknown => {
            StatusColor::Gray
        }
    }
}

/// Текстовая иконка вердикта (дублирует цвет для доступности).
pub fn passport_verdict_icon(verdict: perehod_common::PassportVerdict) -> &'static str {
    match verdict {
        perehod_common::PassportVerdict::Ok => "✓",
        perehod_common::PassportVerdict::Blocked => "!",
        perehod_common::PassportVerdict::Dns => "!",
        perehod_common::PassportVerdict::Ipv6Broken => "!",
        perehod_common::PassportVerdict::IpBlocked => "✕",
        perehod_common::PassportVerdict::Geo => "i",
        perehod_common::PassportVerdict::Unknown => "?",
    }
}

/// Подпись «вердикт · класс» для строки таблицы целей.
pub fn passport_verdict_text(
    blocker: perehod_common::BlockerClass,
    verdict: perehod_common::PassportVerdict,
) -> String {
    let verdict_title = verdict.title_ru();
    let class_title = blocker.title_ru();
    if verdict_title == class_title || matches!(verdict, perehod_common::PassportVerdict::Ok) {
        verdict_title.to_owned()
    } else {
        format!("{verdict_title} · {class_title}")
    }
}

/// Строка сводки: «Работает напрямую: N · Обходится DPI: N · … · Требует резерв: …».
pub fn passport_summary_line(report: &perehod_common::PassportReport) -> String {
    let reserve = report.reserve_names();
    let reserve_text = if reserve.is_empty() {
        "нет".to_owned()
    } else {
        reserve.join(", ")
    };
    format!(
        "Работает напрямую: {} · Обходится DPI: {} · Заблокировано по IP: {} · Сломано по IPv6: {} · Требует резерв: {}",
        report.summary.direct_ok,
        report.summary.dpi_bypass,
        report.summary.blocked_ip,
        report.summary.broken_ipv6,
        reserve_text
    )
}

/// Дата сканирования в коротком виде (`2026-12-31 10:00 UTC`).
pub fn passport_date_ru(generated_at: &str) -> String {
    let trimmed = generated_at.trim();
    if trimmed.is_empty() {
        return "—".to_owned();
    }
    let normalized = trimmed.replace('T', " ");
    let without_z = normalized.trim_end_matches('Z');
    let text: String = without_z.chars().take(16).collect();
    if text.len() < 10 {
        trimmed.to_owned()
    } else {
        format!("{text} UTC")
    }
}

/// Тип сети по-русски.
pub fn network_kind_ru(kind: perehod_common::NetworkKind) -> &'static str {
    match kind {
        perehod_common::NetworkKind::Wifi => "Wi-Fi",
        perehod_common::NetworkKind::Ethernet => "Ethernet",
        perehod_common::NetworkKind::Other => "другая сеть",
    }
}

/// Строка карточки текущей сети: «Wi-Fi Home · Wi-Fi».
pub fn passport_network_line(passport: &crate::model::PassportUi) -> String {
    let label = passport
        .network_label
        .clone()
        .or_else(|| {
            passport
                .report
                .as_ref()
                .and_then(|report| report.network_label.clone())
        })
        .filter(|label| !label.trim().is_empty())
        .unwrap_or_else(|| "Сеть не определена".to_owned());
    match passport.network_kind {
        Some(kind) => format!("{label} · {}", network_kind_ru(kind)),
        None => label,
    }
}

/// Текст прогресса сканирования паспорта (для панели).
pub fn passport_progress_text(passport: &crate::model::PassportUi) -> Option<String> {
    if !passport.is_scanning() {
        return None;
    }
    let (done, total) = passport
        .progress
        .as_ref()
        .map(|progress| (progress.done, progress.total))
        .or_else(|| passport.job.as_ref().map(|job| (job.done, job.total)))
        .unwrap_or((0, 0));
    if total == 0 {
        Some("Проверяем цели…".to_owned())
    } else {
        Some(format!("Проверяем {done}/{total}…"))
    }
}

/// Задержка цели в таблице («95 мс» или «—»).
pub fn passport_latency_text(latency_ms: Option<u32>) -> String {
    match latency_ms {
        Some(ms) => format!("{ms} мс"),
        None => "—".to_owned(),
    }
}

/// Тост об сохранённом экспорте паспорта.
pub fn passport_export_saved_notice(
    path: &str,
    format: perehod_common::PassportExportFormat,
) -> String {
    format!("Паспорт сохранён ({}): {path}", format.as_str())
}

// ---------------------------------------------------------------------------
// Центр диагностики и Telegram Smart Mode (M6.2, T6.2.9).
// ---------------------------------------------------------------------------

/// Подпись пустого состояния блока «Сеть и NetGuard».
pub const NETGUARD_EMPTY_TEXT: &str =
    "Снимков пока нет — они появятся при включении обхода или оптимизации";

/// Подпись секции «Обновления» (честно, без неработающих кнопок).
pub const UPDATES_PLACEHOLDER_TEXT: &str = "Обновления появятся в M7";

/// Заголовок секции «Почему не работает?».
pub const WHY_NOT_WORKING_TITLE: &str = "Почему не работает?";
/// Заголовок секции «Проверка сайтов».
pub const SITE_CHECK_TITLE: &str = "Проверка сайтов";

/// Кнопка-действие для рекомендации диагностики (по `SuggestedAction.kind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosisActionButton {
    /// Включить DNS-щит (открывает подтверждение на вкладке «Оптимизация»).
    EnableDnsShield,
    /// Подобрать правило (переход в «Оптимизацию»/подбор); сервис — если известен.
    PickRule {
        /// Идентификатор сервиса из цели `service:<id>` (если цель — сервис).
        service: Option<String>,
    },
    /// Повторить диагностику.
    Retry,
    /// Действие без кнопки (показывается текстом).
    None,
}

/// Определяет кнопку для рекомендации `diagnose` по её `kind` и цели отчёта.
pub fn diagnosis_action_button(
    action: &SuggestedAction,
    target_kind: &str,
    target: &str,
) -> DiagnosisActionButton {
    match action.kind.as_str() {
        "enable_dns_guard" => DiagnosisActionButton::EnableDnsShield,
        "pick_for_service" => {
            let service = if target_kind == "service" {
                target.strip_prefix("service:").map(str::to_owned)
            } else {
                None
            };
            DiagnosisActionButton::PickRule { service }
        }
        "repeat_diagnose" => DiagnosisActionButton::Retry,
        _ => DiagnosisActionButton::None,
    }
}

/// Подпись кнопки «Подобрать правило» (с именем сервиса, если известно).
pub fn diagnosis_pick_label(service: Option<&str>) -> String {
    match service {
        Some(service) if !service.trim().is_empty() => {
            format!("Подобрать правило для {}", service_title(service))
        }
        _ => "Подобрать правило".to_owned(),
    }
}

/// Иконка статуса шага диагностики (не только цвет).
pub fn diagnosis_step_icon(status: StepStatus) -> &'static str {
    match status {
        StepStatus::Pass => "✓",
        StepStatus::Fail => "✕",
        StepStatus::Warn => "!",
        StepStatus::Skip => "–",
    }
}

/// Цвет статуса шага диагностики.
pub fn diagnosis_step_color(status: StepStatus) -> StatusColor {
    match status {
        StepStatus::Pass => StatusColor::Green,
        StepStatus::Fail => StatusColor::Red,
        StepStatus::Warn => StatusColor::Yellow,
        StepStatus::Skip => StatusColor::Gray,
    }
}

/// Русская подпись статуса шага (для AccessKit/текста рядом с иконкой).
pub fn diagnosis_step_status_label(status: StepStatus) -> &'static str {
    match status {
        StepStatus::Pass => "пройдено",
        StepStatus::Fail => "ошибка",
        StepStatus::Warn => "замечание",
        StepStatus::Skip => "пропущено",
    }
}

/// Строка шага для блока «Подробности» (без секретов).
pub fn diagnosis_step_line(step: &DiagnosisStep) -> String {
    let mut line = format!(
        "{} {} — {}",
        diagnosis_step_icon(step.status),
        step.title,
        step.detail
    );
    if let Some(latency) = step.latency_ms {
        line.push_str(&format!(" · {latency} мс"));
    }
    line
}

/// Текст «Скопировать для поддержки» по отчёту диагностики (без секретов;
/// дополнительно проходит redaction).
pub fn diagnosis_support_text(report: &DiagnosisReport) -> String {
    let mut lines = vec![
        format!("{} · диагностика", PRODUCT_NAME),
        format!("Цель: {}", report.target),
        format!("Время: {}", report.checked_at),
        format!(
            "Вердикт: {} ({})",
            report.verdict.title_ru(),
            report.verdict.as_str()
        ),
        report.verdict_text_ru.clone(),
    ];
    if !report.steps.is_empty() {
        lines.push("Шаги:".to_owned());
        for step in &report.steps {
            lines.push(format!(
                "  [{}] {}",
                step.status.title_ru(),
                diagnosis_step_line(step)
            ));
        }
    }
    if !report.actions.is_empty() {
        lines.push("Рекомендации:".to_owned());
        for action in &report.actions {
            lines.push(format!("  - {}", action.title));
        }
    }
    if !report.evidence.is_empty() {
        lines.push("Доказательства:".to_owned());
        for item in &report.evidence {
            lines.push(format!("  - {}: {}", item.label, item.value));
        }
    }
    perehod_common::redact::redact_text(&lines.join("\n"))
}

/// Валидирует URL для «Почему не работает?» (http/https, хост, корректный порт,
/// без пробелов/управляющих символов). Возвращает обрезанный URL или ошибку.
pub fn validate_diagnose_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Введите адрес сайта (http:// или https://)".to_owned());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("Адрес не должен содержать пробелы и служебные символы".to_owned());
    }
    let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        return Err("Адрес должен начинаться с http:// или https://".to_owned());
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("В адресе не указан сайт".to_owned());
    }
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    if host_port.is_empty() {
        return Err("В адресе не указан сайт".to_owned());
    }
    let (host, port_text) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err("Незакрытая скобка IPv6-адреса".to_owned());
        };
        let host = &after_bracket[..end];
        let tail = &after_bracket[end + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(port) = tail.strip_prefix(':') {
            Some(port)
        } else {
            return Err("Некорректный адрес сайта".to_owned());
        };
        (host, port)
    } else if let Some((host, port)) = host_port.split_once(':') {
        if port.contains(':') {
            return Err("Некорректный адрес сайта".to_owned());
        }
        (host, Some(port))
    } else {
        (host_port, None)
    };
    if host.is_empty() {
        return Err("В адресе не указан сайт".to_owned());
    }
    if !host
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | ':' | '_'))
    {
        return Err("Некорректный адрес сайта".to_owned());
    }
    if let Some(port_text) = port_text {
        match port_text.parse::<u16>() {
            Ok(port) if port > 0 => {}
            _ => return Err("Порт должен быть числом от 1 до 65535".to_owned()),
        }
    }
    Ok(trimmed.to_owned())
}

/// URL для диагностики своего сайта: `https://<первый домен>/`.
pub fn custom_site_diagnose_url(domains: &[String]) -> Option<String> {
    let domain = domains
        .iter()
        .map(|domain| domain.trim())
        .find(|domain| !domain.is_empty())?;
    Some(format!("https://{domain}/"))
}

/// Цвет вердикта доступности CF-фронтов.
pub fn telegram_cf_verdict_color(verdict: TelegramCfVerdict) -> StatusColor {
    match verdict {
        TelegramCfVerdict::Ok => StatusColor::Green,
        TelegramCfVerdict::Unknown => StatusColor::Gray,
        TelegramCfVerdict::Degraded => StatusColor::Yellow,
        TelegramCfVerdict::Down => StatusColor::Red,
    }
}

/// Строка результата одного CF-фронта (иконка+текст, не только цвет).
pub fn telegram_cf_host_line(check: &TelegramCfHostCheck) -> String {
    if check.ok {
        match check.latency_ms {
            Some(latency) => format!("✓ {} · {latency} мс", check.host),
            None => format!("✓ {}", check.host),
        }
    } else {
        let error = check
            .error
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("недоступен");
        format!("✕ {} · {error}", check.host)
    }
}

/// Цвет главного статуса Telegram Smart Mode.
pub fn telegram_smart_color(status: &TelegramSmartStatus) -> StatusColor {
    use perehod_common::TelegramClientState;
    match &status.bridge_state {
        TelegramBridgeState::Running { .. } => match status.client_state {
            TelegramClientState::Connected => StatusColor::Green,
            TelegramClientState::Seen => StatusColor::Green,
            TelegramClientState::BadSecret => StatusColor::Red,
            TelegramClientState::Never | TelegramClientState::Unknown => StatusColor::Yellow,
        },
        other => telegram_color(other),
    }
}

/// Короткая строка сводки CF-фронтов для карточки Telegram.
pub fn telegram_cf_health_line(health: &TelegramCfHealth) -> String {
    health.summary_ru()
}

/// Строка инцидента для блока «Инциденты» (без секретов).
pub fn format_incident_summary(incident: &IncidentSummaryView) -> String {
    let time = format_rfc3339_time(&incident.at);
    let mut line = format!(
        "{time} · {} — {}",
        incident.action.label_ru(),
        incident.outcome.label_ru()
    );
    if let Some(strategy) = incident
        .active_strategy
        .as_deref()
        .map(str::trim)
        .filter(|strategy| !strategy.is_empty())
    {
        line.push_str(&format!(" · стратегия {strategy}"));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{
        EngineProcessStatus, HealthSummary, ProbeClass, ProbeRecord, ProbeResult, ServiceRoute,
        ServiceRuntime, ServiceStateView, SubscriptionStatusView, TelegramBridgeState,
        TelegramClientStats, TelegramStatusView,
    };

    fn sample_snapshot(core_state: CoreState, healthy: bool) -> GetStateResult {
        GetStateResult {
            core_state,
            mode: Mode::Auto,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "general".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "discord".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Failed {
                        reason: "engine exited".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "opencode".to_owned(),
                    enabled: false,
                    route: ServiceRoute::Direct,
                    runtime: ServiceRuntime::Disabled,
                },
            ],
            health: HealthSummary {
                healthy,
                last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
                last_failure: if healthy {
                    None
                } else {
                    Some(ProbeClass::Timeout)
                },
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: SubscriptionStatusView::default(),
            quic_policy: Default::default(),
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
        }
    }

    #[test]
    fn tab_titles_cover_all_tabs() {
        let titles: Vec<&str> = Tab::ALL.iter().map(|tab| tab.title()).collect();
        assert_eq!(
            titles,
            vec![
                "Главная",
                "Оптимизация",
                "Сервисы",
                "Telegram",
                "Диагностика",
                "Настройки"
            ]
        );
        assert_eq!(Tab::ALL.len(), 6);
        assert_eq!(Tab::ALL[1], Tab::Optimize);
        assert_eq!(Tab::default(), Tab::Status);
    }

    #[test]
    fn mode_route_quic_labels_are_russian() {
        assert_eq!(mode_label(Mode::Auto), "Авто");
        assert_eq!(mode_label(Mode::Dpi), "Только DPI");
        assert_eq!(mode_label(Mode::Off), "Выкл");

        assert_eq!(route_label(ServiceRoute::Auto), "Авто");
        assert_eq!(route_label(ServiceRoute::Dpi), "DPI");
        assert_eq!(route_label(ServiceRoute::Vpn), "VPN");
        assert_eq!(route_label(ServiceRoute::Direct), "Напрямую");
        assert_eq!(route_label(ServiceRoute::Telegram), "Telegram-мост");

        assert_eq!(quic_policy_label(QuicPolicy::Fake), "Fake QUIC (подмена)");
        assert_eq!(
            quic_policy_label(QuicPolicy::BlockUdp443),
            "Блокировать UDP/443"
        );
    }

    #[test]
    fn core_state_colors_and_headlines() {
        assert_eq!(status_color(&CoreState::Active), StatusColor::Green);
        assert_eq!(
            status_color(&CoreState::Paused {
                until: "2026-12-27T12:00:00Z".to_owned(),
                reason: "user".to_owned()
            }),
            StatusColor::Yellow
        );
        assert_eq!(status_color(&CoreState::Off), StatusColor::Gray);
        assert_eq!(status_color(&CoreState::SafeMode), StatusColor::Red);

        let connected = ConnectionState::Connected;
        assert_eq!(
            status_headline(&connected, None),
            "Ожидание состояния службы…"
        );
        assert_eq!(
            status_headline(&connected, Some(&sample_snapshot(CoreState::Off, true))),
            "Обход выключен"
        );
        assert_eq!(
            status_headline(&connected, Some(&sample_snapshot(CoreState::Active, true))),
            "Обход активен"
        );
        assert_eq!(
            status_headline(
                &connected,
                Some(&sample_snapshot(
                    CoreState::Paused {
                        until: "2026-12-27T12:00:00Z".to_owned(),
                        reason: "user".to_owned()
                    },
                    true
                ))
            ),
            "Пауза до 12:00:00"
        );
        assert_eq!(
            status_headline(
                &connected,
                Some(&sample_snapshot(CoreState::SafeMode, false))
            ),
            "Аварийный режим — обход выключен"
        );

        let disconnected = ConnectionState::Disconnected {
            reason: "нет".to_owned(),
        };
        assert_eq!(
            status_headline(
                &disconnected,
                Some(&sample_snapshot(CoreState::Active, true))
            ),
            "Служба недоступна — запустите perehod-daemon"
        );
        assert_eq!(
            status_headline(&ConnectionState::Connecting, None),
            "Подключение к службе…"
        );
        assert!(SERVICE_UNAVAILABLE_TEXT.contains("perehod-daemon"));
        assert!(SERVICE_INSTALL_HINT.contains("install.ps1"));
    }

    #[test]
    fn connection_labels_and_colors() {
        assert_eq!(
            connection_label(&ConnectionState::Connecting),
            "Подключение…"
        );
        assert_eq!(
            connection_label(&ConnectionState::Connected),
            "Служба подключена"
        );
        assert_eq!(
            connection_label(&ConnectionState::Disconnected {
                reason: String::new()
            }),
            "Служба недоступна"
        );
        assert_eq!(
            connection_color(&ConnectionState::Connecting),
            StatusColor::Yellow
        );
        assert_eq!(
            connection_color(&ConnectionState::Connected),
            StatusColor::Green
        );
        assert_eq!(
            connection_color(&ConnectionState::Disconnected {
                reason: String::new()
            }),
            StatusColor::Gray
        );
    }

    #[test]
    fn tray_color_matrix() {
        let disconnected = ConnectionState::Disconnected {
            reason: "нет службы".to_owned(),
        };
        assert_eq!(
            tray_status_color(
                &disconnected,
                Some(&sample_snapshot(CoreState::Active, true))
            ),
            StatusColor::Gray
        );
        assert_eq!(
            tray_status_color(&ConnectionState::Connecting, None),
            StatusColor::Yellow
        );
        let connected = ConnectionState::Connected;
        assert_eq!(tray_status_color(&connected, None), StatusColor::Yellow);
        assert_eq!(
            tray_status_color(&connected, Some(&sample_snapshot(CoreState::Off, true))),
            StatusColor::Gray
        );
        assert_eq!(
            tray_status_color(&connected, Some(&sample_snapshot(CoreState::Active, true))),
            StatusColor::Green
        );
        assert_eq!(
            tray_status_color(&connected, Some(&sample_snapshot(CoreState::Active, false))),
            StatusColor::Yellow
        );
        assert_eq!(
            tray_status_color(
                &connected,
                Some(&sample_snapshot(
                    CoreState::Paused {
                        until: "2026-12-27T12:00:00Z".to_owned(),
                        reason: "user".to_owned()
                    },
                    true
                ))
            ),
            StatusColor::Yellow
        );
        assert_eq!(
            tray_status_color(
                &connected,
                Some(&sample_snapshot(CoreState::SafeMode, false))
            ),
            StatusColor::Red
        );
    }

    #[test]
    fn service_titles_runtimes_and_summaries() {
        assert_eq!(service_title("youtube"), "YouTube");
        assert_eq!(service_title("gosuslugi"), "Госуслуги");
        assert_eq!(service_title("custom"), "custom");

        assert_eq!(runtime_label(&ServiceRuntime::Disabled), "Выключен");
        assert_eq!(runtime_label(&ServiceRuntime::Direct), "Напрямую");
        assert_eq!(runtime_label(&ServiceRuntime::Probing), "Проверка…");
        assert_eq!(
            runtime_label(&ServiceRuntime::Dpi {
                strategy_id: "general".to_owned()
            }),
            "DPI (general)"
        );
        assert_eq!(
            runtime_label(&ServiceRuntime::Dpi {
                strategy_id: String::new()
            }),
            "DPI"
        );
        assert_eq!(
            runtime_label(&ServiceRuntime::Proxy {
                group: "sub-1".to_owned()
            }),
            "VPN (sub-1)"
        );
        assert_eq!(
            runtime_label(&ServiceRuntime::TelegramBridge),
            "Telegram-мост"
        );
        assert_eq!(runtime_label(&ServiceRuntime::Degraded), "Деградация");
        assert_eq!(
            runtime_label(&ServiceRuntime::Failed {
                reason: "engine exited".to_owned()
            }),
            "Ошибка: engine exited"
        );
        assert_eq!(
            runtime_label(&ServiceRuntime::Failed {
                reason: String::new()
            }),
            "Ошибка"
        );

        assert_eq!(runtime_color(&ServiceRuntime::Disabled), StatusColor::Gray);
        assert_eq!(runtime_color(&ServiceRuntime::Direct), StatusColor::Green);
        assert_eq!(runtime_color(&ServiceRuntime::Probing), StatusColor::Yellow);
        assert_eq!(
            runtime_color(&ServiceRuntime::Dpi {
                strategy_id: "general".to_owned()
            }),
            StatusColor::Green
        );
        assert_eq!(
            runtime_color(&ServiceRuntime::Proxy {
                group: "sub-1".to_owned()
            }),
            StatusColor::Green
        );
        assert_eq!(
            runtime_color(&ServiceRuntime::TelegramBridge),
            StatusColor::Green
        );
        assert_eq!(
            runtime_color(&ServiceRuntime::Degraded),
            StatusColor::Yellow
        );
        assert_eq!(
            runtime_color(&ServiceRuntime::Failed {
                reason: "x".to_owned()
            }),
            StatusColor::Red
        );

        let youtube = ServiceStateView {
            id: "youtube".to_owned(),
            enabled: true,
            route: ServiceRoute::Auto,
            runtime: ServiceRuntime::Dpi {
                strategy_id: "general".to_owned(),
            },
        };
        assert_eq!(
            service_summary(&youtube),
            "YouTube: DPI (general) · маршрут Авто"
        );
        assert_eq!(service_status_color(&youtube), StatusColor::Green);
        let disabled = ServiceStateView {
            id: "youtube".to_owned(),
            enabled: false,
            route: ServiceRoute::Direct,
            runtime: ServiceRuntime::Dpi {
                strategy_id: "general".to_owned(),
            },
        };
        assert_eq!(
            service_summary(&disabled),
            "YouTube: Выключен · маршрут Напрямую"
        );
        assert_eq!(service_status_color(&disabled), StatusColor::Gray);

        let snapshot = sample_snapshot(CoreState::Active, true);
        assert_eq!(
            active_service_summaries(&snapshot),
            vec![
                "YouTube: DPI (general) · маршрут Авто",
                "Discord: Ошибка: engine exited · маршрут Авто"
            ]
        );
    }

    #[test]
    fn probe_formatting_and_colors() {
        assert_eq!(
            probe_result_label(&ProbeResult::Ok {
                latency_ms: 120,
                mbps: Some(12.5),
                timings: None
            }),
            "Успех · 120 мс · 12.5 Мбит/с"
        );
        assert_eq!(
            probe_result_label(&ProbeResult::Ok {
                latency_ms: 80,
                mbps: None,
                timings: None
            }),
            "Успех · 80 мс"
        );
        assert_eq!(
            probe_result_label(&ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000
            }),
            "Сбой: таймаут · 4000 мс"
        );
        assert_eq!(probe_result_label(&ProbeResult::Unknown), "Нет данных");

        assert_eq!(
            probe_result_color(&ProbeResult::Ok {
                latency_ms: 1,
                mbps: None,
                timings: None
            }),
            StatusColor::Green
        );
        assert_eq!(
            probe_result_color(&ProbeResult::Fail {
                class: ProbeClass::Dns,
                latency_ms: 1
            }),
            StatusColor::Red
        );
        assert_eq!(probe_result_color(&ProbeResult::Unknown), StatusColor::Gray);

        assert_eq!(probe_class_label(ProbeClass::Dns), "DNS");
        assert_eq!(probe_class_label(ProbeClass::TcpReset), "сброс TCP");
        assert_eq!(probe_class_label(ProbeClass::Timeout), "таймаут");
        assert_eq!(probe_class_label(ProbeClass::Tls), "ошибка TLS");
        assert_eq!(probe_class_label(ProbeClass::Http), "HTTP-ошибка");
        assert_eq!(probe_class_label(ProbeClass::Throttled), "низкая скорость");
        assert_eq!(probe_class_label(ProbeClass::Udp), "нет ответа UDP");
        assert_eq!(probe_class_label(ProbeClass::Engine), "движок недоступен");

        let record = ProbeRecord {
            service_id: "youtube".to_owned(),
            probe: "web".to_owned(),
            result: ProbeResult::Ok {
                latency_ms: 100,
                mbps: None,
                timings: None,
            },
            at: Some("2026-12-27T10:00:00Z".to_owned()),
        };
        assert_eq!(
            format_probe_record(&record),
            "YouTube · web · Успех · 100 мс · 10:00:00"
        );
        assert_eq!(
            format_probe_record(&ProbeRecord { at: None, ..record }),
            "YouTube · web · Успех · 100 мс"
        );
    }

    #[test]
    fn time_formatting() {
        assert_eq!(format_rfc3339_time("2026-12-27T10:00:00Z"), "10:00:00");
        assert_eq!(
            format_rfc3339_time("2026-12-27T10:00:00.123+03:00"),
            "10:00:00"
        );
        assert_eq!(format_rfc3339_time("2026-12-27 10:00:00"), "10:00:00");
        assert_eq!(format_rfc3339_time("не время"), "не время");
        assert_eq!(format_rfc3339_time(""), "—");
    }

    #[test]
    fn health_summary_and_colors() {
        let no_checks = HealthSummary::default();
        assert_eq!(health_summary(&no_checks), "Проверок здоровья ещё не было");
        assert_eq!(health_color(&no_checks), StatusColor::Gray);

        let healthy = HealthSummary {
            healthy: true,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: None,
            ..HealthSummary::default()
        };
        assert_eq!(
            health_summary(&healthy),
            "Всё в порядке (проверка: 10:00:00)"
        );
        assert_eq!(health_color(&healthy), StatusColor::Green);

        let failing = HealthSummary {
            healthy: false,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: Some(ProbeClass::Timeout),
            ..HealthSummary::default()
        };
        assert_eq!(
            health_summary(&failing),
            "Есть сбои: таймаут (проверка: 10:00:00)"
        );
        assert_eq!(health_color(&failing), StatusColor::Yellow);

        let unknown_failure = HealthSummary {
            healthy: false,
            last_check_at: None,
            last_failure: None,
            ..HealthSummary::default()
        };
        assert_eq!(
            health_summary(&unknown_failure),
            "Проверок здоровья ещё не было"
        );
        assert_eq!(health_color(&unknown_failure), StatusColor::Gray);
    }

    #[test]
    fn log_and_toast_formatting() {
        let entry = LogEntry {
            level: LogLevel::Warn,
            target: "core".to_owned(),
            message: "redacted".to_owned(),
        };
        assert_eq!(format_log_entry(&entry), "[WARN] core: redacted");
        assert_eq!(log_level_label(LogLevel::Debug), "DEBUG");
        assert_eq!(log_level_label(LogLevel::Info), "INFO");
        assert_eq!(log_level_label(LogLevel::Error), "ERROR");
        assert_eq!(log_level_color(LogLevel::Error), StatusColor::Red);
        assert_eq!(log_level_color(LogLevel::Warn), StatusColor::Yellow);
        assert_eq!(log_level_color(LogLevel::Info), StatusColor::Green);
        assert_eq!(log_level_color(LogLevel::Debug), StatusColor::Gray);

        assert_eq!(toast_level_label(ToastLevel::Info), "Информация");
        assert_eq!(toast_level_label(ToastLevel::Warn), "Предупреждение");
        assert_eq!(toast_level_label(ToastLevel::Error), "Ошибка");
        assert_eq!(toast_level_color(ToastLevel::Info), StatusColor::Green);
        assert_eq!(toast_level_color(ToastLevel::Warn), StatusColor::Yellow);
        assert_eq!(toast_level_color(ToastLevel::Error), StatusColor::Red);
    }

    #[test]
    fn telegram_and_subscription_summaries() {
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Stopped),
            "Остановлен"
        );
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Starting),
            "Запускается…"
        );
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Running { pid: 1, port: 1443 }),
            "Работает (порт 1443)"
        );
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Degraded {
                reason: "watchdog".to_owned()
            }),
            "Деградация: watchdog"
        );
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Stopping),
            "Останавливается…"
        );
        assert_eq!(
            telegram_state_label(&TelegramBridgeState::Failed {
                reason: "port busy".to_owned()
            }),
            "Ошибка: port busy"
        );

        assert_eq!(
            telegram_color(&TelegramBridgeState::Stopped),
            StatusColor::Gray
        );
        assert_eq!(
            telegram_color(&TelegramBridgeState::Running { pid: 1, port: 1443 }),
            StatusColor::Green
        );
        assert_eq!(
            telegram_color(&TelegramBridgeState::Starting),
            StatusColor::Yellow
        );
        assert_eq!(
            telegram_color(&TelegramBridgeState::Degraded {
                reason: String::new()
            }),
            StatusColor::Yellow
        );
        assert_eq!(
            telegram_color(&TelegramBridgeState::Failed {
                reason: String::new()
            }),
            StatusColor::Red
        );

        let status = TelegramStatusView {
            state: TelegramBridgeState::Stopped,
            port: 1443,
            secret_configured: false,
            client_stats: None,
            client_seen: false,
        };
        assert_eq!(
            telegram_status_text(&status),
            "Остановлен · порт 1443 · секрет не настроен"
        );
        let running = TelegramStatusView {
            state: TelegramBridgeState::Running { pid: 5, port: 1444 },
            port: 1444,
            secret_configured: true,
            client_stats: None,
            client_seen: false,
        };
        assert_eq!(
            telegram_status_text(&running),
            "Работает (порт 1444) · порт 1444 · секрет сохранён"
        );

        let empty = SubscriptionStatusView::default();
        assert_eq!(subscription_summary(&empty), "Подписка не настроена");
        let configured = SubscriptionStatusView {
            configured: true,
            display_name: Some("Provider".to_owned()),
            masked_source: Some("https://sub.example.com/••••".to_owned()),
            updated_at: Some("2026-12-27T10:00:00Z".to_owned()),
            servers_count: 3,
        };
        assert_eq!(
            subscription_summary(&configured),
            "Provider · https://sub.example.com/•••• · серверов: 3 · обновлено 10:00:00"
        );
    }

    #[test]
    fn engine_status_lines_format() {
        let status = EngineStatus {
            dpi: Some(EngineProcessStatus {
                running: true,
                pid: Some(1234),
                version: Some("2.0.0".to_owned()),
                detail: None,
            }),
            proxy: Some(EngineProcessStatus {
                running: false,
                pid: None,
                version: None,
                detail: Some("не установлен".to_owned()),
            }),
            telegram: None,
        };
        assert_eq!(
            engine_status_lines(&status),
            vec![
                "DPI (winws2): работает, PID 1234, версия 2.0.0".to_owned(),
                "VPN (sing-box): не запущен — не установлен".to_owned(),
                "Telegram (tg-ws-proxy): нет данных".to_owned(),
            ]
        );

        let entries = engine_status_entries(&status);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, "DPI (winws2)");
        assert_eq!(entries[0].1, "работает · PID 1234 · версия 2.0.0");
        assert_eq!(entries[0].2, StatusColor::Green);
        assert_eq!(entries[1].1, "не запущен · не установлен");
        assert_eq!(entries[1].2, StatusColor::Yellow);
        assert_eq!(entries[2].1, "нет данных");
        assert_eq!(entries[2].2, StatusColor::Gray);
    }

    #[test]
    fn author_credit_and_product_constants() {
        assert_eq!(AUTHOR_CREDIT, "by Lirege");
        assert_eq!(PRODUCT_NAME, "Perehod — Переход");
        assert_eq!(UI_VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn service_groups_titles_and_extra_names() {
        assert_eq!(service_group("youtube"), ServiceGroup::Main);
        assert_eq!(service_group("discord"), ServiceGroup::Main);
        assert_eq!(service_group("github"), ServiceGroup::Control);
        assert_eq!(service_group("gosuslugi"), ServiceGroup::Control);
        assert_eq!(service_group("instagram"), ServiceGroup::Catalog);
        assert_eq!(service_group("unknown"), ServiceGroup::Catalog);

        assert_eq!(service_group_title(ServiceGroup::Main), "Основные");
        assert_eq!(service_group_title(ServiceGroup::Control), "Контрольные");
        assert_eq!(service_group_title(ServiceGroup::Catalog), "Каталог");
        assert!(service_group_hint(ServiceGroup::Control).contains("напрямую"));

        assert_eq!(service_title("instagram"), "Instagram");
        assert_eq!(service_title("openai"), "ChatGPT / OpenAI");
        assert_eq!(service_title("x"), "X (Twitter)");
        assert_eq!(service_title("proton"), "Proton");
    }

    #[test]
    fn hero_titles_subtitles_and_headers() {
        let connected = ConnectionState::Connected;
        let active = sample_snapshot(CoreState::Active, true);
        assert_eq!(hero_title(&connected, Some(&active)), "Защита активна");
        assert_eq!(
            header_status_label(&connected, Some(&active)),
            "Защита активна"
        );
        assert!(hero_subtitle(&connected, Some(&active)).contains("защищён"));

        let inactive = sample_snapshot(CoreState::Off, true);
        assert_eq!(hero_title(&connected, Some(&inactive)), "Только напрямую");
        assert!(hero_subtitle(&connected, Some(&inactive)).contains("напрямую"));

        let mut mode_off = sample_snapshot(CoreState::Off, true);
        mode_off.mode = Mode::Off;
        assert_eq!(hero_title(&connected, Some(&mode_off)), "Выключено");

        let paused = sample_snapshot(
            CoreState::Paused {
                until: "2026-12-27T12:00:00Z".to_owned(),
                reason: "user".to_owned(),
            },
            true,
        );
        assert_eq!(hero_title(&connected, Some(&paused)), "Пауза");
        assert!(hero_subtitle(&connected, Some(&paused)).contains("12:00:00"));

        let safe = sample_snapshot(CoreState::SafeMode, false);
        assert_eq!(hero_title(&connected, Some(&safe)), "Безопасный режим");
        assert!(hero_subtitle(&connected, Some(&safe)).contains("сбоя"));

        let unhealthy_active = sample_snapshot(CoreState::Active, false);
        assert!(hero_subtitle(&connected, Some(&unhealthy_active)).contains("проблему"));

        let disconnected = ConnectionState::Disconnected {
            reason: "нет".to_owned(),
        };
        assert_eq!(hero_title(&disconnected, None), "Служба недоступна");
        assert_eq!(
            header_status_label(&disconnected, None),
            "Служба недоступна"
        );
        assert_eq!(
            header_status_label(&ConnectionState::Connecting, None),
            "Подключение…"
        );
        assert_eq!(hero_title(&connected, None), "Ожидание данных…");

        assert_eq!(mode_description(Mode::Auto), "DPI + VPN-фолбэк");
        assert_eq!(mode_description(Mode::Dpi), "только DPI, без VPN");
        assert_eq!(mode_description(Mode::Off), "без обхода");
    }

    #[test]
    fn health_and_strategy_metrics() {
        let no_checks = HealthSummary::default();
        assert_eq!(health_headline(&no_checks), "Нет проверок");
        assert_eq!(health_detail(&no_checks), "Проверок ещё не было");

        let healthy = HealthSummary {
            healthy: true,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: None,
            ..HealthSummary::default()
        };
        assert_eq!(health_headline(&healthy), "В норме");
        assert_eq!(health_detail(&healthy), "проверка 10:00:00");

        let failing = HealthSummary {
            healthy: false,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: Some(ProbeClass::Timeout),
            ..HealthSummary::default()
        };
        assert_eq!(health_headline(&failing), "Есть сбой");
        assert_eq!(health_detail(&failing), "сбой: таймаут · проверка 10:00:00");

        let snapshot = sample_snapshot(CoreState::Active, true);
        assert_eq!(active_strategy_label(&snapshot), "DPI · general");
        assert_eq!(active_services_hint(&snapshot), "включено 2 из 3");
        assert!(!all_routes_direct(&snapshot));

        let mut direct = sample_snapshot(CoreState::Active, true);
        for service in &mut direct.services {
            if service.id == "discord" {
                service.runtime = ServiceRuntime::Direct;
            }
        }
        direct.services.retain(|service| service.id != "youtube");
        assert_eq!(active_strategy_label(&direct), "Напрямую");
        assert!(all_routes_direct(&direct));

        direct.services.clear();
        assert_eq!(active_strategy_label(&direct), "—");
        assert_eq!(active_services_hint(&direct), "нет данных о сервисах");
    }

    #[test]
    fn telegram_failure_help_messages() {
        let install = telegram_failure_help("tg-ws-proxy не установлен");
        assert!(install.contains("install.cmd"));
        assert!(install.contains("--only tg-ws-proxy"));
        let port = telegram_failure_help("port 1443 busy");
        assert!(port.contains("порт"));
        let default = telegram_failure_help("unknown error");
        assert!(default.contains("Диагностику"));
    }

    #[test]
    fn hero_subtitle_mentions_subscription_state() {
        let connected = ConnectionState::Connected;
        let active = sample_snapshot(CoreState::Active, true);
        let subtitle = hero_subtitle(&connected, Some(&active));
        assert!(subtitle.contains("DPI-обход активен"));
        assert!(subtitle.contains("VPN-фолбэк не настроен"));

        let mut configured = sample_snapshot(CoreState::Active, true);
        configured.subscription.configured = true;
        assert_eq!(
            hero_subtitle(&connected, Some(&configured)),
            "Трафик защищён: DPI-обход и VPN-фолбэк работают автоматически."
        );

        let mut dpi_only = sample_snapshot(CoreState::Active, true);
        dpi_only.mode = Mode::Dpi;
        dpi_only.subscription.configured = true;
        let dpi_subtitle = hero_subtitle(&connected, Some(&dpi_only));
        assert!(dpi_subtitle.contains("Только DPI"));
        assert!(dpi_subtitle.contains("без VPN"));

        // Без подписки даже при проблеме со здоровьем текст про проблему важнее.
        let unhealthy = sample_snapshot(CoreState::Active, false);
        assert!(hero_subtitle(&connected, Some(&unhealthy)).contains("проблему"));
    }

    fn pick_progress(state: PickProgressState) -> PickProgress {
        PickProgress {
            job_id: "job-1".to_owned(),
            state,
            candidate_id: None,
            candidate_index: 0,
            candidate_total: 0,
            run: 0,
            runs_total: 0,
            service_id: None,
            probe_name: None,
            started_at: "2026-12-28T10:00:00Z".to_owned(),
            finished_at: None,
            message: None,
            ..PickProgress::default()
        }
    }

    #[test]
    fn pick_progress_line_variants() {
        let running = PickProgress {
            state: PickProgressState::Running,
            candidate_id: Some("general-simple-fake".to_owned()),
            candidate_index: 3,
            candidate_total: 8,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".to_owned()),
            probe_name: Some("web".to_owned()),
            ..pick_progress(PickProgressState::Running)
        };
        assert_eq!(
            pick_progress_line(&running),
            "Подбираем: стратегия 3 из 8 (general-simple-fake) · проба YouTube / web · прогон 1 из 2"
        );

        let minimal = pick_progress(PickProgressState::Running);
        assert_eq!(pick_progress_line(&minimal), "Подбираем стратегии…");

        let partial = PickProgress {
            state: PickProgressState::Running,
            candidate_id: Some("fast".to_owned()),
            probe_name: Some("gateway".to_owned()),
            ..pick_progress(PickProgressState::Running)
        };
        assert_eq!(
            pick_progress_line(&partial),
            "Подбираем: стратегия fast · проба gateway"
        );

        let mut done = pick_progress(PickProgressState::Done);
        assert_eq!(pick_progress_line(&done), "Подбор завершён");
        done.message = Some("выбрана стратегия «general»".to_owned());
        assert_eq!(pick_progress_line(&done), "выбрана стратегия «general»");

        let cancelled = PickProgress {
            message: Some("откат".to_owned()),
            ..pick_progress(PickProgressState::Cancelled)
        };
        assert_eq!(pick_progress_line(&cancelled), "Подбор отменён");

        let mut failed = pick_progress(PickProgressState::Failed);
        assert_eq!(
            pick_progress_line(&failed),
            "Не удалось подобрать стратегию"
        );
        failed.message = Some("нет подходящих стратегий".to_owned());
        assert_eq!(
            pick_progress_line(&failed),
            "Не удалось подобрать: нет подходящих стратегий"
        );
    }

    #[test]
    fn pick_progress_fraction_and_notices() {
        assert_eq!(
            pick_progress_fraction(&pick_progress(PickProgressState::Running)),
            0.0
        );
        assert_eq!(
            pick_progress_fraction(&pick_progress(PickProgressState::Done)),
            1.0
        );

        let base = PickProgress {
            candidate_total: 8,
            runs_total: 2,
            ..pick_progress(PickProgressState::Running)
        };
        let first = PickProgress {
            candidate_index: 1,
            run: 1,
            ..base.clone()
        };
        assert!((pick_progress_fraction(&first) - 0.0625).abs() < 1e-6);
        let mid = PickProgress {
            candidate_index: 3,
            run: 1,
            ..base.clone()
        };
        assert!((pick_progress_fraction(&mid) - 0.3125).abs() < 1e-6);
        let last = PickProgress {
            candidate_index: 8,
            run: 2,
            ..base.clone()
        };
        assert!((pick_progress_fraction(&last) - 1.0).abs() < 1e-6);
        let clamped = PickProgress {
            candidate_index: 99,
            run: 5,
            ..base.clone()
        };
        assert_eq!(pick_progress_fraction(&clamped), 1.0);

        let cancelled = PickProgress {
            state: PickProgressState::Cancelled,
            candidate_index: 3,
            run: 1,
            ..base.clone()
        };
        assert!((pick_progress_fraction(&cancelled) - 0.3125).abs() < 1e-6);
        let failed_no_total = pick_progress(PickProgressState::Failed);
        assert_eq!(pick_progress_fraction(&failed_no_total), 0.0);

        assert_eq!(
            pick_state_color(PickProgressState::Running),
            StatusColor::Yellow
        );
        assert_eq!(
            pick_state_color(PickProgressState::Done),
            StatusColor::Green
        );
        assert_eq!(
            pick_state_color(PickProgressState::Cancelled),
            StatusColor::Gray
        );
        assert_eq!(
            pick_state_color(PickProgressState::Failed),
            StatusColor::Red
        );

        let done = PickProgress {
            message: Some("выбрана стратегия «general»".to_owned()),
            ..pick_progress(PickProgressState::Done)
        };
        assert_eq!(
            pick_completion_notice(&done),
            (
                ToastLevel::Info,
                "Подбор завершён: выбрана стратегия «general»".to_owned()
            )
        );
        assert_eq!(
            pick_completion_notice(&pick_progress(PickProgressState::Done)),
            (ToastLevel::Info, "Подбор завершён".to_owned())
        );
        assert_eq!(
            pick_completion_notice(&pick_progress(PickProgressState::Cancelled)),
            (ToastLevel::Info, "Подбор отменён".to_owned())
        );
        let failed = PickProgress {
            message: Some("таймаут".to_owned()),
            ..pick_progress(PickProgressState::Failed)
        };
        assert_eq!(
            pick_completion_notice(&failed),
            (
                ToastLevel::Error,
                "Не удалось подобрать: таймаут".to_owned()
            )
        );
    }

    #[test]
    fn telegram_hero_helpers_deduplicate_state() {
        let failed_state = TelegramBridgeState::Failed {
            reason: "Порт 1443 уже занят другим приложением".to_owned(),
        };
        assert_eq!(telegram_hero_label(&failed_state), "Мост не запущен");
        assert_eq!(
            telegram_reason(&failed_state),
            Some("Порт 1443 уже занят другим приложением")
        );
        // Старая функция не меняется (используется в тестах/других местах).
        assert_eq!(
            telegram_state_label(&failed_state),
            "Ошибка: Порт 1443 уже занят другим приложением"
        );
        assert_eq!(
            telegram_hero_label(&TelegramBridgeState::Running { pid: 1, port: 1443 }),
            "Работает"
        );
        let degraded = TelegramBridgeState::Degraded {
            reason: "watchdog".to_owned(),
        };
        assert_eq!(telegram_hero_label(&degraded), "Работает нестабильно");
        assert_eq!(telegram_reason(&degraded), Some("watchdog"));
        assert_eq!(telegram_reason(&TelegramBridgeState::Stopped), None);
        let empty_failed = TelegramBridgeState::Failed {
            reason: "   ".to_owned(),
        };
        assert_eq!(telegram_reason(&empty_failed), None);

        let mut status = TelegramStatusView {
            state: failed_state,
            port: 1443,
            secret_configured: true,
            client_stats: None,
            client_seen: false,
        };
        assert_eq!(telegram_meta_line(&status), "порт 1443 · секрет сохранён");
        status.secret_configured = false;
        assert_eq!(
            telegram_meta_line(&status),
            "порт 1443 · секрет не сохранён"
        );
    }

    #[test]
    fn custom_site_labels_and_texts() {
        assert_eq!(custom_site_kind_label(CustomSiteKind::Site), "Сайт");
        assert_eq!(custom_site_kind_label(CustomSiteKind::App), "Приложение");
        assert_eq!(custom_site_kind_badge(CustomSiteKind::Site), "сайт");
        assert_eq!(custom_site_kind_badge(CustomSiteKind::App), "приложение");
        assert_eq!(
            custom_site_domains_summary(&["example.com".to_owned(), "cdn.example.net".to_owned()]),
            "example.com, cdn.example.net"
        );
        assert_eq!(custom_sites_counter_label(1, 3), "1 из 3");
        assert_eq!(
            custom_site_added_notice(CustomSiteKind::Site, "Мой сайт"),
            "Сайт «Мой сайт» добавлен — применяется к DPI"
        );
        assert_eq!(
            custom_site_added_notice(CustomSiteKind::App, "  Notion  "),
            "Приложение «Notion» добавлено — применяется к DPI"
        );
        assert!(CUSTOM_SITES_GROUP_TITLE.contains("Мои сайты"));
        assert!(CUSTOM_SITES_GROUP_HINT.contains("list-general-user.txt"));
        assert!(CUSTOM_SITES_GROUP_HINT.contains("напрямую"));
        assert!(CUSTOM_SITES_EMPTY_TEXT.contains("Пока нет своих сайтов"));
        assert!(CUSTOM_SITE_DOMAINS_HELPER.contains("SNI"));
        assert!(CUSTOM_SITE_DOMAINS_HELPER.contains("Discord"));
        assert!(AUTOSTART_CAPTION.contains("в трее"));
        assert!(SERVICE_BACKGROUND_NOTE.contains("продолжат работать"));
        assert!(TELEGRAM_SECRET_WARNING.contains("секрет"));
        assert!(TELEGRAM_OPEN_FAILURE_HINT.contains("Продвинутые"));
        assert!(QUIC_POLICY_HELP.contains("Fake"));
        assert!(QUIC_POLICY_HELP.contains("UDP/443"));
        assert!(QUIC_POLICY_HELP.contains("TCP"));
    }

    #[test]
    fn custom_site_probe_summary_formats_result_and_time() {
        let ok = ProbeRecord {
            service_id: "custom-1".to_owned(),
            probe: "вручную".to_owned(),
            result: ProbeResult::Ok {
                latency_ms: 42,
                mbps: None,
                timings: None,
            },
            at: Some("2026-12-28T11:22:33Z".to_owned()),
        };
        assert_eq!(custom_site_probe_summary(&ok), "Успех · 42 мс · 11:22:33");
        let without_time = ProbeRecord { at: None, ..ok };
        assert_eq!(
            custom_site_probe_summary(&without_time),
            "Успех · 42 мс · только что"
        );
        let fail = ProbeRecord {
            service_id: "custom-2".to_owned(),
            probe: "вручную".to_owned(),
            result: ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000,
            },
            at: None,
        };
        assert_eq!(
            custom_site_probe_summary(&fail),
            "Сбой: таймаут · 4000 мс · только что"
        );
    }

    #[test]
    fn custom_site_hints_notices_and_preset_payload() {
        let ip = custom_site_block_hint(BlockerClass::IpBlocked).expect("подсказка IP-блока");
        assert!(ip.contains("заблокирован по IP"), "{ip}");
        assert!(ip.contains("резервный туннель"), "{ip}");
        let sni = custom_site_block_hint(BlockerClass::SniReset).expect("подсказка SNI");
        assert!(sni.contains("SNI"), "{sni}");
        assert!(custom_site_block_hint(BlockerClass::SniTimeout)
            .expect("подсказка SNI-таймаута")
            .contains("SNI"));
        assert!(custom_site_block_hint(BlockerClass::Unknown).is_some());
        assert_eq!(custom_site_block_hint(BlockerClass::OkDirect), None);

        assert_eq!(
            custom_site_updated_notice(CustomSiteKind::Site, " Patreon "),
            "Сайт «Patreon» изменён — применяется к DPI"
        );
        assert_eq!(
            custom_site_updated_notice(CustomSiteKind::App, "Notion"),
            "Приложение «Notion» изменено — применяется к DPI"
        );
        assert_eq!(
            custom_site_import_report_summary(2, 3),
            "Добавлено 2, пропущено 3"
        );

        let preset = CustomSitePreset {
            id: "instagram-facebook".to_owned(),
            name: "Instagram / Facebook".to_owned(),
            description: "Соцсети".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec!["instagram.com".to_owned(), "facebook.com".to_owned()],
            warning: Some("нужен резервный туннель".to_owned()),
        };
        let payload = custom_site_preset_import_json(&preset);
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["sites"][0]["name"], "Instagram / Facebook");
        assert_eq!(parsed["sites"][0]["kind"], "site");
        assert_eq!(parsed["sites"][0]["enabled"], true);
        assert_eq!(
            parsed["sites"][0]["domains"],
            serde_json::json!(["instagram.com", "facebook.com"])
        );
        let app_preset = CustomSitePreset {
            kind: CustomSiteKind::App,
            ..preset
        };
        let app_payload: serde_json::Value =
            serde_json::from_str(&custom_site_preset_import_json(&app_preset)).unwrap();
        assert_eq!(app_payload["sites"][0]["kind"], "app");
    }

    #[test]
    fn theme_mode_labels_and_descriptions() {
        assert_eq!(theme_mode_label(ThemeMode::Dark), "Тёмная");
        assert_eq!(theme_mode_label(ThemeMode::Light), "Светлая");
        assert_eq!(theme_mode_label(ThemeMode::System), "Системная");
        assert_eq!(
            theme_mode_description(ThemeMode::Dark, false),
            "Используется тёмная тема"
        );
        assert_eq!(
            theme_mode_description(ThemeMode::Light, false),
            "Используется светлая тема"
        );
        assert!(theme_mode_description(ThemeMode::System, true).contains("светлая"));
        assert!(theme_mode_description(ThemeMode::System, false).contains("тёмная"));
    }

    #[test]
    fn telegram_button_enable_matrix() {
        let stopped = TelegramBridgeState::Stopped;
        let starting = TelegramBridgeState::Starting;
        let running = TelegramBridgeState::Running { pid: 1, port: 1443 };
        let stopping = TelegramBridgeState::Stopping;
        let degraded = TelegramBridgeState::Degraded {
            reason: "watchdog".to_owned(),
        };
        let failed = TelegramBridgeState::Failed {
            reason: "port".to_owned(),
        };

        assert!(telegram_can_connect(&stopped));
        assert!(telegram_can_connect(&failed));
        assert!(telegram_can_connect(&degraded));
        assert!(!telegram_can_connect(&running));
        assert!(!telegram_can_connect(&starting));
        assert!(!telegram_can_connect(&stopping));

        assert!(telegram_can_disconnect(&running));
        assert!(telegram_can_disconnect(&degraded));
        assert!(telegram_can_disconnect(&starting));
        assert!(telegram_can_disconnect(&failed));
        assert!(!telegram_can_disconnect(&stopped));
        assert!(!telegram_can_disconnect(&stopping));

        assert!(telegram_can_show_link(&running));
        assert!(!telegram_can_show_link(&degraded));
        assert!(!telegram_can_show_link(&stopped));
    }

    fn telegram_view(
        state: TelegramBridgeState,
        client_stats: Option<TelegramClientStats>,
        client_seen: bool,
    ) -> TelegramStatusView {
        TelegramStatusView {
            state,
            port: 1443,
            secret_configured: true,
            client_stats,
            client_seen,
        }
    }

    fn sample_client_stats() -> TelegramClientStats {
        TelegramClientStats {
            total: 260,
            active: 2,
            ws: 0,
            h2: 5,
            h2_req: 12,
            cf: 257,
            tcp_fb: 0,
            bad: 0,
            err: 3,
            up_bytes: 1_572_864,
            down_bytes: 10_445,
        }
    }

    #[test]
    fn quic_policy_labels_and_notice() {
        assert_eq!(quic_policy_label(QuicPolicy::Fake), "Fake QUIC (подмена)");
        assert_eq!(
            quic_policy_label(QuicPolicy::BlockUdp443),
            "Блокировать UDP/443"
        );
        let fake = quic_policy_changed_notice(QuicPolicy::Fake);
        assert!(fake.starts_with("Политика QUIC изменена: Fake QUIC (подмена)"));
        assert!(fake.contains("перезапускается"));
        let block = quic_policy_changed_notice(QuicPolicy::BlockUdp443);
        assert!(block.starts_with("Политика QUIC изменена: Блокировать UDP/443"));
    }

    #[test]
    fn format_bytes_uses_binary_units_with_one_decimal() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(10_445), "10.2 KB");
        assert_eq!(format_bytes(1_572_864), "1.5 MB");
        assert_eq!(format_bytes(1_073_741_824), "1.0 GB");
        assert_eq!(format_bytes(2_500_000_000), "2.3 GB");
    }

    #[test]
    fn telegram_client_stats_line_formats_all_counters() {
        let line = telegram_client_stats_line(&sample_client_stats());
        assert_eq!(
            line,
            "всего: 260 · активно: 2 · CF: 257 · пул: 0 · H2: 5 · ошибок: 3 · ↑1.5 MB ↓10.2 KB"
        );
        let zero = TelegramClientStats::default();
        assert_eq!(
            telegram_client_stats_line(&zero),
            "всего: 0 · активно: 0 · CF: 0 · пул: 0 · H2: 0 · ошибок: 0 · ↑0 B ↓0 B"
        );
    }

    #[test]
    fn telegram_client_status_covers_all_branches() {
        let running = TelegramBridgeState::Running { pid: 1, port: 1443 };

        // Running, клиента ещё не видели → жёлтая подсказка.
        let (text, color) = telegram_client_status(&telegram_view(running.clone(), None, false));
        assert_eq!(
            text,
            "Мост работает · Telegram ещё не подключался — нажмите „Открыть в Telegram“ или скопируйте ссылку"
        );
        assert_eq!(color, StatusColor::Yellow);

        // Running, клиент был, но есть ошибки секрета → жёлтый с bad=N.
        let mut bad_stats = sample_client_stats();
        bad_stats.bad = 2;
        bad_stats.active = 1;
        let (text, color) =
            telegram_client_status(&telegram_view(running.clone(), Some(bad_stats), true));
        assert_eq!(
            text,
            "Telegram подключался, но есть ошибки секрета (bad=2) — откройте ссылку заново"
        );
        assert_eq!(color, StatusColor::Yellow);

        // Running, клиент подключён и есть активные соединения → зелёный.
        let (text, color) = telegram_client_status(&telegram_view(
            running.clone(),
            Some(sample_client_stats()),
            true,
        ));
        assert_eq!(
            text,
            "Telegram подключён · активных соединений: 2 · через Cloudflare: 257"
        );
        assert_eq!(color, StatusColor::Green);

        // Running, клиент был, но сейчас active=0 → зелёный без активных соединений.
        let mut idle_stats = sample_client_stats();
        idle_stats.active = 0;
        let (text, color) =
            telegram_client_status(&telegram_view(running.clone(), Some(idle_stats), true));
        assert_eq!(
            text,
            "Telegram подключался · сейчас активных соединений нет"
        );
        assert_eq!(color, StatusColor::Green);

        // Running, client_seen=true без статистики → считаем active=0.
        let (text, color) = telegram_client_status(&telegram_view(running, None, true));
        assert_eq!(
            text,
            "Telegram подключался · сейчас активных соединений нет"
        );
        assert_eq!(color, StatusColor::Green);

        // Не Running → прежний статус моста, без клиентской строки.
        let stopped = telegram_view(
            TelegramBridgeState::Stopped,
            Some(sample_client_stats()),
            true,
        );
        let (text, color) = telegram_client_status(&stopped);
        assert_eq!(text, "Остановлен");
        assert_eq!(color, StatusColor::Gray);

        let failed = telegram_view(
            TelegramBridgeState::Failed {
                reason: "port busy".to_owned(),
            },
            None,
            false,
        );
        let (text, color) = telegram_client_status(&failed);
        assert_eq!(text, "Мост не запущен");
        assert_eq!(color, StatusColor::Red);

        let degraded = telegram_view(
            TelegramBridgeState::Degraded {
                reason: "watchdog".to_owned(),
            },
            Some(sample_client_stats()),
            true,
        );
        let (text, color) = telegram_client_status(&degraded);
        assert_eq!(text, "Работает нестабильно");
        assert_eq!(color, StatusColor::Yellow);
    }

    fn opt_series(target: &str, sent: u32, recv: u32, p50: f64, loss: f64) -> PingSeries {
        PingSeries {
            target: target.to_owned(),
            kind: Some("tcp".to_owned()),
            family: ProbeFamily::V4,
            sent,
            recv,
            loss_pct: loss,
            rtt_ms: perehod_common::PingRtt {
                min: p50 * 0.8,
                avg: p50,
                p50,
                p95: p50 * 1.3,
                max: p50 * 1.5,
            },
            jitter_ms: 2.5,
            buckets_ms: vec![0; PING_BUCKET_COUNT],
        }
    }

    fn opt_run() -> MeasurementRunSummary {
        let mut youtube_buckets = vec![0u16; PING_BUCKET_COUNT];
        youtube_buckets[5] = 4;
        youtube_buckets[8] = 1;
        let mut youtube = opt_series("youtube", 10, 9, 38.4, 10.0);
        youtube.buckets_ms = youtube_buckets;
        MeasurementRunSummary {
            id: "run-1798711200000-1".to_owned(),
            kind: MeasurementKind::Full,
            at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-1".to_owned(),
            route_snapshot: MetricsRouteSnapshot {
                dpi: true,
                ..MetricsRouteSnapshot::default()
            },
            ping: vec![
                opt_series("gateway", 10, 10, 1.2, 0.0),
                youtube,
                opt_series("discord", 10, 10, 55.0, 0.0),
            ],
            speed: Some(SpeedResult {
                down_mbps: 62.5,
                up_mbps: Some(12.0),
                idle_rtt_ms: Some(27.0),
                loaded_rtt_ms: Some(32.0),
                bufferbloat_delta_ms: Some(5.0),
                grade: Some(BufferbloatGrade::B),
                endpoint: "https://speed.cloudflare.com/__down".to_owned(),
                bytes: 12_500_000,
                duration_ms: 11_400,
            }),
            dns: vec![
                DnsBenchEntry {
                    resolver: "system".to_owned(),
                    kind: DnsResolverKind::System,
                    p50_ms: Some(45.0),
                    p95_ms: Some(50.0),
                    ok: true,
                    mismatch: false,
                    spoof_suspect: false,
                    error: None,
                },
                DnsBenchEntry {
                    resolver: "dns.google".to_owned(),
                    kind: DnsResolverKind::Doh,
                    p50_ms: Some(14.0),
                    p95_ms: Some(20.0),
                    ok: true,
                    mismatch: false,
                    spoof_suspect: false,
                    error: None,
                },
            ],
            mtu: None,
            trace: Some(perehod_common::RouteResult {
                target: "1.1.1.1".to_owned(),
                hops: vec![TraceHop {
                    ttl: 1,
                    addr: Some("192.168.1.1".to_owned()),
                    rtt_ms: Some(1.2),
                    loss_pct: None,
                }],
                note: None,
            }),
            quality: Some(QualityScore {
                total: 7.84,
                components: Default::default(),
            }),
            notes: Vec::new(),
        }
    }

    #[test]
    fn optimize_formatting_ms_loss_speed_and_bufferbloat() {
        assert_eq!(format_ms(38.4), "38 мс");
        assert_eq!(format_ms(3.55), "3.5 мс");
        assert_eq!(format_ms(f64::NAN), "—");
        assert_eq!(format_ms(f64::INFINITY), "—");
        assert_eq!(format_loss(0.0, 10), "0%");
        assert_eq!(format_loss(12.5, 10), "12%");
        assert_eq!(format_loss(2.5, 10), "2.5%");
        assert_eq!(format_loss(0.0, 1), "0% (мало данных)");
        assert_eq!(format_loss(100.0, 0), "—");
        assert_eq!(format_loss(f64::NAN, 10), "—");
        assert_eq!(format_speed_mbps(62.5), "62.5 Мбит/с");
        assert_eq!(format_speed_mbps(120.0), "120 Мбит/с");
        assert_eq!(format_speed_mbps(-1.0), "—");
        assert_eq!(format_speed_mbps(f64::NAN), "—");
        assert_eq!(format_grade(Some(BufferbloatGrade::B)), "B");
        assert_eq!(format_grade(None), "—");
        let mut speed = opt_run().speed.expect("speed");
        assert_eq!(
            bufferbloat_line(&speed),
            "прибавка под нагрузкой +5 мс (grade B)"
        );
        speed.bufferbloat_delta_ms = None;
        assert!(bufferbloat_line(&speed).contains("не измерялась"));
        assert_eq!(format_speed_duration(11_400), "11.4 с");
        assert_eq!(format_speed_duration(400), "400 мс");
        assert_eq!(format_speed_duration(0), "—");
        assert_eq!(quality_score_label(opt_run().quality.as_ref()), "7.8 / 10");
        assert_eq!(quality_score_label(None), "—");
        let nan_quality = QualityScore {
            total: f64::NAN,
            components: Default::default(),
        };
        assert_eq!(quality_score_label(Some(&nan_quality)), "—");
    }

    #[test]
    fn optimize_target_names_and_monitor_hosts() {
        let custom = vec!["example.com:443".to_owned(), "https://ya.ru/".to_owned()];
        assert_eq!(target_display_name("gateway", &custom), "Шлюз");
        assert_eq!(target_display_name("dns", &custom), "DNS");
        assert_eq!(target_display_name("youtube", &custom), "YouTube");
        assert_eq!(target_display_name("discord", &custom), "Discord");
        assert_eq!(target_display_name("twitch", &custom), "Twitch");
        assert_eq!(target_display_name("steam", &custom), "Steam");
        assert_eq!(
            target_display_name("custom-1", &custom),
            "Своя цель 1 (example.com:443)"
        );
        assert_eq!(target_display_name("custom-2", &[]), "Своя цель 2");
        assert_eq!(target_display_name("custom-0", &custom), "custom-0");
        assert_eq!(target_display_name("unknown", &custom), "unknown");
        assert_eq!(custom_target_index("custom-3"), Some(2));
        assert_eq!(custom_target_index("custom-x"), None);
        assert_eq!(
            target_monitor_host("youtube", &[]),
            Some("www.youtube.com:443".to_owned())
        );
        assert_eq!(target_monitor_host("gateway", &[]), None);
        assert_eq!(
            target_monitor_host("custom-1", &custom),
            Some("example.com:443".to_owned())
        );
        let run = opt_run();
        let targets = monitor_targets(Some(&run), &custom);
        assert!(targets
            .iter()
            .any(|(id, name)| id == "youtube" && name == "YouTube"));
        assert!(targets.iter().all(|(id, _)| id != "gateway"));
        assert_eq!(monitor_targets(None, &[])[0].0, "youtube");
    }

    #[test]
    fn optimize_dns_labels_and_verdicts() {
        assert_eq!(dns_resolver_name("system"), "Системный");
        assert_eq!(dns_resolver_name("dns.google"), "Google");
        assert_eq!(dns_resolver_name("cloudflare-dns.com"), "Cloudflare");
        assert_eq!(dns_resolver_name("dns.quad9.net"), "Quad9");
        assert_eq!(dns_resolver_name("192.168.1.1"), "192.168.1.1");
        assert_eq!(dns_resolver_name(""), "—");
        assert_eq!(dns_kind_label(DnsResolverKind::System), "Системный");
        assert_eq!(dns_kind_label(DnsResolverKind::Doh), "DoH");
        assert_eq!(dns_kind_label(DnsResolverKind::Dot), "DoT");

        let mut entry = DnsBenchEntry {
            resolver: "system".to_owned(),
            kind: DnsResolverKind::System,
            p50_ms: Some(45.0),
            p95_ms: None,
            ok: true,
            mismatch: false,
            spoof_suspect: false,
            error: None,
        };
        assert_eq!(dns_match_label(&entry), "совпадает");
        assert_eq!(dns_match_color(&entry), StatusColor::Green);
        assert_eq!(dns_success_label(&entry), "✓ успех");
        assert_eq!(dns_verdict_text(&entry), "норма");
        assert_eq!(dns_p50_label(&entry), "45 мс");
        entry.mismatch = true;
        assert_eq!(dns_match_label(&entry), "отличается");
        assert_eq!(dns_match_color(&entry), StatusColor::Yellow);
        entry.spoof_suspect = true;
        assert_eq!(dns_match_label(&entry), "подмена?");
        assert_eq!(dns_match_color(&entry), StatusColor::Red);
        assert!(dns_verdict_text(&entry).contains("подмену"));
        entry.error = Some("таймаут".to_owned());
        assert_eq!(dns_verdict_text(&entry), "таймаут");
        entry.ok = false;
        assert_eq!(dns_success_label(&entry), "✗ ошибка");
        assert_eq!(dns_verdict_color(&entry), StatusColor::Red);
        let mut bad = DnsBenchEntry {
            resolver: "x".to_owned(),
            kind: DnsResolverKind::Doh,
            p50_ms: None,
            p95_ms: None,
            ok: false,
            mismatch: false,
            spoof_suspect: false,
            error: None,
        };
        assert_eq!(dns_verdict_text(&bad), "нет ответа");
        assert_eq!(dns_verdict_color(&bad), StatusColor::Yellow);
        bad.ok = true;
        assert_eq!(dns_p50_label(&bad), "—");

        let mut run = opt_run();
        assert_eq!(hero_dns_p50(&run), Some(14.0));
        let hint = best_dns_hint(&run.dns).expect("подсказка DNS");
        assert!(hint.contains("Google"), "{hint}");
        assert!(hint.contains("14 мс"), "{hint}");
        assert!(hint.contains("DNS-щит"), "{hint}");
        assert!(!hint.contains("следующем обновлении"), "{hint}");
        let (verdict, color) = dns_spoof_verdict(&run.dns).expect("вердикт DNS");
        assert!(verdict.contains("не обнаружена"), "{verdict}");
        assert_eq!(color, StatusColor::Green);
        // Системный DNS подменён.
        run.dns[0].spoof_suspect = true;
        run.dns[0].mismatch = true;
        let (verdict, color) = dns_spoof_verdict(&run.dns).expect("подмена");
        assert!(verdict.contains("обнаружена"), "{verdict}");
        assert_eq!(color, StatusColor::Red);
        // Только системный без DoH — вердикта нет (если нет подозрения на подмену).
        run.dns[0].spoof_suspect = false;
        run.dns[0].mismatch = false;
        run.dns.truncate(1);
        assert_eq!(dns_spoof_verdict(&run.dns), None);
        assert_eq!(best_dns_hint(&run.dns), None);
        // Подозрение на подмену одного системного DNS показываем и без DoH.
        run.dns[0].spoof_suspect = true;
        assert_eq!(
            dns_spoof_verdict(&run.dns).map(|(_, color)| color),
            Some(StatusColor::Red)
        );
        run.dns[0].spoof_suspect = false;
        // Нет успешных — hero берёт системный p50.
        run.dns[0].ok = false;
        assert_eq!(hero_dns_p50(&run), Some(45.0));
    }

    #[test]
    fn dns_shield_labels_order_and_poison_verdicts() {
        use perehod_common::{DnsShieldState, DnsStatusView, PoisonCheckResult};

        assert_eq!(dns_upstreams_label(&[]), "—");
        assert_eq!(
            dns_upstreams_label(&["google".to_owned(), "cloudflare".to_owned()]),
            "Google, Cloudflare"
        );
        assert_eq!(dns_state_label(DnsShieldState::Off), "выключен");
        assert_eq!(dns_state_label(DnsShieldState::Running), "работает");
        assert!(dns_state_label(DnsShieldState::Degraded).contains("системный"));
        assert_eq!(dns_state_label(DnsShieldState::Error), "ошибка");
        assert_eq!(dns_state_color(DnsShieldState::Running), StatusColor::Green);
        assert_eq!(
            dns_state_color(DnsShieldState::Degraded),
            StatusColor::Yellow
        );
        assert_eq!(dns_state_color(DnsShieldState::Error), StatusColor::Red);
        assert_eq!(dns_state_color(DnsShieldState::Off), StatusColor::Gray);

        let (pill, color) = dns_shield_pill(None);
        assert!(pill.contains("Системный DNS"), "{pill}");
        assert_eq!(color, StatusColor::Gray);
        let status = DnsStatusView {
            enabled: true,
            state: DnsShieldState::Running,
            listen_addr: Some("127.0.0.1:53".to_owned()),
            upstreams: vec!["google".to_owned(), "cloudflare".to_owned()],
            cache_entries: 12,
            cache_hits: 40,
            cache_misses: 7,
            prefer_ipv4_domains: vec!["youtube.com".to_owned()],
            poison: None,
            last_error: None,
            ipv6_mode: None,
        };
        let (pill, color) = dns_shield_pill(Some(&status));
        assert!(pill.contains("DNS-щит: Google, Cloudflare"), "{pill}");
        assert_eq!(color, StatusColor::Green);
        assert!(dns_shield_status_line(Some(&status)).contains("127.0.0.1:53"));
        assert!(dns_shield_status_line(None).contains("выключен"));
        let cache = dns_cache_line(&status);
        assert!(
            cache.contains("12") && cache.contains("40") && cache.contains("7"),
            "{cache}"
        );
        let degraded = DnsStatusView {
            enabled: true,
            state: DnsShieldState::Degraded,
            last_error: Some("DoH недоступен".to_owned()),
            ..status.clone()
        };
        let (_, color) = dns_shield_pill(Some(&degraded));
        assert_eq!(color, StatusColor::Yellow);
        assert!(dns_shield_status_line(Some(&degraded)).contains("DoH недоступен"));

        let clean = PoisonCheckResult {
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            spoofed: false,
            mismatches: 0,
            details: Vec::new(),
            error: None,
        };
        let (text, color) = dns_poison_line(&clean);
        assert!(text.contains("не обнаружена"), "{text}");
        assert_eq!(color, StatusColor::Green);
        assert!(dns_poison_short(&clean).contains("не обнаружена"));
        let mismatch = PoisonCheckResult {
            mismatches: 2,
            ..clean.clone()
        };
        let (text, color) = dns_poison_line(&mismatch);
        assert!(text.contains("отличаются"), "{text}");
        assert_eq!(color, StatusColor::Yellow);
        let spoofed = PoisonCheckResult {
            spoofed: true,
            mismatches: 1,
            ..clean.clone()
        };
        let (text, color) = dns_poison_line(&spoofed);
        assert!(text.contains("Подмена DNS обнаружена"), "{text}");
        assert_eq!(color, StatusColor::Red);
        let failed = PoisonCheckResult {
            error: Some("таймаут".to_owned()),
            ..clean.clone()
        };
        let (text, color) = dns_poison_line(&failed);
        assert!(text.contains("не завершена"), "{text}");
        assert_eq!(color, StatusColor::Yellow);

        // Выбор лучшего апстрима по последнему замеру.
        let mut entries = vec![
            DnsBenchEntry {
                resolver: "system".to_owned(),
                kind: DnsResolverKind::System,
                p50_ms: Some(5.0),
                ok: true,
                ..DnsBenchEntry::default()
            },
            DnsBenchEntry {
                resolver: "dns.google".to_owned(),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(40.0),
                ok: true,
                ..DnsBenchEntry::default()
            },
            DnsBenchEntry {
                resolver: "cloudflare-dns.com".to_owned(),
                kind: DnsResolverKind::Doh,
                p50_ms: Some(25.0),
                ok: true,
                ..DnsBenchEntry::default()
            },
        ];
        assert_eq!(
            best_dns_upstream_order(&entries).unwrap(),
            vec!["cloudflare".to_owned(), "google".to_owned()]
        );
        entries[2].ok = false;
        assert_eq!(
            best_dns_upstream_order(&entries).unwrap(),
            vec!["google".to_owned(), "cloudflare".to_owned()]
        );
        assert_eq!(dns_provider_id("dns.google"), Some("google"));
        assert_eq!(dns_provider_id("1.1.1.1"), Some("cloudflare"));
        assert_eq!(dns_provider_id("unknown.example"), None);
        assert_eq!(
            best_dns_upstream_order(&[entries[0].clone(), entries[2].clone()]),
            None
        );
    }

    #[test]
    fn dns_guard_state_sync_and_ui_model_helpers() {
        use perehod_common::DnsStatusView;
        // apply_state переносит краткий dns_guard в optimize.dns_status.
        let mut model = crate::model::UiModel::new();
        let state = GetStateResult {
            core_state: CoreState::Off,
            mode: Mode::Auto,
            services: Vec::new(),
            health: HealthSummary::default(),
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: 1443,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: SubscriptionStatusView::default(),
            quic_policy: QuicPolicy::Fake,
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: Some(perehod_common::GetStateDnsGuard {
                enabled: true,
                state: perehod_common::DnsShieldState::Running,
                upstreams: vec!["google".to_owned()],
                poison_spoofed: Some(false),
            }),
            passport_job: None,
            ipv6: None,
        };
        model.apply_state(state);
        let dns = model.optimize.dns_status.as_ref().expect("dns статус");
        assert!(dns.enabled);
        assert_eq!(dns.state, perehod_common::DnsShieldState::Running);
        assert_eq!(dns.upstreams, vec!["google".to_owned()]);
        // Полный статус с событием обновляет поля.
        model.apply_dns_status(DnsStatusView {
            enabled: true,
            state: perehod_common::DnsShieldState::Running,
            upstreams: vec!["cloudflare".to_owned()],
            cache_entries: 3,
            ..DnsStatusView::default()
        });
        assert_eq!(model.optimize.dns_status.as_ref().unwrap().cache_entries, 3);
        model.optimize.mark_dns_action_sent();
        model.apply_dns_flush(true);
        assert!(!model.optimize.dns_pending);
        assert_eq!(model.optimize.dns_status.as_ref().unwrap().cache_entries, 0);
        model.optimize.open_dns_confirm();
        assert!(model.optimize.dns_confirm_open);
        model.apply_dns_error("ошибка DNS".to_owned());
        assert!(!model.optimize.dns_confirm_open);
        assert!(!model.optimize.dns_pending);
        assert_eq!(model.optimize.dns_error.as_deref(), Some("ошибка DNS"));
    }

    #[test]
    fn ipv6_status_helpers_cover_states_policy_and_hint() {
        use perehod_common::{Ipv6EffectiveMode, Ipv6Mode, Ipv6StatusView};
        let broken = Ipv6StatusView {
            global: true,
            working: Some(false),
            mode: Ipv6Mode::Auto,
            effective_mode: Ipv6EffectiveMode::PreferIpv4,
            prefer_ipv4_domains: vec!["youtube.com".to_owned(), "discord.com".to_owned()],
            dns_shield_enabled: false,
            hint: Some(perehod_common::IPV6_DNS_SHIELD_HINT.to_owned()),
        };
        assert_eq!(ipv6_mode_label(Ipv6Mode::Auto), "Авто");
        assert_eq!(ipv6_mode_label(Ipv6Mode::System), "Системный");
        assert_eq!(ipv6_mode_label(Ipv6Mode::PreferIpv4), "Prefer IPv4");
        assert_eq!(
            ipv6_effective_mode_label(Ipv6EffectiveMode::PreferIpv4),
            "prefer_ipv4"
        );
        let (pill, color) = ipv6_status_pill(Some(&broken));
        assert!(pill.starts_with('⚠'), "{pill}");
        assert!(pill.contains("сломан (Teredo/global без связи)"), "{pill}");
        assert_eq!(color, StatusColor::Yellow);
        let line = ipv6_status_line(Some(&broken));
        assert!(
            line.contains("IPv6: сломан (Teredo/global без связи)"),
            "{line}"
        );
        assert!(line.contains("политика: prefer_ipv4"), "{line}");
        assert!(line.contains("через DNS-щит: выкл"), "{line}");
        assert!(line.contains("домены: 2"), "{line}");
        assert_eq!(ipv6_hint_line(&broken).as_deref(), Some(IPV6_DNS_HINT));
        assert_eq!(
            ipv6_policy_changed_notice(&broken),
            "Политика IPv6: Авто (эффективно: prefer_ipv4)"
        );

        let ok = Ipv6StatusView {
            global: true,
            working: Some(true),
            mode: Ipv6Mode::System,
            effective_mode: Ipv6EffectiveMode::System,
            prefer_ipv4_domains: Vec::new(),
            dns_shield_enabled: true,
            hint: None,
        };
        let (pill, color) = ipv6_status_pill(Some(&ok));
        assert!(pill.starts_with('✓') && pill.contains("работает"), "{pill}");
        assert_eq!(color, StatusColor::Green);
        assert_eq!(ipv6_hint_line(&ok), None);
        let line = ipv6_status_line(Some(&ok));
        assert!(line.contains("через DNS-щит: вкл"), "{line}");
        let not_detected = Ipv6StatusView {
            global: false,
            working: None,
            ..ok.clone()
        };
        assert!(ipv6_status_line(Some(&not_detected)).contains("не обнаружен"));
        let not_checked = Ipv6StatusView {
            global: true,
            working: None,
            ..ok
        };
        assert!(ipv6_status_line(Some(&not_checked)).contains("не проверялся"));
        assert!(ipv6_status_line(None).contains("не загружены"));
        assert_eq!(ipv6_status_icon(None), "?");
        assert_eq!(ipv6_status_color(None), StatusColor::Gray);
    }

    #[test]
    fn optimize_hero_metrics_and_quality() {
        let run = opt_run();
        assert_eq!(hero_ping_p50(&run), Some(38.4));
        assert_eq!(hero_speed_down(&run), Some(62.5));
        assert_eq!(hero_dns_p50(&run), Some(14.0));
        assert_eq!(route_snapshot_label(&run.route_snapshot), "DPI");
        let mut backup = run.route_snapshot.clone();
        backup.backup = Some(perehod_common::BackupKind::Vpn);
        assert_eq!(route_snapshot_label(&backup), "Резерв");
        assert_eq!(
            route_snapshot_label(&MetricsRouteSnapshot::default()),
            "Напрямую"
        );

        let mut empty = MeasurementRunSummary::default();
        assert_eq!(hero_ping_p50(&empty), None);
        assert_eq!(hero_speed_down(&empty), None);
        assert_eq!(hero_dns_p50(&empty), None);
        // Отрицательные/NaN значения не превращаются в мусор.
        empty.speed = Some(SpeedResult {
            down_mbps: f64::NAN,
            ..SpeedResult::default()
        });
        assert_eq!(hero_speed_down(&empty), None);
        let silent = opt_series("youtube", 4, 0, 0.0, 100.0);
        empty.ping = vec![silent.clone()];
        assert_eq!(hero_ping_p50(&empty), None);
        assert_eq!(ping_quality_flag(&silent), Some("нет ответа"));
    }

    #[test]
    fn optimize_ping_quality_flags_and_family_labels() {
        assert_eq!(family_label(ProbeFamily::Any), "любой");
        assert_eq!(family_label(ProbeFamily::V4), "IPv4");
        assert_eq!(family_label(ProbeFamily::V6), "IPv6");
        assert_eq!(transport_label(Some("icmp")), "ICMP");
        assert_eq!(transport_label(Some("tcp")), "TCP");
        assert_eq!(transport_label(None), "—");
        assert_eq!(transport_label(Some("  ")), "—");

        let good = opt_series("youtube", 10, 10, 38.0, 0.0);
        assert_eq!(ping_quality_flag(&good), None);
        let lossy = opt_series("youtube", 10, 8, 38.0, 20.0);
        assert_eq!(ping_quality_flag(&lossy), Some("потери"));
        // Малое число замеров: 100% потерь при 1 замере — «нет ответа», не «потери».
        let one_lost = opt_series("youtube", 1, 0, 0.0, 100.0);
        assert_eq!(ping_quality_flag(&one_lost), Some("нет ответа"));
        let slow = opt_series("youtube", 10, 10, 220.0, 0.0);
        assert_eq!(ping_quality_flag(&slow), Some("высокий пинг"));
        let not_sent = opt_series("youtube", 0, 0, 0.0, 0.0);
        assert_eq!(ping_quality_flag(&not_sent), None);
    }

    #[test]
    fn optimize_sparkline_and_line_geometry() {
        assert!(sparkline_heights(&[], 30.0).is_empty());
        assert!(sparkline_heights(&[1, 2], 0.0).is_empty());
        assert!(sparkline_heights(&[1, 2], -5.0).is_empty());
        assert!(sparkline_heights(&[1, 2], f32::NAN).is_empty());
        assert_eq!(sparkline_heights(&[0, 0, 0], 24.0), vec![0.0; 3]);
        let heights = sparkline_heights(&[0, 4, 2], 30.0);
        assert_eq!(heights.len(), 3);
        assert_eq!(heights[0], 0.0);
        assert!((heights[1] - 30.0).abs() < 1e-4);
        assert!((heights[2] - 15.0).abs() < 1e-4);
        assert!(heights.iter().all(|h| (0.0..=30.0).contains(h)));
        let long = vec![1u16; 40];
        assert_eq!(sparkline_heights(&long, 10.0).len(), PING_BUCKET_COUNT);

        assert_eq!(bucket_range_label(0), "0–1 мс");
        assert_eq!(bucket_range_label(23), "≥1500 мс");
        assert_eq!(bucket_range_label(99), "—");
        assert!(sparkline_summary(&[]).contains("нет данных"));
        assert!(sparkline_summary(&[0; PING_BUCKET_COUNT]).contains("нет данных"));
        let mut buckets = vec![0u16; PING_BUCKET_COUNT];
        buckets[3] = 5;
        buckets[6] = 9;
        let summary = sparkline_summary(&buckets);
        assert!(summary.contains("2 из 24"), "{summary}");
        assert!(summary.contains("20–30 мс"), "{summary}");
        assert!(summary.contains("9 замеров"), "{summary}");

        assert!(line_chart_points(&[], 100.0, 50.0).is_empty());
        assert!(line_chart_points(&[1.0], 0.0, 50.0).is_empty());
        let flat = line_chart_points(&[10.0, 10.0], 100.0, 40.0);
        assert_eq!(flat, vec![(0.0, 20.0), (100.0, 20.0)]);
        let rising = line_chart_points(&[10.0, 20.0, 30.0], 100.0, 100.0);
        assert_eq!(rising, vec![(0.0, 100.0), (50.0, 50.0), (100.0, 0.0)]);
        let single = line_chart_points(&[5.0], 80.0, 40.0);
        assert_eq!(single, vec![(40.0, 20.0)]);
        let dirty = line_chart_points(&[f32::NAN, -5.0, 4.0], 60.0, 30.0);
        assert_eq!(dirty.len(), 2);
        assert!(dirty.iter().all(|(x, y)| x.is_finite()
            && y.is_finite()
            && (0.0..=60.0).contains(x)
            && (0.0..=30.0).contains(y)));
        assert_eq!(bar_fraction(50.0, 100.0), 0.5);
        assert_eq!(bar_fraction(200.0, 100.0), 1.0);
        assert_eq!(bar_fraction(-1.0, 100.0), 0.0);
        assert_eq!(bar_fraction(1.0, 0.0), 0.0);
        assert_eq!(bar_fraction(f64::NAN, 100.0), 0.0);
    }

    #[test]
    fn optimize_monitor_rtt_extraction() {
        let mut run = opt_run();
        assert_eq!(monitor_rtt_from_run(&run), Some(55.0)); // fallback: последняя серия
        run.ping.push(opt_series("custom-1", 1, 1, 42.0, 0.0));
        assert_eq!(monitor_rtt_from_run(&run), Some(42.0));
        run.ping.last_mut().expect("серия").recv = 0;
        assert_eq!(monitor_rtt_from_run(&run), None);
        assert_eq!(
            monitor_rtt_from_run(&MeasurementRunSummary::default()),
            None
        );
    }

    #[test]
    fn optimize_timestamps_and_countdown() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2024-01-01T00:00:00Z"),
            Some(1_704_067_200)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-31T10:00:00Z"),
            Some(1_798_711_200)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-31t10:00:00"),
            Some(1_798_711_200)
        );
        assert_eq!(parse_rfc3339_utc_secs("2026-02-30T10:00:00Z"), None);
        assert!(parse_rfc3339_utc_secs("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_rfc3339_utc_secs("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_utc_secs(""), None);
        assert_eq!(parse_rfc3339_utc_secs("2026-12-31T10:00:00+03:00"), None);
        assert_eq!(parse_rfc3339_utc_secs("garbage-garbage"), None);

        assert_eq!(
            rollback_remaining_secs("2026-12-31T10:01:00Z", 1_798_711_200),
            Some(60)
        );
        assert_eq!(rollback_remaining_secs("bad", 0), None);
        assert_eq!(format_countdown(107), "1:47");
        assert_eq!(format_countdown(5), "0:05");
        assert_eq!(format_countdown(0), "0:00");
        assert_eq!(format_countdown(-10), "0:00");
        assert_eq!(format_duration_secs(9), "9 с");
        assert_eq!(format_duration_secs(65), "1 мин 5 с");
        assert_eq!(format_duration_secs(3_900), "1 ч 5 мин");
        assert_eq!(format_duration_secs(-1), "—");
        assert_eq!(
            format_rfc3339_datetime("2026-12-31T10:00:00Z"),
            "31.12.2026 10:00"
        );
        assert_eq!(
            format_rfc3339_datetime("2026-12-31 10:05:59"),
            "31.12.2026 10:05"
        );
        assert_eq!(format_rfc3339_datetime(""), "—");
        assert_eq!(format_rfc3339_datetime("вчера"), "вчера");
    }

    fn sample_proposal(risk: RiskLevel) -> OptimizeProposal {
        OptimizeProposal {
            id: "prop-run-1-1".to_owned(),
            kind: OptimizeProposalKind::QuicPolicy,
            title: "Переключить QUIC на TCP".to_owned(),
            reason: "YouTube p50 650 мс".to_owned(),
            expected_effect: "YouTube откроется быстрее".to_owned(),
            risk,
            reversible: true,
            requires_confirm: risk != RiskLevel::Low,
            before: serde_json::json!({"quic_policy": "fake"}),
            action: perehod_common::OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443,
            },
        }
    }

    fn sample_record(state: OptimizeState) -> OptimizeRecord {
        OptimizeRecord {
            id: "opt-1798711200000-1".to_owned(),
            proposal: sample_proposal(RiskLevel::Low),
            before_run_id: "run-1".to_owned(),
            after_run_id: None,
            state,
            outcome: None,
            applied_at: "2026-12-31T10:00:00Z".to_owned(),
            rollback_at: Some("2026-12-31T10:01:00Z".to_owned()),
            finished_at: None,
            error: None,
            effect_confirmed: None,
            effect_summary: None,
        }
    }

    #[test]
    fn optimize_record_views_cover_all_states() {
        let now = 1_798_711_200 + 13; // 10:00:13 → осталось 47 с
        let applying = sample_record(OptimizeState::Applying);
        let view = optimize_record_view(&applying, now);
        assert_eq!(view.title, "Проверяем эффект…");
        assert!(view.spinner);
        assert!(!view.show_actions);
        assert_eq!(view.tone, StatusColor::Yellow);

        let mut pending = sample_record(OptimizeState::PendingKeep);
        let view = optimize_record_view(&pending, now);
        assert!(view.spinner);
        assert!(!view.show_actions);

        pending.effect_confirmed = Some(true);
        pending.effect_summary = Some("YouTube p50 650 → 300 мс".to_owned());
        let view = optimize_record_view(&pending, now);
        assert_eq!(view.tone, StatusColor::Green);
        assert_eq!(view.title, "Эффект подтверждён");
        assert_eq!(view.detail, "YouTube p50 650 → 300 мс");
        assert!(view.show_actions);
        assert!(!view.spinner);
        assert_eq!(
            view.rollback_label.as_deref(),
            Some("Вернуть как было (осталось 0:47)")
        );
        assert!(!view.rollback_expired);

        let expired = optimize_record_view(&pending, 1_798_711_200 + 61);
        assert!(expired.rollback_expired);
        assert_eq!(
            expired.rollback_label.as_deref(),
            Some("Вернуть как было (время истекло)")
        );
        pending.rollback_at = None;
        let no_deadline = optimize_record_view(&pending, now);
        assert_eq!(
            no_deadline.rollback_label.as_deref(),
            Some("Вернуть как было")
        );

        pending.effect_confirmed = Some(false);
        let view = optimize_record_view(&pending, now);
        assert_eq!(view.title, "Эффект не подтверждён");
        assert!(!view.show_actions);

        let mut kept = sample_record(OptimizeState::Kept);
        kept.effect_summary = Some("DNS 45 → 14 мс".to_owned());
        let view = optimize_record_view(&kept, now);
        assert_eq!(view.tone, StatusColor::Green);
        assert_eq!(view.title, "Изменение оставлено");
        assert!(!view.show_actions);

        let mut rolled = sample_record(OptimizeState::RolledBack);
        rolled.outcome = Some(OptimizeOutcome::RolledBackNoEffect);
        rolled.effect_confirmed = Some(false);
        rolled.effect_summary = Some("YouTube p50 650 → 640 мс".to_owned());
        let view = optimize_record_view(&rolled, now);
        assert_eq!(view.title, "Эффект не подтверждён, настройки возвращены");
        assert!(view.detail.contains("650"));
        assert_eq!(view.tone, StatusColor::Yellow);

        rolled.outcome = Some(OptimizeOutcome::RolledBackByUser);
        let view = optimize_record_view(&rolled, now);
        assert_eq!(view.title, "Настройки возвращены");
        assert_eq!(view.tone, StatusColor::Gray);

        rolled.outcome = Some(OptimizeOutcome::RolledBackTimeout);
        let view = optimize_record_view(&rolled, now);
        assert!(view.title.contains("истекло"));

        rolled.outcome = Some(OptimizeOutcome::RolledBackError);
        rolled.error = Some("netsh: отказ".to_owned());
        let view = optimize_record_view(&rolled, now);
        assert!(view.title.contains("Не удалось применить"));
        assert!(view.detail.contains("netsh"));

        let mut failed = sample_record(OptimizeState::RollbackFailed);
        failed.error = Some("сеть недоступна".to_owned());
        failed.outcome = Some(OptimizeOutcome::RollbackFailed);
        let view = optimize_record_view(&failed, now);
        assert_eq!(view.tone, StatusColor::Red);
        assert!(view.title.contains("Не удалось вернуть"));
        assert!(view.detail.contains("сеть недоступна"));
        failed.error = None;
        let view = optimize_record_view(&failed, now);
        assert!(!view.detail.is_empty());
    }

    #[test]
    fn optimize_header_pill_priorities() {
        assert_eq!(
            optimize_header_pill(2, true, true, true),
            ("Идёт измерение…".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            optimize_header_pill(2, false, true, true),
            ("Есть замечания".to_owned(), StatusColor::Red)
        );
        assert_eq!(
            optimize_header_pill(2, false, true, false),
            ("Есть замечания".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            optimize_header_pill(3, false, false, false),
            ("Есть рекомендации 3".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            optimize_header_pill(0, false, false, false),
            ("Всё в порядке".to_owned(), StatusColor::Green)
        );
    }

    #[test]
    fn optimize_proposal_labels_and_risk() {
        assert_eq!(
            proposal_kind_label(OptimizeProposalKind::QuicPolicy),
            "QUIC"
        );
        assert_eq!(proposal_kind_label(OptimizeProposalKind::Mtu), "MTU");
        assert_eq!(proposal_risk_color(RiskLevel::Low), StatusColor::Green);
        assert_eq!(proposal_risk_color(RiskLevel::Medium), StatusColor::Yellow);
        assert_eq!(proposal_risk_color(RiskLevel::High), StatusColor::Red);
        assert_eq!(proposal_risk_label(RiskLevel::Low), "● Риск: Низкий");
        assert_eq!(proposal_risk_label(RiskLevel::Medium), "▲ Риск: Средний");
        assert_eq!(proposal_risk_label(RiskLevel::High), "⚠ Риск: Высокий");
        let low = sample_proposal(RiskLevel::Low);
        assert!(!proposal_needs_modal(&low));
        assert!(proposal_supported(&low));
        let mut confirm_low = low.clone();
        confirm_low.requires_confirm = true;
        assert!(proposal_needs_modal(&confirm_low));
        assert!(proposal_needs_modal(&sample_proposal(RiskLevel::Medium)));
        assert!(proposal_needs_modal(&sample_proposal(RiskLevel::High)));
        assert_eq!(proposal_reversible_label(true), "обратимо");
        assert_eq!(proposal_reversible_label(false), "необратимо");
        let mut unsupported = low.clone();
        unsupported.kind = OptimizeProposalKind::DnsGuard;
        unsupported.action = perehod_common::OptimizeAction::EnableDnsGuard {
            upstreams: vec!["dns.google".to_owned()],
            prefer_ipv4_domains: Vec::new(),
        };
        assert!(!proposal_supported(&unsupported));
    }

    #[test]
    fn optimize_history_labels_and_compare_lines() {
        let run = opt_run();
        assert_eq!(history_kind_label(MeasurementKind::Quick), "Быстрая");
        assert_eq!(history_kind_label(MeasurementKind::Full), "Полная");
        assert_eq!(history_kind_label(MeasurementKind::PingOnly), "Пинг");
        assert_eq!(history_ping_label(&run), "38 мс");
        assert_eq!(history_speed_label(&run), "62.5 Мбит/с");
        assert_eq!(history_quality_label(&run), "7.8");
        let empty = MeasurementRunSummary::default();
        assert_eq!(history_ping_label(&empty), "—");
        assert_eq!(history_speed_label(&empty), "—");
        assert_eq!(history_quality_label(&empty), "—");
        let mut ping_only = run.clone();
        ping_only.ping.retain(|s| s.target != "youtube");
        assert_eq!(history_ping_label(&ping_only), "1.2 мс");

        let delta = CompareDelta {
            ping_p50_ms: Some(-8.0),
            ping_p95_ms: Some(12.4),
            jitter_ms: Some(0.0),
            loss_pct: Some(-1.5),
            down_mbps: Some(12.5),
            up_mbps: Some(-2.0),
            bufferbloat_delta_ms: Some(-25.0),
            quality: Some(0.4),
        };
        let lines = compare_delta_lines(&delta);
        assert_eq!(lines.len(), 8);
        assert_eq!(lines[0].label, "Пинг p50");
        assert_eq!(lines[0].value, "-8.0 мс");
        assert_eq!(lines[0].color, StatusColor::Green);
        assert_eq!(lines[1].value, "+12.4 мс");
        assert_eq!(lines[1].color, StatusColor::Red);
        assert_eq!(lines[2].value, "0 мс");
        assert_eq!(lines[2].color, StatusColor::Gray);
        assert_eq!(lines[3].value, "-1.5 п.п.");
        assert_eq!(lines[3].color, StatusColor::Green);
        assert_eq!(lines[4].value, "+12.5 Мбит/с");
        assert_eq!(lines[4].color, StatusColor::Green);
        assert_eq!(lines[5].value, "-2.0 Мбит/с");
        assert_eq!(lines[5].color, StatusColor::Red);
        assert_eq!(lines[6].value, "-25 мс");
        assert_eq!(lines[6].color, StatusColor::Green);
        assert_eq!(lines[7].value, "+0.4 балла");
        assert_eq!(lines[7].color, StatusColor::Green);
        assert!(compare_delta_lines(&CompareDelta::default()).is_empty());
        let nan = CompareDelta {
            ping_p50_ms: Some(f64::NAN),
            ..CompareDelta::default()
        };
        assert_eq!(compare_delta_lines(&nan)[0].value, "—");
        assert_eq!(
            compare_verdict_color(CompareVerdict::Better),
            StatusColor::Green
        );
        assert_eq!(
            compare_verdict_color(CompareVerdict::Worse),
            StatusColor::Red
        );
        assert_eq!(
            compare_verdict_color(CompareVerdict::Same),
            StatusColor::Gray
        );
        assert_eq!(compare_verdict_title(CompareVerdict::Better), "Стало лучше");
        assert_eq!(compare_verdict_title(CompareVerdict::Worse), "Стало хуже");
        assert_eq!(compare_verdict_title(CompareVerdict::Same), "Без изменений");
    }

    #[test]
    fn optimize_metrics_progress_labels() {
        assert_eq!(metrics_stage_label("ping"), "Пинг");
        assert_eq!(metrics_stage_label("speed"), "Скорость");
        assert_eq!(metrics_stage_label("dns"), "DNS");
        assert_eq!(metrics_stage_label("done"), "Готово");
        assert_eq!(metrics_stage_label(""), "Проверка");
        assert_eq!(metrics_stage_label("custom"), "custom");
        assert_eq!(metrics_suite_label(MetricsSuite::Full), "Полное измерение");
        assert_eq!(
            metrics_progress_line(Some(MetricsSuite::Full), Some("ping"), 35),
            "Полное измерение: Пинг… 35%"
        );
        assert_eq!(metrics_progress_line(None, None, 250), "Проверка… 100%");
        let running = MetricsJobView {
            job_id: "j".to_owned(),
            state: MetricsJobState::Running,
            suite: MetricsSuite::Quick,
            stage: None,
            percent: 10,
            started_at: String::new(),
            finished_at: None,
            message: None,
        };
        assert!(metrics_job_running(Some(&running)));
        let mut done = running.clone();
        done.state = MetricsJobState::Done;
        assert!(!metrics_job_running(Some(&done)));
        assert!(!metrics_job_running(None));
    }

    #[test]
    fn optimize_strategy_summary_and_subscription() {
        let mut snapshot = sample_snapshot(CoreState::Active, true);
        snapshot.services = vec![
            ServiceStateView {
                id: "youtube".to_owned(),
                enabled: true,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Dpi {
                    strategy_id: "general-mixed".to_owned(),
                },
            },
            ServiceStateView {
                id: "discord".to_owned(),
                enabled: true,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Dpi {
                    strategy_id: "general-mixed".to_owned(),
                },
            },
            ServiceStateView {
                id: "steam".to_owned(),
                enabled: true,
                route: ServiceRoute::Direct,
                runtime: ServiceRuntime::Direct,
            },
            ServiceStateView {
                id: "twitch".to_owned(),
                enabled: false,
                route: ServiceRoute::Auto,
                runtime: ServiceRuntime::Disabled,
            },
        ];
        snapshot.pick = Some(PickProgress {
            job_id: "pick-1".to_owned(),
            state: PickProgressState::Done,
            candidate_total: 3,
            candidate_index: 3,
            run: 2,
            runs_total: 2,
            started_at: "2026-12-31T10:00:00Z".to_owned(),
            finished_at: Some("2026-12-31T10:00:09Z".to_owned()),
            score: Some(0.9),
            score_v2: Some(0.87),
            ..PickProgress::default()
        });
        let summary = strategy_summary(Some(&snapshot));
        assert_eq!(summary.strategy.as_deref(), Some("general-mixed"));
        assert_eq!(summary.dpi_services, 2);
        assert_eq!(summary.enabled_services, 3);
        assert_eq!(summary.score_v2, Some(0.87));
        assert_eq!(summary.pick_duration.as_deref(), Some("9 с"));
        assert!(!summary.pick_running);
        let line = summary.candidates_line.expect("строка кандидатов");
        assert!(line.contains("кандидатов 3"), "{line}");
        assert!(line.contains("score_v2 0.87"), "{line}");
        assert!(line.contains("старая оценка 0.90"), "{line}");

        let empty = strategy_summary(None);
        assert!(empty.strategy.is_none());
        assert!(empty.score_v2.is_none());
        assert!(empty.candidates_line.is_none());
        assert!(!empty.pick_running);

        let sub = SubscriptionStatusView::default();
        assert!(subscription_status_line(&sub).contains("не настроена"));
        let configured = SubscriptionStatusView {
            configured: true,
            display_name: Some("INCY".to_owned()),
            ..SubscriptionStatusView::default()
        };
        assert_eq!(
            subscription_status_line(&configured),
            "Подписка настроена: INCY"
        );
        let masked_only = SubscriptionStatusView {
            configured: true,
            masked_source: Some("https://sub/••••".to_owned()),
            ..SubscriptionStatusView::default()
        };
        assert!(subscription_status_line(&masked_only).contains("https://sub/••••"));
    }

    #[test]
    fn optimize_trace_rows_and_custom_target_validation() {
        let hop = TraceHop {
            ttl: 3,
            addr: Some("203.0.113.1".to_owned()),
            rtt_ms: Some(12.6),
            loss_pct: Some(0.0),
        };
        assert_eq!(
            trace_row(&hop),
            (
                "3".to_owned(),
                "203.0.113.1".to_owned(),
                "13 мс".to_owned(),
                "0%".to_owned()
            )
        );
        let lost = TraceHop {
            ttl: 4,
            addr: None,
            rtt_ms: None,
            loss_pct: Some(100.0),
        };
        assert_eq!(
            trace_row(&lost),
            (
                "4".to_owned(),
                "*".to_owned(),
                "—".to_owned(),
                "100%".to_owned()
            )
        );
        let empty_hop = TraceHop::default();
        assert_eq!(trace_row(&empty_hop).3, "—");

        assert_eq!(
            validate_custom_target("  example.com:443 ").unwrap(),
            "example.com:443"
        );
        assert!(validate_custom_target("   ")
            .unwrap_err()
            .contains("Введите"));
        assert!(validate_custom_target("a b")
            .unwrap_err()
            .contains("пробелы"));
        let too_long = "a".repeat(OPTIMIZE_MAX_TARGET_CHARS + 1);
        assert!(validate_custom_target(&too_long)
            .unwrap_err()
            .contains("длиннее"));
        assert!(validate_custom_target("https://example.com/").is_ok());
        assert_eq!(OPTIMIZE_MAX_CUSTOM_TARGETS, 10);
    }
}

#[cfg(test)]
mod home_view_tests {
    use super::*;
    use crate::home_model::{CheckStatus, OnboardingProbeResult, SiteCheckState};
    use perehod_common::{
        DiagnosisReport, DiagnosisStep, HealthSummary, PickProgress, ScenarioPreview, ScenarioView,
        ServiceRoute, ServiceRuntime, ServiceStateView, SubscriptionStatusView, TelegramStatusView,
        DEFAULT_TELEGRAM_PORT,
    };

    fn snapshot(core_state: CoreState, healthy: bool) -> GetStateResult {
        GetStateResult {
            core_state,
            mode: Mode::Auto,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "general".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "discord".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "general".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "github".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Direct,
                    runtime: ServiceRuntime::Direct,
                },
            ],
            health: HealthSummary {
                healthy,
                last_check_at: if healthy {
                    None
                } else {
                    Some("2026-12-31T10:00:00Z".to_owned())
                },
                last_failure: if healthy {
                    None
                } else {
                    Some(ProbeClass::Timeout)
                },
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Stopped,
                port: DEFAULT_TELEGRAM_PORT,
                secret_configured: false,
                client_stats: None,
                client_seen: false,
            },
            subscription: SubscriptionStatusView::default(),
            quic_policy: QuicPolicy::Fake,
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
        }
    }

    fn pick_running(percent_candidate: usize) -> PickProgress {
        PickProgress {
            job_id: "job-1".to_owned(),
            state: PickProgressState::Running,
            candidate_id: Some("general".to_owned()),
            candidate_index: percent_candidate,
            candidate_total: 4,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".to_owned()),
            probe_name: Some("web".to_owned()),
            started_at: "2026-12-31T10:00:00Z".to_owned(),
            finished_at: None,
            message: None,
            score: None,
            score_v2: None,
        }
    }

    fn diagnosis(verdict: BlockerClass, steps: Vec<DiagnosisStep>) -> DiagnosisReport {
        DiagnosisReport {
            id: "diag-1".to_owned(),
            target: "service:youtube".to_owned(),
            target_kind: "service".to_owned(),
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            started_at: None,
            route: Default::default(),
            steps,
            verdict,
            verdict_text_ru: "текст".to_owned(),
            actions: Vec::new(),
            evidence: Vec::new(),
            timings: None,
        }
    }

    fn step(id: &str, status: StepStatus, detail: &str) -> DiagnosisStep {
        DiagnosisStep {
            id: id.to_owned(),
            title: id.to_owned(),
            status,
            class: None,
            detail: detail.to_owned(),
            latency_ms: None,
        }
    }

    #[test]
    fn hero_states_cover_active_picking_off_safe_and_pause() {
        let connected = ConnectionState::Connected;
        let active = snapshot(CoreState::Active, true);
        let hero = home_hero(&connected, Some(&active), None, false, false);
        assert_eq!(hero.color, StatusColor::Green);
        assert_eq!(hero.title, "Защита включена");
        assert!(hero.subtitle.contains("YouTube"));
        assert!(hero.subtitle.contains("Discord"));
        assert!(!hero.subtitle.contains("GitHub"));
        assert_eq!(hero.action, HeroAction::Stop);
        assert_eq!(hero.action_label, "Остановить защиту");
        assert!(!hero.why_visible);

        // Активен, но с замечанием — жёлтый, всё ещё можно остановить.
        let unhealthy = snapshot(CoreState::Active, false);
        let hero = home_hero(&connected, Some(&unhealthy), None, false, false);
        assert_eq!(hero.color, StatusColor::Yellow);
        assert_eq!(hero.action, HeroAction::Stop);
        assert!(hero.title.contains("Защита включена"));

        // Идёт подбор: «проверяем…», прогресс и «Отменить».
        let pick = pick_running(2);
        let hero = home_hero(&connected, Some(&active), Some(&pick), true, false);
        assert_eq!(hero.color, StatusColor::Yellow);
        assert_eq!(hero.title, "Защита включена · проверяем…");
        assert!(hero.subtitle.starts_with("Подбираем правило… "));
        assert!(hero.subtitle.ends_with('%'));
        assert_eq!(hero.action, HeroAction::CancelPick);
        assert_eq!(hero.action_label, "Отменить");
        assert!(hero.pick_percent.is_some());
        // Отмена уже запрошена — кнопка неактивна/подпись «Отмена…».
        let hero = home_hero(&connected, Some(&active), Some(&pick), true, true);
        assert_eq!(hero.action, HeroAction::None);
        assert_eq!(hero.action_label, "Отмена…");

        // Выключено.
        let mut off = snapshot(CoreState::Off, false);
        off.mode = Mode::Off;
        let hero = home_hero(&connected, Some(&off), None, false, false);
        assert_eq!(hero.color, StatusColor::Gray);
        assert_eq!(hero.title, "Защита выключена · интернет идёт напрямую");
        assert_eq!(hero.action, HeroAction::Start);
        assert_eq!(hero.action_label, "Включить защиту");

        // Аварийный режим + «Почему?».
        let safe = snapshot(CoreState::SafeMode, false);
        let hero = home_hero(&connected, Some(&safe), None, false, false);
        assert_eq!(hero.color, StatusColor::Red);
        assert!(hero.title.starts_with("Аварийный режим"));
        assert!(hero.why_visible);
        assert_eq!(hero.action, HeroAction::Start);

        // Пауза.
        let paused = snapshot(
            CoreState::Paused {
                until: "2026-12-31T12:00:00Z".to_owned(),
                reason: String::new(),
            },
            false,
        );
        let hero = home_hero(&connected, Some(&paused), None, false, false);
        assert_eq!(hero.color, StatusColor::Yellow);
        assert!(hero.title.contains("паузе"));
        assert_eq!(hero.action, HeroAction::ResumePause);

        // Нет связи/службы — действие недоступно.
        let hero = home_hero(
            &ConnectionState::Disconnected {
                reason: "нет".to_owned(),
            },
            None,
            None,
            false,
            false,
        );
        assert_eq!(hero.action, HeroAction::None);
        assert_eq!(hero.title, "Служба недоступна");
        let hero = home_hero(&connected, None, None, false, false);
        assert_eq!(hero.action, HeroAction::None);
        assert!(HOME_HONESTY_LINE.contains("не VPN-анонимность"));
        assert_eq!(HOME_TITLE, "Главная");
        assert_eq!(HOME_SUBTITLE, "Что сейчас с интернетом");
    }

    fn scenario(id: &str, name: &str, telegram: bool) -> ScenarioView {
        ScenarioView {
            id: id.to_owned(),
            name: name.to_owned(),
            description: "описание".to_owned(),
            mode: Mode::Auto,
            enabled_services: vec!["youtube".to_owned()],
            telegram_enabled: telegram,
            quic_policy: QuicPolicy::Fake,
            is_direct: id == "direct",
            notes: vec!["Заметка".to_owned()],
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn scenario_helpers_preview_notice_and_fallback_names() {
        let scenarios = vec![
            scenario("auto", "Авто", true),
            scenario("games", "Игры", false),
        ];
        assert_eq!(scenario_display_name("games", &scenarios), "Игры");
        assert_eq!(scenario_display_name("direct", &scenarios), "Напрямую");
        assert_eq!(scenario_display_name("custom", &scenarios), "custom");
        assert_eq!(
            scenario_return_label("streaming", &scenarios),
            "Вернуть «Стриминг»"
        );

        let preview = ScenarioPreview {
            scenario: scenario("games", "Игры", false),
            mode_change: Some(perehod_common::ModeChange {
                from: Mode::Off,
                to: Mode::Auto,
            }),
            services_enable: vec!["discord".to_owned()],
            services_disable: vec!["youtube".to_owned(), "twitch".to_owned()],
            telegram_enabled_change: Some(false),
            quic_policy_change: Some(perehod_common::QuicPolicyChange {
                from: QuicPolicy::BlockUdp443,
                to: QuicPolicy::Fake,
            }),
            scenario_change: None,
            app_filter_change: Some(perehod_common::AppFilterChange {
                from: perehod_common::AppFilterConfig::default(),
                to: perehod_common::AppFilterConfig {
                    enabled: true,
                    mode: AppFilterMode::Exclude,
                    processes: vec!["cs2.exe".to_owned(), "dota2.exe".to_owned()],
                },
            }),
            preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
            notes: Vec::new(),
            recommendations: Vec::new(),
        };
        let summary = scenario_preview_summary(&preview);
        assert_eq!(summary.mode, "auto");
        assert_eq!(summary.telegram, "выкл");
        assert!(summary.quic.contains("Fake"));
        assert_eq!(summary.enable, vec!["Discord".to_owned()]);
        assert_eq!(
            summary.disable,
            vec!["YouTube".to_owned(), "Twitch".to_owned()]
        );
        let app_filter = summary.app_filter.expect("строка фильтра приложений");
        assert!(app_filter.contains("включится"), "{app_filter}");
        assert!(app_filter.contains("исключить"), "{app_filter}");
        assert!(app_filter.contains("процессов: 2"), "{app_filter}");

        let result = ScenarioApplyResult {
            current: "games".to_owned(),
            previous: None,
            changed: true,
            preview,
        };
        assert_eq!(scenario_apply_notice(&result), "Сценарий „Игры“ применён");
        let unchanged = ScenarioApplyResult {
            current: "games".to_owned(),
            previous: None,
            changed: false,
            preview: result.preview.clone(),
        };
        assert!(scenario_apply_notice(&unchanged).contains("изменений нет"));
    }

    #[test]
    fn service_chips_and_control_line() {
        let service = |id: &str, enabled: bool, runtime: ServiceRuntime| ServiceStateView {
            id: id.to_owned(),
            enabled,
            route: ServiceRoute::Auto,
            runtime,
        };
        assert_eq!(
            service_chip_status(&service(
                "youtube",
                true,
                ServiceRuntime::Dpi {
                    strategy_id: "general".to_owned()
                }
            )),
            ("через DPI".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            service_chip_status(&service("discord", true, ServiceRuntime::Direct)),
            ("напрямую".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            service_chip_status(&service(
                "youtube",
                true,
                ServiceRuntime::Proxy {
                    group: "vpn".to_owned()
                }
            )),
            ("резерв".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            service_chip_status(&service("youtube", true, ServiceRuntime::Probing)),
            ("проверяем…".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            service_chip_status(&service(
                "youtube",
                true,
                ServiceRuntime::Failed {
                    reason: "x".to_owned()
                }
            )),
            ("ошибка".to_owned(), StatusColor::Red)
        );
        assert_eq!(
            service_chip_status(&service("youtube", false, ServiceRuntime::Disabled)),
            ("выключен".to_owned(), StatusColor::Gray)
        );
        assert_eq!(
            service_chip_status(&service("telegram", true, ServiceRuntime::TelegramBridge)),
            ("через мост".to_owned(), StatusColor::Green)
        );

        let snap = snapshot(CoreState::Active, true);
        let line = control_services_line(&snap);
        assert_eq!(line, "Обычный интернет: GitHub — напрямую ✓");
        // Полный список при пустом срезе.
        let mut empty = snap.clone();
        empty.services.clear();
        assert_eq!(
            control_services_line(&empty),
            "Обычный интернет: OpenCode, GitHub, Яндекс, Госуслуги, Steam — напрямую ✓"
        );
    }

    #[test]
    fn site_check_labels_and_freshness() {
        assert_eq!(
            site_check_state_label(&SiteCheckState::Idle),
            ("не проверялся".to_owned(), StatusColor::Gray)
        );
        assert_eq!(
            site_check_state_label(&SiteCheckState::Checking),
            ("проверяем…".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            site_check_state_label(&SiteCheckState::Ok {
                latency_ms: 42,
                mbps: None
            }),
            ("OK · 42 мс".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            site_check_state_label(&SiteCheckState::Ok {
                latency_ms: 120,
                mbps: Some(12.34)
            }),
            ("OK · 120 мс · 12.3 Мбит/с".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            site_check_state_label(&SiteCheckState::Failed {
                class: Some(ProbeClass::Timeout),
                latency_ms: 3000
            }),
            ("Ошибка: таймаут · 3000 мс".to_owned(), StatusColor::Red)
        );
        assert_eq!(
            site_check_state_label(&SiteCheckState::Disabled),
            ("выключен".to_owned(), StatusColor::Gray)
        );
        let (text, color) = site_check_state_label(&SiteCheckState::Error("таймаут".to_owned()));
        assert!(text.contains("таймаут"));
        assert_eq!(color, StatusColor::Red);
        assert_eq!(freshness_label(None), "—");
        assert_eq!(freshness_label(Some(0)), "только что");
        assert_eq!(freshness_label(Some(5)), "только что");
        assert_eq!(freshness_label(Some(12)), "12 с назад");
        assert_eq!(freshness_label(Some(125)), "2 мин назад");
        assert_eq!(freshness_label(Some(7300)), "2 ч назад");
    }

    #[test]
    fn compact_view_text_metrics_and_action() {
        let connected = ConnectionState::Connected;
        let active = snapshot(CoreState::Active, true);
        assert_eq!(
            compact_hero_text(&connected, Some(&active), false),
            ("Защита включена".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            compact_hero_text(&connected, Some(&active), true),
            ("Подбираем правило…".to_owned(), StatusColor::Yellow)
        );
        let off = snapshot(CoreState::Off, false);
        assert_eq!(
            compact_hero_text(&connected, Some(&off), false),
            ("Защита выключена".to_owned(), StatusColor::Gray)
        );
        assert_eq!(
            compact_toggle_action(&connected, Some(&active), false),
            HeroAction::Stop
        );
        assert_eq!(
            compact_toggle_action(&connected, Some(&off), false),
            HeroAction::Start
        );
        assert_eq!(
            compact_toggle_action(&connected, Some(&active), true),
            HeroAction::None
        );
        assert_eq!(
            compact_toggle_action(
                &ConnectionState::Disconnected {
                    reason: String::new()
                },
                None,
                false
            ),
            HeroAction::None
        );

        let empty = compact_metrics(None, None);
        assert_eq!(empty.summary, HOME_NO_MEASUREMENTS);
        assert!(empty.sparkline_heights.is_empty());

        let run = MeasurementRunSummary {
            id: "run-1".to_owned(),
            kind: MeasurementKind::Quick,
            at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-1".to_owned(),
            route_snapshot: Default::default(),
            ping: vec![PingSeries {
                target: "youtube".to_owned(),
                kind: Some("tcp".to_owned()),
                family: ProbeFamily::V4,
                sent: 10,
                recv: 10,
                loss_pct: 0.0,
                rtt_ms: perehod_common::PingRtt {
                    min: 30.0,
                    avg: 40.0,
                    p50: 38.0,
                    p95: 50.0,
                    max: 60.0,
                },
                jitter_ms: 2.0,
                buckets_ms: vec![1; PING_BUCKET_COUNT],
            }],
            speed: Some(SpeedResult {
                down_mbps: 62.0,
                up_mbps: None,
                idle_rtt_ms: None,
                loaded_rtt_ms: None,
                bufferbloat_delta_ms: None,
                grade: None,
                endpoint: "test".to_owned(),
                bytes: 1,
                duration_ms: 1,
            }),
            dns: Vec::new(),
            mtu: None,
            trace: None,
            quality: Some(QualityScore {
                total: 7.8,
                components: Default::default(),
            }),
            notes: Vec::new(),
        };
        let metrics = compact_metrics(Some(&run), None);
        assert_eq!(metrics.ping_p50_ms, Some(38.0));
        assert_eq!(metrics.down_mbps, Some(62.0));
        assert_eq!(metrics.quality_total, Some(7.8));
        assert_eq!(metrics.sparkline_heights.len(), PING_BUCKET_COUNT);
        assert!(metrics.summary.contains("Ping 38 мс"));
        assert!(metrics.summary.contains("62 Мбит/с"));
        assert!(metrics.summary.contains("7.8/10"));
        // Внешняя оценка важнее встроенной.
        let quality = QualityScore {
            total: 9.1,
            components: Default::default(),
        };
        assert_eq!(
            compact_metrics(Some(&run), Some(&quality)).quality_total,
            Some(9.1)
        );
    }

    #[test]
    fn onboarding_mapping_verdicts_and_summary_lines() {
        assert_eq!(
            onboarding_service_label("youtube", BlockerClass::SniReset),
            "YouTube: SNI-блок"
        );
        assert_eq!(
            onboarding_service_label("telegram", BlockerClass::IpBlocked),
            "Telegram: IP-блок (нужен резерв)"
        );
        assert_eq!(
            onboarding_service_label("instagram", BlockerClass::IpBlocked),
            "Instagram: IP-блок (нужен резерв)"
        );
        assert_eq!(
            onboarding_service_label("discord", BlockerClass::OkDirect),
            "Discord: работает"
        );
        assert_eq!(
            blocker_class_color(BlockerClass::OkDirect),
            StatusColor::Green
        );
        assert_eq!(
            blocker_class_color(BlockerClass::IpBlocked),
            StatusColor::Red
        );

        let report_ok = diagnosis(
            BlockerClass::OkDirect,
            vec![
                step("l2_dns_doh", StepStatus::Pass, "совпадает"),
                step("l7_ipv6", StepStatus::Skip, "AAAA-записи нет"),
            ],
        );
        let report_sni = diagnosis(
            BlockerClass::SniReset,
            vec![
                step("l2_dns_system", StepStatus::Fail, "подмена"),
                step("l7_ipv6", StepStatus::Fail, "таймаут"),
            ],
        );
        let report_spoof = diagnosis(BlockerClass::DnsSpoofed, Vec::new());
        let report_no_internet = diagnosis(BlockerClass::NoInternet, Vec::new());

        assert_eq!(
            onboarding_internet_status(&[&report_ok], 0),
            ("Интернет есть".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            onboarding_internet_status(&[&report_no_internet], 0).0,
            "Нет связи с интернетом"
        );
        assert_eq!(
            onboarding_internet_status(&[], 2).0,
            "Не удалось проверить интернет"
        );
        assert_eq!(
            onboarding_dns_status(&[&report_ok]),
            ("DNS: в порядке".to_owned(), StatusColor::Green)
        );
        assert_eq!(
            onboarding_dns_status(&[&report_spoof]).0,
            "DNS: подменяется"
        );
        assert_eq!(onboarding_dns_status(&[]).0, "DNS: не проверялся");
        assert_eq!(
            onboarding_ipv6_status(&[&report_ok]),
            ("IPv6: нет AAAA".to_owned(), StatusColor::Gray)
        );
        assert_eq!(onboarding_ipv6_status(&[&report_sni]).0, "IPv6: сломан");
        assert_eq!(onboarding_ipv6_status(&[]).0, "IPv6: не проверялся");

        let warnings = onboarding_ip_block_warnings(&[
            ("youtube", Some(BlockerClass::SniReset)),
            ("instagram", Some(BlockerClass::IpBlocked)),
            ("telegram", Some(BlockerClass::IpBlocked)),
        ]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Instagram: нужен резервный туннель"));
        assert!(warnings[0].contains("Настройках"));
        assert!(
            onboarding_ip_block_warnings(&[("instagram", Some(BlockerClass::OkDirect))]).is_empty()
        );

        let ok_entry = OnboardingProbeResult {
            service: "youtube".to_owned(),
            result: Some(ProbeResult::Ok {
                latency_ms: 40,
                mbps: None,
                timings: None,
            }),
            error: None,
        };
        let fail_entry = OnboardingProbeResult {
            service: "discord".to_owned(),
            result: Some(ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 3000,
            }),
            error: None,
        };
        let err_entry = OnboardingProbeResult {
            service: "telegram".to_owned(),
            result: None,
            error: Some("таймаут".to_owned()),
        };
        let (line, color) = onboarding_result_line(&[
            ok_entry.clone(),
            OnboardingProbeResult {
                service: "telegram".to_owned(),
                result: Some(ProbeResult::Ok {
                    latency_ms: 80,
                    mbps: None,
                    timings: None,
                }),
                error: None,
            },
        ]);
        assert_eq!(line, "Готово: YouTube и Telegram работают");
        assert_eq!(color, StatusColor::Green);
        let (line, color) = onboarding_result_line(&[ok_entry.clone(), fail_entry.clone()]);
        assert!(line.contains("YouTube") && line.contains("Discord"));
        assert_eq!(color, StatusColor::Yellow);
        let (_, color) = onboarding_result_line(&[fail_entry, err_entry.clone()]);
        assert_eq!(color, StatusColor::Red);
        let (line, _) = onboarding_probe_line(&err_entry);
        assert!(line.contains("не удалось проверить"));
        assert_eq!(onboarding_result_line(&[]).0, "Проверка не выполнялась");

        assert_eq!(
            onboarding_check_line("youtube", &CheckStatus::Done(Box::new(report_sni))),
            ("YouTube: SNI-блок".to_owned(), StatusColor::Yellow)
        );
        assert_eq!(
            onboarding_check_line("discord", &CheckStatus::Failed("x".to_owned())).0,
            "Discord: не удалось проверить"
        );
        assert_eq!(
            onboarding_check_line("telegram", &CheckStatus::Running).0,
            "Telegram: проверяем…"
        );
    }

    #[test]
    fn mobile_export_notices_and_tray_tooltip() {
        let ok = mobile_export_success_notice(r"C:\Users\T\Documents\perehod-mobile.json");
        assert!(ok.contains("perehod-mobile.json"));
        assert!(ok.contains("sing-box"));
        assert!(
            mobile_export_error_notice("подписка не настроена").contains("подписка не настроена")
        );
        let active = snapshot(CoreState::Active, true);
        let tip = tray_tooltip(&ConnectionState::Connected, Some(&active));
        assert_eq!(tip, "Perehod — Защита включена · YouTube, Discord");
        let off = snapshot(CoreState::Off, false);
        let tip = tray_tooltip(&ConnectionState::Connected, Some(&off));
        assert!(tip.starts_with("Perehod — "));
        assert_eq!(COMPACT_SIZE, [360.0, 132.0]);
        assert_eq!(FULL_MIN_SIZE, [880.0, 580.0]);
        assert_eq!(FULL_DEFAULT_SIZE, [1060.0, 720.0]);
    }

    #[test]
    fn event_texts_metrics_notice_and_optimize_events() {
        assert_eq!(
            state_change_event(&CoreState::Active, Mode::Auto, &CoreState::Off, Mode::Off),
            "Обход остановлен — интернет идёт напрямую"
        );
        assert_eq!(
            state_change_event(&CoreState::Off, Mode::Auto, &CoreState::Active, Mode::Auto),
            "Защита включена"
        );
        assert!(state_change_event(
            &CoreState::Active,
            Mode::Auto,
            &CoreState::Active,
            Mode::Off
        )
        .contains("Режим:"));

        let run = MeasurementRunSummary {
            id: "run-1".to_owned(),
            kind: MeasurementKind::Quick,
            at: "2026-12-31T10:00:00Z".to_owned(),
            network_profile_id: "np-1".to_owned(),
            route_snapshot: Default::default(),
            ping: vec![],
            speed: None,
            dns: vec![],
            mtu: None,
            trace: None,
            quality: Some(QualityScore {
                total: 7.8,
                components: Default::default(),
            }),
            notes: vec![],
        };
        assert_eq!(
            metrics_result_notice(&run),
            "Проверка связи завершена: оценка 7.8/10"
        );
        let mut empty = run.clone();
        empty.quality = None;
        assert_eq!(metrics_result_notice(&empty), "Проверка связи завершена");

        assert!(probe_event_text(
            "youtube",
            &ProbeResult::Ok {
                latency_ms: 20,
                mbps: None,
                timings: None
            }
        )
        .is_none());
        let fail_text = probe_event_text(
            "youtube",
            &ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 3000,
            },
        )
        .unwrap();
        assert!(fail_text.contains("YouTube") && fail_text.contains("таймаут"));

        let proposal = OptimizeProposal {
            id: "prop-1".to_owned(),
            kind: OptimizeProposalKind::QuicPolicy,
            title: "Переключить QUIC".to_owned(),
            reason: "причина".to_owned(),
            expected_effect: "эффект".to_owned(),
            risk: RiskLevel::Low,
            reversible: true,
            requires_confirm: false,
            before: serde_json::json!({}),
            action: perehod_common::OptimizeAction::SetQuicPolicy {
                policy: QuicPolicy::BlockUdp443,
            },
        };
        let record = |state: OptimizeState, outcome: Option<OptimizeOutcome>| OptimizeRecord {
            id: "opt-1".to_owned(),
            proposal: proposal.clone(),
            before_run_id: "run-1".to_owned(),
            after_run_id: None,
            state,
            outcome,
            applied_at: "2026-12-31T10:00:00Z".to_owned(),
            rollback_at: None,
            finished_at: None,
            error: None,
            effect_confirmed: None,
            effect_summary: None,
        };
        assert!(optimize_event_text(&record(OptimizeState::PendingKeep, None)).is_none());
        let (level, text) = optimize_event_text(&record(OptimizeState::Kept, None)).unwrap();
        assert_eq!(level, ToastLevel::Info);
        assert!(text.contains("Оптимизация оставлена"));
        let (_, text) = optimize_event_text(&record(
            OptimizeState::RolledBack,
            Some(OptimizeOutcome::RolledBackNoEffect),
        ))
        .unwrap();
        assert!(text.contains("не дало подтверждённого эффекта"));
        let (level, text) =
            optimize_event_text(&record(OptimizeState::RollbackFailed, None)).unwrap();
        assert_eq!(level, ToastLevel::Error);
        assert!(text.contains("Не удалось вернуть изменение"));
    }

    fn view_fragment(
        id: &str,
        title: &str,
        priority: FragmentPriority,
        services: &[&str],
        tags: &[&str],
    ) -> FragmentView {
        FragmentView {
            id: id.to_owned(),
            title: title.to_owned(),
            description: "Описание".to_owned(),
            priority,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            for_services: services
                .iter()
                .map(|service| (*service).to_owned())
                .collect(),
            provenance: "seed".to_owned(),
        }
    }

    #[test]
    fn strategy_composition_builder_helpers_and_preview_summary() {
        use perehod_common::StrategyCompositionView;

        let fragments = vec![
            view_fragment(
                "youtube-low",
                "YouTube низкий",
                FragmentPriority::Low,
                &["youtube"],
                &["youtube"],
            ),
            view_fragment(
                "general-frag",
                "Общее правило",
                FragmentPriority::Normal,
                &["general"],
                &["general"],
            ),
            view_fragment(
                "youtube-high",
                "YouTube высокий",
                FragmentPriority::High,
                &["youtube"],
                &["youtube", "tls"],
            ),
            view_fragment(
                "discord-normal",
                "Discord правило",
                FragmentPriority::Normal,
                &["discord"],
                &["discord"],
            ),
        ];

        let youtube = fragments_for_service(&fragments, "youtube");
        let ids: Vec<&str> = youtube
            .iter()
            .map(|fragment| fragment.id.as_str())
            .collect();
        assert_eq!(ids, vec!["youtube-high", "general-frag", "youtube-low"]);
        let discord = fragments_for_service(&fragments, "discord");
        let ids: Vec<&str> = discord
            .iter()
            .map(|fragment| fragment.id.as_str())
            .collect();
        assert_eq!(ids, vec!["discord-normal", "general-frag"]);
        assert_eq!(fragment_priority_label(FragmentPriority::High), "high");
        assert!(fragments_for_service(&fragments, "twitch").len() == 1);

        let composition = StrategyCompositionView {
            strategy_id: Some("composed-12345678".to_owned()),
            fragments: vec!["youtube-high".to_owned(), "unknown-id".to_owned()],
            recipe_id: Some("composed-12345678".to_owned()),
            warnings: vec!["конфликт фильтров".to_owned()],
        };
        assert_eq!(
            composition_fragment_lines(&composition, &fragments),
            vec![
                "YouTube высокий (youtube-high)".to_owned(),
                "unknown-id".to_owned()
            ]
        );

        let snapshot = snapshot(CoreState::Active, true);
        let service_ids = builder_service_ids(&snapshot);
        assert!(service_ids.contains(&"youtube".to_owned()));
        assert!(service_ids.contains(&"discord".to_owned()));
        assert!(
            !service_ids.contains(&"github".to_owned()),
            "protected-сервис github не должен предлагаться в конструкторе"
        );
        assert_eq!(
            default_builder_services(&snapshot),
            vec!["youtube".to_owned(), "discord".to_owned()]
        );

        let preview = StrategyPreviewResult {
            profile_id: "composed-12345678".to_owned(),
            profile: perehod_common::StrategyProfile {
                id: "composed-12345678".to_owned(),
                engine: "winws2".to_owned(),
                title: "Композиция".to_owned(),
                for_services: vec!["youtube".to_owned()],
                isp_hints: Vec::new(),
                capture: perehod_common::CaptureSpec {
                    tcp_out: Vec::new(),
                    udp_out: Vec::new(),
                },
                filters: Vec::new(),
                raw_args: None,
                schema_version: 2,
                app_filter: None,
            },
            fragment_ids: vec!["youtube-high".to_owned()],
            warnings: vec!["предупреждение".to_owned()],
            argv: vec![
                "winws2.exe".to_owned(),
                "--wf-tcp-out=443".to_owned(),
                "--blob=zero4:0x00000000".to_owned(),
            ],
            best_score_v2: Some(0.87),
        };
        assert_eq!(preview_argv_preview(&preview.argv, 2).len(), 2);
        assert_eq!(preview_argv_preview(&preview.argv, 0).len(), 0);
        let summary = strategy_preview_summary(&preview);
        assert!(summary.contains("composed-12345678"), "{summary}");
        assert!(summary.contains("Фрагментов: 1"), "{summary}");
        assert!(summary.contains("Предупреждений: 1"), "{summary}");
        assert!(summary.contains("score_v2: 0.87"), "{summary}");
    }

    fn passport_fixture(
        network: &str,
        label: &str,
        targets: &[(&str, perehod_common::BlockerClass)],
    ) -> perehod_common::PassportReport {
        let rows: Vec<perehod_common::PassportTargetReport> = targets
            .iter()
            .enumerate()
            .map(
                |(index, (name, blocker))| perehod_common::PassportTargetReport {
                    id: format!("target-{index}"),
                    name: (*name).to_owned(),
                    service_id: None,
                    custom: false,
                    target: format!("host-{index}.example.com"),
                    blocker: *blocker,
                    verdict: perehod_common::PassportVerdict::from_blocker(*blocker),
                    note_ru: perehod_common::blocker_note_ru(*blocker).to_owned(),
                    latency_ms: Some(50 + index as u32),
                    evidence_short: None,
                },
            )
            .collect();
        let summary = perehod_common::PassportSummary::from_targets(&rows);
        perehod_common::PassportReport {
            schema_version: 1,
            id: format!("passport-{network}"),
            generated_at: "2026-12-31T10:05:00Z".to_owned(),
            network_profile_id: network.to_owned(),
            network_label: Some(label.to_owned()),
            fast: false,
            summary,
            targets: rows,
            recommendations: vec!["Рекомендация".to_owned()],
            notes: Vec::new(),
        }
    }

    #[test]
    fn passport_view_model_fixtures_for_five_networks() {
        use perehod_common::BlockerClass;

        // 1. Норма: всё работает напрямую.
        let normal = passport_fixture(
            "np-normal",
            "Wi-Fi Home",
            &[
                ("YouTube", BlockerClass::OkDirect),
                ("Яндекс", BlockerClass::OkDirect),
            ],
        );
        let line = passport_summary_line(&normal);
        assert!(line.contains("Работает напрямую: 2"), "{line}");
        assert!(line.contains("Требует резерв: нет"), "{line}");
        let ok = &normal.targets[0];
        assert_eq!(passport_verdict_color(ok.verdict), StatusColor::Green);
        assert_eq!(passport_verdict_icon(ok.verdict), "✓");
        assert_eq!(passport_verdict_text(ok.blocker, ok.verdict), "Работает");

        // 2. SNI-блок: нужен DPI-обход.
        let sni = passport_fixture(
            "np-sni",
            "Wi-Fi Cafe",
            &[
                ("YouTube", BlockerClass::SniReset),
                ("Яндекс", BlockerClass::OkDirect),
            ],
        );
        let line = passport_summary_line(&sni);
        assert!(line.contains("Обходится DPI: 1"), "{line}");
        let blocked = &sni.targets[0];
        assert_eq!(passport_verdict_color(blocked.verdict), StatusColor::Yellow);
        assert_eq!(passport_verdict_icon(blocked.verdict), "!");
        let text = passport_verdict_text(blocked.blocker, blocked.verdict);
        assert!(text.contains("Нужен обход DPI"), "{text}");
        assert!(text.contains("Сброс TLS"), "{text}");

        // 3. IP-блок Instagram/Facebook: нужен резерв.
        let ip = passport_fixture(
            "np-ip",
            "Ethernet",
            &[
                ("Instagram", BlockerClass::IpBlocked),
                ("Facebook", BlockerClass::IpBlocked),
                ("Яндекс", BlockerClass::OkDirect),
            ],
        );
        let line = passport_summary_line(&ip);
        assert!(line.contains("Заблокировано по IP: 2"), "{line}");
        assert!(
            line.contains("Требует резерв: Instagram, Facebook"),
            "{line}"
        );
        let ip_row = &ip.targets[0];
        assert_eq!(passport_verdict_color(ip_row.verdict), StatusColor::Red);
        assert_eq!(passport_verdict_icon(ip_row.verdict), "✕");
        assert!(
            passport_verdict_text(ip_row.blocker, ip_row.verdict).contains("Заблокировано по IP")
        );

        // 4. DNS-подмена.
        let dns = passport_fixture(
            "np-dns",
            "Wi-Fi 2",
            &[("Discord", BlockerClass::DnsSpoofed)],
        );
        assert!(passport_summary_line(&dns).contains("Требует резерв: нет"));
        let dns_row = &dns.targets[0];
        assert_eq!(passport_verdict_color(dns_row.verdict), StatusColor::Yellow);
        assert!(passport_verdict_text(dns_row.blocker, dns_row.verdict).contains("Проблема DNS"));

        // 5. Сломанный IPv6 + captive portal.
        let v6 = passport_fixture(
            "np-v6",
            "Mobile",
            &[
                ("YouTube", BlockerClass::Ipv6Broken),
                ("Яндекс", BlockerClass::CaptivePortal),
            ],
        );
        assert_eq!(
            passport_verdict_color(v6.targets[0].verdict),
            StatusColor::Yellow
        );
        assert_eq!(
            passport_verdict_color(v6.targets[1].verdict),
            StatusColor::Gray
        );
        assert_eq!(passport_verdict_icon(v6.targets[1].verdict), "?");
        assert_eq!(
            passport_date_ru(&normal.generated_at),
            "2026-12-31 10:05 UTC"
        );
        assert_eq!(passport_date_ru(""), "—");
        assert_eq!(passport_latency_text(Some(95)), "95 мс");
        assert_eq!(passport_latency_text(None), "—");
        assert!(PASSPORT_DISCLAIMER.contains("не аудит всего интернета"));

        let mut passport = crate::model::PassportUi {
            network_label: Some("Wi-Fi Home".to_owned()),
            network_kind: Some(perehod_common::NetworkKind::Wifi),
            report: Some(normal),
            ..Default::default()
        };
        assert_eq!(passport_network_line(&passport), "Wi-Fi Home · Wi-Fi");
        assert!(passport_progress_text(&passport).is_none());
        passport.scan_pending = true;
        assert_eq!(
            passport_progress_text(&passport).as_deref(),
            Some("Проверяем цели…")
        );
        passport.progress = Some(perehod_common::PassportProgressEvent {
            job_id: "j".to_owned(),
            stage: "classify".to_owned(),
            done: 3,
            total: 7,
            percent: 42,
        });
        assert_eq!(
            passport_progress_text(&passport).as_deref(),
            Some("Проверяем 3/7…")
        );
        assert_eq!(
            passport_export_saved_notice(
                r"C:\LAD\Perehod\passport-export.txt",
                perehod_common::PassportExportFormat::Txt
            ),
            r"Паспорт сохранён (txt): C:\LAD\Perehod\passport-export.txt"
        );
    }

    #[test]
    fn diagnose_url_validation_and_custom_site_target() {
        assert_eq!(
            validate_diagnose_url("  https://example.com/path?q=1 ").unwrap(),
            "https://example.com/path?q=1"
        );
        assert_eq!(
            validate_diagnose_url("http://example.com:8080/").unwrap(),
            "http://example.com:8080/"
        );
        assert_eq!(
            validate_diagnose_url("https://[2001:db8::1]/").unwrap(),
            "https://[2001:db8::1]/"
        );
        for bad in [
            "",
            "   ",
            "example.com",
            "ftp://example.com",
            "https://",
            "https://example.com:99999/",
            "https://example.com:abc/",
            "https://exa mple.com/",
            "https://example.com/\npath",
            "https://[2001:db8::1/",
            "https:///path",
        ] {
            assert!(
                validate_diagnose_url(bad).is_err(),
                "URL «{bad}» должен быть отклонён"
            );
        }
        assert_eq!(
            custom_site_diagnose_url(&["instagram.com".to_owned(), "fb.com".to_owned()]),
            Some("https://instagram.com/".to_owned())
        );
        assert_eq!(custom_site_diagnose_url(&[]), None);
        assert!(NETGUARD_EMPTY_TEXT.contains("Снимков пока нет"));
        assert_eq!(UPDATES_PLACEHOLDER_TEXT, "Обновления появятся в M7");
    }

    #[test]
    fn diagnosis_actions_steps_and_support_text() {
        let report = DiagnosisReport::from_verdict(
            "diag-1",
            "service:youtube",
            "service",
            Some("2026-12-31T10:00:00Z".to_owned()),
            "2026-12-31T10:00:05Z",
            perehod_common::RouteSnapshot::default(),
            vec![
                DiagnosisStep {
                    id: "l0_link".to_owned(),
                    title: "Локальная сеть".to_owned(),
                    status: StepStatus::Pass,
                    class: None,
                    detail: "интерфейс поднят".to_owned(),
                    latency_ms: Some(3),
                },
                DiagnosisStep {
                    id: "l4_tls".to_owned(),
                    title: "TLS".to_owned(),
                    status: StepStatus::Fail,
                    class: Some(BlockerClass::SniReset),
                    detail: "соединение сброшено".to_owned(),
                    latency_ms: Some(42),
                },
            ],
            BlockerClass::SniReset,
            vec![perehod_common::Evidence {
                label: "DNS".to_owned(),
                value: "192.0.2.1".to_owned(),
            }],
            None,
        );
        let actions = &report.actions;
        assert_eq!(
            diagnosis_action_button(&actions[0], "service", "service:youtube"),
            DiagnosisActionButton::PickRule {
                service: Some("youtube".to_owned())
            }
        );
        let dns_action = SuggestedAction {
            id: "a".to_owned(),
            title: "Включите DNS-щит".to_owned(),
            kind: "enable_dns_guard".to_owned(),
            payload: None,
        };
        assert_eq!(
            diagnosis_action_button(&dns_action, "url", "https://example.com/••••"),
            DiagnosisActionButton::EnableDnsShield
        );
        let repeat = SuggestedAction {
            id: "r".to_owned(),
            title: "Повторите".to_owned(),
            kind: "repeat_diagnose".to_owned(),
            payload: None,
        };
        assert_eq!(
            diagnosis_action_button(&repeat, "url", "https://example.com/••••"),
            DiagnosisActionButton::Retry
        );
        let other = SuggestedAction {
            id: "o".to_owned(),
            title: "Ничего".to_owned(),
            kind: "none".to_owned(),
            payload: None,
        };
        assert_eq!(
            diagnosis_action_button(&other, "service", "service:youtube"),
            DiagnosisActionButton::None
        );
        let pick_url = SuggestedAction {
            id: "p".to_owned(),
            title: "Подобрать".to_owned(),
            kind: "pick_for_service".to_owned(),
            payload: None,
        };
        assert_eq!(
            diagnosis_action_button(&pick_url, "url", "https://example.com/••••"),
            DiagnosisActionButton::PickRule { service: None }
        );
        assert_eq!(
            diagnosis_pick_label(Some("youtube")),
            "Подобрать правило для YouTube"
        );
        assert_eq!(diagnosis_pick_label(None), "Подобрать правило");

        assert_eq!(diagnosis_step_icon(StepStatus::Pass), "✓");
        assert_eq!(diagnosis_step_icon(StepStatus::Fail), "✕");
        assert_eq!(diagnosis_step_icon(StepStatus::Warn), "!");
        assert_eq!(diagnosis_step_icon(StepStatus::Skip), "–");
        assert_eq!(diagnosis_step_color(StepStatus::Fail), StatusColor::Red);
        assert_eq!(
            diagnosis_step_line(&report.steps[0]),
            "✓ Локальная сеть — интерфейс поднят · 3 мс"
        );
        let text = diagnosis_support_text(&report);
        assert!(text.contains("service:youtube"));
        assert!(text.contains("Сброс TLS (SNI)"));
        assert!(text.contains("[OK]"));
        assert!(text.contains("[ОШИБКА]"));
        assert!(text.contains("DNS: 192.0.2.1"));
        assert!(!text.contains("tg://"));
    }

    #[test]
    fn telegram_smart_and_incident_formatting_helpers() {
        use perehod_common::{IncidentAction, IncidentOutcome};
        let health = TelegramCfHealth::from_results(
            Some("2026-12-31T10:00:00Z".to_owned()),
            vec![
                TelegramCfHostCheck {
                    host: "kws2.example.com".to_owned(),
                    ok: true,
                    latency_ms: Some(95),
                    error: None,
                },
                TelegramCfHostCheck {
                    host: "kws4.example.com".to_owned(),
                    ok: false,
                    latency_ms: Some(3000),
                    error: Some("таймаут".to_owned()),
                },
            ],
        );
        assert_eq!(
            telegram_cf_verdict_color(health.verdict),
            StatusColor::Yellow
        );
        assert_eq!(
            telegram_cf_host_line(&health.hosts[0]),
            "✓ kws2.example.com · 95 мс"
        );
        assert_eq!(
            telegram_cf_host_line(&health.hosts[1]),
            "✕ kws4.example.com · таймаут"
        );
        assert!(telegram_cf_health_line(&health).contains("1 из 2"));

        let status = perehod_common::build_telegram_smart_status(
            &TelegramStatusView {
                state: TelegramBridgeState::Running { pid: 1, port: 1443 },
                port: 1443,
                secret_configured: true,
                client_stats: Some(TelegramClientStats {
                    total: 3,
                    active: 2,
                    cf: 2,
                    ..TelegramClientStats::default()
                }),
                client_seen: true,
            },
            Some(&health),
            Some("example.com".to_owned()),
            true,
        );
        assert_eq!(telegram_smart_color(&status), StatusColor::Green);

        let incident = IncidentSummaryView {
            id: "incident-20261231T100000Z.json".to_owned(),
            at: "2026-12-31T10:00:00Z".to_owned(),
            action: IncidentAction::CanaryFailure,
            outcome: IncidentOutcome::SwitchedStandby,
            active_strategy: Some("general".to_owned()),
            candidate: None,
            network_id: None,
        };
        let line = format_incident_summary(&incident);
        assert!(line.contains("Провал канарейки"));
        assert!(line.contains("переключились на резерв"));
        assert!(line.contains("стратегия general"));
    }
}
