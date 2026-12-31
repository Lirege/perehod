//! Чистая модель представления экранов Perehod UI (без egui и WinAPI).
//!
//! Преобразует `GetStateResult`, события и элементы состояния в русские
//! подписи, строки и цвета статуса; тестируется без открытия окна.

use perehod_common::{
    BlockerClass, CoreState, CustomSiteKind, CustomSitePreset, EngineProcessStatus, EngineStatus,
    GetStateResult, HealthSummary, LogLevel, Mode, PickProgress, PickProgressState, ProbeClass,
    ProbeRecord, ProbeResult, QuicPolicy, ServiceRoute, ServiceRuntime, ServiceStateView,
    SubscriptionStatusView, TelegramBridgeState, TelegramClientStats, TelegramStatusView,
    ToastLevel,
};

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
    pub const ALL: [Tab; 5] = [
        Tab::Status,
        Tab::Services,
        Tab::Telegram,
        Tab::Diagnostics,
        Tab::Settings,
    ];

    /// Русский заголовок вкладки.
    pub fn title(self) -> &'static str {
        match self {
            Self::Status => "Статус",
            Self::Services => "Сервисы",
            Self::Telegram => "Telegram",
            Self::Diagnostics => "Диагностика",
            Self::Settings => "Настройки",
        }
    }
}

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
        }
    }

    #[test]
    fn tab_titles_cover_all_tabs() {
        let titles: Vec<&str> = Tab::ALL.iter().map(|tab| tab.title()).collect();
        assert_eq!(
            titles,
            vec!["Статус", "Сервисы", "Telegram", "Диагностика", "Настройки"]
        );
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
}
