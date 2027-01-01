//! Модели Главной (M6.1): сценарии, чипы сервисов, «Проверка сайтов», лента
//! событий, мастер первого запуска (онбординг) и экспорт профиля для телефона.
//!
//! Здесь только данные и чистые переходы состояний; ввод-вывод и IPC —
//! в `ipc_client.rs`/`app.rs`. Секреты в модели не хранятся: для экспорта
//! для телефона хранятся только путь и метаданные.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use perehod_common::{
    BlockerClass, DiagnosisReport, ProbeClass, ProbeResult, ScenarioApplyResult, ScenarioPreview,
    ScenarioView, ToastLevel,
};

/// Максимальное число записей ленты «Последнее» на Главной.
pub const MAX_HOME_EVENTS: usize = 8;
/// Сколько записей ленты показывается на Главной.
pub const HOME_EVENTS_SHOWN: usize = 5;

/// Запись ленты «Последнее» (человеческая формулировка, без сырого лога).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeEvent {
    /// Уровень события (цвет точки).
    pub level: ToastLevel,
    /// Текст события.
    pub text: String,
}

/// Вердикт диагностики сервиса (для карточки чипа на Главной).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDiagnosis {
    /// Класс блокировки.
    pub verdict: BlockerClass,
    /// Готовый русский текст вердикта.
    pub verdict_text_ru: String,
}

/// Цель последовательной «Проверки сайтов».
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SiteCheckTarget {
    /// Встроенный сервис (`probe_service`).
    Service(String),
    /// Свой сайт/приложение (`custom_sites.probe`).
    CustomSite(String),
}

impl SiteCheckTarget {
    /// Ключ результата в `SiteCheckUi::results`.
    pub fn key(&self) -> String {
        match self {
            Self::Service(id) => format!("svc:{id}"),
            Self::CustomSite(id) => format!("site:{id}"),
        }
    }
}

/// Состояние строки «Проверки сайтов».
#[derive(Debug, Clone, PartialEq, Default)]
pub enum SiteCheckState {
    /// Ещё не проверялся.
    #[default]
    Idle,
    /// Проверяется прямо сейчас.
    Checking,
    /// Успех: задержка и (для видео) скорость.
    Ok {
        /// Задержка, мс.
        latency_ms: u32,
        /// Скорость, Мбит/с (если есть).
        mbps: Option<f64>,
    },
    /// Провал с классом ошибки.
    Failed {
        /// Класс сбоя пробы.
        class: Option<ProbeClass>,
        /// Задержка до сбоя, мс.
        latency_ms: u32,
    },
    /// Сервис выключен — не проверяем.
    Disabled,
    /// Ошибка команды (сеть/IPC).
    Error(String),
}

/// Результат строки «Проверки сайтов» с давностью.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SiteCheckEntry {
    /// Состояние проверки.
    pub state: SiteCheckState,
    /// Момент получения результата.
    pub checked_at: Option<Instant>,
}

/// Состояние виджета «Проверка сайтов».
#[derive(Debug, Clone, Default)]
pub struct SiteCheckUi {
    /// Идёт ли последовательная проверка.
    pub running: bool,
    /// Очередь целей.
    pub queue: VecDeque<SiteCheckTarget>,
    /// Текущая цель в полёте.
    pub pending: Option<SiteCheckTarget>,
    /// Результаты по ключу цели (`svc:<id>` / `site:<id>`).
    pub results: HashMap<String, SiteCheckEntry>,
    /// Флаг «последняя проверка только что завершилась» (для тоста).
    pub just_finished: bool,
}

impl SiteCheckUi {
    /// Запускает проверку списка целей (сбрасывает прежние результаты).
    pub fn start(&mut self, targets: Vec<SiteCheckTarget>) {
        self.results.clear();
        self.queue = targets.into_iter().collect();
        self.pending = None;
        self.just_finished = false;
        self.running = !self.queue.is_empty();
    }

    /// Берёт следующую цель для отправки команды (не более одной в полёте).
    pub fn take_next(&mut self) -> Option<SiteCheckTarget> {
        if !self.running || self.pending.is_some() {
            return None;
        }
        let target = self.queue.pop_front()?;
        self.results.insert(
            target.key(),
            SiteCheckEntry {
                state: SiteCheckState::Checking,
                checked_at: None,
            },
        );
        self.pending = Some(target.clone());
        Some(target)
    }

    fn finish(&mut self, target: SiteCheckTarget, state: SiteCheckState) -> bool {
        self.results.insert(
            target.key(),
            SiteCheckEntry {
                state,
                checked_at: Some(Instant::now()),
            },
        );
        self.pending = None;
        if self.queue.is_empty() {
            if self.running {
                self.just_finished = true;
            }
            self.running = false;
        }
        true
    }

    /// Применяет результат `probe_service` для сервиса (если он сейчас проверяется).
    pub fn on_service_probe(&mut self, service_id: &str, result: &ProbeResult) -> bool {
        let target = SiteCheckTarget::Service(service_id.to_owned());
        if self.pending.as_ref() != Some(&target) {
            return false;
        }
        let state = match result {
            ProbeResult::Ok {
                latency_ms, mbps, ..
            } => SiteCheckState::Ok {
                latency_ms: *latency_ms,
                mbps: mbps.filter(|value| value.is_finite()).map(f64::from),
            },
            ProbeResult::Fail { class, latency_ms } => SiteCheckState::Failed {
                class: Some(*class),
                latency_ms: *latency_ms,
            },
            ProbeResult::Unknown => SiteCheckState::Failed {
                class: None,
                latency_ms: 0,
            },
        };
        self.finish(target, state)
    }

    /// Применяет результат `custom_sites.probe` для своего сайта.
    pub fn on_custom_probe(&mut self, site_id: &str, result: &ProbeResult) -> bool {
        let target = SiteCheckTarget::CustomSite(site_id.to_owned());
        if self.pending.as_ref() != Some(&target) {
            return false;
        }
        let state = match result {
            ProbeResult::Ok {
                latency_ms, mbps, ..
            } => SiteCheckState::Ok {
                latency_ms: *latency_ms,
                mbps: mbps.filter(|value| value.is_finite()).map(f64::from),
            },
            ProbeResult::Fail { class, latency_ms } => SiteCheckState::Failed {
                class: Some(*class),
                latency_ms: *latency_ms,
            },
            ProbeResult::Unknown => SiteCheckState::Failed {
                class: None,
                latency_ms: 0,
            },
        };
        self.finish(target, state)
    }

    /// Текущая цель завершилась ошибкой команды (мягко, без зависания очереди).
    pub fn fail_pending(&mut self, message: &str) -> bool {
        let Some(target) = self.pending.take() else {
            return false;
        };
        self.results.insert(
            target.key(),
            SiteCheckEntry {
                state: SiteCheckState::Error(message.to_owned()),
                checked_at: Some(Instant::now()),
            },
        );
        if self.queue.is_empty() {
            if self.running {
                self.just_finished = true;
            }
            self.running = false;
        }
        true
    }

    /// Результат строки по ключу `svc:<id>` / `site:<id>`.
    pub fn entry(&self, key: &str) -> Option<&SiteCheckEntry> {
        self.results.get(key)
    }

    /// Забирает флаг завершения (для одноразового тоста).
    pub fn take_just_finished(&mut self) -> bool {
        std::mem::take(&mut self.just_finished)
    }
}

/// Состояние Главной (сценарии, чипы, события, сеть, проверка сайтов).
#[derive(Debug, Clone)]
pub struct HomeUi {
    /// Сценарии из `scenarios.list`.
    pub scenarios: Vec<ScenarioView>,
    /// Загружен ли список сценариев.
    pub scenarios_loaded: bool,
    /// Идёт запрос `scenarios.list`.
    pub scenarios_loading: bool,
    /// Ошибка загрузки списка сценариев (мягко, inline).
    pub scenarios_error: Option<String>,
    /// Текущий сценарий (`config.scenario`).
    pub current_scenario: Option<String>,
    /// Предыдущий сценарий (для «Вернуть …» после «Напрямую»).
    pub previous_scenario: Option<String>,
    /// Открытая модалка предпросмотра сценария.
    pub scenario_preview: Option<ScenarioPreview>,
    /// Идёт запрос `scenarios.preview` для id.
    pub preview_loading_id: Option<String>,
    /// Ошибка предпросмотра сценария.
    pub preview_error: Option<String>,
    /// Идёт `scenarios.apply` для id.
    pub apply_pending: Option<String>,
    /// Ошибка применения сценария.
    pub apply_error: Option<String>,
    /// Открытая карточка сервиса (id сервиса).
    pub service_popover: Option<String>,
    /// Идёт `diagnose` для сервиса (id).
    pub service_diagnose_pending: Option<String>,
    /// Последние вердикты диагностики сервисов.
    pub service_diagnoses: HashMap<String, ServiceDiagnosis>,
    /// Лента «Последнее» (новые в начале, ≤ [`MAX_HOME_EVENTS`]).
    pub events: VecDeque<HomeEvent>,
    /// Название текущего сетевого профиля (из `network_profiles`).
    pub network_label: Option<String>,
    /// Загружены ли сетевые профили.
    pub network_profiles_loaded: bool,
    /// Идёт запрос `network_profiles`.
    pub network_profiles_loading: bool,
    /// Виджет «Проверка сайтов».
    pub site_check: SiteCheckUi,
    /// Развёрнута ли секция «Проверка сайтов» на Главной.
    pub site_check_open: bool,
}

impl Default for HomeUi {
    fn default() -> Self {
        Self {
            scenarios: Vec::new(),
            scenarios_loaded: false,
            scenarios_loading: false,
            scenarios_error: None,
            current_scenario: None,
            previous_scenario: None,
            scenario_preview: None,
            preview_loading_id: None,
            preview_error: None,
            apply_pending: None,
            apply_error: None,
            service_popover: None,
            service_diagnose_pending: None,
            service_diagnoses: HashMap::new(),
            events: VecDeque::new(),
            network_label: None,
            network_profiles_loaded: false,
            network_profiles_loading: false,
            site_check: SiteCheckUi::default(),
            site_check_open: true,
        }
    }
}

impl HomeUi {
    /// Добавляет человеческую запись в ленту «Последнее» (без спама: одинаковые
    /// подряд идущие записи не дублируются).
    pub fn push_event(&mut self, level: ToastLevel, text: impl Into<String>) {
        let text = text.into();
        if text.trim().is_empty() {
            return;
        }
        if self.events.front().is_some_and(|last| last.text == text) {
            return;
        }
        self.events.push_front(HomeEvent { level, text });
        self.events.truncate(MAX_HOME_EVENTS);
    }

    /// Применяет `scenarios.list`.
    pub fn apply_scenarios_list(&mut self, result: perehod_common::ScenariosListResult) {
        self.scenarios = result.scenarios;
        self.current_scenario = Some(result.current);
        self.previous_scenario = result.previous;
        self.scenarios_loaded = true;
        self.scenarios_loading = false;
        self.scenarios_error = None;
    }

    /// Ошибка загрузки сценариев (показывается inline с «Повторить»).
    pub fn apply_scenarios_error(&mut self, message: String) {
        self.scenarios_loaded = true;
        self.scenarios_loading = false;
        self.scenarios_error = Some(message);
    }

    /// Запрос `scenarios.preview` отправлен.
    pub fn mark_preview_sent(&mut self, id: &str) {
        self.preview_loading_id = Some(id.to_owned());
        self.preview_error = None;
        self.apply_error = None;
    }

    /// Применяет `scenarios.preview`.
    pub fn apply_scenario_preview(&mut self, preview: ScenarioPreview) {
        self.preview_loading_id = None;
        self.preview_error = None;
        self.scenario_preview = Some(preview);
    }

    /// Ошибка предпросмотра сценария.
    pub fn apply_scenario_preview_error(&mut self, message: String) {
        self.preview_loading_id = None;
        self.preview_error = Some(message);
    }

    /// Закрывает модалку предпросмотра.
    pub fn close_scenario_preview(&mut self) {
        self.scenario_preview = None;
        self.preview_error = None;
    }

    /// Запрос `scenarios.apply` отправлен.
    pub fn mark_scenario_apply_sent(&mut self, id: &str) {
        self.apply_pending = Some(id.to_owned());
        self.apply_error = None;
        self.preview_error = None;
    }

    /// Применяет `scenarios.apply`: закрывает модалку, обновляет текущий/прошлый
    /// сценарий и возвращает уведомление об итоге.
    pub fn apply_scenario_apply(&mut self, result: ScenarioApplyResult) -> (ToastLevel, String) {
        self.apply_pending = None;
        self.apply_error = None;
        self.preview_loading_id = None;
        self.preview_error = None;
        self.scenario_preview = None;
        self.current_scenario = Some(result.current.clone());
        self.previous_scenario = result.previous.clone();
        let text = crate::view_model::scenario_apply_notice(&result);
        (ToastLevel::Info, text)
    }

    /// Ошибка применения сценария (inline + toast).
    pub fn apply_scenario_apply_error(&mut self, message: String) {
        self.apply_pending = None;
        self.apply_error = Some(message);
    }

    /// Синхронизирует текущий/прошлый сценарий из `get_state`.
    pub fn sync_scenario_from_state(&mut self, scenario: &str, previous: Option<&str>) {
        if !scenario.trim().is_empty() {
            self.current_scenario = Some(scenario.to_owned());
        }
        self.previous_scenario = previous.map(str::to_owned);
    }

    /// Применяет `network_profiles` (только название текущей сети).
    pub fn apply_network_profiles(&mut self, current_label: Option<String>) {
        self.network_label = current_label;
        self.network_profiles_loaded = true;
        self.network_profiles_loading = false;
    }

    /// Ошибка загрузки сетевых профилей (мягко).
    pub fn apply_network_profiles_error(&mut self) {
        self.network_profiles_loaded = true;
        self.network_profiles_loading = false;
    }
}

/// Метаданные сохранённого профиля для телефона (без содержимого/секретов).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileExportInfo {
    /// Полный путь к сохранённому файлу.
    pub path: String,
    /// Имя файла (`perehod-mobile.json`).
    pub filename: String,
    /// Число серверов подписки в профиле.
    pub servers_count: u32,
    /// Число proxy-доменов в профиле.
    pub proxy_domains_count: u32,
}

/// Состояние экспорта профиля для телефона.
#[derive(Debug, Clone, Default)]
pub struct MobileExportUi {
    /// Открыта модалка подтверждения (с предупреждением о секретах).
    pub confirm_open: bool,
    /// Идёт `mobile.export_profile`.
    pub pending: bool,
    /// Ошибка экспорта/записи (показывается inline в Настройках).
    pub error: Option<String>,
    /// Результат последнего успешного экспорта (только метаданные/путь).
    pub result: Option<MobileExportInfo>,
}

impl MobileExportUi {
    /// Открывает подтверждение (если не идёт экспорт).
    pub fn open_confirm(&mut self) {
        if !self.pending {
            self.confirm_open = true;
            self.error = None;
        }
    }

    /// Закрывает подтверждение.
    pub fn close_confirm(&mut self) {
        self.confirm_open = false;
    }

    /// Экспорт отправлен.
    pub fn mark_sent(&mut self) {
        self.pending = true;
        self.confirm_open = false;
        self.error = None;
    }

    /// Успешный экспорт: сохраняем только метаданные и путь.
    pub fn apply_success(&mut self, info: MobileExportInfo) -> String {
        self.pending = false;
        self.confirm_open = false;
        self.error = None;
        let path = info.path.clone();
        self.result = Some(info);
        crate::view_model::mobile_export_success_notice(&path)
    }

    /// Ошибка экспорта (`Forbidden`/`BadRequest`/запись файла).
    pub fn apply_error(&mut self, message: String) -> String {
        self.pending = false;
        self.confirm_open = false;
        self.error = Some(message.clone());
        crate::view_model::mobile_export_error_notice(&message)
    }
}

// ---------------------------------------------------------------------------
// Онбординг (мастер первого запуска)
// ---------------------------------------------------------------------------

/// Сервисы, которые последовательно проверяются `diagnose` на шаге 2 мастера.
pub const ONBOARDING_CHECK_SERVICES: [&str; 4] = ["youtube", "discord", "telegram", "instagram"];
/// Сценарии, предлагаемые в мастере (в порядке показа).
pub const ONBOARDING_SCENARIO_IDS: [&str; 5] = ["auto", "streaming", "games", "telegram", "work"];

/// Шаг мастера первого запуска.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnboardingStep {
    /// Шаг 1: знакомство.
    #[default]
    Intro,
    /// Шаг 2: проверка сети (`diagnose` для YouTube/Discord/Telegram/Instagram).
    Checking,
    /// Шаг 3: рекомендация и выбор сценария.
    Recommendation,
    /// Шаг 4: что будет включено.
    Summary,
    /// Шаг 5: первый запуск/включение защиты.
    FirstRun,
    /// Шаг 6: подсказка про Telegram.
    Telegram,
}

/// Статус проверки сервиса на шаге 2.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckStatus {
    /// Ещё не запрашивалась.
    Idle,
    /// В очереди.
    Queued,
    /// Выполняется.
    Running,
    /// Готово: отчёт диагностики.
    Done(Box<DiagnosisReport>),
    /// Не удалось проверить (мягкая ошибка).
    Failed(String),
}

impl CheckStatus {
    /// Завершена ли проверка (успешно или с ошибкой).
    pub fn is_finished(&self) -> bool {
        matches!(self, Self::Done(_) | Self::Failed(_))
    }

    /// Отчёт диагностики, если проверка прошла.
    pub fn report(&self) -> Option<&DiagnosisReport> {
        match self {
            Self::Done(report) => Some(report.as_ref()),
            _ => None,
        }
    }
}

/// Этап первого запуска (шаг 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnboardingRunStage {
    /// Ещё не запускали.
    #[default]
    Idle,
    /// Применяем выбранный сценарий (`scenarios.apply`).
    ApplyingScenario,
    /// Включаем режим auto (`set_mode auto`).
    EnablingMode,
    /// Ждём завершения подбора/запуска ядра.
    WaitingPick,
    /// Проверяем сервисы (`probe_service`).
    Probing,
    /// Всё завершено (успех или честный список с ошибками).
    Done,
    /// Ошибка запуска (сеть/подбор) — нужна кнопка «Повторить».
    Failed,
}

/// Команда, которую `UiModel::onboarding_poll` просит отправить `app.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingCommand {
    /// `diagnose { service }` для проверки сети.
    SendDiagnose(String),
    /// `scenarios.apply { id }`.
    SendApplyScenario(String),
    /// `set_mode auto`.
    SendSetModeAuto,
    /// `probe_service { id }` для итоговой проверки.
    SendProbe(String),
}

/// Результат итоговой пробы сервиса на шаге 5.
#[derive(Debug, Clone, PartialEq)]
pub struct OnboardingProbeResult {
    /// Идентификатор сервиса.
    pub service: String,
    /// Результат пробы (если команда ответила).
    pub result: Option<ProbeResult>,
    /// Ошибка команды (если не удалось проверить).
    pub error: Option<String>,
}

/// Состояние мастера первого запуска.
#[derive(Debug, Clone)]
pub struct OnboardingUi {
    /// Открыт ли мастер (модальное окно).
    pub open: bool,
    /// Текущий шаг.
    pub step: OnboardingStep,
    /// Выбранный сценарий (по умолчанию `auto`).
    pub selected_scenario: String,
    /// Статусы проверок шага 2 (в порядке [`ONBOARDING_CHECK_SERVICES`]).
    pub checks: Vec<(String, CheckStatus)>,
    /// Сервис, для которого сейчас выполняется `diagnose`.
    pub check_running: Option<String>,
    /// Этап первого запуска.
    pub run_stage: OnboardingRunStage,
    /// Мягкая ошибка/итог первого запуска.
    pub run_error: Option<String>,
    /// Идёт `scenarios.apply` в рамках мастера.
    pub apply_in_flight: bool,
    /// Момент отправки `set_mode auto` (для грейс-периода ожидания подбора).
    pub mode_sent_at: Option<Instant>,
    /// Идентификатор задачи подбора, известный до старта (старый `pick` не считается).
    pub pick_baseline: Option<String>,
    /// Очередь итоговых проб.
    pub probe_queue: VecDeque<String>,
    /// Сервис, для которого сейчас идёт `probe_service`.
    pub probe_running: Option<String>,
    /// Результаты итоговых проб.
    pub probed: Vec<OnboardingProbeResult>,
}

impl Default for OnboardingUi {
    fn default() -> Self {
        Self {
            open: false,
            step: OnboardingStep::Intro,
            selected_scenario: "auto".to_owned(),
            checks: fresh_checks(),
            check_running: None,
            run_stage: OnboardingRunStage::Idle,
            run_error: None,
            apply_in_flight: false,
            mode_sent_at: None,
            pick_baseline: None,
            probe_queue: VecDeque::new(),
            probe_running: None,
            probed: Vec::new(),
        }
    }
}

fn fresh_checks() -> Vec<(String, CheckStatus)> {
    ONBOARDING_CHECK_SERVICES
        .iter()
        .map(|id| ((*id).to_owned(), CheckStatus::Idle))
        .collect()
}

impl OnboardingUi {
    /// Открывает мастер заново с первого шага (кнопка «Мастер настройки»).
    pub fn reopen(&mut self) {
        self.open = true;
        self.step = OnboardingStep::Intro;
        self.selected_scenario = "auto".to_owned();
        self.checks = fresh_checks();
        self.check_running = None;
        self.reset_run();
    }

    /// Сбрасывает состояние первого запуска.
    pub fn reset_run(&mut self) {
        self.run_stage = OnboardingRunStage::Idle;
        self.run_error = None;
        self.apply_in_flight = false;
        self.mode_sent_at = None;
        self.pick_baseline = None;
        self.probe_queue.clear();
        self.probe_running = None;
        self.probed.clear();
    }

    /// Переход «Начать»: шаг проверки сети и очередь `diagnose`.
    pub fn start_checks(&mut self) {
        self.step = OnboardingStep::Checking;
        self.reset_checks();
    }

    /// Перезапуск проверок («Повторить»).
    pub fn reset_checks(&mut self) {
        self.checks = fresh_checks();
        for (_, status) in &mut self.checks {
            *status = CheckStatus::Queued;
        }
        self.check_running = None;
    }

    /// Берёт следующий сервис из очереди проверок.
    pub fn take_next_check(&mut self) -> Option<String> {
        if self.check_running.is_some() {
            return None;
        }
        for (id, status) in &mut self.checks {
            if *status == CheckStatus::Queued {
                *status = CheckStatus::Running;
                self.check_running = Some(id.clone());
                return Some(id.clone());
            }
        }
        None
    }

    /// Применяет отчёт `diagnose` к проверке сервиса.
    pub fn apply_check_report(&mut self, service: &str, report: DiagnosisReport) {
        if let Some((_, status)) = self.checks.iter_mut().find(|(id, _)| id == service) {
            *status = CheckStatus::Done(Box::new(report));
        }
        if self.check_running.as_deref() == Some(service) {
            self.check_running = None;
        }
    }

    /// Ошибка `diagnose` для сервиса (мягко: «не удалось проверить»).
    pub fn fail_check(&mut self, service: &str, _message: &str) {
        if let Some((_, status)) = self.checks.iter_mut().find(|(id, _)| id == service) {
            *status = CheckStatus::Failed("не удалось проверить".to_owned());
        }
        if self.check_running.as_deref() == Some(service) {
            self.check_running = None;
        }
    }

    /// Все ли проверки шага 2 завершены (успешно или с ошибкой).
    pub fn checks_finished(&self) -> bool {
        self.check_running.is_none() && self.checks.iter().all(|(_, status)| status.is_finished())
    }

    /// Сколько проверок уже завершено.
    pub fn checks_done_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|(_, status)| status.is_finished())
            .count()
    }

    /// Всего проверок шага 2.
    pub fn checks_total(&self) -> usize {
        self.checks.len()
    }

    /// Отчёты успешных проверок (в порядке сервисов).
    pub fn reports(&self) -> Vec<&DiagnosisReport> {
        self.checks
            .iter()
            .filter_map(|(_, status)| status.report())
            .collect()
    }

    /// Число неудавшихся проверок.
    pub fn failed_check_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|(_, status)| matches!(status, CheckStatus::Failed(_)))
            .count()
    }

    /// Вердикт проверки сервиса (если проверка прошла).
    pub fn verdict_for(&self, service: &str) -> Option<BlockerClass> {
        self.checks
            .iter()
            .find(|(id, _)| id == service)
            .and_then(|(_, status)| status.report())
            .map(|report| report.verdict)
    }

    /// Выбор сценария на шаге 3.
    pub fn select_scenario(&mut self, id: &str) {
        if ONBOARDING_SCENARIO_IDS.contains(&id) {
            self.selected_scenario = id.to_owned();
        }
    }

    /// Шаг 3 → шаг 4 («Далее»).
    pub fn confirm_recommendation(&mut self) {
        if self.step == OnboardingStep::Recommendation {
            self.step = OnboardingStep::Summary;
        }
    }

    /// Шаг 4 → шаг 3 («Назад»).
    pub fn back_to_recommendation(&mut self) {
        if self.step == OnboardingStep::Summary {
            self.step = OnboardingStep::Recommendation;
        }
    }

    /// Начинает первый запуск (шаг 5): сценарий и режим.
    pub fn begin_first_run(&mut self, needs_scenario_apply: bool, pick_baseline: Option<String>) {
        self.step = OnboardingStep::FirstRun;
        self.run_error = None;
        self.apply_in_flight = false;
        self.mode_sent_at = None;
        self.pick_baseline = pick_baseline;
        self.probe_queue.clear();
        self.probe_running = None;
        self.probed.clear();
        self.run_stage = if needs_scenario_apply {
            OnboardingRunStage::ApplyingScenario
        } else {
            OnboardingRunStage::EnablingMode
        };
    }

    /// Сценарий применён (успешно или мягко с ошибкой) — переходим к включению режима.
    pub fn scenario_step_done(&mut self) {
        self.apply_in_flight = false;
        if self.run_stage == OnboardingRunStage::ApplyingScenario {
            self.run_stage = OnboardingRunStage::EnablingMode;
        }
    }

    /// Режим включён: переходим к ожиданию ядра/подбора.
    pub fn mode_step_started(&mut self, now: Instant) {
        self.run_stage = OnboardingRunStage::WaitingPick;
        self.mode_sent_at = Some(now);
    }

    /// Запускает очередь итоговых проб (или сразу завершает, если проверять нечего).
    pub fn begin_probes(&mut self, services: Vec<String>) {
        self.probed.clear();
        self.probe_running = None;
        self.probe_queue = services.into_iter().collect();
        if self.probe_queue.is_empty() {
            self.run_stage = OnboardingRunStage::Done;
        } else {
            self.run_stage = OnboardingRunStage::Probing;
        }
    }

    /// Берёт следующую итоговую пробу.
    pub fn take_next_probe(&mut self) -> Option<String> {
        if self.probe_running.is_some() {
            return None;
        }
        let service = self.probe_queue.pop_front()?;
        self.probe_running = Some(service.clone());
        Some(service)
    }

    /// Применяет результат итоговой пробы `probe_service`.
    pub fn on_probe_result(&mut self, service: &str, result: ProbeResult) -> bool {
        if self.probe_running.as_deref() != Some(service) {
            return false;
        }
        self.probed.push(OnboardingProbeResult {
            service: service.to_owned(),
            result: Some(result),
            error: None,
        });
        self.probe_running = None;
        if self.probe_queue.is_empty() {
            self.run_stage = OnboardingRunStage::Done;
        }
        true
    }

    /// Ошибка команды итоговой пробы (честно показываем в итоге).
    pub fn on_probe_error(&mut self, service: &str, message: &str) -> bool {
        if self.probe_running.as_deref() != Some(service) {
            return false;
        }
        self.probed.push(OnboardingProbeResult {
            service: service.to_owned(),
            result: None,
            error: Some(message.to_owned()),
        });
        self.probe_running = None;
        if self.probe_queue.is_empty() {
            self.run_stage = OnboardingRunStage::Done;
        }
        true
    }

    /// Первый запуск завершился ошибкой (подбор не удался/ядро не запустилось).
    pub fn fail_run(&mut self, message: impl Into<String>) {
        self.run_stage = OnboardingRunStage::Failed;
        self.run_error = Some(message.into());
        self.probe_queue.clear();
        self.probe_running = None;
    }

    /// Успешно ли прошли все итоговые пробы (для итоговой строки «Готово: …»).
    pub fn probe_succeeded(&self) -> bool {
        !self.probed.is_empty()
            && self.probed.iter().all(|entry| {
                entry.error.is_none() && matches!(entry.result, Some(ProbeResult::Ok { .. }))
            })
    }

    /// Сервисы, которые успешно работают по итогам проб.
    pub fn working_services(&self) -> Vec<String> {
        self.probed
            .iter()
            .filter(|entry| {
                entry.error.is_none() && matches!(entry.result, Some(ProbeResult::Ok { .. }))
            })
            .map(|entry| entry.service.clone())
            .collect()
    }

    /// Сервисы, которые не прошли итоговую проверку.
    pub fn failing_services(&self) -> Vec<String> {
        self.probed
            .iter()
            .filter(|entry| {
                !(entry.error.is_none() && matches!(entry.result, Some(ProbeResult::Ok { .. })))
            })
            .map(|entry| entry.service.clone())
            .collect()
    }

    /// Связь со службой потеряна: активный первый запуск мягко завершается ошибкой.
    pub fn on_disconnected(&mut self) {
        self.apply_in_flight = false;
        if self.open
            && self.step == OnboardingStep::FirstRun
            && matches!(
                self.run_stage,
                OnboardingRunStage::ApplyingScenario
                    | OnboardingRunStage::EnablingMode
                    | OnboardingRunStage::WaitingPick
                    | OnboardingRunStage::Probing
            )
        {
            self.fail_run("Связь со службой потеряна — нажмите «Повторить»");
        }
    }

    /// Ошибки проверок (для повтора).
    pub fn has_failed_checks(&self) -> bool {
        self.failed_check_count() > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{CoreState, Mode, ScenarioApplyResult, ScenarioPreview};

    fn scenario_view(id: &str, name: &str) -> ScenarioView {
        ScenarioView {
            id: id.to_owned(),
            name: name.to_owned(),
            description: format!("описание {id}"),
            mode: Mode::Auto,
            enabled_services: vec!["youtube".to_owned()],
            telegram_enabled: true,
            quic_policy: Default::default(),
            is_direct: false,
            notes: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    fn preview(id: &str, name: &str) -> ScenarioPreview {
        ScenarioPreview {
            scenario: scenario_view(id, name),
            mode_change: None,
            services_enable: vec!["discord".to_owned()],
            services_disable: Vec::new(),
            telegram_enabled_change: None,
            quic_policy_change: None,
            scenario_change: None,
            app_filter_change: None,
            preserved_note: perehod_common::SCENARIO_PRESERVED_NOTE.to_owned(),
            notes: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    #[test]
    fn home_events_deduplicate_and_cap() {
        let mut home = HomeUi::default();
        home.push_event(ToastLevel::Info, "Первое");
        home.push_event(ToastLevel::Info, "Первое");
        assert_eq!(home.events.len(), 1);
        for index in 0..20 {
            home.push_event(ToastLevel::Info, format!("Событие {index}"));
        }
        assert_eq!(home.events.len(), MAX_HOME_EVENTS);
        assert_eq!(home.events.front().unwrap().text, "Событие 19");
        home.push_event(ToastLevel::Error, "   ");
        assert_eq!(home.events.len(), MAX_HOME_EVENTS);
    }

    #[test]
    fn scenarios_flow_list_preview_apply_and_errors() {
        let mut home = HomeUi {
            scenarios_loading: true,
            ..HomeUi::default()
        };
        home.apply_scenarios_list(perehod_common::ScenariosListResult {
            scenarios: vec![
                scenario_view("auto", "Авто"),
                scenario_view("direct", "Напрямую"),
            ],
            current: "auto".to_owned(),
            previous: None,
        });
        assert!(home.scenarios_loaded);
        assert!(!home.scenarios_loading);
        assert_eq!(home.current_scenario.as_deref(), Some("auto"));
        assert_eq!(home.scenarios.len(), 2);

        home.mark_preview_sent("games");
        assert_eq!(home.preview_loading_id.as_deref(), Some("games"));
        home.apply_scenario_preview(preview("games", "Игры"));
        assert!(home.preview_loading_id.is_none());
        assert!(home.scenario_preview.is_some());
        home.close_scenario_preview();
        assert!(home.scenario_preview.is_none());

        // Ошибка предпросмотра показывается inline, модалка не открывается.
        home.apply_scenario_preview_error("сценарий не найден".to_owned());
        assert!(home.scenario_preview.is_none());
        assert_eq!(home.preview_error.as_deref(), Some("сценарий не найден"));

        // Применение: current/previous обновляются, модалка закрывается, тост.
        home.apply_scenario_preview(preview("direct", "Напрямую"));
        home.mark_scenario_apply_sent("direct");
        assert_eq!(home.apply_pending.as_deref(), Some("direct"));
        let (level, text) = home.apply_scenario_apply(ScenarioApplyResult {
            current: "direct".to_owned(),
            previous: Some("auto".to_owned()),
            changed: true,
            preview: preview("direct", "Напрямую"),
        });
        assert_eq!(level, ToastLevel::Info);
        assert!(text.contains("Напрямую") && text.contains("применён"));
        assert!(home.scenario_preview.is_none());
        assert!(home.apply_pending.is_none());
        assert_eq!(home.current_scenario.as_deref(), Some("direct"));
        assert_eq!(home.previous_scenario.as_deref(), Some("auto"));

        // Повторное применение без изменений — «изменений нет».
        let (_, text) = home.apply_scenario_apply(ScenarioApplyResult {
            current: "direct".to_owned(),
            previous: Some("auto".to_owned()),
            changed: false,
            preview: preview("direct", "Напрямую"),
        });
        assert!(text.contains("изменений нет"), "{text}");

        home.mark_scenario_apply_sent("broken");
        home.apply_scenario_apply_error("сценарий не найден".to_owned());
        assert!(home.apply_pending.is_none());
        assert_eq!(home.apply_error.as_deref(), Some("сценарий не найден"));

        home.sync_scenario_from_state("streaming", None);
        assert_eq!(home.current_scenario.as_deref(), Some("streaming"));
        assert!(home.previous_scenario.is_none());
        home.sync_scenario_from_state("direct", Some("streaming"));
        assert_eq!(home.previous_scenario.as_deref(), Some("streaming"));
    }

    #[test]
    fn site_check_queue_is_sequential_and_handles_results_and_errors() {
        let mut check = SiteCheckUi::default();
        check.start(vec![
            SiteCheckTarget::Service("youtube".to_owned()),
            SiteCheckTarget::CustomSite("custom-1".to_owned()),
        ]);
        assert!(check.running);
        let first = check.take_next().unwrap();
        assert_eq!(first, SiteCheckTarget::Service("youtube".to_owned()));
        // Вторая цель не берётся, пока первая в полёте.
        assert_eq!(check.take_next(), None);
        assert_eq!(
            check.entry("svc:youtube").unwrap().state,
            SiteCheckState::Checking
        );
        // Чужой результат не завершает текущую цель.
        assert!(!check.on_custom_probe("custom-1", &ProbeResult::Unknown));
        assert!(check.on_service_probe(
            "youtube",
            &ProbeResult::Ok {
                latency_ms: 120,
                mbps: Some(12.5),
                timings: None,
            }
        ));
        let entry = check.entry("svc:youtube").unwrap();
        assert_eq!(
            entry.state,
            SiteCheckState::Ok {
                latency_ms: 120,
                mbps: Some(12.5)
            }
        );
        assert!(entry.checked_at.is_some());
        // Вторая цель: ошибка команды не вешает очередь.
        assert_eq!(
            check.take_next().unwrap(),
            SiteCheckTarget::CustomSite("custom-1".to_owned())
        );
        assert!(check.fail_pending("таймаут"));
        assert!(!check.running);
        assert!(check.take_just_finished());
        assert!(!check.take_just_finished());
        assert!(matches!(
            check.entry("site:custom-1").unwrap().state,
            SiteCheckState::Error(_)
        ));
    }

    #[test]
    fn site_check_fail_result_and_empty_targets() {
        let mut check = SiteCheckUi::default();
        check.start(Vec::new());
        assert!(!check.running);
        assert_eq!(check.take_next(), None);
        check.start(vec![SiteCheckTarget::Service("discord".to_owned())]);
        check.take_next().unwrap();
        assert!(check.on_service_probe(
            "discord",
            &ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 3000
            }
        ));
        assert!(!check.running);
        assert!(matches!(
            check.entry("svc:discord").unwrap().state,
            SiteCheckState::Failed {
                class: Some(ProbeClass::Timeout),
                latency_ms: 3000
            }
        ));
    }

    #[test]
    fn mobile_export_flow_keeps_only_metadata() {
        let mut export = MobileExportUi::default();
        export.open_confirm();
        assert!(export.confirm_open);
        export.mark_sent();
        assert!(export.pending);
        assert!(!export.confirm_open);
        let notice = export.apply_success(MobileExportInfo {
            path: r"C:\Users\T\Documents\perehod-mobile.json".to_owned(),
            filename: "perehod-mobile.json".to_owned(),
            servers_count: 3,
            proxy_domains_count: 7,
        });
        assert!(notice.contains("perehod-mobile.json"));
        assert!(notice.contains("sing-box"));
        assert!(!export.pending);
        assert_eq!(export.result.as_ref().unwrap().servers_count, 3);
        // Ошибка (например, подписка не настроена) — мягко, с текстом.
        export.open_confirm();
        export.mark_sent();
        let notice = export.apply_error("подписка не настроена".to_owned());
        assert!(notice.contains("подписка не настроена"));
        assert_eq!(export.error.as_deref(), Some("подписка не настроена"));
        assert!(!export.pending);
    }

    fn check_report(service: &str) -> DiagnosisReport {
        DiagnosisReport {
            id: format!("diag-{service}"),
            target: format!("service:{service}"),
            target_kind: "service".to_owned(),
            checked_at: "2026-12-31T10:00:00Z".to_owned(),
            started_at: None,
            route: Default::default(),
            steps: Vec::new(),
            verdict: BlockerClass::OkDirect,
            verdict_text_ru: "Доступ работает".to_owned(),
            actions: Vec::new(),
            evidence: Vec::new(),
            timings: None,
        }
    }

    #[test]
    fn onboarding_checks_flow_retry_and_verdicts() {
        let mut ui = OnboardingUi::default();
        ui.reopen();
        assert!(ui.open);
        assert_eq!(ui.step, OnboardingStep::Intro);
        ui.start_checks();
        assert_eq!(ui.step, OnboardingStep::Checking);
        assert_eq!(ui.checks_total(), 4);
        assert!(!ui.checks_finished());
        let mut seen = Vec::new();
        while let Some(id) = ui.take_next_check() {
            seen.push(id.clone());
            // Пока проверка в полёте, следующая не берётся.
            assert_eq!(ui.take_next_check(), None);
            if id == "discord" {
                ui.fail_check(&id, "timeout");
            } else {
                ui.apply_check_report(&id, check_report(&id));
            }
        }
        assert_eq!(seen, ONBOARDING_CHECK_SERVICES);
        assert!(ui.checks_finished());
        assert_eq!(ui.checks_done_count(), 4);
        assert_eq!(ui.failed_check_count(), 1);
        assert!(ui.has_failed_checks());
        assert_eq!(ui.reports().len(), 3);
        // Повтор сбрасывает статусы в очередь.
        ui.reset_checks();
        assert!(!ui.checks_finished());
        assert_eq!(ui.take_next_check().as_deref(), Some("youtube"));
        ui.fail_check("youtube", "нет сети");
        ui.start_checks();
        assert_eq!(ui.checks_done_count(), 0);
    }

    #[test]
    fn onboarding_steps_selection_and_reopen() {
        let mut ui = OnboardingUi::default();
        ui.reopen();
        ui.start_checks();
        ui.step = OnboardingStep::Recommendation;
        ui.select_scenario("streaming");
        assert_eq!(ui.selected_scenario, "streaming");
        ui.select_scenario("hacked");
        assert_eq!(ui.selected_scenario, "streaming");
        ui.confirm_recommendation();
        assert_eq!(ui.step, OnboardingStep::Summary);
        ui.back_to_recommendation();
        assert_eq!(ui.step, OnboardingStep::Recommendation);

        ui.begin_first_run(true, None);
        assert_eq!(ui.step, OnboardingStep::FirstRun);
        assert_eq!(ui.run_stage, OnboardingRunStage::ApplyingScenario);
        ui.scenario_step_done();
        assert_eq!(ui.run_stage, OnboardingRunStage::EnablingMode);
        ui.mode_step_started(Instant::now());
        assert_eq!(ui.run_stage, OnboardingRunStage::WaitingPick);
        ui.begin_probes(vec!["youtube".to_owned(), "discord".to_owned()]);
        assert_eq!(ui.run_stage, OnboardingRunStage::Probing);
        assert_eq!(ui.take_next_probe().as_deref(), Some("youtube"));
        assert_eq!(ui.take_next_probe(), None);
        assert!(ui.on_probe_result(
            "youtube",
            ProbeResult::Ok {
                latency_ms: 50,
                mbps: None,
                timings: None
            }
        ));
        assert_eq!(ui.take_next_probe().as_deref(), Some("discord"));
        assert!(ui.on_probe_error("discord", "таймаут"));
        assert_eq!(ui.run_stage, OnboardingRunStage::Done);
        assert_eq!(ui.working_services(), vec!["youtube".to_owned()]);
        assert_eq!(ui.failing_services(), vec!["discord".to_owned()]);
        assert!(!ui.probe_succeeded());

        // Повторное открытие сбрасывает шаг и выбор.
        ui.reopen();
        assert_eq!(ui.step, OnboardingStep::Intro);
        assert_eq!(ui.selected_scenario, "auto");
        assert_eq!(ui.run_stage, OnboardingRunStage::Idle);
        assert_eq!(ui.checks_done_count(), 0);
    }

    #[test]
    fn onboarding_failed_run_can_be_retried() {
        let mut ui = OnboardingUi::default();
        ui.reopen();
        ui.begin_first_run(false, Some("old-job".to_owned()));
        assert_eq!(ui.run_stage, OnboardingRunStage::EnablingMode);
        ui.mode_step_started(Instant::now());
        ui.fail_run("Не удалось подобрать правило");
        assert_eq!(ui.run_stage, OnboardingRunStage::Failed);
        assert!(ui.run_error.as_deref().unwrap().contains("Не удалось"));
        // Повторный запуск после ошибки.
        ui.begin_first_run(false, None);
        assert_eq!(ui.run_stage, OnboardingRunStage::EnablingMode);
        assert!(ui.run_error.is_none());
        // Пустой список проб сразу завершает шаг.
        ui.begin_probes(Vec::new());
        assert_eq!(ui.run_stage, OnboardingRunStage::Done);
        // Обрыв связи во время ожидания подбора — мягкая ошибка с «Повторить».
        ui.begin_first_run(false, None);
        ui.mode_step_started(Instant::now());
        ui.on_disconnected();
        assert_eq!(ui.run_stage, OnboardingRunStage::Failed);
        assert!(ui.run_error.as_deref().unwrap().contains("Связь"));
        assert!(!ui.apply_in_flight);
    }

    #[test]
    fn onboarding_snapshot_defaults_are_safe() {
        let ui = OnboardingUi::default();
        assert!(!ui.open);
        assert_eq!(ui.step, OnboardingStep::Intro);
        assert_eq!(ui.selected_scenario, "auto");
        assert_eq!(ui.run_stage, OnboardingRunStage::Idle);
        assert!(!ui.checks_finished());
        // Проверяем, что константы порядка шагов покрывают нужные сценарии.
        assert_eq!(
            ONBOARDING_SCENARIO_IDS,
            ["auto", "streaming", "games", "telegram", "work"]
        );
        let _ = CoreState::Off;
    }
}
