//! Действия пользователя в интерфейсе, применяемые после отрисовки кадра.

use crate::ipc_client::IpcCommand;
use crate::model::CompareSlot;
use crate::settings::{Accent, ServiceAction, ThemeMode};
use crate::view_model::Tab;

/// Действие пользователя в интерфейсе, применяемое после отрисовки кадра.
pub(crate) enum UiAction {
    SelectTab(Tab),
    Send(IpcCommand),
    Notice(String),
    Info(String),
    DismissToast(u64),
    ClearToasts,
    OpenTelegramLink(String),
    OpenReportFolder(String),
    RetryConnection,
    SetThemeMode(ThemeMode),
    SetAutostart(bool),
    ControlService(ServiceAction),
    ClearSiteFormError,
    ClearSiteUpdateError,
    ClearSiteImportError,
    ExitApp,
    /// Выбрать цель монитора.
    OptimizeSetMonitorTarget(String),
    /// Запустить монитор 60 с: `(хост для targets, человеческое имя)`.
    OptimizeStartMonitor {
        /// Хост/адрес цели для `metrics.run targets`.
        host: String,
        /// Человеческое имя цели для подписи.
        label: String,
    },
    /// Остановить монитор вручную.
    OptimizeStopMonitor,
    /// Скрыть секцию трассировки.
    OptimizeHideTrace,
    /// Локально отклонить рекомендацию.
    OptimizeDismissProposal(String),
    /// Открыть модалку подтверждения риска (Medium/High).
    OptimizeOpenRiskConfirm(String),
    /// Закрыть модалку подтверждения риска.
    OptimizeCancelRiskConfirm,
    /// Чекбокс «Понимаю риск».
    OptimizeRiskAck(bool),
    /// Подтвердить применение из модалки риска.
    OptimizeSubmitRiskConfirm,
    /// «Оптимизировать автоматически».
    OptimizeAutoRequest,
    /// Отмена модалки автооптимизации.
    OptimizeAutoCancel,
    /// Выбор Low-risk предложения в модалке автооптимизации.
    OptimizeAutoSelect(String),
    /// Применить выбранное в модалке автооптимизации.
    OptimizeAutoSubmit,
    /// Открыть/закрыть предупреждение о трафике для замера скорости.
    OptimizeSpeedConfirm(bool),
    /// Выбрать замер A/B для сравнения.
    OptimizeSelectCompare(CompareSlot, String),
    /// «Сравнить с прошлым».
    OptimizeCompareWithPast,
    /// Закрыть diff-карточку/секцию сравнения.
    OptimizeCloseCompare,
    /// Убрать свою цель пинга по индексу.
    OptimizeRemoveTarget(usize),
    /// Добавить свою цель из поля ввода.
    OptimizeAddTarget,
    /// Скрыть терминальную запись/ошибку оптимизации.
    OptimizeDismissRecord,
    /// Открыть окно сравнения кандидатов последнего подбора.
    OptimizeOpenCandidates,
    /// Закрыть окно сравнения кандидатов.
    OptimizeCloseCandidates,
    /// Открыть конструктор стратегии (блок 5 «Стратегия обхода»).
    StrategyOpenBuilder,
    /// Закрыть конструктор стратегии.
    StrategyCloseBuilder,
    /// Переключить целевой сервис в конструкторе.
    StrategyToggleService(String),
    /// Переключить фрагмент для сервиса в конструкторе.
    StrategyToggleFragment {
        /// Идентификатор сервиса.
        service: String,
        /// Идентификатор фрагмента.
        fragment_id: String,
    },
    /// Запросить предпросмотр композиции (`strategy.preview`).
    StrategyPreviewRequest,
    /// Запустить пересборку стратегии (`strategy.recompose`).
    StrategyRecomposeRequest,
    /// Повторить загрузку библиотеки фрагментов.
    StrategyFragmentsRetry,
    /// Повторить загрузку данных вкладки.
    OptimizeRetryLoad,
    /// Повторить последний неудачный замер.
    OptimizeRetryRun,
    /// Повторить запрос рекомендаций.
    OptimizeRetryPlan,
    /// Повторить загрузку истории.
    OptimizeRetryHistory,
    /// Закрыть ошибку сравнения/сбросить.
    OptimizeClearCompareError,
    /// Сменить цветовой акцент (M6.1).
    SetAccent(Accent),
    /// Переключить компактный вид 360×132 (`true` — включить).
    CompactToggle(bool),
    /// Открыть предпросмотр сценария (`scenarios.preview`).
    ScenarioPreview(String),
    /// Применить сценарий из модалки (`scenarios.apply`).
    ScenarioApply(String),
    /// Вернуть предыдущий сценарий после «Напрямую» (без модалки).
    ScenarioReturn(String),
    /// Закрыть модалку предпросмотра сценария.
    ScenarioClosePreview,
    /// Повторить загрузку списка сценариев.
    ScenarioReload,
    /// Открыть карточку сервиса (чип на Главной).
    ServiceChipOpen(String),
    /// Закрыть карточку сервиса.
    ServiceChipClose,
    /// Запустить диагностику сервиса из карточки чипа.
    ServiceDiagnose(String),
    /// Свернуть/развернуть секцию «Проверка сайтов» на Главной.
    SiteCheckToggle,
    /// Запустить последовательную проверку сайтов.
    SiteCheckStart,
    /// Мастер настройки: «Начать» (к проверке сети).
    OnboardingStart,
    /// Мастер настройки: «Пропустить» (сохраняет `onboarding_done`).
    OnboardingSkip,
    /// Мастер настройки: «Повторить» проверку сети.
    OnboardingRetryChecks,
    /// Мастер настройки: «Далее» после проверки сети.
    OnboardingNextStep,
    /// Мастер настройки: «Далее» после выбора сценария.
    OnboardingConfirmScenario,
    /// Мастер настройки: перейти к шагу Telegram после итога.
    OnboardingGoTelegram,
    /// Мастер настройки: выбрать сценарий.
    OnboardingSelectScenario(String),
    /// Мастер настройки: назад к выбору сценария.
    OnboardingBack,
    /// Мастер настройки: «Включить защиту» (первый запуск).
    OnboardingStartRun,
    /// Мастер настройки: «Повторить» первый запуск после ошибки.
    OnboardingRetryRun,
    /// Мастер настройки: «Почему не работает?» → Диагностика (и завершить мастер).
    OnboardingOpenDiagnostics,
    /// Мастер настройки: «Подключить Telegram» (вкладка Telegram, завершить).
    OnboardingConnectTelegram,
    /// Мастер настройки: «Позже» на шаге Telegram (завершить).
    OnboardingFinishTelegramLater,
    /// Открыть мастер настройки заново из Настроек.
    OnboardingReopen,
    /// Открыть подтверждение экспорта профиля для телефона.
    MobileExportOpenConfirm,
    /// Закрыть подтверждение экспорта для телефона.
    MobileExportCancel,
    /// Подтвердить экспорт профиля для телефона (`mobile.export_profile`).
    MobileExportConfirm,
    /// Открыть подтверждение включения DNS-щита.
    DnsOpenEnableConfirm,
    /// Закрыть подтверждение включения DNS-щита.
    DnsCancelEnableConfirm,
    /// Подтвердить включение DNS-щита (`dns.enable`).
    DnsEnableConfirm,
    /// Выключить DNS-щит (`dns.disable`).
    DnsDisable,
    /// Очистить кэш DNS-щита (`dns.flush`).
    DnsFlushCache,
    /// Проверить подмену DNS (`dns.poison_check`).
    DnsPoisonCheck,
    /// Запустить «Интернет-паспорт» (`passport.scan`).
    PassportScan {
        /// Быстрый режим (ключевые цели).
        fast: bool,
        /// Включить цели из «Моих сайтов».
        include_custom: bool,
    },
    /// Экспортировать последний паспорт (`passport.export`).
    PassportExport(perehod_common::PassportExportFormat),
    /// Повторить загрузку паспорта (`passport.get`).
    PassportRetryLoad,
    /// Центр диагностики: запустить `diagnose { service | url }`.
    DiagnosticsRun {
        /// Идентификатор сервиса каталога.
        service: Option<String>,
        /// Произвольный URL.
        url: Option<String>,
    },
    /// Центр диагностики: повторить последний `diagnose`.
    DiagnosticsRetry,
    /// Центр диагностики: обновить статусы/кэши (get_diagnostics и др.).
    DiagnosticsRefresh,
    /// Центр диагностики: свернуть/развернуть «Подробности».
    DiagnosticsToggleDetails,
    /// Центр диагностики: «Включить DNS-щит» (открыть подтверждение).
    DiagnosticsEnableDnsShield,
    /// Центр диагностики: «Подобрать правило» (переход в «Оптимизацию»).
    DiagnosticsPickRule {
        /// Идентификатор сервиса (если цель — сервис).
        service: Option<String>,
    },
    /// Задать per-app фильтр DPI (`app_filter.set`, блок 7 «Игровой режим»).
    AppFilterSet(perehod_common::AppFilterSetParams),
}
