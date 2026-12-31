//! Действия пользователя в интерфейсе, применяемые после отрисовки кадра.

use crate::ipc_client::IpcCommand;
use crate::model::CompareSlot;
use crate::settings::{ServiceAction, ThemeMode};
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
}
