//! Действия пользователя в интерфейсе, применяемые после отрисовки кадра.

use crate::ipc_client::IpcCommand;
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
}
