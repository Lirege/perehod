//! Запуск UI (единая точка входа для `perehod-ui.exe` и `perehod.exe`), включая `--tray`.

use std::io::Write;

use anyhow::anyhow;

use crate::app::{PerehodApp, WINDOW_TITLE};
use crate::cli::{help_text, parse_args, resolve_pipe_name, version_text, PIPE_NAME_ENV};
use crate::ipc_client::IpcClientConfig;
use crate::single_instance::acquire_or_signal;
use crate::tray::{make_icon_rgba, TRAY_ICON_SIZE};
use crate::view_model::StatusColor;

/// Запускает UI Perehod с переданными аргументами (без имени программы).
///
/// Поддерживает `--pipe-name`, `--tray` (скрытый старт в трей без показа окна),
/// `--version` и `--help`. При ошибке разбора аргументов печатает справку и
/// завершает процесс с кодом 2; при уже запущенном экземпляре сигналит ему
/// показать окно и выходит без второго окна.
pub fn run_ui(args: Vec<String>) -> anyhow::Result<()> {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "perehod-ui: {err}");
            let _ = writeln!(std::io::stderr(), "{}", help_text());
            std::process::exit(2);
        }
    };
    if parsed.show_version {
        let _ = writeln!(std::io::stdout(), "{}", version_text());
        return Ok(());
    }
    if parsed.show_help {
        let _ = writeln!(std::io::stdout(), "{}", help_text());
        return Ok(());
    }

    // Единственный экземпляр: если UI уже запущен (в том числе свёрнут в трей),
    // сигналим ему показать окно и выходим без второго окна и иконки.
    let _instance = match acquire_or_signal() {
        Ok(Some(guard)) => guard,
        Ok(None) => return Ok(()),
        Err(err) => {
            return Err(anyhow!(
                "не удалось проверить единственный экземпляр UI: {err}"
            ));
        }
    };

    let env_pipe = std::env::var(PIPE_NAME_ENV).ok();
    let pipe_name = resolve_pipe_name(parsed.pipe_name.as_deref(), env_pipe.as_deref());
    let config = IpcClientConfig {
        pipe_name,
        ..IpcClientConfig::default()
    };

    let start_hidden = parsed.tray;
    let icon = eframe::egui::IconData {
        rgba: make_icon_rgba(StatusColor::Green, TRAY_ICON_SIZE),
        width: TRAY_ICON_SIZE,
        height: TRAY_ICON_SIZE,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_inner_size([1060.0, 720.0])
            .with_min_inner_size([880.0, 580.0])
            .with_icon(icon)
            .with_visible(!start_hidden),
        ..Default::default()
    };
    eframe::run_native(
        "perehod",
        options,
        Box::new(move |cc| Ok(Box::new(PerehodApp::new(cc, config, start_hidden)))),
    )
    .map_err(|err| anyhow!("не удалось запустить окно: {err}"))
}
