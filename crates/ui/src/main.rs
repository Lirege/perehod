#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Точка входа `perehod-ui.exe`: разбор аргументов и запуск окна eframe.

use perehod_ui::app::{PerehodApp, WINDOW_TITLE};
use perehod_ui::cli::{help_text, parse_args, resolve_pipe_name, PIPE_NAME_ENV};
use perehod_ui::ipc_client::IpcClientConfig;
use perehod_ui::tray::{make_icon_rgba, TRAY_ICON_SIZE};
use perehod_ui::view_model::StatusColor;

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("perehod-ui: {err}");
            eprintln!("{}", help_text());
            std::process::exit(2);
        }
    };
    if parsed.show_version {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if parsed.show_help {
        println!("{}", help_text());
        return Ok(());
    }

    let env_pipe = std::env::var(PIPE_NAME_ENV).ok();
    let pipe_name = resolve_pipe_name(parsed.pipe_name.as_deref(), env_pipe.as_deref());
    let config = IpcClientConfig {
        pipe_name,
        ..IpcClientConfig::default()
    };

    let icon = eframe::egui::IconData {
        rgba: make_icon_rgba(StatusColor::Green, TRAY_ICON_SIZE),
        width: TRAY_ICON_SIZE,
        height: TRAY_ICON_SIZE,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_inner_size([900.0, 640.0])
            .with_min_inner_size([720.0, 480.0])
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "perehod-ui",
        options,
        Box::new(move |cc| Ok(Box::new(PerehodApp::new(cc, config)))),
    )
    .map_err(|err| anyhow::anyhow!("не удалось запустить окно: {err}"))
}
