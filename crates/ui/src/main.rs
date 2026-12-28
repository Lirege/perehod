#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Точка входа `perehod-ui.exe`: запуск UI через [`perehod_ui::runner::run_ui`].

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    perehod_ui::runner::run_ui(args)
}
