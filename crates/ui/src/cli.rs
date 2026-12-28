//! Разбор аргументов командной строки и dev-переопределение имени pipe.
//!
//! `--pipe-name <name>` (или `--pipe-name=<name>`) задаёт имя named pipe
//! для тестов/разработки; если аргумент не указан, используется переменная
//! окружения `PEREHOD_PIPE_NAME`, иначе — [`perehod_common::PIPE_NAME`].

use perehod_common::PIPE_NAME;

use crate::view_model::AUTHOR_CREDIT;

/// Имя переменной окружения для переопределения pipe.
pub const PIPE_NAME_ENV: &str = "PEREHOD_PIPE_NAME";

/// Разобранные аргументы запуска UI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CliArgs {
    /// Переопределение имени pipe из `--pipe-name`.
    pub pipe_name: Option<String>,
    /// Запуск скрыто в системный трей без показа окна (`--tray`).
    pub tray: bool,
    /// Показать версию и выйти (`--version`/`-V`).
    pub show_version: bool,
    /// Показать справку и выйти (`--help`/`-h`).
    pub show_help: bool,
}

/// Ошибка разбора аргументов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    message: String,
}

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Разбирает аргументы (без имени программы).
pub fn parse_args<I, S>(args: I) -> Result<CliArgs, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = CliArgs::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        match arg {
            "--version" | "-V" => parsed.show_version = true,
            "--help" | "-h" => parsed.show_help = true,
            "--tray" => parsed.tray = true,
            "--pipe-name" => {
                let Some(value) = iter.next() else {
                    return Err(CliError::new("для --pipe-name требуется имя pipe"));
                };
                set_pipe_name(&mut parsed, value.as_ref())?;
            }
            other => {
                if let Some(value) = other.strip_prefix("--pipe-name=") {
                    set_pipe_name(&mut parsed, value)?;
                } else {
                    return Err(CliError::new(format!("неизвестный аргумент: {other}")));
                }
            }
        }
    }
    Ok(parsed)
}

fn set_pipe_name(parsed: &mut CliArgs, value: &str) -> Result<(), CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CliError::new("имя pipe не может быть пустым"));
    }
    parsed.pipe_name = Some(trimmed.to_owned());
    Ok(())
}

/// Итоговое имя pipe: аргумент → env `PEREHOD_PIPE_NAME` → [`PIPE_NAME`].
pub fn resolve_pipe_name(cli_pipe_name: Option<&str>, env_pipe_name: Option<&str>) -> String {
    if let Some(value) = cli_pipe_name.map(str::trim).filter(|v| !v.is_empty()) {
        return value.to_owned();
    }
    if let Some(value) = env_pipe_name.map(str::trim).filter(|v| !v.is_empty()) {
        return value.to_owned();
    }
    PIPE_NAME.to_owned()
}

/// Текст вывода `--version`: `perehod-ui 0.2.0 (by Lirege)`.
pub fn version_text() -> String {
    format!(
        "{} {} ({})",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        AUTHOR_CREDIT
    )
}

/// Текст справки `--help`.
pub fn help_text() -> String {
    format!(
        "Perehod UI {} ({})\n\
         Использование: perehod-ui [--pipe-name <name>] [--tray] [--version] [--help]\n\
         \n\
         Опции:\n\
         \x20 --pipe-name <name>  имя named pipe службы (по умолчанию {PIPE_NAME};\n\
         \x20                     также задаётся переменной окружения {PIPE_NAME_ENV})\n\
         \x20 --tray             запустить скрыто в системный трей (без окна)\n\
         \x20 --version, -V      показать версию и выйти\n\
         \x20 --help, -h         показать эту справку и выйти",
        env!("CARGO_PKG_VERSION"),
        AUTHOR_CREDIT
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pipe_name_both_forms() {
        let args = parse_args(["--pipe-name", "perehod-test"]).unwrap();
        assert_eq!(args.pipe_name.as_deref(), Some("perehod-test"));
        assert!(!args.show_version);
        assert!(!args.show_help);

        let args = parse_args(["--pipe-name=perehod-test-2"]).unwrap();
        assert_eq!(args.pipe_name.as_deref(), Some("perehod-test-2"));
    }

    #[test]
    fn parses_version_and_help() {
        assert!(parse_args(["--version"]).unwrap().show_version);
        assert!(parse_args(["-V"]).unwrap().show_version);
        assert!(parse_args(["--help"]).unwrap().show_help);
        assert!(parse_args(["-h"]).unwrap().show_help);
        assert_eq!(
            parse_args(Vec::<String>::new()).unwrap(),
            CliArgs::default()
        );
    }

    #[test]
    fn parses_tray_flag() {
        let args = parse_args(["--tray"]).unwrap();
        assert!(args.tray);
        assert_eq!(args.pipe_name, None);
        assert!(!args.show_version);
        assert!(!args.show_help);
        assert!(!parse_args(Vec::<String>::new()).unwrap().tray);
        let combined = parse_args(["--tray", "--pipe-name", "perehod-test"]).unwrap();
        assert!(combined.tray);
        assert_eq!(combined.pipe_name.as_deref(), Some("perehod-test"));
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(parse_args(["--pipe-name"]).is_err());
        assert!(parse_args(["--pipe-name", "   "]).is_err());
        assert!(parse_args(["--pipe-name="]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
        assert!(parse_args(["positional"]).is_err());
    }

    #[test]
    fn resolves_pipe_name_priority() {
        assert_eq!(
            resolve_pipe_name(Some("cli-pipe"), Some("env-pipe")),
            "cli-pipe"
        );
        assert_eq!(resolve_pipe_name(None, Some("env-pipe")), "env-pipe");
        assert_eq!(resolve_pipe_name(None, Some("  ")), PIPE_NAME);
        assert_eq!(resolve_pipe_name(None, None), PIPE_NAME);
        assert_eq!(resolve_pipe_name(Some(" "), None), PIPE_NAME);
    }

    #[test]
    fn help_mentions_pipe_name_and_env() {
        let help = help_text();
        assert!(help.contains("--pipe-name"));
        assert!(help.contains("--tray"));
        assert!(help.contains(PIPE_NAME_ENV));
        assert!(help.contains(PIPE_NAME));
    }

    #[test]
    fn version_and_help_include_author_credit() {
        let version = version_text();
        assert!(version.starts_with("perehod-ui "));
        assert!(version.contains(env!("CARGO_PKG_VERSION")));
        assert!(version.contains(AUTHOR_CREDIT));
        assert_eq!(
            version,
            format!(
                "perehod-ui {} ({})",
                env!("CARGO_PKG_VERSION"),
                AUTHOR_CREDIT
            )
        );
        assert!(help_text().contains(AUTHOR_CREDIT));
    }
}
