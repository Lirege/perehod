//! Разбор аргументов командной строки `perehod-daemon`.
//!
//! Без аргументов процесс запускается как служба Windows (`service_dispatcher`);
//! `--console` — консольный режим для разработки/тестов (тот же `run_daemon`).
//! Dev-override: `--data-dir` (базовый каталог вместо `%ProgramData%`, данные
//! службы будут в `<data-dir>\Perehod`), `--local-data-dir` (вместо `%LocalAppData%`),
//! `--pipe-name` (имя IPC-канала), `--log-level`.

use std::ffi::OsString;
use std::path::PathBuf;

use perehod_common::PIPE_NAME;
use thiserror::Error;

/// Ошибка разбора аргументов командной строки.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CliError {
    /// Неизвестный аргумент/флаг.
    #[error("неизвестный аргумент: {0}")]
    UnknownArgument(String),
    /// У флага отсутствует значение.
    #[error("для аргумента {0} требуется значение")]
    MissingValue(String),
    /// Аргумент не является корректной UTF-8 строкой.
    #[error("некорректное значение аргумента {0}: ожидается UTF-8")]
    InvalidUtf8(String),
}

/// Параметры запуска демона (после разбора CLI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    /// Консольный режим (без SCM, логи в консоль + файл).
    pub console: bool,
    /// Dev-override базового каталога `%ProgramData%` (данные — `<data_dir>\Perehod`).
    pub data_dir: Option<PathBuf>,
    /// Dev-override базового каталога `%LocalAppData%` (`<local_data_dir>\Perehod`).
    pub local_data_dir: Option<PathBuf>,
    /// Имя named pipe (по умолчанию [`PIPE_NAME`]).
    pub pipe_name: String,
    /// Уровень логирования (`trace|debug|info|warn|error`), переопределяет config/env.
    pub log_level: Option<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            console: false,
            data_dir: None,
            local_data_dir: None,
            pipe_name: PIPE_NAME.to_owned(),
            log_level: None,
        }
    }
}

impl RunOptions {
    /// Параметры запуска в режиме службы Windows (без dev-override).
    pub fn service() -> Self {
        Self::default()
    }

    /// Параметры запуска в консольном режиме по умолчанию.
    pub fn console() -> Self {
        Self {
            console: true,
            ..Self::default()
        }
    }
}

/// Параметры установки движков по seed-манифесту (`--install-engines`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallEnginesOptions {
    /// Dev-override базового каталога `%ProgramData%` (данные — `<data_dir>\Perehod`).
    pub data_dir: Option<PathBuf>,
    /// Каталог seed с `engines.json` (по умолчанию `<data_root>\seed`).
    pub seed_dir: Option<PathBuf>,
    /// Установить только перечисленные движки (пусто — все из манифеста).
    pub only: Vec<String>,
}

/// Разобранная команда запуска.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Запуск демона (службы или `--console`).
    Run(RunOptions),
    /// `--install-engines`: скачать/проверить/установить движки из seed-манифеста.
    InstallEngines(InstallEnginesOptions),
    /// `--apply-feed <path>`: проверить подпись feed и активировать A/B-слот.
    ApplyFeed {
        /// Путь к подписанному `feed.json`.
        path: PathBuf,
        /// Dev-override базового каталога `%ProgramData%`.
        data_dir: Option<PathBuf>,
    },
    /// `--rollback-feed`: вернуть предыдущий feed-слот.
    RollbackFeed {
        /// Dev-override базового каталога `%ProgramData%`.
        data_dir: Option<PathBuf>,
    },
    /// `--install-feed-engines`: установить движки из активного проверенного feed.
    InstallFeedEngines {
        /// Dev-override базового каталога `%ProgramData%`.
        data_dir: Option<PathBuf>,
    },
    /// `--version` / `-V`: вывести версию и выйти.
    Version,
    /// `--help` / `-h`: вывести справку и выйти.
    Help,
}

/// Текст справки `perehod-daemon --help`.
pub const USAGE: &str = "\
perehod-daemon — служба обхода DPI Perehod

Использование:
  perehod-daemon [--console] [--data-dir <path>] [--local-data-dir <path>]
                 [--pipe-name <name>] [--log-level <trace|debug|info|warn|error>]
  perehod-daemon --install-engines [--data-dir <path>] [--seed-dir <path>] [--only id1,id2]
  perehod-daemon --apply-feed <feed.json> [--data-dir <path>]
  perehod-daemon --rollback-feed [--data-dir <path>]
  perehod-daemon --install-feed-engines [--data-dir <path>]
  perehod-daemon --version
  perehod-daemon --help

Без аргументов запускается как служба Windows (управление через SCM).
  --console              консольный режим (тот же демон, без SCM; Ctrl+C — остановка)
  --install-engines      скачать по pinned URL и установить движки из seed/engines.json
                         (проверка SHA-256; нужен доступ в интернет и права администратора)
  --seed-dir <path>      каталог seed с engines.json (по умолчанию <data_root>\\seed)
  --only <id1,id2>       установить только перечисленные движки (zapret, sing-box, wintun, tg-ws-proxy)
  --apply-feed <path>    проверить Ed25519-подпись feed и активировать его в неактивном A/B-слоте
  --rollback-feed        откатить активный feed на предыдущий слот (с проверкой подписи)
  --install-feed-engines установить движки из активного feed (SHA-256; нужен интернет)
  --data-dir <path>      dev: базовый каталог вместо %ProgramData% (данные в <path>\\Perehod)
  --local-data-dir <p>   dev: базовый каталог вместо %LocalAppData% (данные в <p>\\Perehod)
  --pipe-name <name>     dev: имя named pipe (по умолчанию \\\\.\\pipe\\perehod-daemon-v1)
  --log-level <level>    переопределить уровень логов (иначе PEREHOD_LOG_LEVEL / config.json)
";

/// Разбирает аргументы командной строки (без имени программы).
pub fn parse_args<I>(args: I) -> Result<CliCommand, CliError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut options = RunOptions::default();
    let mut install_engines = false;
    let mut apply_feed_path: Option<PathBuf> = None;
    let mut rollback_feed = false;
    let mut install_feed_engines = false;
    let mut seed_dir: Option<PathBuf> = None;
    let mut only: Vec<String> = Vec::new();
    let mut version = false;
    let mut help = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let text = arg
            .into_string()
            .map_err(|_| CliError::InvalidUtf8("аргумент".to_owned()))?;
        let (flag, inline_value) = match text.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_owned(), Some(value.to_owned()))
            }
            _ => (text.clone(), None),
        };
        match flag.as_str() {
            "--console" => {
                if inline_value.is_some() {
                    return Err(CliError::UnknownArgument(text));
                }
                options.console = true;
            }
            "--version" | "-V" => version = true,
            "--help" | "-h" => help = true,
            "--install-engines" => {
                if inline_value.is_some() {
                    return Err(CliError::UnknownArgument(text));
                }
                install_engines = true;
            }
            "--rollback-feed" => {
                if inline_value.is_some() {
                    return Err(CliError::UnknownArgument(text));
                }
                rollback_feed = true;
            }
            "--install-feed-engines" => {
                if inline_value.is_some() {
                    return Err(CliError::UnknownArgument(text));
                }
                install_feed_engines = true;
            }
            "--apply-feed" | "--seed-dir" | "--only" => {
                let value = match inline_value {
                    Some(value) => value,
                    None => iter
                        .next()
                        .ok_or_else(|| CliError::MissingValue(flag.clone()))?
                        .into_string()
                        .map_err(|_| CliError::InvalidUtf8(flag.clone()))?,
                };
                if value.trim().is_empty() {
                    return Err(CliError::MissingValue(flag));
                }
                match flag.as_str() {
                    "--apply-feed" => apply_feed_path = Some(PathBuf::from(value)),
                    "--seed-dir" => seed_dir = Some(PathBuf::from(value)),
                    "--only" => {
                        only.extend(
                            value
                                .split(',')
                                .map(str::trim)
                                .filter(|item| !item.is_empty())
                                .map(str::to_owned),
                        );
                        if only.is_empty() {
                            return Err(CliError::MissingValue("--only".to_owned()));
                        }
                    }
                    _ => {}
                }
            }
            "--data-dir" | "--local-data-dir" | "--pipe-name" | "--log-level" => {
                let value = match inline_value {
                    Some(value) => value,
                    None => iter
                        .next()
                        .ok_or_else(|| CliError::MissingValue(flag.clone()))?
                        .into_string()
                        .map_err(|_| CliError::InvalidUtf8(flag.clone()))?,
                };
                if value.is_empty() {
                    return Err(CliError::MissingValue(flag));
                }
                match flag.as_str() {
                    "--data-dir" => options.data_dir = Some(PathBuf::from(value)),
                    "--local-data-dir" => options.local_data_dir = Some(PathBuf::from(value)),
                    "--pipe-name" => options.pipe_name = value,
                    "--log-level" => options.log_level = Some(value),
                    _ => {}
                }
            }
            _ => return Err(CliError::UnknownArgument(text)),
        }
    }
    if version {
        return Ok(CliCommand::Version);
    }
    if help {
        return Ok(CliCommand::Help);
    }
    if let Some(path) = apply_feed_path {
        return Ok(CliCommand::ApplyFeed {
            path,
            data_dir: options.data_dir,
        });
    }
    if rollback_feed {
        return Ok(CliCommand::RollbackFeed {
            data_dir: options.data_dir,
        });
    }
    if install_feed_engines {
        return Ok(CliCommand::InstallFeedEngines {
            data_dir: options.data_dir,
        });
    }
    if install_engines {
        return Ok(CliCommand::InstallEngines(InstallEnginesOptions {
            data_dir: options.data_dir,
            seed_dir,
            only,
        }));
    }
    Ok(CliCommand::Run(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliCommand, CliError> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn empty_args_mean_service_mode() {
        let command = parse(&[]).expect("парс");
        match command {
            CliCommand::Run(options) => {
                assert!(!options.console);
                assert_eq!(options.pipe_name, PIPE_NAME);
                assert_eq!(options.data_dir, None);
                assert_eq!(options.local_data_dir, None);
                assert_eq!(options.log_level, None);
            }
            other => panic!("ожидался Run, получено {other:?}"),
        }
    }

    #[test]
    fn console_and_overrides() {
        let command = parse(&[
            "--console",
            "--data-dir",
            r"C:\Temp\pd",
            "--local-data-dir=C:\\Temp\\lad",
            "--pipe-name",
            "perehod-test-1",
            "--log-level=debug",
        ])
        .expect("парс");
        match command {
            CliCommand::Run(options) => {
                assert!(options.console);
                assert_eq!(options.data_dir, Some(PathBuf::from(r"C:\Temp\pd")));
                assert_eq!(options.local_data_dir, Some(PathBuf::from(r"C:\Temp\lad")));
                assert_eq!(options.pipe_name, "perehod-test-1");
                assert_eq!(options.log_level.as_deref(), Some("debug"));
            }
            other => panic!("ожидался Run, получено {other:?}"),
        }
    }

    #[test]
    fn version_and_help() {
        assert_eq!(parse(&["--version"]).unwrap(), CliCommand::Version);
        assert_eq!(parse(&["-V"]).unwrap(), CliCommand::Version);
        assert_eq!(parse(&["--help"]).unwrap(), CliCommand::Help);
        assert_eq!(parse(&["-h"]).unwrap(), CliCommand::Help);
    }

    #[test]
    fn install_engines_flags() {
        let command = parse(&[
            "--install-engines",
            "--data-dir",
            r"C:\Temp\pd",
            "--seed-dir",
            r"C:\Temp\seed",
            "--only",
            "zapret,sing-box",
        ])
        .expect("парс");
        assert_eq!(
            command,
            CliCommand::InstallEngines(InstallEnginesOptions {
                data_dir: Some(PathBuf::from(r"C:\Temp\pd")),
                seed_dir: Some(PathBuf::from(r"C:\Temp\seed")),
                only: vec!["zapret".to_owned(), "sing-box".to_owned()],
            })
        );
        let command = parse(&["--install-engines"]).unwrap();
        assert_eq!(
            command,
            CliCommand::InstallEngines(InstallEnginesOptions::default())
        );
        assert!(parse(&["--install-engines", "--only"]).is_err());
    }

    #[test]
    fn feed_flags() {
        assert_eq!(
            parse(&[
                "--apply-feed",
                r"C:\feed\feed.json",
                "--data-dir",
                r"C:\Temp\pd"
            ])
            .unwrap(),
            CliCommand::ApplyFeed {
                path: PathBuf::from(r"C:\feed\feed.json"),
                data_dir: Some(PathBuf::from(r"C:\Temp\pd")),
            }
        );
        assert_eq!(
            parse(&["--rollback-feed"]).unwrap(),
            CliCommand::RollbackFeed { data_dir: None }
        );
        assert_eq!(
            parse(&["--install-feed-engines"]).unwrap(),
            CliCommand::InstallFeedEngines { data_dir: None }
        );
        assert!(parse(&["--apply-feed"]).is_err());
    }

    #[test]
    fn errors_are_reported() {
        assert!(matches!(
            parse(&["--nope"]),
            Err(CliError::UnknownArgument(_))
        ));
        assert!(matches!(
            parse(&["--data-dir"]),
            Err(CliError::MissingValue(_))
        ));
        assert!(matches!(
            parse(&["--data-dir="]),
            Err(CliError::MissingValue(_))
        ));
        assert!(matches!(
            parse(&["positional"]),
            Err(CliError::UnknownArgument(_))
        ));
    }
}
