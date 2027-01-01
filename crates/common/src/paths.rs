//! Константы версий и лимитов, имя IPC-канала и пути по умолчанию Perehod.
//!
//! Модуль не использует WinAPI и не читает переменные окружения: базовые каталоги
//! (`%ProgramData%`, `%LocalAppData%`) передаются снаружи в [`DaemonPaths::from_bases`].

use std::path::{Path, PathBuf};

/// Версия схемы `config.json`.
pub const CONFIG_VERSION: u32 = 1;
/// Версия схемы `state.json`.
pub const STATE_VERSION: u32 = 1;
/// Версия схемы seed/feed (`services.json`, `engines.json`, профили).
pub const SCHEMA_VERSION: u32 = 1;
/// Версия конверта IPC.
pub const ENVELOPE_VERSION: u32 = 1;
/// Версия протокола IPC (поле `protocol` в ответе `hello`).
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Имя named pipe демона.
pub const PIPE_NAME: &str = r"\\.\pipe\perehod-daemon-v1";

/// Максимальный размер одного IPC-сообщения (сериализованный JSON), байт.
pub const IPC_MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Максимальный размер тела ответа подписки, байт.
pub const SUBSCRIPTION_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Максимальное число серверов в подписке.
pub const SUBSCRIPTION_MAX_SERVERS: usize = 500;
/// Максимальная суммарная длина argv winws2, символов.
pub const ARGV_MAX_LEN: usize = 30_000;
/// Число файлов ротации логов (5 файлов).
pub const LOG_MAX_FILES: usize = 5;
/// Максимальный размер одного файла лога, байт (10 МБ).
pub const LOG_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Максимальное число фильтров в `StrategyProfile`.
pub const PROFILE_MAX_FILTERS: usize = 32;
/// Таймаут установки соединения HTTP-клиента подписки, секунд.
pub const SUBSCRIPTION_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Таймаут всего запроса подписки, секунд.
pub const SUBSCRIPTION_TOTAL_TIMEOUT_SECS: u64 = 20;
/// Хост по умолчанию для tg-ws-proxy.
pub const DEFAULT_TELEGRAM_HOST: &str = "127.0.0.1";
/// Порт по умолчанию для tg-ws-proxy.
pub const DEFAULT_TELEGRAM_PORT: u16 = 1443;

/// Имя переменной окружения базового каталога ProgramData.
pub const PROGRAM_DATA_ENV: &str = "ProgramData";
/// Имя переменной окружения базового каталога LocalAppData.
pub const LOCAL_APP_DATA_ENV: &str = "LOCALAPPDATA";

/// Имя файла конфигурации службы.
pub const CONFIG_FILE_NAME: &str = "config.json";
/// Имя файла персистентного состояния.
pub const STATE_FILE_NAME: &str = "state.json";
/// Имя файла сетевых профилей (`network-profiles.json`).
pub const NETWORK_PROFILES_FILE_NAME: &str = "network-profiles.json";
/// Имя каталога секретов.
pub const SECRETS_DIR_NAME: &str = "secrets";
/// Имя файла DPAPI-хранилища подписок.
pub const SUBSCRIPTIONS_SECRET_FILE: &str = "subscriptions.bin";
/// Имя файла DPAPI-секрета tg-ws-proxy.
pub const TELEGRAM_SECRET_FILE: &str = "tg-ws-proxy.bin";
/// Имя каталога установленных движков.
pub const ENGINES_DIR_NAME: &str = "engines";
/// Имя каталога временных конфигов запущенных движков.
pub const RUN_DIR_NAME: &str = "run";
/// Имя каталога пользовательских данных.
pub const DATA_DIR_NAME: &str = "data";
/// Имя каталога списков внутри `data`.
pub const LISTS_DIR_NAME: &str = "lists";
/// Имя каталога логов.
pub const LOGS_DIR_NAME: &str = "logs";
/// Имя каталога отчётов.
pub const REPORTS_DIR_NAME: &str = "reports";
/// Имя каталога «чёрного ящика» инцидентов.
pub const INCIDENTS_DIR_NAME: &str = "incidents";
/// Имя каталога замеров (`metrics`).
pub const METRICS_DIR_NAME: &str = "metrics";
/// Имя файла истории запусков (`runs.jsonl`).
pub const METRICS_RUNS_FILE: &str = "runs.jsonl";
/// Имя файла последнего снимка замеров (`latest.json`).
pub const METRICS_LATEST_FILE: &str = "latest.json";
/// Имя подкаталога эталонов «до» для A/B (`baselines`).
pub const METRICS_BASELINES_DIR_NAME: &str = "baselines";
/// Имя каталога кэша «Интернет-паспорта» (`passport`, M6.2).
pub const PASSPORT_DIR_NAME: &str = "passport";
/// Имя каталога оптимизаций (`optimization`).
pub const OPTIMIZATION_DIR_NAME: &str = "optimization";
/// Имя файла истории оптимизаций (`history.jsonl`).
pub const OPTIMIZATION_HISTORY_FILE: &str = "history.jsonl";
/// Имя файла незавершённой оптимизации (`pending.json`).
pub const OPTIMIZATION_PENDING_FILE: &str = "pending.json";
/// Имя каталога seed-файлов.
pub const SEED_DIR_NAME: &str = "seed";
/// Имя каталога seed-профилей внутри `seed`.
pub const PROFILES_DIR_NAME: &str = "profiles";
/// Имя файла манифеста движков в seed.
pub const ENGINES_MANIFEST_FILE: &str = "engines.json";
/// Имя файла seed-сервисов.
pub const SERVICES_FILE: &str = "services.json";
/// Имя файла seed-сценариев (`scenarios.json`).
pub const SCENARIOS_FILE_NAME: &str = "scenarios.json";
/// Имя каталога данных tg-ws-proxy внутри `%LocalAppData%\Perehod`.
pub const TG_WS_PROXY_DIR_NAME: &str = "tg-ws-proxy";
/// Имя portable-каталога данных tg-ws-proxy.
pub const TG_WS_PROXY_DATA_DIR_NAME: &str = "TgWsProxy_data";
/// Имя файла лога UI.
pub const UI_LOG_FILE: &str = "ui.log";
/// Имя файла лога службы.
pub const DAEMON_LOG_FILE: &str = "daemon.log";
/// Имя файла кэша health CF-фронтов Telegram (`telegram_health.json`, M6.2).
pub const TELEGRAM_HEALTH_FILE: &str = "telegram_health.json";
/// Имя персистентного снапшота NetGuard (`run\netguard-snapshot.json`).
pub const NETGUARD_SNAPSHOT_FILE: &str = "netguard-snapshot.json";
/// Имя персистентного состояния DNS-щита (`run\dns-shield.json`, M6.2).
pub const DNS_SHIELD_STATE_FILE: &str = "dns-shield.json";

/// Каталог данных службы: `<ProgramData>\Perehod`.
pub fn perehod_program_data_dir(program_data_base: &Path) -> PathBuf {
    program_data_base.join("Perehod")
}

/// Каталог локальных данных: `<LocalAppData>\Perehod`.
pub fn perehod_local_app_data_dir(local_app_data_base: &Path) -> PathBuf {
    local_app_data_base.join("Perehod")
}

/// Разрешённые пути службы Perehod, вычисленные от базовых каталогов ОС.
///
/// Хранит только пути; создание каталогов и проверку ACL выполняет `perehod-win`/установщик.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    program_data: PathBuf,
    local_app_data: PathBuf,
}

impl DaemonPaths {
    /// Создаёт пути от базовых каталогов `%ProgramData%` и `%LocalAppData%` (без подпапки `Perehod`).
    pub fn from_bases(program_data_base: &Path, local_app_data_base: &Path) -> Self {
        Self {
            program_data: perehod_program_data_dir(program_data_base),
            local_app_data: perehod_local_app_data_dir(local_app_data_base),
        }
    }

    /// Корень данных службы (`%ProgramData%\Perehod`).
    pub fn program_data(&self) -> &Path {
        &self.program_data
    }

    /// Корень локальных данных (`%LocalAppData%\Perehod`).
    pub fn local_app_data(&self) -> &Path {
        &self.local_app_data
    }

    /// Путь к `config.json`.
    pub fn config_file(&self) -> PathBuf {
        self.program_data.join(CONFIG_FILE_NAME)
    }

    /// Путь к `state.json`.
    pub fn state_file(&self) -> PathBuf {
        self.program_data.join(STATE_FILE_NAME)
    }

    /// Путь к `network-profiles.json`.
    pub fn network_profiles_file(&self) -> PathBuf {
        self.program_data.join(NETWORK_PROFILES_FILE_NAME)
    }

    /// Путь к кэшу health CF-фронтов Telegram (`telegram_health.json`).
    pub fn telegram_health_file(&self) -> PathBuf {
        self.program_data.join(TELEGRAM_HEALTH_FILE)
    }

    /// Каталог секретов (`secrets`).
    pub fn secrets_dir(&self) -> PathBuf {
        self.program_data.join(SECRETS_DIR_NAME)
    }

    /// Путь к DPAPI-хранилищу подписок (`secrets\subscriptions.bin`).
    pub fn subscriptions_secret_file(&self) -> PathBuf {
        self.secrets_dir().join(SUBSCRIPTIONS_SECRET_FILE)
    }

    /// Путь к DPAPI-секрету tg-ws-proxy (`secrets\tg-ws-proxy.bin`).
    pub fn telegram_secret_file(&self) -> PathBuf {
        self.secrets_dir().join(TELEGRAM_SECRET_FILE)
    }

    /// Каталог установленных движков (`engines`).
    pub fn engines_dir(&self) -> PathBuf {
        self.program_data.join(ENGINES_DIR_NAME)
    }

    /// Каталог движка `<id>/<version>` внутри `engines`.
    pub fn engine_dir(&self, id: &str, version: &str) -> PathBuf {
        self.engines_dir().join(id).join(version)
    }

    /// Каталог временных конфигов запущенных движков (`run`).
    pub fn run_dir(&self) -> PathBuf {
        self.program_data.join(RUN_DIR_NAME)
    }

    /// Путь к персистентному снапшоту NetGuard (`run\netguard-snapshot.json`).
    pub fn netguard_snapshot_file(&self) -> PathBuf {
        self.run_dir().join(NETGUARD_SNAPSHOT_FILE)
    }

    /// Путь к персистентному состоянию DNS-щита (`run\dns-shield.json`).
    pub fn dns_shield_state_file(&self) -> PathBuf {
        self.run_dir().join(DNS_SHIELD_STATE_FILE)
    }

    /// Каталог пользовательских списков (`data\lists`).
    pub fn lists_dir(&self) -> PathBuf {
        self.program_data.join(DATA_DIR_NAME).join(LISTS_DIR_NAME)
    }

    /// Каталог логов службы (`logs`).
    pub fn logs_dir(&self) -> PathBuf {
        self.program_data.join(LOGS_DIR_NAME)
    }

    /// Путь к логу службы (`logs\daemon.log`).
    pub fn daemon_log_file(&self) -> PathBuf {
        self.logs_dir().join(DAEMON_LOG_FILE)
    }

    /// Каталог отчётов (`reports`).
    pub fn reports_dir(&self) -> PathBuf {
        self.program_data.join(REPORTS_DIR_NAME)
    }

    /// Каталог инцидентов (`incidents`, «чёрный ящик», ≤ 20 файлов).
    pub fn incidents_dir(&self) -> PathBuf {
        self.program_data.join(INCIDENTS_DIR_NAME)
    }

    /// Каталог замеров (`metrics`).
    pub fn metrics_dir(&self) -> PathBuf {
        self.program_data.join(METRICS_DIR_NAME)
    }

    /// Путь к истории запусков (`metrics\runs.jsonl`).
    pub fn metrics_runs_file(&self) -> PathBuf {
        self.metrics_dir().join(METRICS_RUNS_FILE)
    }

    /// Путь к снимку последнего замера (`metrics\latest.json`).
    pub fn metrics_latest_file(&self) -> PathBuf {
        self.metrics_dir().join(METRICS_LATEST_FILE)
    }

    /// Каталог эталонов «до» для A/B (`metrics\baselines`).
    pub fn metrics_baselines_dir(&self) -> PathBuf {
        self.metrics_dir().join(METRICS_BASELINES_DIR_NAME)
    }

    /// Каталог кэша «Интернет-паспорта» по сетям (`passport`).
    pub fn passport_dir(&self) -> PathBuf {
        self.program_data.join(PASSPORT_DIR_NAME)
    }

    /// Каталог оптимизаций (`optimization`).
    pub fn optimization_dir(&self) -> PathBuf {
        self.program_data.join(OPTIMIZATION_DIR_NAME)
    }

    /// Путь к истории оптимизаций (`optimization\history.jsonl`).
    pub fn optimization_history_file(&self) -> PathBuf {
        self.optimization_dir().join(OPTIMIZATION_HISTORY_FILE)
    }

    /// Путь к незавершённой оптимизации (`optimization\pending.json`).
    pub fn optimization_pending_file(&self) -> PathBuf {
        self.optimization_dir().join(OPTIMIZATION_PENDING_FILE)
    }

    /// Каталог seed-файлов (`seed`).
    pub fn seed_dir(&self) -> PathBuf {
        self.program_data.join(SEED_DIR_NAME)
    }

    /// Путь к seed-манифесту движков (`seed\engines.json`).
    pub fn seed_engines_manifest(&self) -> PathBuf {
        self.seed_dir().join(ENGINES_MANIFEST_FILE)
    }

    /// Путь к seed-сервисам (`seed\services.json`).
    pub fn seed_services_file(&self) -> PathBuf {
        self.seed_dir().join(SERVICES_FILE)
    }

    /// Путь к seed-сценариям (`seed\scenarios.json`).
    pub fn seed_scenarios_file(&self) -> PathBuf {
        self.seed_dir().join(SCENARIOS_FILE_NAME)
    }

    /// Путь к seed-целям задержки (`seed\latency-targets.json`).
    pub fn seed_latency_targets_file(&self) -> PathBuf {
        self.seed_dir().join(crate::ping::LATENCY_TARGETS_FILE_NAME)
    }

    /// Каталог seed-профилей (`seed\profiles`).
    pub fn seed_profiles_dir(&self) -> PathBuf {
        self.seed_dir().join(PROFILES_DIR_NAME)
    }

    /// Каталог логов UI (`%LocalAppData%\Perehod\logs`).
    pub fn ui_logs_dir(&self) -> PathBuf {
        self.local_app_data.join(LOGS_DIR_NAME)
    }

    /// Путь к логу UI (`%LocalAppData%\Perehod\logs\ui.log`).
    pub fn ui_log_file(&self) -> PathBuf {
        self.ui_logs_dir().join(UI_LOG_FILE)
    }

    /// Каталог данных tg-ws-proxy (`%LocalAppData%\Perehod\tg-ws-proxy`).
    pub fn tg_ws_proxy_dir(&self) -> PathBuf {
        self.local_app_data.join(TG_WS_PROXY_DIR_NAME)
    }

    /// Portable-каталог данных tg-ws-proxy (`...\tg-ws-proxy\TgWsProxy_data`).
    pub fn tg_ws_proxy_data_dir(&self) -> PathBuf {
        self.tg_ws_proxy_dir().join(TG_WS_PROXY_DATA_DIR_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_formats() {
        assert_eq!(CONFIG_VERSION, 1);
        assert_eq!(STATE_VERSION, 1);
        assert_eq!(SCHEMA_VERSION, 1);
        assert_eq!(ENVELOPE_VERSION, 1);
        assert_eq!(IPC_PROTOCOL_VERSION, 1);
        assert_eq!(PIPE_NAME, r"\\.\pipe\perehod-daemon-v1");
        assert_eq!(IPC_MAX_MESSAGE_BYTES, 1_048_576);
        assert_eq!(SUBSCRIPTION_MAX_BYTES, 4_194_304);
        assert_eq!(SUBSCRIPTION_MAX_SERVERS, 500);
        assert_eq!(ARGV_MAX_LEN, 30_000);
        assert_eq!(LOG_MAX_FILES, 5);
        assert_eq!(LOG_MAX_FILE_BYTES, 10_485_760);
    }

    #[test]
    fn daemon_paths_are_relative_to_bases() {
        let paths = DaemonPaths::from_bases(Path::new(r"C:\PD"), Path::new(r"C:\LAD"));
        assert_eq!(paths.program_data(), Path::new(r"C:\PD\Perehod"));
        assert_eq!(paths.local_app_data(), Path::new(r"C:\LAD\Perehod"));
        assert_eq!(paths.config_file(), Path::new(r"C:\PD\Perehod\config.json"));
        assert_eq!(paths.state_file(), Path::new(r"C:\PD\Perehod\state.json"));
        assert_eq!(
            paths.network_profiles_file(),
            Path::new(r"C:\PD\Perehod\network-profiles.json")
        );
        assert_eq!(
            paths.subscriptions_secret_file(),
            Path::new(r"C:\PD\Perehod\secrets\subscriptions.bin")
        );
        assert_eq!(
            paths.telegram_secret_file(),
            Path::new(r"C:\PD\Perehod\secrets\tg-ws-proxy.bin")
        );
        assert_eq!(
            paths.engine_dir("zapret", "2.0.0"),
            Path::new(r"C:\PD\Perehod\engines\zapret\2.0.0")
        );
        assert_eq!(paths.run_dir(), Path::new(r"C:\PD\Perehod\run"));
        assert_eq!(
            paths.dns_shield_state_file(),
            Path::new(r"C:\PD\Perehod\run\dns-shield.json")
        );
        assert_eq!(paths.lists_dir(), Path::new(r"C:\PD\Perehod\data\lists"));
        assert_eq!(paths.logs_dir(), Path::new(r"C:\PD\Perehod\logs"));
        assert_eq!(paths.reports_dir(), Path::new(r"C:\PD\Perehod\reports"));
        assert_eq!(paths.incidents_dir(), Path::new(r"C:\PD\Perehod\incidents"));
        assert_eq!(paths.metrics_dir(), Path::new(r"C:\PD\Perehod\metrics"));
        assert_eq!(
            paths.metrics_runs_file(),
            Path::new(r"C:\PD\Perehod\metrics\runs.jsonl")
        );
        assert_eq!(
            paths.metrics_latest_file(),
            Path::new(r"C:\PD\Perehod\metrics\latest.json")
        );
        assert_eq!(
            paths.metrics_baselines_dir(),
            Path::new(r"C:\PD\Perehod\metrics\baselines")
        );
        assert_eq!(
            paths.optimization_dir(),
            Path::new(r"C:\PD\Perehod\optimization")
        );
        assert_eq!(
            paths.optimization_history_file(),
            Path::new(r"C:\PD\Perehod\optimization\history.jsonl")
        );
        assert_eq!(
            paths.optimization_pending_file(),
            Path::new(r"C:\PD\Perehod\optimization\pending.json")
        );
        assert_eq!(paths.seed_dir(), Path::new(r"C:\PD\Perehod\seed"));
        assert_eq!(
            paths.seed_engines_manifest(),
            Path::new(r"C:\PD\Perehod\seed\engines.json")
        );
        assert_eq!(
            paths.seed_services_file(),
            Path::new(r"C:\PD\Perehod\seed\services.json")
        );
        assert_eq!(
            paths.seed_scenarios_file(),
            Path::new(r"C:\PD\Perehod\seed\scenarios.json")
        );
        assert_eq!(
            paths.seed_latency_targets_file(),
            Path::new(r"C:\PD\Perehod\seed\latency-targets.json")
        );
        assert_eq!(
            paths.seed_profiles_dir(),
            Path::new(r"C:\PD\Perehod\seed\profiles")
        );
        assert_eq!(paths.ui_logs_dir(), Path::new(r"C:\LAD\Perehod\logs"));
        assert_eq!(
            paths.ui_log_file(),
            Path::new(r"C:\LAD\Perehod\logs\ui.log")
        );
        assert_eq!(
            paths.tg_ws_proxy_data_dir(),
            Path::new(r"C:\LAD\Perehod\tg-ws-proxy\TgWsProxy_data")
        );
    }
}
