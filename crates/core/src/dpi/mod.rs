//! Валидатор `StrategyProfile` и компилятор argv `winws2.exe` (Flowseal zapret 2.0.0).
//!
//! Модуль чистый: без WinAPI, сети и чтения файлов. Проверка существования списков и их
//! эффективного содержимого выполняется через [`ValidationContext`], который передаёт
//! вызывающая сторона (адаптер/установщик движка). Компилятор строит детерминированный
//! массив аргументов строго по `docs/formats.md` §3.2.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use perehod_common::{
    DesyncStep, OptsMap, PayloadType, PortSpec, Protocol, QuicPolicy, StrategyProfile,
};
use thiserror::Error;

mod compile;
mod validate;

pub use compile::format_argv_for_display;

/// Protected-домены, которые запрещено включать в hostlist/hostlist_domains.
///
/// Базовый список из `docs/formats.md` §3.3 (`opencode.ai`, `github.com`,
/// `api.github.com`, `raw.githubusercontent.com`, `yandex.ru`, `ya.ru`,
/// `gosuslugi.ru`, `steampowered.com`, `steamcommunity.com`). Дополнительно включены
/// суффиксы, унаследованные от тех же владельцев: `githubusercontent.com` (покрывает
/// `raw.githubusercontent.com` и остальные хосты GitHub), а также `yandex.com`,
/// `yandex.net`, `yandex.cloud` (домены Яндекса из `list-exclude.txt` движка).
pub const PROTECTED_DOMAINS: &[&str] = &[
    "opencode.ai",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "githubusercontent.com",
    "yandex.ru",
    "ya.ru",
    "yandex.com",
    "yandex.net",
    "yandex.cloud",
    "gosuslugi.ru",
    "steampowered.com",
    "steamcommunity.com",
];

/// Относительный путь базового исключающего списка, обязательный для hostlist-фильтров.
pub const LIST_EXCLUDE_PATH: &str = "lists/list-exclude.txt";

/// Относительный путь Perehod-списка protected-исключений (добавляет компилятор).
pub const PROTECTED_EXCLUDE_PATH: &str = "lists/protected-exclude.txt";

/// Whitelist имён blob'ов из `lua/blobs.lua` релиза Flowseal zapret-discord-youtube 2.0.0
/// (список сверен с `blobs.lua`), плюс встроенные blob'ы `winws2.exe`
/// (`fake_default_tls`, `fake_default_http`) и специальный `zero4`, для которого
/// компилятор добавляет глобальный `--blob=zero4:0x00000000`.
pub const BLOB_NAMES: &[&str] = &[
    "ACTIVE_DISCORD",
    "ACTIVE_GAME",
    "quic_4pda",
    "quic_5ka",
    "quic_lemana",
    "quic_rutube",
    "quic_steam_chat",
    "quic_steamcomm",
    "quic_steamstatic",
    "quic_tencent",
    "quic_google",
    "quic_google2",
    "quic_google3",
    "stun",
    "stun2",
    "tls_4pda",
    "tls_5ka",
    "tls_awswaf",
    "tls_onetrust",
    "tls_sochi_park",
    "tls_steam_chat",
    "tls_steamstatic",
    "tls_teamspeak",
    "tls_google",
    "tls_google2",
    "tls_google3",
    "tls_sferum",
    "fake_default_tls",
    "fake_default_http",
    "zero4",
    "zero256",
];

/// Whitelist типов шагов `--lua-desync` (`docs/formats.md` §3.2).
///
/// `quic_upgrade` входит в whitelist; при его использовании компилятор подключает
/// `lua/quic-upgrade.lua` (в 2.0.0 файл присутствует). `wssize*` запрещены.
pub const DESYNC_TYPES: &[&str] = &[
    "fake",
    "multisplit",
    "multidisorder",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
    "udplen",
    "syndata",
    "send",
    "drop",
    "rst",
    "quic_upgrade",
];

/// Whitelist ключей `opts` шага desync (`docs/formats.md` §3.2, п. 4).
pub const OPTS_KEYS: &[&str] = &[
    "blob",
    "seqovl_pattern",
    "pattern",
    "host",
    "tls_mod",
    "repeats",
    "seqovl",
    "tcp_seq",
    "tcp_ack",
    "tcp_ts",
    "increment",
    "min",
    "max",
    "pos",
    "ip_id",
    "dir",
    "nofake1",
    "nofake2",
    "nofake3",
    "nofake4",
    "tcp_ts_up",
    "ip_ttl",
    "ip6_ttl",
    "midhost",
    "tcp_md5",
];

/// Максимальное число имён процессов в `app_filter.processes` (единый лимит с
/// `perehod-common`).
pub use perehod_common::APP_FILTER_MAX_PROCESSES;

/// Корень движка, используемый валидатором для оценки длины argv (в `validate` нет
/// пути установки движка; компилятор дополнительно проверяет реальный путь).
pub(crate) const REPRESENTATIVE_ENGINE_ROOT: &str = r"C:\ProgramData\Perehod\engines\zapret\2.0.0";

/// Типизированные ошибки валидации и компиляции профиля; `Display` — по-русски.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileError {
    /// `id` не соответствует `[a-z0-9-]+`.
    #[error("некорректный id профиля «{id}»: допустимы только [a-z0-9-]+")]
    InvalidProfileId {
        /// Некорректный идентификатор.
        id: String,
    },
    /// `id` в JSON не совпадает с именем файла без `.json`.
    #[error("id профиля «{id}» не совпадает с именем файла «{stem}»")]
    ProfileIdMismatch {
        /// Идентификатор из профиля.
        id: String,
        /// Ожидаемое имя файла без расширения.
        stem: String,
    },
    /// `engine` не равен `"winws2"`.
    #[error("неподдерживаемый движок «{engine}»: ожидается winws2")]
    UnsupportedEngine {
        /// Указанный движок.
        engine: String,
    },
    /// `raw_args` не равен `null`.
    #[error("raw_args запрещён в профиле (должен быть null)")]
    RawArgsForbidden,
    /// `filters` пуст.
    #[error("профиль не содержит фильтров")]
    NoFilters,
    /// `for_services` пуст.
    #[error("for_services не может быть пустым")]
    EmptyForServices,
    /// В `for_services` встретился неизвестный сервис.
    #[error("неизвестный сервис в for_services: «{service}»")]
    UnknownService {
        /// Неизвестный идентификатор сервиса.
        service: String,
    },
    /// Число фильтров превышает лимит (32).
    #[error("слишком много фильтров: {count} (лимит {max})")]
    TooManyFilters {
        /// Фактическое число фильтров.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Пустой список портов.
    #[error("{location}: пустой список портов")]
    EmptyPorts {
        /// Где найден пустой список портов.
        location: String,
    },
    /// Порт вне 1..=65535 или диапазон `lo > hi`.
    #[error("{location}: некорректный порт/диапазон «{port}» (порт 1..65535, lo <= hi)")]
    InvalidPort {
        /// Где найден порт.
        location: String,
        /// Некорректное значение.
        port: PortSpec,
    },
    /// `capture` не совпадает с объединением портов фильтров.
    #[error(
        "capture.{proto}_out не совпадает с объединением портов фильтров: capture «{capture}», фильтры «{filters}»"
    )]
    CaptureMismatch {
        /// Протокол, для которого найдено расхождение.
        proto: Protocol,
        /// Порты из `capture`.
        capture: String,
        /// Объединение портов фильтров.
        filters: String,
    },
    /// В фильтре задан `ipset` (в M1/M2 запрещён).
    #[error("фильтр #{index}: ipset запрещён (должен быть null)")]
    IpSetForbidden {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Фильтр без hostlist/hostlist_domains, не являющийся Discord Voice.
    #[error(
        "фильтр #{index}: нужен hostlist или hostlist_domains (без hostlist разрешён только Discord Voice)"
    )]
    FilterWithoutHostlist {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Фильтр похож на Discord Voice, но не проходит whitelisted-условия.
    #[error("фильтр #{index}: некорректный Discord Voice: {reason}")]
    InvalidDiscordVoice {
        /// Номер фильтра (с 1).
        index: usize,
        /// Какое условие нарушено.
        reason: String,
    },
    /// У hostlist-фильтра нет ссылки на `lists/list-exclude.txt`.
    #[error("фильтр #{index}: hostlist_exclude обязан содержать «{expected}»")]
    MissingListExclude {
        /// Номер фильтра (с 1).
        index: usize,
        /// Обязательный путь.
        expected: &'static str,
    },
    /// Пустой массив `hostlist`.
    #[error("фильтр #{index}: пустой hostlist")]
    EmptyHostlist {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Пустой массив `hostlist_domains`.
    #[error("фильтр #{index}: пустой hostlist_domains")]
    EmptyHostlistDomains {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Пустой массив `hostlist_exclude`.
    #[error("фильтр #{index}: пустой hostlist_exclude")]
    EmptyHostlistExclude {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Пустой массив `filter_l7`.
    #[error("фильтр #{index}: пустой filter_l7")]
    EmptyFilterL7 {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Недопустимый путь списка (абсолютный, `..`, не `lists/<имя>.txt` и т.п.).
    #[error("фильтр #{index}: недопустимый путь списка «{path}»: {reason}")]
    InvalidListPath {
        /// Номер фильтра (с 1).
        index: usize,
        /// Исходный путь.
        path: String,
        /// Причина отказа.
        reason: String,
    },
    /// Список отсутствует в движке (`available_lists`).
    #[error("фильтр #{index}: список «{path}» отсутствует в движке")]
    ListNotFound {
        /// Номер фильтра (с 1).
        index: usize,
        /// Относительный путь.
        path: String,
    },
    /// Некорректный домен в `hostlist_domains`.
    #[error("фильтр #{index}: недопустимый домен «{domain}» в hostlist_domains")]
    InvalidDomain {
        /// Номер фильтра (с 1).
        index: usize,
        /// Исходный домен.
        domain: String,
    },
    /// Protected-домен (или его поддомен/родитель) в `hostlist_domains`.
    #[error(
        "фильтр #{index}: protected-домен «{domain}» (пересечение с «{matched}») в hostlist_domains"
    )]
    ProtectedDomainInHostlistDomains {
        /// Номер фильтра (с 1).
        index: usize,
        /// Домен из профиля.
        domain: String,
        /// Защищённый домен.
        matched: String,
    },
    /// Protected-домен во включающем hostlist-файле.
    #[error(
        "фильтр #{index}: protected-домен «{domain}» (пересечение с «{matched}») во включающем списке «{path}», строка «{line}»"
    )]
    ProtectedDomainInHostlistFile {
        /// Номер фильтра (с 1).
        index: usize,
        /// Относительный путь списка.
        path: String,
        /// Исходная строка списка.
        line: String,
        /// Извлечённый домен.
        domain: String,
        /// Защищённый домен.
        matched: String,
    },
    /// Пустой список `desync`.
    #[error("фильтр #{index}: список desync пуст")]
    EmptyDesync {
        /// Номер фильтра (с 1).
        index: usize,
    },
    /// Пустой payload.
    #[error("{location}: payload пуст")]
    EmptyPayload {
        /// Где найден пустой payload.
        location: String,
    },
    /// `payload=all` (в M1/M2 запрещён, даже с `out_range`).
    #[error("{location}: payload=all запрещён")]
    PayloadAllForbidden {
        /// Где найден `payload=all`.
        location: String,
    },
    /// Неизвестный тип шага desync.
    #[error("{location}: неизвестный тип desync «{value}»")]
    UnknownDesyncType {
        /// Где найден тип.
        location: String,
        /// Значение `type`.
        value: String,
    },
    /// Недопустимый синтаксис `out_range`/`in_range`.
    #[error("{location}: недопустимый синтаксис {field} «{value}»")]
    InvalidRangeSyntax {
        /// Где найдено значение.
        location: String,
        /// Поле (`out_range`/`in_range`).
        field: &'static str,
        /// Недопустимое значение.
        value: String,
    },
    /// Неизвестный ключ `opts`.
    #[error("{location}: неизвестный ключ opts «{key}»")]
    UnknownOptKey {
        /// Где найден ключ.
        location: String,
        /// Ключ.
        key: String,
    },
    /// Недопустимое значение `opts` (тип, символы, маркер и т.п.).
    #[error("{location}: недопустимое значение opts «{key}»: {reason}")]
    InvalidOptValue {
        /// Где найдено значение.
        location: String,
        /// Ключ.
        key: String,
        /// Причина отказа.
        reason: String,
    },
    /// Числовое значение `opts` вне допустимого диапазона.
    #[error("{location}: значение opts «{key}»={value} вне диапазона {min}..={max}")]
    OptOutOfRange {
        /// Где найдено значение.
        location: String,
        /// Ключ.
        key: String,
        /// Фактическое значение.
        value: i64,
        /// Минимум.
        min: i64,
        /// Максимум.
        max: i64,
    },
    /// Неизвестное имя blob'а в `blob`/`seqovl_pattern`/`pattern`.
    #[error("{location}: неизвестный blob «{name}» в opts «{key}»")]
    UnknownBlob {
        /// Где найдено значение.
        location: String,
        /// Ключ (`blob`/`seqovl_pattern`/`pattern`).
        key: String,
        /// Имя blob'а.
        name: String,
    },
    /// Суммарная длина argv (с путём к программе) превышает лимит Windows/Perehod.
    #[error("собранный argv слишком длинный: {len} символов (лимит {max})")]
    ArgvTooLong {
        /// Фактическая длина.
        len: usize,
        /// Лимит.
        max: usize,
    },
    /// Неподдерживаемая версия схемы профиля.
    #[error("неподдерживаемая версия схемы профиля «{version}»: допустимы 1 или 2")]
    UnsupportedSchemaVersion {
        /// Версия из профиля.
        version: u32,
    },
    /// Недопустимое значение `filters[].l3`.
    #[error("фильтр #{index}: недопустимое значение l3 «{value}»: ожидается ipv4, ipv6 или any")]
    InvalidL3 {
        /// Номер фильтра (с 1).
        index: usize,
        /// Недопустимое значение.
        value: String,
    },
    /// Некорректное описание `app_filter`.
    #[error("некорректный app_filter: {reason}")]
    InvalidAppFilter {
        /// Причина отказа по-русски.
        reason: String,
    },
    /// Слишком много процессов в `app_filter`.
    #[error("app_filter.processes: слишком много процессов: {count} (лимит {max})")]
    TooManyProcesses {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
    /// Недопустимое имя процесса в `app_filter`.
    #[error("app_filter.processes: недопустимое имя процесса «{process}»: {reason}")]
    InvalidProcessName {
        /// Исходное имя.
        process: String,
        /// Причина отказа.
        reason: &'static str,
    },
    /// Опция `opts` несовместима с `l3` фильтра.
    #[error("{location}: опция opts «{key}» несовместима с l3={l3} ({reason})")]
    IncompatibleOptWithL3 {
        /// Где найдена опция.
        location: String,
        /// Ключ.
        key: String,
        /// Значение `l3` фильтра.
        l3: String,
        /// Причина.
        reason: &'static str,
    },
}

/// Контекст валидации: сведения о списках движка и protected-доменах.
///
/// Валидатор не читает диск сам: вызывающая сторона заполняет `available_lists`
/// (пути `lists/...`, реально существующие в каталоге движка) и `list_contents`
/// (строки файлов для проверки protected-доменов). Если файла нет в `list_contents`,
/// проверка его содержимого пропускается, но наличие в `available_lists` обязательно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationContext<'a> {
    /// Относительные пути существующих списков движка (`lists/...`).
    pub available_lists: BTreeSet<String>,
    /// Эффективное содержимое списков по строкам (для проверки protected-доменов).
    pub list_contents: BTreeMap<String, Vec<String>>,
    /// Список protected-доменов (обычно [`PROTECTED_DOMAINS`]).
    pub protected_domains: &'a [&'a str],
}

impl<'a> ValidationContext<'a> {
    /// Контекст без известных файлов списков, но с заданным списком protected-доменов.
    pub fn new(protected_domains: &'a [&'a str]) -> Self {
        Self {
            available_lists: BTreeSet::new(),
            list_contents: BTreeMap::new(),
            protected_domains,
        }
    }
}

/// Скомпилированная команда запуска `winws2.exe` (без shell).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledCommand {
    /// Путь к исполняемому файлу (`<engine_root>\bin\winws2.exe`).
    pub program: PathBuf,
    /// Аргументы процесса (без имени программы) в порядке запуска.
    pub args: Vec<String>,
    /// Рабочий каталог процесса (`<engine_root>\bin`).
    pub cwd: PathBuf,
    /// Аргументы для лога (секретов здесь нет; совпадает с [`Self::args`]).
    pub argv_for_log: Vec<String>,
}

impl CompiledCommand {
    /// Командная строка для отображения/лога (с простым экранированием кавычками).
    pub fn format_for_display(&self) -> String {
        format_argv_for_display(self)
    }
}

/// Валидирует профиль стратегии по `docs/formats.md` §3.3 с учётом [`ValidationContext`].
///
/// Дополнительно оценивает длину будущего argv (с представительным путём движка) и
/// возвращает [`ProfileError::ArgvTooLong`] при превышении лимита.
pub fn validate(
    profile: &StrategyProfile,
    ctx: &ValidationContext<'_>,
) -> Result<(), ProfileError> {
    validate::validate_inner(profile, Some(ctx))
}

/// То же, что [`validate`], плюс проверка `profile.id == file_stem` (имя файла без `.json`).
pub fn validate_with_stem(
    profile: &StrategyProfile,
    file_stem: &str,
    ctx: &ValidationContext<'_>,
) -> Result<(), ProfileError> {
    validate::validate_inner(profile, Some(ctx))?;
    if profile.id != file_stem {
        return Err(ProfileError::ProfileIdMismatch {
            id: profile.id.clone(),
            stem: file_stem.to_owned(),
        });
    }
    Ok(())
}

/// Компилирует профиль в команду `winws2.exe` строго по `docs/formats.md` §3.2.
///
/// Всегда выполняет структурную валидацию профиля. Если передан `ctx`, дополнительно
/// проверяет наличие списков в движке и protected-домены в эффективном содержимом
/// включающих списков; при `ctx = None` проверка файлов пропускается (используется в
/// golden-тестах), но структурные правила и protected-домены в `hostlist_domains`
/// (по [`PROTECTED_DOMAINS`]) проверяются. Длина argv проверяется по реальному
/// `engine_root`.
pub fn compile(
    profile: &StrategyProfile,
    engine_root: &Path,
    ctx: Option<&ValidationContext<'_>>,
) -> Result<CompiledCommand, ProfileError> {
    validate::validate_inner(profile, ctx)?;
    let command = compile::compile_unchecked(profile, engine_root)?;
    validate::check_argv_length(&command)?;
    Ok(command)
}

/// Каноническое объединение портов: сортировка по возрастанию, слияние перекрытий и
/// смежных диапазонов, уникальные значения; одиночный порт — `Port`, диапазон — `Range`.
pub(crate) fn canonical_ports(ports: &[PortSpec]) -> Vec<PortSpec> {
    let mut ranges: Vec<(u16, u16)> = ports.iter().map(PortSpec::bounds).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        merged.push((lo, hi));
    }
    merged
        .into_iter()
        .map(|(lo, hi)| {
            if lo == hi {
                PortSpec::Port(lo)
            } else {
                PortSpec::range(lo, hi)
            }
        })
        .collect()
}

/// Форматирует уже канонический список портов через запятую.
pub(crate) fn format_canonical_ports(ports: &[PortSpec]) -> String {
    ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Канонизирует и форматирует список портов через запятую.
pub(crate) fn format_ports(ports: &[PortSpec]) -> String {
    format_canonical_ports(&canonical_ports(ports))
}

/// Форматирует payload-типы через запятую (имена из JSON).
pub(crate) fn format_payload(payload: &[PayloadType]) -> String {
    payload
        .iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// Строковое представление пути (без паник для не-UTF-8).
pub(crate) fn path_display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Проверяет синтаксис относительного пути списка (`lists/<имя>.txt`).
///
/// Запрещены абсолютные пути, диски/потоки (`:`), обратные слэши, `..`, вложенные
/// каталоги, не-.txt расширения и управляющие/спецсимволы. Возвращает причину отказа
/// по-русски.
pub(crate) fn validate_list_path_syntax(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("пустой путь");
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains(':') {
        return Err("абсолютный путь или диск запрещены");
    }
    if path.contains('\\') {
        return Err("обратный слэш запрещён");
    }
    if path.contains("..") {
        return Err("переход по «..» запрещён");
    }
    if path.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '%' | '#' | '"' | '\'' | '*' | '?' | '<' | '>' | '|')
    }) {
        return Err("недопустимые символы в пути");
    }
    let Some(rest) = path.strip_prefix("lists/") else {
        return Err("путь должен начинаться с lists/");
    };
    if rest.contains('/') {
        return Err("вложенные каталоги запрещены");
    }
    let Some(name) = rest.strip_suffix(".txt") else {
        return Err("расширение должно быть .txt");
    };
    if name.is_empty() {
        return Err("пустое имя файла");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("недопустимые символы в имени файла");
    }
    Ok(())
}

/// Применяет политику QUIC (`config.quic_policy`) к профилю стратегии.
///
/// * `QuicPolicy::Fake` — профиль без изменений;
/// * `QuicPolicy::BlockUdp443` — UDP/443-фильтры (QUIC Initial) заменяются на
///   шаг `drop` (QUIC Initial отбрасывается, клиент переходит на TCP/HTTPS);
///   фильтры TCP и Discord Voice (порты 19294-19344/50000-50100) не меняются.
pub fn apply_quic_policy(
    profile: &StrategyProfile,
    policy: QuicPolicy,
) -> Result<StrategyProfile, ProfileError> {
    if policy == QuicPolicy::Fake {
        return Ok(profile.clone());
    }
    let mut out = profile.clone();
    for filter in &mut out.filters {
        if filter.proto != Protocol::Udp {
            continue;
        }
        let touches_443 = filter.ports.iter().any(|port| match port {
            PortSpec::Port(p) => *p == 443,
            PortSpec::Range { lo, hi } => *lo <= 443 && 443 <= *hi,
        });
        if !touches_443 {
            continue;
        }
        filter.payload = vec![PayloadType::QuicInitial];
        filter.desync = vec![DesyncStep {
            r#type: "drop".to_owned(),
            payload: None,
            out_range: None,
            in_range: None,
            opts: OptsMap::default(),
        }];
    }
    Ok(out)
}
