//! Рантайм DNS-щита в демоне (M6.2, T6.2.5): управление жизненным циклом
//! локального DoH-резолвера, смена/возврат системного DNS через `netsh`
//! (`perehod-win`), персистентность `%ProgramData%\Perehod\run\dns-shield.json`,
//! восстановление после краша и watchdog (перезапуск ≤ 5 с / fail-open).
//!
//! Все системные операции (DNS-бэкенд и фабрика движка) инъектируются, чтобы
//! тесты работали без реального `netsh`, ProgramData и сети.

use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use perehod_common::{
    DaemonPaths, DnsGuardConfig, DnsShieldState, DnsStatusView, PoisonCheckResult,
};
use perehod_core::dns_shield::{
    normalize_domains, normalize_upstreams, DnsShield, LiveDohTransport, ShieldConfig,
    ShieldSystemResolver, UdpSystemResolver, DNS_SHIELD_CACHE_MAX_ENTRIES,
    DNS_SHIELD_DEFAULT_TIMEOUT_MS, DNS_SHIELD_ENABLE_POISON_BUDGET_MS, DNS_SHIELD_POISON_BUDGET_MS,
};
use perehod_win::netguard::{capture_interface_dns_mtu, IfaceDns};
use perehod_win::{
    apply_interface_dns, flush_dns_cache, CommandRunner, SystemCommandRunner, SystemDnsBackend,
};
use serde::{Deserialize, Serialize};

use crate::util::format_rfc3339;

/// Версия схемы `run\dns-shield.json`.
pub const DNS_SHIELD_STATE_SCHEMA_VERSION: u32 = 1;
/// Максимум падений watchdog за окно до fail-open выключения.
pub const DNS_SHIELD_MAX_CRASHES: usize = 3;
/// Окно подсчёта падений watchdog, секунд.
pub const DNS_SHIELD_CRASH_WINDOW_SECS: u64 = 600;
/// Интервал периодической проверки подмены (когда щит выключен), секунд.
pub const DNS_SHIELD_POISON_INTERVAL_SECS: u64 = 600;
/// Максимум доменов AAAA-политики в запросе `dns.enable`.
pub const DNS_SHIELD_MAX_PREFER_IPV4_DOMAINS: usize = 200;
/// Максимум апстримов в запросе `dns.enable`.
pub const DNS_SHIELD_MAX_UPSTREAMS: usize = 8;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Персистентное состояние DNS-щита (`run\dns-shield.json`): включён,
/// интерфейсы и их прежние DNS-серверы (v4/v6). Нужно для краш-восстановления
/// и возврата DNS при выключении/остановке службы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsShieldPersistedState {
    /// Версия схемы (1).
    pub schema_version: u32,
    /// Был ли щит включён на момент записи.
    pub enabled: bool,
    /// Порт локального резолвера.
    pub listen_port: u16,
    /// DNS-серверы интерфейсов до включения щита.
    pub interfaces: Vec<IfaceDns>,
    /// Время создания записи (RFC3339 UTC).
    pub created_at: String,
}

impl Default for DnsShieldPersistedState {
    fn default() -> Self {
        Self {
            schema_version: DNS_SHIELD_STATE_SCHEMA_VERSION,
            enabled: false,
            listen_port: perehod_common::DNS_SHIELD_DEFAULT_PORT,
            interfaces: Vec::new(),
            created_at: String::new(),
        }
    }
}

/// Статистика движка DNS-щита (для статуса).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShieldEngineStats {
    /// Записей в кэше.
    pub cache_entries: u32,
    /// Попаданий в кэш.
    pub cache_hits: u64,
    /// Промахов кэша.
    pub cache_misses: u64,
}

/// Контракт движка DNS-щита (в проде — [`CoreShieldEngine`], в тестах — mock).
pub trait ShieldEngine: Send {
    /// Запускает локальный резолвер на порту `port`; возвращает адрес
    /// (`127.0.0.1:<port>`) либо понятную ошибку (порт занят и т.п.).
    fn start(&mut self, port: u16) -> Result<String, String>;
    /// Обрабатывает DNS wire-запрос (для тестов/прямых проверок).
    fn handle_query(&mut self, packet: &[u8]) -> Result<Vec<u8>, String>;
    /// Очищает кэш.
    fn flush_cache(&mut self);
    /// Статистика кэша.
    fn stats(&self) -> ShieldEngineStats;
    /// Проверка подмены DNS с бюджетом `budget_ms`.
    fn check_poison(&mut self, budget_ms: u64) -> PoisonCheckResult;
    /// Обновляет апстримы/AAAA-политику без перезапуска.
    fn update_config(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]);
    /// Жив ли поток резолвера (watchdog).
    fn alive(&self) -> bool;
    /// Остановить резолвер (сокеты освобождаются).
    fn stop(&mut self);
    /// Слушает ли резолвер также `[::1]`.
    fn ipv6_listening(&self) -> bool {
        false
    }
}

/// Фабрика движков DNS-щита (в тестах — mock, считающий создания/перезапуски).
pub trait ShieldEngineFactory: Send + Sync {
    /// Создаёт движок с конфигурацией `config`; `fallback_servers` — DNS-серверы
    /// провайдера (для fallback без петли), пустой список — системный резолвер.
    fn create(
        &self,
        config: &DnsGuardConfig,
        fallback_servers: &[IpAddr],
    ) -> Result<Box<dyn ShieldEngine>, String>;
}

/// Контракт системного DNS-бэкенда (снятие/установка/возврат DNS, flush).
pub trait DnsSystemBackend: Send + Sync {
    /// Снимает текущие DNS-серверы активных интерфейсов (read-only).
    fn capture(&self) -> Result<Vec<IfaceDns>, String>;
    /// Выставляет loopback-DNS (`127.0.0.1`, при `enable_ipv6` — `::1`) на
    /// переданных интерфейсах.
    fn apply_loopback(&self, interfaces: &[IfaceDns], enable_ipv6: bool) -> Result<(), String>;
    /// Возвращает DNS-серверы интерфейсов из сохранённого состояния.
    fn restore(&self, interfaces: &[IfaceDns]) -> Result<(), String>;
    /// Очищает DNS-кэш Windows (`ipconfig /flushdns`).
    fn flush_cache(&self) -> Result<(), String>;
}

/// Системный DNS-бэкенд через `perehod-win` (`netsh`/`ipconfig` + WinAPI
/// `GetAdaptersAddresses` для чтения). `CommandRunner` инъектируем для тестов.
pub struct SystemDnsControl {
    runner: Arc<dyn CommandRunner>,
}

impl SystemDnsControl {
    /// Создаёт бэкенд с реальным исполнителем команд.
    pub fn new() -> Self {
        Self {
            runner: Arc::new(SystemCommandRunner::new(Duration::from_secs(10))),
        }
    }

    /// Создаёт бэкенд с заданным исполнителем команд (для тестов).
    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }
}

impl Default for SystemDnsControl {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsSystemBackend for SystemDnsControl {
    fn capture(&self) -> Result<Vec<IfaceDns>, String> {
        let (interfaces, _mtu) = capture_interface_dns_mtu();
        let captured: Vec<IfaceDns> = interfaces
            .into_iter()
            .filter(|iface| !iface.servers_v4.is_empty() || !iface.servers_v6.is_empty())
            .collect();
        if captured.is_empty() {
            return Err("не найдены активные сетевые интерфейсы с DNS".to_owned());
        }
        Ok(captured)
    }

    fn apply_loopback(&self, interfaces: &[IfaceDns], enable_ipv6: bool) -> Result<(), String> {
        let mut errors: Vec<String> = Vec::new();
        for iface in interfaces {
            if !iface.servers_v4.is_empty() {
                let servers = vec!["127.0.0.1".to_owned()];
                if let Err(error) =
                    apply_interface_dns(self.runner.as_ref(), "ipv4", &iface.name, &servers)
                {
                    errors.push(format!("{} (ipv4): {error}", iface.name));
                }
            }
            if enable_ipv6 && !iface.servers_v6.is_empty() {
                let servers = vec!["::1".to_owned()];
                if let Err(error) =
                    apply_interface_dns(self.runner.as_ref(), "ipv6", &iface.name, &servers)
                {
                    errors.push(format!("{} (ipv6): {error}", iface.name));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn restore(&self, interfaces: &[IfaceDns]) -> Result<(), String> {
        let mut errors: Vec<String> = Vec::new();
        for iface in interfaces {
            if let Err(error) =
                apply_interface_dns(self.runner.as_ref(), "ipv4", &iface.name, &iface.servers_v4)
            {
                errors.push(format!("{} (ipv4): {error}", iface.name));
            }
            if let Err(error) =
                apply_interface_dns(self.runner.as_ref(), "ipv6", &iface.name, &iface.servers_v6)
            {
                errors.push(format!("{} (ipv6): {error}", iface.name));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn flush_cache(&self) -> Result<(), String> {
        flush_dns_cache(self.runner.as_ref()).map_err(|error| error.to_string())
    }
}

/// Продакшен-движок поверх `perehod_core::dns_shield::DnsShield`.
struct CoreShieldEngine {
    shield: DnsShield,
}

impl ShieldEngine for CoreShieldEngine {
    fn start(&mut self, port: u16) -> Result<String, String> {
        self.shield
            .start(port)
            .map(|info| info.addr)
            .map_err(|error| error.to_string())
    }

    fn handle_query(&mut self, packet: &[u8]) -> Result<Vec<u8>, String> {
        self.shield
            .handle_query(packet)
            .map_err(|error| error.to_string())
    }

    fn flush_cache(&mut self) {
        self.shield.flush_cache();
    }

    fn stats(&self) -> ShieldEngineStats {
        let stats = self.shield.stats();
        ShieldEngineStats {
            cache_entries: stats.cache_entries,
            cache_hits: stats.cache_hits,
            cache_misses: stats.cache_misses,
        }
    }

    fn check_poison(&mut self, budget_ms: u64) -> PoisonCheckResult {
        self.shield.check_poison_with_budget(budget_ms)
    }

    fn update_config(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]) {
        self.shield.set_policy(upstreams, prefer_ipv4_domains);
    }

    fn alive(&self) -> bool {
        self.shield.alive()
    }

    fn stop(&mut self) {
        self.shield.stop();
    }

    fn ipv6_listening(&self) -> bool {
        self.shield
            .listen_info()
            .map(|info| info.ipv6)
            .unwrap_or(false)
    }
}

/// Продакшен-фабрика движков: DoH-клиенты на `rustls` из seed провайдеров и
/// системный резолвер (прямые UDP-запросы к сохранённым DNS провайдера, если
/// они есть, иначе системный стек Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveShieldEngineFactory;

impl LiveShieldEngineFactory {
    /// Создаёт фабрику.
    pub fn new() -> Self {
        Self
    }
}

impl ShieldEngineFactory for LiveShieldEngineFactory {
    fn create(
        &self,
        config: &DnsGuardConfig,
        fallback_servers: &[IpAddr],
    ) -> Result<Box<dyn ShieldEngine>, String> {
        let providers = perehod_common::seed_dns_providers()
            .map_err(|error| format!("seed DoH-провайдеров недоступен: {error}"))?;
        let transport = LiveDohTransport::new(
            &providers,
            Duration::from_millis(u64::from(DNS_SHIELD_DEFAULT_TIMEOUT_MS)),
        );
        let system: Box<dyn ShieldSystemResolver> = if fallback_servers.is_empty() {
            Box::new(SystemDnsBackend::new())
        } else {
            Box::new(UdpSystemResolver::new(fallback_servers))
        };
        let shield_config = ShieldConfig {
            upstreams: config.upstreams.clone(),
            prefer_ipv4_domains: config.prefer_ipv4_domains.clone(),
            timeout_ms: DNS_SHIELD_DEFAULT_TIMEOUT_MS,
            max_cache_entries: DNS_SHIELD_CACHE_MAX_ENTRIES,
        };
        Ok(Box::new(CoreShieldEngine {
            shield: DnsShield::new(shield_config, Box::new(transport), system),
        }))
    }
}

/// Итог восстановления/запуска DNS-щита при старте службы.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsStartupOutcome {
    /// DNS после краша были восстановлены из сохранённого состояния.
    pub recovered_dns: bool,
    /// Щит запущен (config.dns_guard.enabled).
    pub started: bool,
    /// Запуск не удался (нужно снять enabled в конфиге).
    pub start_failed: bool,
    /// Безопасные сообщения для лога/уведомлений.
    pub notices: Vec<String>,
}

/// Итог тика watchdog DNS-щита.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsWatchdogOutcome {
    /// Состояние/статистика изменились (нужно опубликовать `dns.state`).
    pub changed: bool,
    /// Щит аварийно выключен после повторных падений (fail-open) —
    /// нужно снять `enabled` в конфиге.
    pub disabled_by_fail_open: bool,
    /// Безопасные сообщения для уведомлений/лога.
    pub notices: Vec<String>,
}

struct RuntimeInner {
    state: DnsShieldState,
    enabled: bool,
    engine: Option<Box<dyn ShieldEngine>>,
    listen_addr: Option<String>,
    upstreams: Vec<String>,
    prefer_ipv4_domains: Vec<String>,
    listen_port: u16,
    poison: Option<PoisonCheckResult>,
    last_error: Option<String>,
    captured: Option<DnsShieldPersistedState>,
    fallback_servers: Vec<IpAddr>,
    crash_times: Vec<Instant>,
    ipv6_listening: bool,
    last_poison_at: Option<SystemTime>,
    /// Следит ли watchdog за жизненным циклом резолвера (true после успешного
    /// включения; false после выключения/fail-open).
    watchdog_active: bool,
}

/// Рантайм DNS-щита демона.
pub struct DnsShieldRuntime {
    state_file: PathBuf,
    engine_factory: Arc<dyn ShieldEngineFactory>,
    system: Arc<dyn DnsSystemBackend>,
    inner: RuntimeInner,
}

impl DnsShieldRuntime {
    /// Создаёт рантайм (без запуска резолвера; восстановление — в
    /// [`DnsShieldRuntime::startup`]).
    pub fn new(
        paths: &DaemonPaths,
        engine_factory: Arc<dyn ShieldEngineFactory>,
        system: Arc<dyn DnsSystemBackend>,
        initial: &DnsGuardConfig,
    ) -> Self {
        Self {
            state_file: paths.dns_shield_state_file(),
            engine_factory,
            system,
            inner: RuntimeInner {
                state: DnsShieldState::Off,
                enabled: false,
                engine: None,
                listen_addr: None,
                upstreams: normalize_upstreams(&initial.upstreams),
                prefer_ipv4_domains: normalize_domains(&initial.prefer_ipv4_domains),
                listen_port: normalized_port(initial.listen_port),
                poison: None,
                last_error: None,
                captured: None,
                fallback_servers: Vec::new(),
                crash_times: Vec::new(),
                ipv6_listening: false,
                // Первая периодическая проверка — не раньше чем через интервал
                // после старта службы (не дёргаем сеть на каждом тике).
                last_poison_at: Some(SystemTime::now()),
                watchdog_active: false,
            },
        }
    }

    /// Путь к файлу состояния (`run\dns-shield.json`).
    pub fn state_file(&self) -> &Path {
        &self.state_file
    }

    /// Текущий статус для IPC/UI (`dns.status`, события `dns.state`).
    pub fn status(&self) -> DnsStatusView {
        let stats = self
            .inner
            .engine
            .as_ref()
            .map(|engine| engine.stats())
            .unwrap_or_default();
        DnsStatusView {
            enabled: self.inner.enabled,
            state: self.inner.state,
            listen_addr: self.inner.listen_addr.clone(),
            upstreams: self.inner.upstreams.clone(),
            cache_entries: stats.cache_entries,
            cache_hits: stats.cache_hits,
            cache_misses: stats.cache_misses,
            prefer_ipv4_domains: self.inner.prefer_ipv4_domains.clone(),
            poison: self.inner.poison.clone(),
            last_error: self.inner.last_error.clone(),
            ipv6_mode: None,
        }
    }

    /// Обновляет эффективную AAAA-политику (домены/апстримы) без перезапуска
    /// резолвера: при активном щите движок получает новый список сразу; при
    /// выключенном — сохраняется для следующего `enable`/`startup`. Возвращает
    /// `true`, если список/апстримы изменились.
    pub fn update_policy(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]) -> bool {
        let upstreams = normalize_upstreams(upstreams);
        let prefer = normalize_domains(prefer_ipv4_domains);
        if self.inner.upstreams == upstreams && self.inner.prefer_ipv4_domains == prefer {
            return false;
        }
        self.inner.upstreams = upstreams.clone();
        self.inner.prefer_ipv4_domains = prefer.clone();
        if let Some(engine) = self.inner.engine.as_mut() {
            engine.update_config(&upstreams, &prefer);
            engine.flush_cache();
        }
        true
    }

    /// Активен ли щит (state running/degraded и движок запущен).
    pub fn is_active(&self) -> bool {
        self.inner.enabled
            && matches!(
                self.inner.state,
                DnsShieldState::Running | DnsShieldState::Degraded
            )
    }

    /// Включает DNS-щит: снимает DNS, запускает резолвер (bind loopback),
    /// делает предварительную проверку подмены, сохраняет состояние, ставит
    /// DNS на `127.0.0.1` (`::1` при IPv6) и чистит DNS-кэш. При любой ошибке
    /// откатывает DNS и возвращает ошибку, не ломая интернет.
    pub fn enable(&mut self, guard: &DnsGuardConfig) -> Result<DnsStatusView, String> {
        let upstreams = normalize_upstreams(&guard.upstreams);
        let prefer = normalize_domains(&guard.prefer_ipv4_domains);
        let listen_port = normalized_port(guard.listen_port);
        if self.is_active() {
            if self
                .inner
                .engine
                .as_ref()
                .is_some_and(|engine| engine.alive())
            {
                if let Some(engine) = self.inner.engine.as_mut() {
                    engine.update_config(&upstreams, &prefer);
                }
                self.inner.upstreams = upstreams;
                self.inner.prefer_ipv4_domains = prefer;
                self.inner.listen_port = listen_port;
                self.inner.last_error = None;
                return Ok(self.status());
            }
            // Движок мёртв — пробуем перезапустить через watchdog.
            let _ = self.watchdog_tick(Instant::now());
            if self.is_active() {
                if let Some(engine) = self.inner.engine.as_mut() {
                    engine.update_config(&upstreams, &prefer);
                }
                self.inner.upstreams = upstreams;
                self.inner.prefer_ipv4_domains = prefer;
                return Ok(self.status());
            }
        }
        // Если осталось состояние от прошлой ошибки/краша — сначала вернуть DNS.
        if self.inner.captured.is_some() || self.state_file.exists() {
            if let Some(captured) = self.take_persisted_or_runtime() {
                if let Err(error) = self.system.restore(&captured.interfaces) {
                    let message =
                        format!("не удалось вернуть прежние DNS перед включением: {error}");
                    self.set_error(message.clone());
                    return Err(message);
                }
                self.remove_state_file();
                remove_file_if_exists(&self.state_file);
            }
        }

        self.inner.state = DnsShieldState::Starting;
        self.inner.last_error = None;
        self.inner.enabled = false;
        self.inner.engine = None;
        self.inner.listen_addr = None;

        let interfaces = match self.system.capture() {
            Ok(interfaces) if !interfaces.is_empty() => interfaces,
            Ok(_) => {
                let message = "не найдены активные сетевые интерфейсы с DNS".to_owned();
                self.set_error(message.clone());
                return Err(message);
            }
            Err(error) => {
                let message = format!("не удалось снять текущие DNS: {error}");
                self.set_error(message.clone());
                return Err(message);
            }
        };
        let fallback_servers = collect_fallback_servers(&interfaces);
        let effective_guard = DnsGuardConfig {
            enabled: true,
            upstreams: upstreams.clone(),
            prefer_ipv4_domains: prefer.clone(),
            listen_port,
        };
        let mut engine = match self
            .engine_factory
            .create(&effective_guard, &fallback_servers)
        {
            Ok(engine) => engine,
            Err(error) => {
                let message = format!("не удалось создать DNS-резолвер: {error}");
                self.set_error(message.clone());
                return Err(message);
            }
        };
        let listen_addr = match engine.start(listen_port) {
            Ok(addr) => addr,
            Err(error) => {
                let message = format!("не удалось запустить DNS-резолвер: {error}");
                self.set_error(message.clone());
                return Err(message);
            }
        };
        let ipv6_listening = engine.ipv6_listening();
        let poison = engine.check_poison(DNS_SHIELD_ENABLE_POISON_BUDGET_MS);
        self.inner.poison = Some(poison);
        self.inner.last_poison_at = Some(SystemTime::now());

        let persisted = DnsShieldPersistedState {
            schema_version: DNS_SHIELD_STATE_SCHEMA_VERSION,
            enabled: true,
            listen_port,
            interfaces: interfaces.clone(),
            created_at: format_rfc3339(SystemTime::now()),
        };
        if let Err(error) = save_state_file(&self.state_file, &persisted) {
            engine.stop();
            let message = format!("не удалось сохранить состояние DNS-щита: {error}");
            self.set_error(message.clone());
            return Err(message);
        }
        if let Err(error) = self.system.apply_loopback(&interfaces, ipv6_listening) {
            let rollback = self.system.restore(&interfaces);
            engine.stop();
            let message = match rollback {
                Ok(()) => {
                    remove_file_if_exists(&self.state_file);
                    self.inner.captured = None;
                    format!("не удалось применить DNS-щит: {error}; прежние DNS возвращены")
                }
                Err(rollback_error) => {
                    self.inner.captured = Some(persisted);
                    format!(
                        "не удалось применить DNS-щит: {error}; откат DNS не удался: {rollback_error}"
                    )
                }
            };
            self.inner.state = DnsShieldState::Error;
            self.inner.enabled = false;
            self.inner.last_error = Some(message.clone());
            return Err(message);
        }
        if let Err(error) = self.system.flush_cache() {
            tracing::warn!("DNS-щит: не удалось очистить DNS-кэш: {error}");
        }
        self.inner.engine = Some(engine);
        self.inner.state = DnsShieldState::Running;
        self.inner.enabled = true;
        self.inner.listen_addr = Some(listen_addr.clone());
        self.inner.upstreams = upstreams;
        self.inner.prefer_ipv4_domains = prefer;
        self.inner.listen_port = listen_port;
        self.inner.captured = Some(persisted);
        self.inner.fallback_servers = fallback_servers;
        self.inner.ipv6_listening = ipv6_listening;
        self.inner.crash_times.clear();
        self.inner.last_error = None;
        self.inner.watchdog_active = true;
        tracing::info!(
            "DNS-щит включён: апстримы [{}], адрес {}",
            self.inner.upstreams.join(", "),
            listen_addr
        );
        Ok(self.status())
    }

    /// Выключает DNS-щит и возвращает прежние DNS. При ошибке возврата
    /// состояние `error`, файл состояния сохраняется для повторной попытки.
    pub fn disable(&mut self) -> Result<DnsStatusView, String> {
        if let Some(mut engine) = self.inner.engine.take() {
            engine.stop();
        }
        self.inner.listen_addr = None;
        self.inner.ipv6_listening = false;
        self.inner.watchdog_active = false;
        let captured = self
            .inner
            .captured
            .take()
            .or_else(|| read_state_file(&self.state_file).ok().flatten());
        let Some(captured) = captured else {
            self.inner.state = DnsShieldState::Off;
            self.inner.enabled = false;
            self.inner.last_error = None;
            self.inner.crash_times.clear();
            remove_file_if_exists(&self.state_file);
            tracing::info!("DNS-щит выключен");
            return Ok(self.status());
        };
        match self.system.restore(&captured.interfaces) {
            Ok(()) => {
                remove_file_if_exists(&self.state_file);
                self.inner.state = DnsShieldState::Off;
                self.inner.enabled = false;
                self.inner.last_error = None;
                self.inner.crash_times.clear();
                self.inner.fallback_servers.clear();
                tracing::info!("DNS-щит выключен, прежние DNS восстановлены");
                Ok(self.status())
            }
            Err(error) => {
                let message = format!("не удалось вернуть прежние DNS: {error}");
                self.inner.captured = Some(captured);
                self.inner.state = DnsShieldState::Error;
                self.inner.enabled = false;
                self.inner.last_error = Some(message.clone());
                tracing::error!("DNS-щит: {message}");
                Err(message)
            }
        }
    }

    /// Остановка службы: остановить резолвер и вернуть DNS (ошибки — в лог,
    /// файл состояния сохраняется для восстановления при следующем старте).
    pub fn shutdown(&mut self) {
        if let Err(error) = self.disable() {
            tracing::error!("DNS-щит: при остановке службы {error}");
        }
    }

    /// Повторно выставляет loopback-DNS после восстановления NetGuard
    /// (остановка DPI могла вернуть DNS провайдера, пока щит ещё включён).
    pub fn reapply_loopback_after_netguard_restore(&mut self) {
        if !self.is_active() {
            return;
        }
        let Some(captured) = self.inner.captured.as_ref() else {
            return;
        };
        if let Err(error) = self
            .system
            .apply_loopback(&captured.interfaces, self.inner.ipv6_listening)
        {
            let message = format!(
                "DNS-щит: не удалось повторно применить DNS 127.0.0.1 после NetGuard: {error}"
            );
            tracing::warn!("{message}");
            self.inner.last_error = Some(message);
        }
    }

    /// Очищает кэш ответов; `true`, если щит запущен и кэш очищен.
    pub fn flush(&mut self) -> bool {
        match self.inner.engine.as_mut() {
            Some(engine) => {
                engine.flush_cache();
                true
            }
            None => false,
        }
    }

    /// Проверка подмены DNS (по запросу). Пока щит включён, системный DNS
    /// обслуживается своим DoH-резолвером — возвращается информационный
    /// результат без сетевых сравнений; при выключенном щите — реальное
    /// сравнение системного DNS с DoH контрольных доменов.
    pub fn poison_check(&mut self) -> PoisonCheckResult {
        self.poison_check_at(SystemTime::now())
    }

    fn poison_check_at(&mut self, now: SystemTime) -> PoisonCheckResult {
        let result = if self.is_active() {
            PoisonCheckResult {
                checked_at: format_rfc3339(now),
                spoofed: false,
                mismatches: 0,
                details: vec!["DNS-щит включён: системный DNS идёт через DoH".to_owned()],
                error: None,
            }
        } else {
            let guard = DnsGuardConfig {
                enabled: false,
                upstreams: self.inner.upstreams.clone(),
                prefer_ipv4_domains: self.inner.prefer_ipv4_domains.clone(),
                listen_port: self.inner.listen_port,
            };
            match self.engine_factory.create(&guard, &[]) {
                Ok(mut engine) => {
                    let result = engine.check_poison(DNS_SHIELD_POISON_BUDGET_MS);
                    engine.stop();
                    result
                }
                Err(error) => PoisonCheckResult {
                    checked_at: format_rfc3339(now),
                    spoofed: false,
                    mismatches: 0,
                    details: Vec::new(),
                    error: Some(format!("проверка подмены недоступна: {error}")),
                },
            }
        };
        self.inner.poison = Some(result.clone());
        self.inner.last_poison_at = Some(now);
        result
    }

    /// Пора ли запустить периодическую проверку подмены (только когда щит
    /// выключен: при включённом системный DNS — наш резолвер). True не чаще
    /// раза в [`DNS_SHIELD_POISON_INTERVAL_SECS`] секунд.
    pub fn periodic_poison_due(&self, now: SystemTime) -> bool {
        if self.is_active() || self.inner.state == DnsShieldState::Starting {
            return false;
        }
        match self.inner.last_poison_at {
            None => true,
            Some(last) => now
                .duration_since(last)
                .map(|elapsed| elapsed.as_secs() >= DNS_SHIELD_POISON_INTERVAL_SECS)
                .unwrap_or(true),
        }
    }

    /// Запускает периодическую проверку подмены, если подошёл срок (тот же
    /// результат, что [`poison_check`], с обновлением времени).
    pub fn poison_check_if_due(&mut self, now: SystemTime) -> Option<PoisonCheckResult> {
        if !self.periodic_poison_due(now) {
            return None;
        }
        Some(self.poison_check_at(now))
    }

    /// Восстановление/автозапуск при старте службы:
    /// 1. если остался `run\dns-shield.json` от прошлого запуска — вернуть
    ///    прежние DNS (fail-open) и удалить файл (при ошибке — status error);
    /// 2. если `config.dns_guard.enabled` — включить щит заново.
    pub fn startup(&mut self, guard: &DnsGuardConfig) -> DnsStartupOutcome {
        let mut outcome = DnsStartupOutcome::default();
        if let Some(captured) = read_state_file(&self.state_file).ok().flatten() {
            match self.system.restore(&captured.interfaces) {
                Ok(()) => {
                    remove_file_if_exists(&self.state_file);
                    outcome.recovered_dns = true;
                    outcome.notices.push(
                        "DNS-щит: восстановлены прежние DNS после аварийной остановки".to_owned(),
                    );
                    tracing::warn!(
                        "DNS-щит: обнаружено состояние от прошлого запуска — прежние DNS восстановлены"
                    );
                }
                Err(error) => {
                    let message =
                        format!("не удалось восстановить DNS после аварийной остановки: {error}");
                    self.inner.captured = Some(captured);
                    self.inner.state = DnsShieldState::Error;
                    self.inner.enabled = false;
                    self.inner.last_error = Some(message.clone());
                    outcome.notices.push(message.clone());
                    outcome.start_failed = guard.enabled;
                    tracing::error!("DNS-щит: {message}");
                    return outcome;
                }
            }
        } else if self.state_file.exists() {
            // Повреждённый файл состояния: удаляем, чтобы не блокировать старт.
            remove_file_if_exists(&self.state_file);
            let message = "файл состояния DNS-щита повреждён — удалён".to_owned();
            outcome.notices.push(message.clone());
            tracing::warn!("DNS-щит: {message}");
        }
        self.inner.upstreams = normalize_upstreams(&guard.upstreams);
        self.inner.prefer_ipv4_domains = normalize_domains(&guard.prefer_ipv4_domains);
        self.inner.listen_port = normalized_port(guard.listen_port);
        if guard.enabled {
            match self.enable(guard) {
                Ok(_) => {
                    outcome.started = true;
                    tracing::info!("DNS-щит: автозапуск по config.dns_guard.enabled выполнен");
                }
                Err(error) => {
                    outcome.start_failed = true;
                    outcome.notices.push(error.clone());
                    tracing::warn!("DNS-щит: автозапуск не удался: {error}");
                }
            }
        }
        outcome
    }

    /// Watchdog: проверяет, жив ли поток резолвера. При падении — перезапуск
    /// (≤ 5 с, т.к. вызывается каждые 500 мс), после [`DNS_SHIELD_MAX_CRASHES`]
    /// падений за окно — fail-open выключение с возвратом DNS.
    pub fn watchdog_tick(&mut self, now: Instant) -> DnsWatchdogOutcome {
        let mut outcome = DnsWatchdogOutcome::default();
        if !self.inner.watchdog_active {
            return outcome;
        }
        let alive = self
            .inner
            .engine
            .as_ref()
            .is_some_and(|engine| engine.alive());
        if alive {
            return outcome;
        }
        let window = Duration::from_secs(DNS_SHIELD_CRASH_WINDOW_SECS);
        self.inner
            .crash_times
            .retain(|time| now.saturating_duration_since(*time) <= window);
        self.inner.crash_times.push(now);
        let crashes = self.inner.crash_times.len();
        tracing::warn!(
            "DNS-щит: поток резолвера остановлен (сбой {crashes} из {DNS_SHIELD_MAX_CRASHES})"
        );
        if crashes >= DNS_SHIELD_MAX_CRASHES {
            if let Some(mut engine) = self.inner.engine.take() {
                engine.stop();
            }
            let captured = self
                .inner
                .captured
                .take()
                .or_else(|| read_state_file(&self.state_file).ok().flatten());
            match captured {
                Some(captured) => match self.system.restore(&captured.interfaces) {
                    Ok(()) => {
                        remove_file_if_exists(&self.state_file);
                        let message =
                            "DNS-щит: повторные сбои — щит выключен, прежние DNS восстановлены"
                                .to_owned();
                        self.inner.state = DnsShieldState::Error;
                        self.inner.enabled = false;
                        self.inner.listen_addr = None;
                        self.inner.captured = None;
                        self.inner.watchdog_active = false;
                        self.inner.last_error = Some(message.clone());
                        outcome.disabled_by_fail_open = true;
                        outcome.notices.push(message.clone());
                        tracing::error!("{message}");
                    }
                    Err(error) => {
                        let message = format!(
                            "DNS-щит: повторные сбои и не удалось вернуть прежние DNS: {error}"
                        );
                        self.inner.captured = Some(captured);
                        self.inner.state = DnsShieldState::Error;
                        self.inner.enabled = false;
                        self.inner.listen_addr = None;
                        self.inner.watchdog_active = false;
                        self.inner.last_error = Some(message.clone());
                        outcome.disabled_by_fail_open = true;
                        outcome.notices.push(message.clone());
                        tracing::error!("{message}");
                    }
                },
                None => {
                    let message =
                        "DNS-щит: повторные сбои — щит выключен (прежние DNS не сохранены)"
                            .to_owned();
                    self.inner.state = DnsShieldState::Error;
                    self.inner.enabled = false;
                    self.inner.listen_addr = None;
                    self.inner.watchdog_active = false;
                    self.inner.last_error = Some(message.clone());
                    outcome.disabled_by_fail_open = true;
                    outcome.notices.push(message.clone());
                    tracing::error!("{message}");
                }
            }
            outcome.changed = true;
            return outcome;
        }
        // Перезапуск: создаём новый движок и снова занимаем loopback-порт.
        if let Some(mut engine) = self.inner.engine.take() {
            engine.stop();
        }
        let guard = DnsGuardConfig {
            enabled: true,
            upstreams: self.inner.upstreams.clone(),
            prefer_ipv4_domains: self.inner.prefer_ipv4_domains.clone(),
            listen_port: self.inner.listen_port,
        };
        let fallback = self.inner.fallback_servers.clone();
        match self.engine_factory.create(&guard, &fallback) {
            Ok(mut engine) => match engine.start(self.inner.listen_port) {
                Ok(addr) => {
                    engine.update_config(&self.inner.upstreams, &self.inner.prefer_ipv4_domains);
                    self.inner.ipv6_listening = engine.ipv6_listening();
                    self.inner.engine = Some(engine);
                    self.inner.state = DnsShieldState::Running;
                    self.inner.enabled = true;
                    self.inner.listen_addr = Some(addr.clone());
                    self.inner.last_error = None;
                    let message = format!("DNS-щит перезапущен после сбоя ({addr})");
                    outcome.notices.push(message.clone());
                    tracing::warn!("{message}");
                }
                Err(error) => {
                    let message = format!("DNS-щит: перезапуск не удался: {error}");
                    self.inner.state = DnsShieldState::Error;
                    self.inner.enabled = false;
                    self.inner.listen_addr = None;
                    self.inner.last_error = Some(message.clone());
                    outcome.notices.push(message.clone());
                    tracing::error!("{message}");
                }
            },
            Err(error) => {
                let message = format!("DNS-щит: не удалось создать резолвер: {error}");
                self.inner.state = DnsShieldState::Error;
                self.inner.enabled = false;
                self.inner.listen_addr = None;
                self.inner.last_error = Some(message.clone());
                outcome.notices.push(message.clone());
                tracing::error!("{message}");
            }
        }
        outcome.changed = true;
        outcome
    }

    /// Подменяет движок (для тестов watchdog/fail-open): возвращает старый.
    #[cfg(test)]
    fn set_engine_for_test(
        &mut self,
        engine: Box<dyn ShieldEngine>,
    ) -> Option<Box<dyn ShieldEngine>> {
        self.inner.engine.replace(engine)
    }

    fn set_error(&mut self, message: String) {
        self.inner.state = DnsShieldState::Error;
        self.inner.enabled = false;
        self.inner.listen_addr = None;
        self.inner.watchdog_active = false;
        self.inner.last_error = Some(message);
    }

    fn take_persisted_or_runtime(&mut self) -> Option<DnsShieldPersistedState> {
        if let Some(captured) = self.inner.captured.take() {
            return Some(captured);
        }
        read_state_file(&self.state_file).ok().flatten()
    }

    fn remove_state_file(&mut self) {
        self.inner.captured = None;
        remove_file_if_exists(&self.state_file);
    }
}

fn normalized_port(port: u16) -> u16 {
    if port == 0 {
        perehod_common::DNS_SHIELD_DEFAULT_PORT
    } else {
        port
    }
}

fn collect_fallback_servers(interfaces: &[IfaceDns]) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for iface in interfaces {
        for text in iface.servers_v4.iter().chain(iface.servers_v6.iter()) {
            if let Ok(ip) = text.parse::<IpAddr>() {
                if !ip.is_loopback() && !ip.is_unspecified() && !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
        }
    }
    servers
}

fn read_state_file(path: &Path) -> Result<Option<DnsShieldPersistedState>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("не удалось прочитать файл: {error}")),
    };
    let state: DnsShieldPersistedState = serde_json::from_str(&text)
        .map_err(|error| format!("некорректный JSON состояния: {error}"))?;
    if state.schema_version != DNS_SHIELD_STATE_SCHEMA_VERSION {
        return Err(format!(
            "неподдерживаемая версия состояния: {}",
            state.schema_version
        ));
    }
    Ok(Some(state))
}

fn save_state_file(path: &Path, state: &DnsShieldPersistedState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("не удалось создать каталог: {error}"))?;
        }
    }
    let mut bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| format!("ошибка сериализации: {error}"))?;
    bytes.push(b'\n');
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("dns-shield.json");
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path =
        path.with_file_name(format!(".{file_name}.tmp-{}-{counter}", std::process::id()));
    let result = (|| -> Result<(), String> {
        let mut file = File::create(&temp_path)
            .map_err(|error| format!("не удалось создать временный файл: {error}"))?;
        file.write_all(&bytes)
            .map_err(|error| format!("не удалось записать: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("не удалось синхронизировать: {error}"))?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|error| format!("не удалось переименовать: {error}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn remove_file_if_exists(path: &Path) {
    if let Err(error) = fs::remove_file(path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!("DNS-щит: не удалось удалить файл состояния: {error}");
        }
    }
}

/// Проверяет и нормализует список апстримов из запроса `dns.enable`.
pub fn validate_upstreams(
    upstreams: &[String],
    seed: &perehod_common::DnsProvidersFile,
) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in upstreams {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() {
            return Err("апстримы DNS-щита: пустой идентификатор провайдера".to_owned());
        }
        if id.len() > perehod_common::MAX_DNS_PROVIDER_ID_CHARS {
            return Err(format!(
                "апстримы DNS-щита: слишком длинный идентификатор «{id}»"
            ));
        }
        if seed.provider(&id).is_none() {
            return Err(format!(
                "неизвестный DoH-провайдер «{id}» (доступны: {})",
                seed.providers
                    .iter()
                    .map(|provider| provider.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !out.contains(&id) {
            out.push(id);
        }
        if out.len() > DNS_SHIELD_MAX_UPSTREAMS {
            return Err(format!(
                "слишком много апстримов DNS-щита (максимум {DNS_SHIELD_MAX_UPSTREAMS})"
            ));
        }
    }
    if out.is_empty() {
        return Err("список апстримов DNS-щита пуст".to_owned());
    }
    Ok(out)
}

/// Проверяет и нормализует домены AAAA-политики из запроса `dns.enable`.
pub fn validate_prefer_ipv4_domains(domains: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in domains {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Err("домены IPv4-first: пустой домен".to_owned());
        }
        if domain.len() > perehod_common::MAX_DNS_HOST_CHARS {
            return Err(format!("домен «{domain}» длиннее 253 символов"));
        }
        if domain.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "домены IPv4-first: IP-адрес «{domain}» недопустим (нужно доменное имя)"
            ));
        }
        let valid = domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        });
        if !valid {
            return Err(format!("домены IPv4-first: некорректный домен «{domain}»"));
        }
        if !out.contains(&domain) {
            out.push(domain);
        }
        if out.len() > DNS_SHIELD_MAX_PREFER_IPV4_DOMAINS {
            return Err(format!(
                "слишком много доменов IPv4-first (максимум {DNS_SHIELD_MAX_PREFER_IPV4_DOMAINS})"
            ));
        }
    }
    Ok(out)
}

/// Проверяет и нормализует порт DNS-щита из конфига.
pub fn validate_listen_port(port: u16) -> Result<u16, String> {
    if port == 0 {
        return Err("порт DNS-щита должен быть в диапазоне 1..=65535".to_owned());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-dns-runtime-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(path.join("pd").join("Perehod").join("run")).expect("temp dir");
            fs::create_dir_all(path.join("lad")).expect("temp dir");
            Self { path }
        }

        fn paths(&self) -> DaemonPaths {
            DaemonPaths::from_bases(&self.path.join("pd"), &self.path.join("lad"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Debug, Clone, Default)]
    struct BackendLog {
        captured: usize,
        apply_calls: Vec<(Vec<IfaceDns>, bool)>,
        restore_calls: Vec<Vec<IfaceDns>>,
        flush_calls: usize,
        capture_error: Option<String>,
        apply_error: Option<String>,
        restore_error: Option<String>,
    }

    struct MockBackend {
        log: Arc<Mutex<BackendLog>>,
        interfaces: Vec<IfaceDns>,
    }

    impl MockBackend {
        fn new(log: Arc<Mutex<BackendLog>>, interfaces: Vec<IfaceDns>) -> Self {
            Self { log, interfaces }
        }
    }

    impl DnsSystemBackend for MockBackend {
        fn capture(&self) -> Result<Vec<IfaceDns>, String> {
            let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
            log.captured += 1;
            if let Some(error) = &log.capture_error {
                return Err(error.clone());
            }
            Ok(self.interfaces.clone())
        }

        fn apply_loopback(&self, interfaces: &[IfaceDns], enable_ipv6: bool) -> Result<(), String> {
            let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
            log.apply_calls.push((interfaces.to_vec(), enable_ipv6));
            if let Some(error) = &log.apply_error {
                return Err(error.clone());
            }
            Ok(())
        }

        fn restore(&self, interfaces: &[IfaceDns]) -> Result<(), String> {
            let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
            log.restore_calls.push(interfaces.to_vec());
            if let Some(error) = &log.restore_error {
                return Err(error.clone());
            }
            Ok(())
        }

        fn flush_cache(&self) -> Result<(), String> {
            let mut log = self.log.lock().unwrap_or_else(|p| p.into_inner());
            log.flush_calls += 1;
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    enum EngineEvent {
        Created,
        Started(u16),
        Stopped,
        PoisonChecked(u64),
        Flushed,
        Updated(Vec<String>, Vec<String>),
    }

    struct MockEngine {
        log: Arc<Mutex<Vec<EngineEvent>>>,
        alive: bool,
        start_error: Option<String>,
        poison: PoisonCheckResult,
        cache_entries: u32,
        ipv6: bool,
    }

    impl ShieldEngine for MockEngine {
        fn start(&mut self, port: u16) -> Result<String, String> {
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::Started(port));
            if let Some(error) = &self.start_error {
                return Err(error.clone());
            }
            self.alive = true;
            Ok(format!("127.0.0.1:{port}"))
        }

        fn handle_query(&mut self, _packet: &[u8]) -> Result<Vec<u8>, String> {
            Err("mock: нет обработки запросов".to_owned())
        }

        fn flush_cache(&mut self) {
            self.cache_entries = 0;
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::Flushed);
        }

        fn stats(&self) -> ShieldEngineStats {
            ShieldEngineStats {
                cache_entries: self.cache_entries,
                cache_hits: 3,
                cache_misses: 1,
            }
        }

        fn check_poison(&mut self, budget_ms: u64) -> PoisonCheckResult {
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::PoisonChecked(budget_ms));
            self.poison.clone()
        }

        fn update_config(&mut self, upstreams: &[String], prefer_ipv4_domains: &[String]) {
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::Updated(
                    upstreams.to_vec(),
                    prefer_ipv4_domains.to_vec(),
                ));
        }

        fn alive(&self) -> bool {
            self.alive
        }

        fn stop(&mut self) {
            self.alive = false;
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::Stopped);
        }

        fn ipv6_listening(&self) -> bool {
            self.ipv6
        }
    }

    struct MockFactory {
        log: Arc<Mutex<Vec<EngineEvent>>>,
        fallbacks: Arc<Mutex<Vec<Vec<IpAddr>>>>,
        poison: PoisonCheckResult,
        start_error: Option<String>,
        create_error: Option<String>,
        created: Arc<AtomicU64>,
        alive_flag: Arc<AtomicU64>,
    }

    impl MockFactory {
        fn new() -> Self {
            Self {
                log: Arc::new(Mutex::new(Vec::new())),
                fallbacks: Arc::new(Mutex::new(Vec::new())),
                poison: PoisonCheckResult {
                    checked_at: "2026-12-31T10:00:00Z".to_owned(),
                    spoofed: false,
                    mismatches: 0,
                    details: Vec::new(),
                    error: None,
                },
                start_error: None,
                create_error: None,
                created: Arc::new(AtomicU64::new(0)),
                alive_flag: Arc::new(AtomicU64::new(1)),
            }
        }
    }

    impl ShieldEngineFactory for MockFactory {
        fn create(
            &self,
            config: &DnsGuardConfig,
            fallback_servers: &[IpAddr],
        ) -> Result<Box<dyn ShieldEngine>, String> {
            if let Some(error) = &self.create_error {
                return Err(error.clone());
            }
            self.created.fetch_add(1, Ordering::SeqCst);
            self.log
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(EngineEvent::Created);
            let _ = config;
            self.fallbacks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(fallback_servers.to_vec());
            Ok(Box::new(MockEngine {
                log: Arc::clone(&self.log),
                alive: self.alive_flag.load(Ordering::SeqCst) > 0,
                start_error: self.start_error.clone(),
                poison: self.poison.clone(),
                cache_entries: 5,
                ipv6: true,
            }))
        }
    }

    fn sample_interfaces() -> Vec<IfaceDns> {
        vec![
            IfaceDns {
                luid: 7,
                name: "Ethernet".to_owned(),
                servers_v4: vec!["192.168.0.1".to_owned()],
                servers_v6: vec!["fd00::1".to_owned()],
            },
            IfaceDns {
                luid: 8,
                name: "Wi-Fi".to_owned(),
                servers_v4: vec!["8.8.8.8".to_owned()],
                servers_v6: Vec::new(),
            },
        ]
    }

    struct Harness {
        dir: TempDir,
        paths: DaemonPaths,
        log: Arc<Mutex<BackendLog>>,
        factory: Arc<MockFactory>,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = TempDir::new(tag);
            let paths = dir.paths();
            let log = Arc::new(Mutex::new(BackendLog::default()));
            let factory = Arc::new(MockFactory::new());
            Self {
                dir,
                paths,
                log,
                factory,
            }
        }

        fn runtime_with(
            &self,
            guard: &DnsGuardConfig,
            interfaces: Vec<IfaceDns>,
        ) -> DnsShieldRuntime {
            DnsShieldRuntime::new(
                &self.paths,
                self.factory.clone(),
                Arc::new(MockBackend::new(self.log.clone(), interfaces)),
                guard,
            )
        }

        fn runtime(&self, guard: &DnsGuardConfig) -> DnsShieldRuntime {
            self.runtime_with(guard, sample_interfaces())
        }
    }

    #[test]
    fn enable_sets_loopback_dns_flushes_and_writes_state() {
        let harness = Harness::new("enable");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let status = runtime.enable(&guard).expect("включение");
        assert!(status.enabled);
        assert_eq!(status.state, DnsShieldState::Running);
        assert_eq!(status.listen_addr.as_deref(), Some("127.0.0.1:53"));
        assert_eq!(status.upstreams, vec!["google", "cloudflare"]);
        assert_eq!(status.cache_entries, 5);
        let log = harness.log.lock().unwrap();
        assert_eq!(log.captured, 1);
        assert_eq!(log.apply_calls.len(), 1);
        assert!(log.apply_calls[0].1, "IPv6-слушатель включён → ::1");
        assert_eq!(log.flush_calls, 1);
        assert!(log.restore_calls.is_empty());
        drop(log);
        // Файл состояния содержит прежние DNS.
        let persisted = read_state_file(runtime.state_file()).unwrap().unwrap();
        assert!(persisted.enabled);
        assert_eq!(persisted.interfaces, sample_interfaces());
        assert_eq!(persisted.listen_port, 53);
        // DoH-проба подмены выполнялась до применения DNS.
        let events = harness.factory.log.lock().unwrap().clone();
        assert!(events
            .iter()
            .any(|event| matches!(event, EngineEvent::PoisonChecked(1200))));
        assert!(events
            .iter()
            .any(|event| matches!(event, EngineEvent::Started(53))));
        // Fallback-серверы собраны из сохранённых DNS (без loopback).
        let configs = harness.factory.fallbacks.lock().unwrap();
        assert_eq!(
            configs[0],
            vec![
                "192.168.0.1".parse::<IpAddr>().unwrap(),
                "fd00::1".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse::<IpAddr>().unwrap(),
            ]
        );
        let _ = &harness.dir;
    }

    #[test]
    fn disable_restores_previous_dns_and_removes_state_file() {
        let harness = Harness::new("disable");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        assert!(runtime.state_file().exists());
        let status = runtime.disable().expect("выключение");
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Off);
        assert!(status.listen_addr.is_none());
        assert!(!runtime.state_file().exists());
        let log = harness.log.lock().unwrap();
        assert_eq!(log.restore_calls.len(), 1);
        assert_eq!(log.restore_calls[0], sample_interfaces());
        assert_eq!(log.apply_calls[0].0, sample_interfaces());
        // Повторное выключение идемпотентно.
        drop(log);
        let status = runtime.disable().expect("повторное выключение");
        assert_eq!(status.state, DnsShieldState::Off);
    }

    #[test]
    fn enable_failure_in_netsh_rolls_back_dns_and_reports_error() {
        let harness = Harness::new("apply-fail");
        harness.log.lock().unwrap().apply_error = Some("netsh: отказ доступа".to_owned());
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let error = runtime.enable(&guard).expect_err("ошибка netsh");
        assert!(error.contains("netsh: отказ доступа"), "{error}");
        let status = runtime.status();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Error);
        assert!(status.last_error.is_some());
        let log = harness.log.lock().unwrap();
        assert_eq!(log.apply_calls.len(), 1);
        assert_eq!(log.restore_calls.len(), 1, "DNS откачены после ошибки");
        assert_eq!(log.flush_calls, 0, "flush не вызывался при ошибке");
        assert!(!runtime.state_file().exists(), "файл состояния удалён");
    }

    #[test]
    fn enable_failure_in_port_bind_or_capture_does_not_touch_dns() {
        // Порт занят / bind error движка.
        let harness = Harness::new("bind-fail");
        let factory = Arc::new(MockFactory {
            start_error: Some("не удалось занять 127.0.0.1:53 (порт занят)".to_owned()),
            ..MockFactory::new()
        });
        let guard = DnsGuardConfig::default();
        let mut runtime = DnsShieldRuntime::new(
            &harness.paths,
            factory,
            Arc::new(MockBackend::new(harness.log.clone(), sample_interfaces())),
            &guard,
        );
        let error = runtime.enable(&guard).expect_err("порт занят");
        assert!(error.contains("порт занят"), "{error}");
        assert_eq!(runtime.status().state, DnsShieldState::Error);
        let log = harness.log.lock().unwrap();
        assert!(log.apply_calls.is_empty(), "DNS не менялись");
        assert!(log.restore_calls.is_empty());
        assert!(!runtime.state_file().exists());

        // Ошибка capture (нет интерфейсов).
        let harness = Harness::new("capture-fail");
        harness.log.lock().unwrap().capture_error = Some("нет интерфейсов".to_owned());
        let mut runtime = harness.runtime(&guard);
        let error = runtime.enable(&guard).expect_err("ошибка capture");
        assert!(error.contains("нет интерфейсов"), "{error}");
        assert_eq!(runtime.status().state, DnsShieldState::Error);
        assert!(harness.log.lock().unwrap().apply_calls.is_empty());
    }

    #[test]
    fn enable_failure_with_failed_rollback_keeps_state_file_for_retry() {
        let harness = Harness::new("rollback-fail");
        {
            let mut log = harness.log.lock().unwrap();
            log.apply_error = Some("netsh set failed".to_owned());
            log.restore_error = Some("netsh restore failed".to_owned());
        }
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let error = runtime.enable(&guard).expect_err("ошибка+откат");
        assert!(error.contains("откат DNS не удался"), "{error}");
        assert_eq!(runtime.status().state, DnsShieldState::Error);
        assert!(runtime.state_file().exists(), "файл сохранён для повтора");
        // Убираем ошибку restore и выключаем — DNS возвращаются из runtime/файла.
        harness.log.lock().unwrap().restore_error = None;
        let status = runtime.disable().expect("повторный возврат DNS");
        assert_eq!(status.state, DnsShieldState::Off);
        assert!(!runtime.state_file().exists());
    }

    #[test]
    fn disable_restore_error_reports_error_and_keeps_state_file() {
        let harness = Harness::new("disable-fail");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        harness.log.lock().unwrap().restore_error = Some("netsh restore failed".to_owned());
        let error = runtime.disable().expect_err("ошибка возврата");
        assert!(error.contains("не удалось вернуть прежние DNS"), "{error}");
        let status = runtime.status();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Error);
        assert!(status.last_error.is_some());
        assert!(runtime.state_file().exists(), "файл для повтора при старте");
    }

    #[test]
    fn crash_state_restored_on_startup_without_reenable_when_disabled() {
        let harness = Harness::new("startup-recover");
        let guard = DnsGuardConfig {
            enabled: false,
            ..DnsGuardConfig::default()
        };
        // Имитируем состояние от упавшей службы.
        save_state_file(
            &harness.paths.dns_shield_state_file(),
            &DnsShieldPersistedState {
                schema_version: DNS_SHIELD_STATE_SCHEMA_VERSION,
                enabled: true,
                listen_port: 53,
                interfaces: sample_interfaces(),
                created_at: "2026-12-31T10:00:00Z".to_owned(),
            },
        )
        .unwrap();
        let mut runtime = harness.runtime(&guard);
        let outcome = runtime.startup(&guard);
        assert!(outcome.recovered_dns);
        assert!(!outcome.started);
        assert!(!outcome.start_failed);
        let log = harness.log.lock().unwrap();
        assert_eq!(log.restore_calls.len(), 1);
        assert_eq!(log.restore_calls[0], sample_interfaces());
        assert!(log.apply_calls.is_empty());
        assert!(!runtime.state_file().exists());
        assert_eq!(runtime.status().state, DnsShieldState::Off);
    }

    #[test]
    fn startup_reenables_when_config_enabled_after_crash_recovery() {
        let harness = Harness::new("startup-reenable");
        save_state_file(
            &harness.paths.dns_shield_state_file(),
            &DnsShieldPersistedState {
                schema_version: DNS_SHIELD_STATE_SCHEMA_VERSION,
                enabled: true,
                listen_port: 53,
                interfaces: sample_interfaces(),
                created_at: "2026-12-31T10:00:00Z".to_owned(),
            },
        )
        .unwrap();
        let guard = DnsGuardConfig {
            enabled: true,
            ..DnsGuardConfig::default()
        };
        let mut runtime = harness.runtime(&guard);
        let outcome = runtime.startup(&guard);
        assert!(outcome.recovered_dns);
        assert!(outcome.started);
        assert!(!outcome.start_failed);
        let log = harness.log.lock().unwrap();
        assert_eq!(
            log.restore_calls.len(),
            1,
            "сначала вернули DNS после краша"
        );
        assert_eq!(log.apply_calls.len(), 1, "затем включили щит заново");
        let status = runtime.status();
        assert!(status.enabled);
        assert_eq!(status.state, DnsShieldState::Running);
        assert!(runtime.state_file().exists());
    }

    #[test]
    fn startup_corrupt_state_file_is_removed_and_does_not_fail() {
        let harness = Harness::new("startup-corrupt");
        fs::write(harness.paths.dns_shield_state_file(), b"{not json").unwrap();
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let outcome = runtime.startup(&guard);
        assert!(!outcome.recovered_dns);
        assert!(!outcome.started);
        assert!(!runtime.state_file().exists());
        assert_eq!(runtime.status().state, DnsShieldState::Off);
        assert!(harness.log.lock().unwrap().restore_calls.is_empty());
    }

    #[test]
    fn watchdog_restarts_dead_engine_then_fail_open_disables_and_restores() {
        let harness = Harness::new("watchdog");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        assert_eq!(harness.factory.created.load(Ordering::SeqCst), 1);
        // Симулируем падение: подменяем движок на «мёртвый».
        let dead = MockEngine {
            log: Arc::clone(&harness.factory.log),
            alive: false,
            start_error: None,
            poison: PoisonCheckResult::default(),
            cache_entries: 0,
            ipv6: false,
        };
        let _ = runtime.set_engine_for_test(Box::new(dead));
        let base = Instant::now();
        let outcome = runtime.watchdog_tick(base);
        assert!(outcome.changed);
        assert!(!outcome.disabled_by_fail_open);
        assert_eq!(runtime.status().state, DnsShieldState::Running);
        assert_eq!(
            harness.factory.created.load(Ordering::SeqCst),
            2,
            "перезапуск"
        );
        assert!(runtime.status().enabled);

        // Повторные падения (3 за окно) → fail-open: выключение + возврат DNS.
        for step in 0..2 {
            let dead = MockEngine {
                log: Arc::clone(&harness.factory.log),
                alive: false,
                start_error: None,
                poison: PoisonCheckResult::default(),
                cache_entries: 0,
                ipv6: false,
            };
            let _ = runtime.set_engine_for_test(Box::new(dead));
            let outcome = runtime.watchdog_tick(base + Duration::from_secs(step + 1));
            if step == 1 {
                assert!(outcome.disabled_by_fail_open, "{outcome:?}");
            }
        }
        let status = runtime.status();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Error);
        assert!(status
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("повторные сбои"));
        assert!(!harness.log.lock().unwrap().restore_calls.is_empty());
        assert!(!runtime.state_file().exists());
    }

    #[test]
    fn watchdog_restart_failure_retries_until_fail_open() {
        // Фабрика, у которой первый движок стартует, а последующие — нет
        // (эмуляция занятого порта при перезапуске).
        struct FailRestartFactory {
            created: Arc<AtomicU64>,
            kill_first: Arc<std::sync::atomic::AtomicBool>,
        }
        impl ShieldEngineFactory for FailRestartFactory {
            fn create(
                &self,
                config: &DnsGuardConfig,
                _fallback_servers: &[IpAddr],
            ) -> Result<Box<dyn ShieldEngine>, String> {
                let index = self.created.fetch_add(1, Ordering::SeqCst);
                let _ = config;
                Ok(Box::new(SimpleEngine {
                    started: false,
                    start_error: if index == 0 {
                        None
                    } else {
                        Some("bind failed".to_owned())
                    },
                    kill_flag: if index == 0 {
                        Some(Arc::clone(&self.kill_first))
                    } else {
                        None
                    },
                }))
            }
        }
        struct SimpleEngine {
            started: bool,
            start_error: Option<String>,
            kill_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
        }
        impl ShieldEngine for SimpleEngine {
            fn start(&mut self, port: u16) -> Result<String, String> {
                if let Some(error) = &self.start_error {
                    return Err(error.clone());
                }
                self.started = true;
                Ok(format!("127.0.0.1:{port}"))
            }
            fn handle_query(&mut self, _packet: &[u8]) -> Result<Vec<u8>, String> {
                Err("mock".to_owned())
            }
            fn flush_cache(&mut self) {}
            fn stats(&self) -> ShieldEngineStats {
                ShieldEngineStats::default()
            }
            fn check_poison(&mut self, _budget_ms: u64) -> PoisonCheckResult {
                PoisonCheckResult::default()
            }
            fn update_config(&mut self, _upstreams: &[String], _prefer: &[String]) {}
            fn alive(&self) -> bool {
                self.started
                    && self
                        .kill_flag
                        .as_ref()
                        .is_none_or(|flag| !flag.load(Ordering::SeqCst))
            }
            fn stop(&mut self) {
                self.started = false;
            }
        }
        let harness = Harness::new("watchdog-restart-fail");
        let guard = DnsGuardConfig::default();
        let kill_first = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let factory = Arc::new(FailRestartFactory {
            created: Arc::new(AtomicU64::new(0)),
            kill_first: Arc::clone(&kill_first),
        });
        let mut runtime = DnsShieldRuntime::new(
            &harness.paths,
            factory.clone(),
            Arc::new(MockBackend::new(harness.log.clone(), sample_interfaces())),
            &guard,
        );
        // Первый движок создаётся без ошибки старта, но сразу «мёртв».
        runtime.enable(&guard).expect("включение");
        assert_eq!(factory.created.load(Ordering::SeqCst), 1);
        // «Убиваем» первый движок (поток резолвера упал).
        kill_first.store(true, Ordering::SeqCst);
        let base = Instant::now();
        // Первое падение → перезапуск не удался (bind failed), состояние error.
        let outcome = runtime.watchdog_tick(base);
        assert!(outcome.changed);
        assert!(!outcome.disabled_by_fail_open);
        assert_eq!(runtime.status().state, DnsShieldState::Error);
        // Второе и третье падения → fail-open с возвратом DNS.
        let outcome2 = runtime.watchdog_tick(base + Duration::from_secs(1));
        assert!(!outcome2.disabled_by_fail_open, "{outcome2:?}");
        let outcome3 = runtime.watchdog_tick(base + Duration::from_secs(2));
        assert!(outcome3.disabled_by_fail_open, "{outcome3:?}");
        let status = runtime.status();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Error);
        assert!(!harness.log.lock().unwrap().restore_calls.is_empty());
        assert!(!runtime.state_file().exists());
    }

    #[test]
    fn watchdog_fail_open_with_failed_dns_restore_keeps_error_and_file() {
        let harness = Harness::new("watchdog-rollback-fail");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        let base = Instant::now();
        for step in 0..3 {
            let dead = MockEngine {
                log: Arc::clone(&harness.factory.log),
                alive: false,
                start_error: None,
                poison: PoisonCheckResult::default(),
                cache_entries: 0,
                ipv6: false,
            };
            let _ = runtime.set_engine_for_test(Box::new(dead));
            if step == 2 {
                harness.log.lock().unwrap().restore_error = Some("netsh restore failed".to_owned());
            }
            let _ = runtime.watchdog_tick(base + Duration::from_secs(step));
        }
        let status = runtime.status();
        assert_eq!(status.state, DnsShieldState::Error);
        assert!(!status.enabled);
        assert!(status
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("не удалось вернуть прежние DNS"));
        assert!(runtime.state_file().exists());
    }

    #[test]
    fn poison_check_while_off_runs_transient_engine_and_while_on_is_informational() {
        let harness = Harness::new("poison");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let result = runtime.poison_check();
        assert!(!result.spoofed);
        assert!(runtime.status().poison.is_some());
        // Временный движок создан фабрикой и остановлен.
        assert_eq!(harness.factory.created.load(Ordering::SeqCst), 1);
        let events = harness.factory.log.lock().unwrap().clone();
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Stopped)));
        // Включаем и проверяем: информационный результат без нового движка.
        runtime.enable(&guard).expect("включение");
        let created_before = harness.factory.created.load(Ordering::SeqCst);
        let result = runtime.poison_check();
        assert!(!result.spoofed);
        assert!(result.error.is_none());
        assert!(result
            .details
            .iter()
            .any(|line| line.contains("DNS-щит включён")));
        assert_eq!(
            harness.factory.created.load(Ordering::SeqCst),
            created_before,
            "при включённом щите проверка информационная"
        );
    }

    #[test]
    fn shutdown_stops_engine_and_restores_dns() {
        let harness = Harness::new("shutdown");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        assert!(runtime.state_file().exists());
        runtime.shutdown();
        let status = runtime.status();
        assert!(!status.enabled);
        assert_eq!(status.state, DnsShieldState::Off);
        assert!(status.listen_addr.is_none());
        let log = harness.log.lock().unwrap();
        assert_eq!(log.restore_calls.len(), 1);
        assert_eq!(log.restore_calls[0], sample_interfaces());
        assert!(!runtime.state_file().exists());
        let events = harness.factory.log.lock().unwrap().clone();
        assert!(events
            .iter()
            .any(|event| matches!(event, EngineEvent::Stopped)));
    }

    #[test]
    fn netguard_restore_reapplies_loopback_only_while_active() {
        let harness = Harness::new("netguard-reapply");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        // Выключенный щит ничего не делает.
        runtime.reapply_loopback_after_netguard_restore();
        assert!(harness.log.lock().unwrap().apply_calls.is_empty());
        runtime.enable(&guard).expect("включение");
        runtime.reapply_loopback_after_netguard_restore();
        let log = harness.log.lock().unwrap();
        assert_eq!(
            log.apply_calls.len(),
            2,
            "повторное применение после NetGuard"
        );
        assert!(runtime.state_file().exists());
        assert!(runtime.is_active());
    }

    #[test]
    fn flush_clears_cache_and_stats_update() {
        let harness = Harness::new("flush");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        assert!(!runtime.flush(), "выключенный щит не чистит кэш");
        runtime.enable(&guard).expect("включение");
        assert_eq!(runtime.status().cache_entries, 5);
        assert!(runtime.flush());
        assert_eq!(runtime.status().cache_entries, 0);
        assert_eq!(harness.log.lock().unwrap().flush_calls, 1);
    }

    #[test]
    fn enable_while_running_updates_policy_without_recapturing_dns() {
        let harness = Harness::new("reenable");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        runtime.enable(&guard).expect("включение");
        let updated = DnsGuardConfig {
            enabled: true,
            upstreams: vec!["cloudflare".to_owned()],
            prefer_ipv4_domains: vec!["youtube.com".to_owned()],
            listen_port: 53,
        };
        let status = runtime.enable(&updated).expect("повторное включение");
        assert!(status.enabled);
        assert_eq!(status.upstreams, vec!["cloudflare"]);
        assert_eq!(status.prefer_ipv4_domains, vec!["youtube.com"]);
        let log = harness.log.lock().unwrap();
        assert_eq!(log.captured, 1, "DNS не переснимались (не 127.0.0.1)");
        assert_eq!(log.apply_calls.len(), 1);
        assert_eq!(log.restore_calls.len(), 0);
        drop(log);
        let events = harness.factory.log.lock().unwrap().clone();
        assert!(events.iter().any(|event| matches!(
            event,
            EngineEvent::Updated(upstreams, domains)
                if upstreams == &vec!["cloudflare".to_owned()]
                    && domains == &vec!["youtube.com".to_owned()]
        )));
    }

    #[test]
    fn startup_with_failed_auto_enable_reports_failure() {
        let harness = Harness::new("startup-fail");
        let factory = Arc::new(MockFactory {
            create_error: Some("seed недоступен".to_owned()),
            ..MockFactory::new()
        });
        let guard = DnsGuardConfig {
            enabled: true,
            ..DnsGuardConfig::default()
        };
        let mut runtime = DnsShieldRuntime::new(
            &harness.paths,
            factory,
            Arc::new(MockBackend::new(harness.log.clone(), sample_interfaces())),
            &guard,
        );
        let outcome = runtime.startup(&guard);
        assert!(outcome.start_failed);
        assert!(!outcome.started);
        assert!(!runtime.status().enabled);
        assert_eq!(runtime.status().state, DnsShieldState::Error);
        assert!(harness.log.lock().unwrap().restore_calls.is_empty());
    }

    #[test]
    fn periodic_poison_due_respects_interval_and_active_state() {
        let harness = Harness::new("periodic");
        let guard = DnsGuardConfig::default();
        let mut runtime = harness.runtime(&guard);
        let now = SystemTime::now();
        // Сразу после старта периодическая проверка ещё не положена.
        assert!(!runtime.periodic_poison_due(now));
        assert!(runtime.poison_check_if_due(now).is_none());
        let later = now + Duration::from_secs(DNS_SHIELD_POISON_INTERVAL_SECS);
        assert!(runtime.periodic_poison_due(later));
        let result = runtime.poison_check_if_due(later);
        assert!(result.is_some());
        assert!(!runtime.periodic_poison_due(later));
        assert!(!runtime.periodic_poison_due(later + Duration::from_secs(599)));
        assert!(runtime.periodic_poison_due(later + Duration::from_secs(600)));
        runtime.enable(&guard).expect("включение");
        assert!(!runtime.periodic_poison_due(later + Duration::from_secs(2000)));
        assert!(runtime
            .poison_check_if_due(later + Duration::from_secs(2000))
            .is_none());
    }

    #[test]
    fn validation_helpers_check_upstreams_domains_and_port() {
        let seed = perehod_common::seed_dns_providers().unwrap();
        assert_eq!(
            validate_upstreams(
                &[" Google ".into(), "cloudflare".into(), "google".into()],
                &seed
            )
            .unwrap(),
            vec!["google".to_owned(), "cloudflare".to_owned()]
        );
        assert!(validate_upstreams(&[], &seed).is_err());
        assert!(validate_upstreams(&["unknown".into()], &seed).is_err());
        assert!(validate_upstreams(&["google".into(), "bad id".into()], &seed).is_err());
        assert_eq!(
            validate_prefer_ipv4_domains(&["YouTube.com.".into(), "discord.com".into()]).unwrap(),
            vec!["youtube.com".to_owned(), "discord.com".to_owned()]
        );
        assert!(validate_prefer_ipv4_domains(&["1.1.1.1".into()]).is_err());
        assert!(validate_prefer_ipv4_domains(&["bad domain".into()]).is_err());
        assert!(validate_prefer_ipv4_domains(&["".into()]).is_err());
        assert_eq!(validate_listen_port(53).unwrap(), 53);
        assert!(validate_listen_port(0).is_err());
    }

    #[test]
    fn system_dns_control_uses_netsh_runner() {
        use perehod_win::{CommandError, CommandOutput};
        use std::sync::Mutex as StdMutex;

        struct RecordingRunner {
            calls: StdMutex<Vec<(String, Vec<String>)>>,
            fail_flush: bool,
        }

        impl CommandRunner for RecordingRunner {
            fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
                self.calls.lock().unwrap().push((
                    program.to_owned(),
                    args.iter().map(|arg| (*arg).to_owned()).collect(),
                ));
                // Заглушка вывода: успешное завершение без stdout (нам важен
                // только набор вызванных команд).
                Ok(CommandOutput {
                    status: Some(if program == "ipconfig" && self.fail_flush {
                        1
                    } else {
                        0
                    }),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        // Без реального capture (WinAPI) проверяем apply/restore/flush через runner.
        let runner = Arc::new(RecordingRunner {
            calls: StdMutex::new(Vec::new()),
            fail_flush: false,
        });
        let control = SystemDnsControl::with_runner(runner.clone());
        let interfaces = vec![IfaceDns {
            luid: 1,
            name: "Ethernet".to_owned(),
            servers_v4: vec!["192.168.1.1".to_owned()],
            servers_v6: Vec::new(),
        }];
        control.apply_loopback(&interfaces, false).unwrap();
        control.restore(&interfaces).unwrap();
        control.flush_cache().unwrap();
        let calls = runner.calls.lock().unwrap().clone();
        assert!(calls.iter().any(|(program, args)| {
            program == "netsh"
                && args
                    .windows(3)
                    .any(|w| w == ["set", "dnsservers", "name=\"Ethernet\""])
                && args.iter().any(|arg| arg == "address=127.0.0.1")
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "netsh" && args.iter().any(|arg| arg == "address=192.168.1.1")
        }));
        assert!(calls
            .iter()
            .any(|(program, args)| program == "ipconfig" && args == &vec!["/flushdns".to_owned()]));
        assert_eq!(validate_listen_port(5353).unwrap(), 5353);
    }
}
