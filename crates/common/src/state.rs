//! Персистентные `config.json`/`state.json` и runtime-модели состояния.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::paths::{CONFIG_VERSION, DEFAULT_TELEGRAM_PORT, STATE_VERSION};
use crate::probe::ProbeClass;
use crate::recipe::StrategyRecipe;

fn default_mode_auto() -> Mode {
    Mode::Auto
}

/// Режим работы, выбранный пользователем (`config.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Автоподбор стратегии и фолбэк.
    Auto,
    /// Только DPI (winws2).
    Dpi,
    /// Обход выключен (Direct); значение по умолчанию для `State.last_mode`
    /// (в `Config::default()` режим — `auto`).
    #[default]
    Off,
}

impl Mode {
    /// Строковое имя режима (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dpi => "dpi",
            Self::Off => "off",
        }
    }
}

/// Политика QUIC (`config.quic_policy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicPolicy {
    /// Подмена/фейк QUIC Initial (профили winws2).
    #[default]
    Fake,
    /// Блокировка UDP/443 с переходом на TCP (M3).
    #[serde(rename = "block_udp443")]
    BlockUdp443,
}

impl QuicPolicy {
    /// Строковое имя политики (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fake => "fake",
            Self::BlockUdp443 => "block_udp443",
        }
    }
}

/// Маршрут сервиса в конфигурации (`config.services.<id>.route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRoute {
    /// По политике/автоподбору.
    #[default]
    Auto,
    /// Только DPI.
    Dpi,
    /// Через VPN-подписку.
    Vpn,
    /// Напрямую.
    Direct,
    /// Через Telegram-мост.
    Telegram,
}

impl ServiceRoute {
    /// Строковое имя маршрута (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dpi => "dpi",
            Self::Vpn => "vpn",
            Self::Direct => "direct",
            Self::Telegram => "telegram",
        }
    }
}

/// Настройки сервиса в `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// Включён ли сервис.
    pub enabled: bool,
    /// Выбранный маршрут.
    pub route: ServiceRoute,
}

/// Настройки Telegram в `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramPrefs {
    /// Включён ли Telegram-мост. По умолчанию `true`: служба пытается
    /// автозапустить мост при старте (ошибка не фатальна, fail-open).
    pub enabled: bool,
    /// Порт локального MTProto-прокси.
    pub port: u16,
}

impl Default for TelegramPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            port: DEFAULT_TELEGRAM_PORT,
        }
    }
}

/// Метаданные подписки в `config.json` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionMeta {
    /// Настроена ли подписка.
    pub configured: bool,
    /// Отображаемое имя подписки.
    pub display_name: Option<String>,
    /// Маска источника (`https://host/••••` и т.п.).
    pub masked_source: Option<String>,
}

/// Dev-настройки в `config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DevConfig {
    /// Путь к каталогу движков для разработки (вместо `%ProgramData%\Perehod\engines`).
    pub engine_root_override: Option<String>,
    /// Консольный режим отладки.
    pub console: bool,
}

/// Настройки DNS-щита в `config.json` (M6.2, T6.2.5; аддитивно).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsGuardConfig {
    /// Включён ли DNS-щит (по умолчанию выключен).
    pub enabled: bool,
    /// Приоритетный список DoH-провайдеров (id из seed `dns-providers.json`).
    pub upstreams: Vec<String>,
    /// Домены (и поддомены), для которых AAAA-запросы получают пустой ответ.
    pub prefer_ipv4_domains: Vec<String>,
    /// Порт локального резолвера (`127.0.0.1:53` по умолчанию).
    pub listen_port: u16,
}

impl Default for DnsGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            upstreams: crate::dns::DNS_SHIELD_DEFAULT_UPSTREAMS
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
            prefer_ipv4_domains: Vec::new(),
            listen_port: crate::dns::DNS_SHIELD_DEFAULT_PORT,
        }
    }
}

/// Содержимое `%ProgramData%\Perehod\config.json` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Версия схемы (1).
    pub config_version: u32,
    /// Режим работы; по умолчанию `auto`.
    pub mode: Mode,
    /// Настройки сервисов по id.
    pub services: BTreeMap<String, ServiceConfig>,
    /// Политика QUIC; по умолчанию `fake`.
    pub quic_policy: QuicPolicy,
    /// Время окончания паузы (RFC3339 UTC), если приостановлено.
    pub paused_until: Option<String>,
    /// Настройки Telegram-моста.
    pub telegram: TelegramPrefs,
    /// Метаданные подписки.
    pub subscription: SubscriptionMeta,
    /// Автозапуск UI.
    pub autostart_ui: bool,
    /// Dev-настройки.
    pub dev: DevConfig,
    /// Активный сценарий-пресет (`config.scenario`; по умолчанию `auto`,
    /// старые `config.json` без поля читаются как `auto`).
    #[serde(default = "crate::scenario::default_scenario_id")]
    pub scenario: String,
    /// Предыдущий сценарий перед «Напрямую» (для кнопки «Вернуть …»).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_scenario: Option<String>,
    /// Настройки DNS-щита (M6.2; старые `config.json` читаются с дефолтами).
    #[serde(default)]
    pub dns_guard: DnsGuardConfig,
    /// Настройки IPv6-политики (M6.2; старые `config.json` читаются с `auto`).
    #[serde(default)]
    pub ipv6_policy: crate::ipv6::Ipv6PolicyConfig,
    /// Per-app фильтр DPI (M6.2; старые `config.json` читаются выключенным).
    #[serde(default)]
    pub app_filter: crate::app_filter::AppFilterConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            mode: default_mode_auto(),
            services: BTreeMap::new(),
            quic_policy: QuicPolicy::Fake,
            paused_until: None,
            telegram: TelegramPrefs::default(),
            subscription: SubscriptionMeta::default(),
            autostart_ui: false,
            dev: DevConfig::default(),
            scenario: crate::scenario::default_scenario_id(),
            previous_scenario: None,
            dns_guard: DnsGuardConfig::default(),
            ipv6_policy: crate::ipv6::Ipv6PolicyConfig::default(),
            app_filter: crate::app_filter::AppFilterConfig::default(),
        }
    }
}

/// Runtime-состояние ядра (не персистентно).
///
/// JSON: внутренне тегировано по `state` (`{"state":"paused","until":"...","reason":"..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CoreState {
    /// Всё выключено (Direct), движки не запущены.
    #[default]
    Off,
    /// Обход активен.
    Active,
    /// Временная пауза (например, по таймеру или античит-пауза).
    Paused {
        /// Время окончания паузы (RFC3339 UTC).
        until: String,
        /// Причина паузы (без секретов).
        reason: String,
    },
    /// Аварийный режим: всё выключено, DNS сброшен, требуется внимание пользователя.
    SafeMode,
}

/// Runtime-маршрут сервиса.
///
/// JSON: внутренне тегировано по `runtime`. Благодаря этому тип можно
/// `#[serde(flatten)]`-ить в события/срезы состояния, получая
/// `{"runtime":"dpi","strategy_id":"general"}` или `{"runtime":"failed","reason":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "runtime", rename_all = "snake_case")]
pub enum ServiceRuntime {
    /// Сервис выключен пользователем.
    #[default]
    Disabled,
    /// Трафик идёт напрямую.
    Direct,
    /// Идёт проба/подбор.
    Probing,
    /// Обход DPI активной стратегией.
    Dpi {
        /// Идентификатор активного профиля стратегии.
        strategy_id: String,
    },
    /// Трафик идёт через VPN-группу/подписку.
    Proxy {
        /// Имя группы/подписки.
        group: String,
    },
    /// Трафик идёт через Telegram-мост.
    TelegramBridge,
    /// Деградация (например, фолбэк после сбоя).
    Degraded,
    /// Провал маршрутизации.
    Failed {
        /// Безопасная причина.
        reason: String,
    },
}

/// История лучших/плохих стратегий сервиса для текущей сети.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceHistory {
    /// Лучшая стратегия для сети, если есть.
    pub best_strategy: Option<String>,
    /// Стратегии, показавшие себя плохо на этой сети.
    pub bad_strategies: Vec<String>,
    /// Оценка качества v2 (`score_v2`, 0..1) лучшей стратегии (M6.1, аддитивно;
    /// в старых JSON отсутствует → `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_score_v2: Option<f64>,
    /// Лучшие фрагменты композиции для сервиса (M6.2, history_version=3,
    /// аддитивно; пустой список не сериализуется).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub best_fragments: Vec<String>,
    /// Рецепт композиции лучшей стратегии сервиса (M6.2, history_version=3,
    /// аддитивно) — позволяет пересобрать профиль при старте/смене сети.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_recipe: Option<StrategyRecipe>,
    /// Идентификатор рецепта лучшей композиции (`best_recipe.id`/`best_strategy`;
    /// `None` для монолитных seed-профилей).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_recipe_id: Option<String>,
    /// Фрагменты, показавшие себя плохо для сервиса на этой сети (M6.2,
    /// history_version=3): микро-подбор пропускает их для этой цели.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bad_fragments: Vec<String>,
}

/// Версия формата истории стратегий в `state.json`.
///
/// `0` — старая схема без поля `history_version` (могла содержать `bad_strategies`,
/// ошибочно накопленные из-за прежней пробы `youtube_video`); `2` — M6.1
/// (`best_score_v2`); `3` — M6.2 (композитор: `best_fragments`/`best_recipe`/
/// `bad_fragments`). Миграция `2 → 3` аддитивна и не теряет `best`/`bad`.
pub const HISTORY_VERSION: u32 = 3;

/// Сетевая секция `state.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkState {
    /// Отпечаток сети (OUI шлюза + подсеть + DNS + MTU).
    #[serde(default)]
    pub fingerprint: String,
    /// История стратегий по id сервиса.
    #[serde(default)]
    pub history: BTreeMap<String, ServiceHistory>,
    /// Версия формата истории; отсутствие поля в старом JSON даёт `0`.
    #[serde(default)]
    pub history_version: u32,
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            fingerprint: String::new(),
            history: BTreeMap::new(),
            history_version: HISTORY_VERSION,
        }
    }
}

impl NetworkState {
    /// Мигрирует историю стратегий к актуальной [`HISTORY_VERSION`].
    ///
    /// Для состояния очень старой схемы (`history_version < 2`) очищает
    /// `bad_strategies`/`bad_fragments` у всех сервисов (они могли быть помечены
    /// ошибочно до исправления пробы `youtube_video`), сохраняя `best_strategy`,
    /// `best_score_v2`, `best_fragments` и `best_recipe`. Для версии `2` миграция
    /// `2 → 3` аддитивна: `best`/`bad` не теряются, выставляется новая версия.
    /// Возвращает `true`, если миграция выполнена.
    pub fn migrate_history(&mut self) -> bool {
        if self.history_version >= HISTORY_VERSION {
            return false;
        }
        if self.history_version < 2 {
            for history in self.history.values_mut() {
                history.bad_strategies.clear();
                history.bad_fragments.clear();
            }
        }
        self.history_version = HISTORY_VERSION;
        true
    }
}

/// Метаданные подписки в `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionStateMeta {
    /// Время последнего успешного обновления (RFC3339 UTC).
    pub updated_at: Option<String>,
    /// Число серверов в последней удачной подписке.
    pub servers_count: usize,
}

/// Метаданные Telegram в `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramStateMeta {
    /// Настроен ли постоянный секрет в DPAPI.
    pub secret_configured: bool,
    /// Порт локального MTProto-прокси.
    pub port: u16,
}

impl Default for TelegramStateMeta {
    fn default() -> Self {
        Self {
            secret_configured: false,
            port: DEFAULT_TELEGRAM_PORT,
        }
    }
}

/// Содержимое `%ProgramData%\Perehod\state.json` (без секретов).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Версия схемы (1).
    pub state_version: u32,
    /// Последний выбранный режим.
    pub last_mode: Mode,
    /// Сетевой отпечаток и история стратегий.
    pub network: NetworkState,
    /// Метаданные подписки.
    pub subscription: SubscriptionStateMeta,
    /// Метаданные Telegram.
    pub telegram: TelegramStateMeta,
}

impl Default for State {
    fn default() -> Self {
        Self {
            state_version: STATE_VERSION,
            last_mode: Mode::Off,
            network: NetworkState::default(),
            subscription: SubscriptionStateMeta::default(),
            telegram: TelegramStateMeta::default(),
        }
    }
}

/// Вид warm standby кандидата (M6.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandbyKind {
    /// Запасная стратегия целиком (M6.0).
    #[default]
    Strategy,
    /// Патч фрагмента стратегии (зарезервировано для M6.2).
    FragmentPatch,
}

/// Проверенный запасной кандидат (warm standby) для быстрого переключения.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StandbyInfo {
    /// Вид standby.
    pub kind: StandbyKind,
    /// Идентификатор стратегии-кандидата.
    pub id: String,
    /// Время успешной проверки (RFC3339 UTC).
    pub validated_at: String,
    /// Оценка кандидата при проверке.
    pub score: f64,
}

impl Default for StandbyInfo {
    fn default() -> Self {
        Self {
            kind: StandbyKind::Strategy,
            id: String::new(),
            validated_at: String::new(),
            score: 0.0,
        }
    }
}

/// Минимальная сводка здоровья для `get_state` (без лишних полей).
///
/// Поля Health 2.0 (`canary_interval_ms`, `last_canary_at`, `standby`,
/// `incident_count_24h`, `recovery_time_ms`, `no_internet`) аддитивны: старые
/// JSON без них читаются с дефолтами, а при значениях по умолчанию не
/// сериализуются.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthSummary {
    /// Здоров ли текущий активный обход по последнему циклу.
    pub healthy: bool,
    /// Время последней проверки (RFC3339 UTC), если была.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check_at: Option<String>,
    /// Последний класс сбоя, если здоровье не в норме.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<ProbeClass>,
    /// Текущий интервал канарейки, мс (адаптивно 5/15/30/60 с).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_interval_ms: Option<u64>,
    /// Время последней успешной/выполненной канарейки (RFC3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_canary_at: Option<String>,
    /// Проверенный запасной кандидат (warm standby).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby: Option<StandbyInfo>,
    /// Число инцидентов «чёрного ящика» за последние 24 часа.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub incident_count_24h: u32,
    /// Время восстановления после последней деградации, мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_time_ms: Option<u64>,
    /// Нет интернета (Direct-контроль недоступен): стратегия не штрафуется.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_internet: bool,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_defaults_match_formats_example() {
        let config = Config::default();
        assert_eq!(config.config_version, 1);
        assert_eq!(config.mode, Mode::Auto);
        assert!(config.services.is_empty());
        assert_eq!(config.quic_policy, QuicPolicy::Fake);
        assert_eq!(config.paused_until, None);
        assert_eq!(
            config.telegram,
            TelegramPrefs {
                enabled: true,
                port: 1443
            }
        );
        assert!(TelegramPrefs::default().enabled);
        assert!(!config.subscription.configured);
        assert_eq!(config.subscription.display_name, None);
        assert_eq!(config.subscription.masked_source, None);
        assert!(!config.autostart_ui);
        assert_eq!(config.dev, DevConfig::default());
        assert_eq!(config.scenario, "auto");
        assert_eq!(config.previous_scenario, None);
        assert_eq!(config.dns_guard, DnsGuardConfig::default());
        assert!(!config.dns_guard.enabled);
        assert_eq!(
            config.dns_guard.upstreams,
            vec!["google".to_owned(), "cloudflare".to_owned()]
        );
        assert!(config.dns_guard.prefer_ipv4_domains.is_empty());
        assert_eq!(config.dns_guard.listen_port, 53);
        assert_eq!(config.ipv6_policy, crate::ipv6::Ipv6PolicyConfig::default());
        assert_eq!(config.ipv6_policy.mode, crate::ipv6::Ipv6Mode::Auto);
        assert!(config.ipv6_policy.domains.is_empty());
        assert!(config.ipv6_policy.auto_on_broken);
        assert!(!config.app_filter.enabled);
        assert_eq!(
            config.app_filter.mode,
            crate::app_filter::AppFilterMode::Exclude
        );
        assert!(config.app_filter.processes.is_empty());

        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(
            value,
            json!({
                "config_version": 1,
                "mode": "auto",
                "services": {},
                "quic_policy": "fake",
                "paused_until": null,
                "telegram": {"enabled": true, "port": 1443},
                "subscription": {"configured": false, "display_name": null, "masked_source": null},
                "autostart_ui": false,
                "dev": {"engine_root_override": null, "console": false},
                "scenario": "auto",
                "dns_guard": {
                    "enabled": false,
                    "upstreams": ["google", "cloudflare"],
                    "prefer_ipv4_domains": [],
                    "listen_port": 53
                },
                "ipv6_policy": {
                    "mode": "auto",
                    "domains": [],
                    "auto_on_broken": true
                },
                "app_filter": {
                    "enabled": false,
                    "mode": "exclude",
                    "processes": []
                }
            })
        );

        // Пустой JSON заполняется дефолтами (serde-дефолты).
        let from_empty: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, config);

        // Частичный JSON дополняется, явный `enabled: false` сохраняется.
        let partial: Config =
            serde_json::from_str(r#"{"mode":"dpi","telegram":{"enabled":false,"port":2443}}"#)
                .unwrap();
        assert_eq!(partial.mode, Mode::Dpi);
        assert!(!partial.telegram.enabled);
        assert_eq!(partial.telegram.port, 2443);
        assert_eq!(partial.config_version, 1);
        let partial_default_port: Config =
            serde_json::from_str(r#"{"telegram":{"enabled":false}}"#).unwrap();
        assert!(!partial_default_port.telegram.enabled);
        assert_eq!(partial_default_port.telegram.port, 1443);
    }

    #[test]
    fn config_formats_sample_parses() {
        let sample = r#"{
            "config_version": 1,
            "mode": "auto",
            "services": {
                "youtube": {"enabled": true, "route": "auto"},
                "discord": {"enabled": true, "route": "auto"},
                "opencode": {"enabled": true, "route": "direct"}
            },
            "quic_policy": "fake",
            "paused_until": null,
            "telegram": {"enabled": false, "port": 1443},
            "subscription": {"configured": false, "display_name": null, "masked_source": null},
            "autostart_ui": false,
            "dev": {"engine_root_override": null, "console": false}
        }"#;
        let config: Config = serde_json::from_str(sample).unwrap();
        assert_eq!(config.services["youtube"].route, ServiceRoute::Auto);
        assert_eq!(config.services["opencode"].route, ServiceRoute::Direct);
        assert!(config.services["youtube"].enabled);
        // Явный `false` из старого config.json уважается (не заменяется дефолтом).
        assert!(!config.telegram.enabled);
        assert_eq!(config.telegram.port, 1443);
        // Старый config.json без scenario/previous_scenario → auto/None,
        // без dns_guard → дефолты (выключен, google+cloudflare, порт 53).
        assert_eq!(config.scenario, "auto");
        assert_eq!(config.previous_scenario, None);
        assert_eq!(config.dns_guard, DnsGuardConfig::default());
        assert_eq!(config.ipv6_policy, crate::ipv6::Ipv6PolicyConfig::default());

        // Явный ipv6_policy читается и переживает roundtrip; частичный — с дефолтами.
        let with_ipv6: Config = serde_json::from_str(
            r#"{"ipv6_policy":{"mode":"prefer_ipv4","domains":["youtube.com"]}}"#,
        )
        .unwrap();
        assert_eq!(
            with_ipv6.ipv6_policy.mode,
            crate::ipv6::Ipv6Mode::PreferIpv4
        );
        assert_eq!(
            with_ipv6.ipv6_policy.domains,
            vec!["youtube.com".to_owned()]
        );
        assert!(with_ipv6.ipv6_policy.auto_on_broken);
        let roundtrip: Config =
            serde_json::from_str(&serde_json::to_string(&with_ipv6).unwrap()).unwrap();
        assert_eq!(roundtrip, with_ipv6);

        // Явный dns_guard читается и переживает roundtrip; частичный — с дефолтами.
        let with_dns: Config = serde_json::from_str(
            r#"{"dns_guard":{"enabled":true,"upstreams":["cloudflare"],"prefer_ipv4_domains":["youtube.com"],"listen_port":5353}}"#,
        )
        .unwrap();
        assert!(with_dns.dns_guard.enabled);
        assert_eq!(with_dns.dns_guard.upstreams, vec!["cloudflare".to_owned()]);
        assert_eq!(
            with_dns.dns_guard.prefer_ipv4_domains,
            vec!["youtube.com".to_owned()]
        );
        assert_eq!(with_dns.dns_guard.listen_port, 5353);
        let roundtrip: Config =
            serde_json::from_str(&serde_json::to_string(&with_dns).unwrap()).unwrap();
        assert_eq!(roundtrip, with_dns);
        assert_eq!(
            serde_json::from_str::<Config>(&serde_json::to_string(&config).unwrap()).unwrap(),
            config
        );

        // Сериализация previous_scenario: Some пишется, None опускается.
        let mut with_previous = config.clone();
        with_previous.scenario = "direct".to_owned();
        with_previous.previous_scenario = Some("streaming".to_owned());
        let value = serde_json::to_value(&with_previous).unwrap();
        assert_eq!(value["scenario"], json!("direct"));
        assert_eq!(value["previous_scenario"], json!("streaming"));
        let back: Config = serde_json::from_value(value).unwrap();
        assert_eq!(back, with_previous);
    }

    #[test]
    fn state_defaults_and_sample() {
        let state = State::default();
        assert_eq!(state.state_version, 1);
        assert_eq!(state.last_mode, Mode::Off);
        assert_eq!(state.network.fingerprint, "");
        assert!(state.network.history.is_empty());
        assert_eq!(state.network.history_version, HISTORY_VERSION);
        assert_eq!(state.subscription.servers_count, 0);
        assert!(!state.telegram.secret_configured);
        assert_eq!(state.telegram.port, 1443);
        assert_eq!(serde_json::from_str::<State>("{}").unwrap(), state);

        let sample = r#"{
            "state_version": 1,
            "last_mode": "off",
            "network": {
                "fingerprint": "gw-oui:aa-bb-cc|subnet:192.168.1.0/24|dns:1.1.1.1,8.8.8.8|mtu:1500",
                "history": {
                    "youtube": {"best_strategy": "general", "bad_strategies": ["general-simple-fake"]}
                }
            },
            "subscription": {"updated_at": "2026-12-27T10:00:00Z", "servers_count": 0},
            "telegram": {"secret_configured": false, "port": 1443}
        }"#;
        let mut state: State = serde_json::from_str(sample).unwrap();
        // Старый JSON без history_version читается как версия 0 (нужна миграция).
        assert_eq!(state.network.history_version, 0);
        assert_eq!(
            state.network.history["youtube"].best_strategy.as_deref(),
            Some("general")
        );
        assert_eq!(
            state.network.history["youtube"].bad_strategies,
            vec!["general-simple-fake".to_owned()]
        );
        // Старый JSON без best_score_v2 читается с None; Some сериализуется.
        assert_eq!(state.network.history["youtube"].best_score_v2, None);
        state
            .network
            .history
            .get_mut("youtube")
            .unwrap()
            .best_score_v2 = Some(0.87);
        let with_score: State =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(
            with_score.network.history["youtube"].best_score_v2,
            Some(0.87)
        );
        assert_eq!(with_score, state);
        assert_eq!(state.network.history_version, 0);

        // Миграция очищает bad, сохраняет best и выставляет версию.
        assert!(state.network.migrate_history());
        assert_eq!(state.network.history_version, HISTORY_VERSION);
        assert_eq!(
            state.network.history["youtube"].best_strategy.as_deref(),
            Some("general")
        );
        assert!(state.network.history["youtube"].bad_strategies.is_empty());
        // Повторный вызов идемпотентен; новые bad не сбрасываются.
        state
            .network
            .history
            .get_mut("youtube")
            .unwrap()
            .bad_strategies
            .push("general-alt".to_owned());
        assert!(!state.network.migrate_history());
        assert_eq!(
            state.network.history["youtube"].bad_strategies,
            vec!["general-alt".to_owned()]
        );
    }

    #[test]
    fn history_v2_to_v3_migration_preserves_best_bad_and_recipe() {
        use crate::recipe::{FragmentRef, StrategyRecipe};
        let mut recipe = StrategyRecipe::new();
        recipe.id = Some("composed-deadbeef".to_owned());
        recipe.per_service.insert(
            "youtube".to_owned(),
            vec![FragmentRef::new("youtube-tls-zero-multidisorder")],
        );
        let history = ServiceHistory {
            best_strategy: Some("composed-deadbeef".to_owned()),
            bad_strategies: vec!["seed-bad".to_owned()],
            best_score_v2: Some(0.91),
            best_fragments: vec!["youtube-tls-zero-multidisorder".to_owned()],
            best_recipe: Some(recipe),
            best_recipe_id: Some("composed-deadbeef".to_owned()),
            bad_fragments: vec!["frag-bad".to_owned()],
        };
        let mut network = NetworkState {
            fingerprint: "net-v2".to_owned(),
            history: BTreeMap::from([("youtube".to_owned(), history.clone())]),
            history_version: 2,
        };
        assert!(network.migrate_history());
        assert_eq!(network.history_version, HISTORY_VERSION);
        assert_eq!(network.history_version, 3);
        // Миграция 2→3 аддитивна: best/bad/score/recipe/fragments сохранены.
        assert_eq!(network.history["youtube"], history);
        assert_eq!(
            network.history["youtube"].best_recipe.as_ref(),
            history.best_recipe.as_ref()
        );
        assert_eq!(
            network.history["youtube"].bad_strategies,
            vec!["seed-bad".to_owned()]
        );
        assert_eq!(
            network.history["youtube"].bad_fragments,
            vec!["frag-bad".to_owned()]
        );
        assert!(!network.migrate_history());

        // Старый JSON версии 2 читается без новых полей, затем мигрирует.
        let old = r#"{
            "fingerprint": "net-old",
            "history_version": 2,
            "history": {
                "youtube": {
                    "best_strategy": "general",
                    "bad_strategies": ["bad-a"],
                    "best_score_v2": 0.75
                }
            }
        }"#;
        let mut parsed: NetworkState = serde_json::from_str(old).unwrap();
        assert_eq!(
            parsed.history["youtube"].best_fragments,
            Vec::<String>::new()
        );
        assert_eq!(parsed.history["youtube"].best_recipe, None);
        assert_eq!(parsed.history["youtube"].best_recipe_id, None);
        assert_eq!(
            parsed.history["youtube"].bad_fragments,
            Vec::<String>::new()
        );
        assert!(parsed.migrate_history());
        assert_eq!(parsed.history_version, 3);
        assert_eq!(
            parsed.history["youtube"].best_strategy.as_deref(),
            Some("general")
        );
        assert_eq!(
            parsed.history["youtube"].bad_strategies,
            vec!["bad-a".to_owned()]
        );
        assert_eq!(parsed.history["youtube"].best_score_v2, Some(0.75));

        // Сериализация: пустые новые поля опускаются, заданные — пишутся.
        let with_fields = NetworkState {
            fingerprint: "net-v3".to_owned(),
            history: BTreeMap::from([("youtube".to_owned(), history)]),
            history_version: HISTORY_VERSION,
        };
        let value = serde_json::to_value(&with_fields).unwrap();
        assert_eq!(
            value["history"]["youtube"]["best_recipe_id"],
            "composed-deadbeef"
        );
        assert_eq!(
            value["history"]["youtube"]["best_fragments"][0],
            "youtube-tls-zero-multidisorder"
        );
        assert_eq!(value["history"]["youtube"]["bad_fragments"][0], "frag-bad");
        let back: NetworkState = serde_json::from_value(value).unwrap();
        assert_eq!(back, with_fields);
    }

    #[test]
    fn core_state_serde_roundtrip() {
        let cases = [
            (CoreState::Off, json!({"state": "off"})),
            (CoreState::Active, json!({"state": "active"})),
            (CoreState::SafeMode, json!({"state": "safe_mode"})),
            (
                CoreState::Paused {
                    until: "2026-12-27T12:00:00Z".to_owned(),
                    reason: "user".to_owned(),
                },
                json!({"state": "paused", "until": "2026-12-27T12:00:00Z", "reason": "user"}),
            ),
        ];
        for (state, expected) in cases {
            let value = serde_json::to_value(&state).unwrap();
            assert_eq!(value, expected);
            assert_eq!(serde_json::from_value::<CoreState>(value).unwrap(), state);
        }
        assert_eq!(CoreState::default(), CoreState::Off);
    }

    #[test]
    fn service_runtime_serde_roundtrip() {
        let cases = [
            (ServiceRuntime::Disabled, json!({"runtime": "disabled"})),
            (ServiceRuntime::Direct, json!({"runtime": "direct"})),
            (ServiceRuntime::Probing, json!({"runtime": "probing"})),
            (
                ServiceRuntime::Dpi {
                    strategy_id: "general".to_owned(),
                },
                json!({"runtime": "dpi", "strategy_id": "general"}),
            ),
            (
                ServiceRuntime::Proxy {
                    group: "sub-1".to_owned(),
                },
                json!({"runtime": "proxy", "group": "sub-1"}),
            ),
            (
                ServiceRuntime::TelegramBridge,
                json!({"runtime": "telegram_bridge"}),
            ),
            (ServiceRuntime::Degraded, json!({"runtime": "degraded"})),
            (
                ServiceRuntime::Failed {
                    reason: "engine exited".to_owned(),
                },
                json!({"runtime": "failed", "reason": "engine exited"}),
            ),
        ];
        for (runtime, expected) in cases {
            let value = serde_json::to_value(&runtime).unwrap();
            assert_eq!(value, expected);
            assert_eq!(
                serde_json::from_value::<ServiceRuntime>(value).unwrap(),
                runtime
            );
        }
    }

    #[test]
    fn mode_route_quic_names() {
        assert_eq!(serde_json::to_value(Mode::Auto).unwrap(), json!("auto"));
        assert_eq!(serde_json::to_value(Mode::Dpi).unwrap(), json!("dpi"));
        assert_eq!(serde_json::to_value(Mode::Off).unwrap(), json!("off"));
        assert_eq!(Mode::default(), Mode::Off);

        assert_eq!(
            serde_json::to_value(ServiceRoute::Vpn).unwrap(),
            json!("vpn")
        );
        assert_eq!(
            serde_json::to_value(ServiceRoute::Telegram).unwrap(),
            json!("telegram")
        );
        assert_eq!(ServiceRoute::default(), ServiceRoute::Auto);

        assert_eq!(
            serde_json::to_value(QuicPolicy::BlockUdp443).unwrap(),
            json!("block_udp443")
        );
        assert_eq!(QuicPolicy::default(), QuicPolicy::Fake);
    }

    #[test]
    fn health_summary_minimal_roundtrip() {
        let health = HealthSummary {
            healthy: false,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: Some(ProbeClass::Timeout),
            ..HealthSummary::default()
        };
        let value = serde_json::to_value(&health).unwrap();
        assert_eq!(
            value,
            json!({"healthy": false, "last_check_at": "2026-12-27T10:00:00Z", "last_failure": "timeout"})
        );
        let parsed: HealthSummary = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, health);
        let minimal: HealthSummary = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal, HealthSummary::default());

        // Поля Health 2.0 аддитивны и сериализуются только при наличии.
        let full = HealthSummary {
            healthy: true,
            last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
            last_failure: None,
            canary_interval_ms: Some(15_000),
            last_canary_at: Some("2026-12-27T10:00:10Z".to_owned()),
            standby: Some(StandbyInfo {
                kind: StandbyKind::Strategy,
                id: "beta".to_owned(),
                validated_at: "2026-12-27T10:01:00Z".to_owned(),
                score: 0.92,
            }),
            incident_count_24h: 2,
            recovery_time_ms: Some(4200),
            no_internet: true,
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(value["canary_interval_ms"], json!(15_000));
        assert_eq!(value["standby"]["id"], json!("beta"));
        assert_eq!(value["standby"]["kind"], json!("strategy"));
        assert_eq!(value["incident_count_24h"], json!(2));
        assert_eq!(value["recovery_time_ms"], json!(4200));
        assert_eq!(value["no_internet"], json!(true));
        let parsed: HealthSummary = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, full);
        // Старый JSON без новых полей читается.
        let old: HealthSummary =
            serde_json::from_str(r#"{"healthy":true,"last_check_at":null,"last_failure":null}"#)
                .unwrap();
        assert_eq!(old.canary_interval_ms, None);
        assert_eq!(old.standby, None);
        assert_eq!(old.incident_count_24h, 0);
        assert!(!old.no_internet);
    }
}
