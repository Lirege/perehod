//! Политика маршрутизации сервисов и пороги health/«плохих» стратегий.
//!
//! Все функции чистые: решение принимается по `ServiceDef`, `ServiceConfig` и флагам
//! доступности движков/подписки; никаких обращений к сети или WinAPI.

use std::collections::BTreeMap;

use perehod_common::{
    Mode, ServiceConfig, ServiceDef, ServiceHistory, ServicePrefer, ServiceRoute, StrategyProfile,
};

/// Сколько провалов контрольных проб подряд включают откат стратегии и SafeMode-проверку.
pub const CONTROL_FAILURE_THRESHOLD: u32 = 2;

/// Сколько провалов цели подряд переводят стратегию в «плохие для этой сети».
pub const BAD_STRATEGY_THRESHOLD: u32 = 2;

/// Решение о маршруте сервиса, принятое политикой.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Сервис выключен пользователем.
    Disabled,
    /// Напрямую (включая protected-сервисы и режим `off`).
    Direct,
    /// Обход DPI (нужна стратегия, покрывающая сервис).
    Dpi,
    /// VPN-фолбэк через подписку.
    Proxy,
    /// Telegram-мост.
    TelegramBridge,
    /// Маршрут недоступен; трафик фактически идёт напрямую (fail-open), причина — в UI/логе.
    Failed {
        /// Безопасная причина (без секретов).
        reason: String,
    },
}

impl RouteDecision {
    /// Является ли решение прямым маршрутом (включая выключенный сервис).
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct | Self::Disabled)
    }
}

/// Решает, куда направить сервис при текущих настройках и доступности движков.
///
/// Порядок правил:
/// 1. выключенный сервис → [`RouteDecision::Disabled`];
/// 2. protected-сервис **всегда** Direct (никогда не попадает под desync/proxy);
/// 3. режим `off` → Direct;
/// 4. явный `route` сервиса:
///    - `direct` → Direct;
///    - `telegram` → TelegramBridge при доступном мосте, иначе Failed;
///    - `vpn` → Proxy при доступной подписке и не в режиме «Только DPI», иначе Failed;
///    - `dpi` → Dpi только при `strategies_available && dpi_ok`, иначе Failed
///      (явный DPI-маршрут без VPN-фолбэка);
/// 5. `route = auto`:
///    - `prefer = dpi`: при рабочем DPI → Dpi; иначе в режиме `auto` при
///      `proxy_fallback && proxy_available` → Proxy; иначе Failed;
///    - `prefer = proxy`: при доступном proxy → Proxy; иначе при рабочем DPI → Dpi;
///      иначе Failed.
///
/// `dpi_ok` означает подтверждённую пробaми работоспособность DPI-маршрута,
/// `strategies_available` — наличие подходящих DPI-кандидатов/движка.
pub fn decide_route(
    service: &ServiceDef,
    cfg: &ServiceConfig,
    strategies_available: bool,
    dpi_ok: bool,
    proxy_available: bool,
    telegram_available: bool,
    mode: Mode,
) -> RouteDecision {
    if !cfg.enabled {
        return RouteDecision::Disabled;
    }
    if service.policy.protected {
        return RouteDecision::Direct;
    }
    if mode == Mode::Off {
        return RouteDecision::Direct;
    }

    let dpi_ready = strategies_available && dpi_ok;
    let proxy_allowed = mode != Mode::Dpi && proxy_available;

    match cfg.route {
        ServiceRoute::Direct => RouteDecision::Direct,
        ServiceRoute::Telegram => {
            if telegram_available {
                RouteDecision::TelegramBridge
            } else {
                RouteDecision::Failed {
                    reason: "Telegram-мост недоступен".to_owned(),
                }
            }
        }
        ServiceRoute::Vpn => {
            if proxy_allowed {
                RouteDecision::Proxy
            } else if mode == Mode::Dpi {
                RouteDecision::Failed {
                    reason: "VPN отключён в режиме «Только DPI»".to_owned(),
                }
            } else {
                RouteDecision::Failed {
                    reason: "подписка VPN не настроена".to_owned(),
                }
            }
        }
        ServiceRoute::Dpi => {
            if dpi_ready {
                RouteDecision::Dpi
            } else if strategies_available {
                RouteDecision::Failed {
                    reason: "DPI-стратегия не прошла проверку".to_owned(),
                }
            } else {
                RouteDecision::Failed {
                    reason: "нет доступных DPI-стратегий".to_owned(),
                }
            }
        }
        ServiceRoute::Auto => match service.policy.prefer {
            ServicePrefer::Dpi => {
                if dpi_ready {
                    RouteDecision::Dpi
                } else if mode == Mode::Auto && service.policy.proxy_fallback && proxy_available {
                    RouteDecision::Proxy
                } else if mode == Mode::Dpi {
                    RouteDecision::Failed {
                        reason: "DPI недоступно (режим «Только DPI»)".to_owned(),
                    }
                } else if proxy_available && !service.policy.proxy_fallback {
                    RouteDecision::Failed {
                        reason: "DPI недоступно, proxy-фолбэк запрещён политикой".to_owned(),
                    }
                } else if strategies_available && !dpi_ok {
                    RouteDecision::Failed {
                        reason: "DPI не сработал".to_owned(),
                    }
                } else {
                    RouteDecision::Failed {
                        reason: "DPI недоступно, proxy-фолбэк недоступен".to_owned(),
                    }
                }
            }
            ServicePrefer::Proxy => {
                if proxy_allowed {
                    RouteDecision::Proxy
                } else if dpi_ready {
                    RouteDecision::Dpi
                } else if mode == Mode::Dpi {
                    RouteDecision::Failed {
                        reason: "предпочтителен VPN, но включён режим «Только DPI» и DPI не готов"
                            .to_owned(),
                    }
                } else {
                    RouteDecision::Failed {
                        reason: "VPN недоступен, DPI не готов".to_owned(),
                    }
                }
            }
        },
    }
}

/// Пора ли откатывать стратегию после серии провалов контрольных проб (порог — 2).
pub fn should_trip_control_failure(consecutive_control_failures: u32) -> bool {
    consecutive_control_failures >= CONTROL_FAILURE_THRESHOLD
}

/// Пора ли пометить стратегию «плохой для этой сети» после серии провалов цели (порог — 2).
pub fn should_mark_bad(consecutive_failures: u32) -> bool {
    consecutive_failures >= BAD_STRATEGY_THRESHOLD
}

/// Покрывает ли профиль стратегии указанный сервис.
///
/// Профиль покрывает сервис, если `service_id` есть в `for_services` либо там указан
/// маркер `"general"` (общий профиль). Protected-сервисы всё равно не попадают под
/// DPI — это обеспечивается политикой и оркестратором отдельно.
pub fn strategy_covers_service(profile: &StrategyProfile, service_id: &str) -> bool {
    profile
        .for_services
        .iter()
        .any(|item| item == service_id || item == "general")
}

/// Покрывает ли профиль все перечисленные сервисы.
pub fn strategy_covers_all(profile: &StrategyProfile, service_ids: &[String]) -> bool {
    service_ids
        .iter()
        .all(|service_id| strategy_covers_service(profile, service_id))
}

/// Помечена ли стратегия «плохой» хотя бы для одного из перечисленных сервисов
/// в истории текущей сети.
pub fn strategy_is_bad(
    history: &BTreeMap<String, ServiceHistory>,
    strategy_id: &str,
    service_ids: &[String],
) -> bool {
    service_ids.iter().any(|service_id| {
        history
            .get(service_id)
            .map(|entry| entry.bad_strategies.iter().any(|bad| bad == strategy_id))
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{seed_services, ServicePolicy, StrategyProfile};
    use std::collections::BTreeMap;

    fn service(id: &str) -> ServiceDef {
        seed_services()
            .into_iter()
            .find(|service| service.id == id)
            .expect("seed-сервис должен существовать")
    }

    fn cfg(enabled: bool, route: ServiceRoute) -> ServiceConfig {
        ServiceConfig { enabled, route }
    }

    fn profile(id: &str, for_services: &[&str]) -> StrategyProfile {
        StrategyProfile {
            id: id.to_owned(),
            engine: "winws2".to_owned(),
            title: "test".to_owned(),
            for_services: for_services.iter().map(|s| (*s).to_owned()).collect(),
            isp_hints: Vec::new(),
            capture: Default::default(),
            filters: Vec::new(),
            raw_args: None,
            schema_version: 1,
            app_filter: None,
        }
    }

    #[test]
    fn disabled_is_disabled() {
        let youtube = service("youtube");
        let decision = decide_route(
            &youtube,
            &cfg(false, ServiceRoute::Auto),
            true,
            true,
            true,
            true,
            Mode::Auto,
        );
        assert_eq!(decision, RouteDecision::Disabled);
    }

    #[test]
    fn protected_is_always_direct() {
        let github = service("github");
        assert!(github.policy.protected);
        for route in [
            ServiceRoute::Auto,
            ServiceRoute::Dpi,
            ServiceRoute::Vpn,
            ServiceRoute::Telegram,
            ServiceRoute::Direct,
        ] {
            let decision = decide_route(
                &github,
                &cfg(true, route),
                true,
                true,
                true,
                true,
                Mode::Auto,
            );
            assert_eq!(decision, RouteDecision::Direct, "route={route:?}");
        }
        // Даже если вручную испортить политику protected-сервиса.
        let mut broken = github.clone();
        broken.policy.prefer = ServicePrefer::Proxy;
        broken.policy.proxy_fallback = true;
        let decision = decide_route(
            &broken,
            &cfg(true, ServiceRoute::Auto),
            true,
            true,
            true,
            true,
            Mode::Auto,
        );
        assert_eq!(decision, RouteDecision::Direct);
    }

    #[test]
    fn mode_off_is_direct() {
        let youtube = service("youtube");
        let decision = decide_route(
            &youtube,
            &cfg(true, ServiceRoute::Auto),
            true,
            true,
            true,
            true,
            Mode::Off,
        );
        assert_eq!(decision, RouteDecision::Direct);
    }

    #[test]
    fn auto_dpi_then_proxy_fallback_then_failed() {
        let youtube = service("youtube");
        let auto = cfg(true, ServiceRoute::Auto);

        // DPI работает.
        assert_eq!(
            decide_route(&youtube, &auto, true, true, false, false, Mode::Auto),
            RouteDecision::Dpi
        );
        // DPI не сработал, подписка есть и фолбэк разрешён.
        assert_eq!(
            decide_route(&youtube, &auto, true, false, true, false, Mode::Auto),
            RouteDecision::Proxy
        );
        // DPI недоступно, подписка есть.
        assert_eq!(
            decide_route(&youtube, &auto, false, false, true, false, Mode::Auto),
            RouteDecision::Proxy
        );
        // Нет подписки → Failed (трафик Direct).
        match decide_route(&youtube, &auto, true, false, false, false, Mode::Auto) {
            RouteDecision::Failed { reason } => assert!(reason.contains("DPI не сработал")),
            other => panic!("ожидался Failed, получено {other:?}"),
        }
        match decide_route(&youtube, &auto, false, false, false, false, Mode::Auto) {
            RouteDecision::Failed { reason } => assert!(reason.contains("DPI недоступно")),
            other => panic!("ожидался Failed, получено {other:?}"),
        }
    }

    #[test]
    fn auto_proxy_fallback_disabled_by_policy_or_mode() {
        let mut youtube = service("youtube");
        youtube.policy.proxy_fallback = false;
        let auto = cfg(true, ServiceRoute::Auto);
        match decide_route(&youtube, &auto, true, false, true, false, Mode::Auto) {
            RouteDecision::Failed { reason } => assert!(reason.contains("запрещён")),
            other => panic!("ожидался Failed, получено {other:?}"),
        }

        let youtube = service("youtube");
        // В режиме «Только DPI» proxy-фолбэк запрещён.
        match decide_route(&youtube, &auto, true, false, true, false, Mode::Dpi) {
            RouteDecision::Failed { reason } => assert!(reason.contains("Только DPI")),
            other => panic!("ожидался Failed, получено {other:?}"),
        }
    }

    #[test]
    fn explicit_routes() {
        let youtube = service("youtube");

        assert_eq!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Direct),
                true,
                true,
                true,
                true,
                Mode::Auto
            ),
            RouteDecision::Direct
        );

        assert_eq!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Dpi),
                true,
                true,
                true,
                true,
                Mode::Auto
            ),
            RouteDecision::Dpi
        );
        assert!(matches!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Dpi),
                true,
                false,
                true,
                true,
                Mode::Auto
            ),
            RouteDecision::Failed { .. }
        ));

        assert_eq!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Vpn),
                false,
                false,
                true,
                false,
                Mode::Auto
            ),
            RouteDecision::Proxy
        );
        assert!(matches!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Vpn),
                false,
                false,
                true,
                false,
                Mode::Dpi
            ),
            RouteDecision::Failed { .. }
        ));
        assert!(matches!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Vpn),
                false,
                false,
                false,
                false,
                Mode::Auto
            ),
            RouteDecision::Failed { .. }
        ));

        assert_eq!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Telegram),
                false,
                false,
                false,
                true,
                Mode::Auto
            ),
            RouteDecision::TelegramBridge
        );
        assert!(matches!(
            decide_route(
                &youtube,
                &cfg(true, ServiceRoute::Telegram),
                false,
                false,
                false,
                false,
                Mode::Auto
            ),
            RouteDecision::Failed { .. }
        ));
    }

    #[test]
    fn prefer_proxy_prefers_vpn_and_falls_back_to_dpi() {
        let mut youtube = service("youtube");
        youtube.policy = ServicePolicy {
            prefer: ServicePrefer::Proxy,
            proxy_fallback: false,
            protected: false,
        };
        let auto = cfg(true, ServiceRoute::Auto);
        assert_eq!(
            decide_route(&youtube, &auto, true, true, true, false, Mode::Auto),
            RouteDecision::Proxy
        );
        assert_eq!(
            decide_route(&youtube, &auto, true, true, false, false, Mode::Auto),
            RouteDecision::Dpi
        );
        assert!(matches!(
            decide_route(&youtube, &auto, true, false, false, false, Mode::Auto),
            RouteDecision::Failed { .. }
        ));
        // В режиме DPI proxy запрещён, остаётся DPI.
        assert_eq!(
            decide_route(&youtube, &auto, true, true, true, false, Mode::Dpi),
            RouteDecision::Dpi
        );
        assert!(matches!(
            decide_route(&youtube, &auto, true, false, true, false, Mode::Dpi),
            RouteDecision::Failed { .. }
        ));
    }

    #[test]
    fn thresholds() {
        assert!(!should_trip_control_failure(0));
        assert!(!should_trip_control_failure(1));
        assert!(should_trip_control_failure(2));
        assert!(should_trip_control_failure(3));
        assert!(!should_mark_bad(0));
        assert!(!should_mark_bad(1));
        assert!(should_mark_bad(2));
    }

    #[test]
    fn coverage_and_bad_strategy_history() {
        let p = profile("general-alt", &["youtube", "discord", "general"]);
        assert!(strategy_covers_service(&p, "youtube"));
        assert!(strategy_covers_service(&p, "steam")); // через маркер general
        let only_youtube = profile("yt", &["youtube"]);
        assert!(strategy_covers_service(&only_youtube, "youtube"));
        assert!(!strategy_covers_service(&only_youtube, "discord"));
        assert!(strategy_covers_all(
            &p,
            &["youtube".to_owned(), "discord".to_owned()]
        ));
        assert!(!strategy_covers_all(
            &only_youtube,
            &["youtube".to_owned(), "discord".to_owned()]
        ));

        let mut history = BTreeMap::new();
        history.insert(
            "youtube".to_owned(),
            ServiceHistory {
                best_strategy: Some("general".to_owned()),
                bad_strategies: vec!["bad-one".to_owned()],
                best_score_v2: None,
                ..ServiceHistory::default()
            },
        );
        assert!(strategy_is_bad(
            &history,
            "bad-one",
            &["youtube".to_owned()]
        ));
        assert!(!strategy_is_bad(
            &history,
            "bad-one",
            &["discord".to_owned()]
        ));
        assert!(strategy_is_bad(
            &history,
            "bad-one",
            &["discord".to_owned(), "youtube".to_owned()]
        ));
        assert!(!strategy_is_bad(
            &history,
            "general",
            &["youtube".to_owned()]
        ));
    }
}
