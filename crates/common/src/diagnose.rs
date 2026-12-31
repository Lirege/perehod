//! Модели диагностики «Почему не работает»: классы блокировок, шаги, вердикт
//! и сетевая информация (read-only, без секретов).
//!
//! Модуль чистый: без WinAPI, сети и I/O. Используется `perehod-core::diagnose`
//! (классификация/вердикт), `perehod-win::netdiag` (сбор сетевой информации),
//! IPC (`diagnose`) и CLI (`ctl diagnose`).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::probe::HttpTimings;

/// Класс найденной проблемы (единый язык диагностики, паспорта и оптимизатора).
///
/// JSON — `snake_case`: `ok_direct`, `dns_failure`, `dns_spoofed`, `ip_blocked`,
/// `sni_reset`, `sni_timeout`, `tls_blocked`, `quic_blocked`, `ipv6_broken`,
/// `captive_portal`, `geo_or_auth`, `throttled`, `no_internet`, `engine_failed`,
/// `unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerClass {
    /// Доступ работает (проба прошла успешно, в том числе через активный обход).
    OkDirect,
    /// DNS не резолвит имя (ошибка/таймаут резолва).
    DnsFailure,
    /// DNS-ответ подменён: системный IP отличается от эталонного и не работает.
    DnsSpoofed,
    /// TCP-соединение не устанавливается ни с одним корректным IP (IP-блокировка).
    IpBlocked,
    /// TCP проходит, TLS-соединение сбрасывается (блокировка по SNI).
    SniReset,
    /// TCP проходит, TLS/HTTP зависает по таймауту (блокировка по SNI/DPI).
    SniTimeout,
    /// TLS-рукопожатие не устанавливается/подменяется (сертификат, MITM, портал).
    TlsBlocked,
    /// TCP/HTTP работают, но UDP/QUIC блокируется.
    QuicBlocked,
    /// AAAA-запись есть, IPv6-путь не работает, IPv4 работает.
    Ipv6Broken,
    /// HTTP-редирект/страница портала авторизации (captive portal).
    CaptivePortal,
    /// Сайт сам ограничивает доступ (403/451/капча/гео-ограничение).
    GeoOrAuth,
    /// Соединение работает, но скорость ниже порога.
    Throttled,
    /// Нет связи до интернета (нет активного интерфейса/шлюза/внешней сети).
    NoInternet,
    /// Движок обхода не запустился или упал.
    EngineFailed,
    /// Причина не определена однозначно.
    #[default]
    Unknown,
}

impl BlockerClass {
    /// Строковое имя класса (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OkDirect => "ok_direct",
            Self::DnsFailure => "dns_failure",
            Self::DnsSpoofed => "dns_spoofed",
            Self::IpBlocked => "ip_blocked",
            Self::SniReset => "sni_reset",
            Self::SniTimeout => "sni_timeout",
            Self::TlsBlocked => "tls_blocked",
            Self::QuicBlocked => "quic_blocked",
            Self::Ipv6Broken => "ipv6_broken",
            Self::CaptivePortal => "captive_portal",
            Self::GeoOrAuth => "geo_or_auth",
            Self::Throttled => "throttled",
            Self::NoInternet => "no_internet",
            Self::EngineFailed => "engine_failed",
            Self::Unknown => "unknown",
        }
    }

    /// Короткая русская подпись класса (для списков/бейджей).
    pub fn title_ru(&self) -> &'static str {
        match self {
            Self::OkDirect => "Работает",
            Self::DnsFailure => "DNS не отвечает",
            Self::DnsSpoofed => "DNS подменён",
            Self::IpBlocked => "IP заблокирован",
            Self::SniReset => "Сброс TLS (SNI)",
            Self::SniTimeout => "Таймаут TLS (SNI)",
            Self::TlsBlocked => "TLS заблокирован",
            Self::QuicBlocked => "QUIC блокируется",
            Self::Ipv6Broken => "IPv6 сломан",
            Self::CaptivePortal => "Нужен вход в Wi-Fi",
            Self::GeoOrAuth => "Ограничение сайта",
            Self::Throttled => "Низкая скорость",
            Self::NoInternet => "Нет интернета",
            Self::EngineFailed => "Движок обхода не работает",
            Self::Unknown => "Причина не определена",
        }
    }

    /// Готовый человекочитаемый вердикт (без жаргона).
    pub fn verdict_ru(&self) -> &'static str {
        match self {
            Self::OkDirect => "Доступ работает: проверка прошла успешно.",
            Self::DnsFailure => "DNS не смог определить адрес сайта.",
            Self::DnsSpoofed => {
                "Провайдер подменяет DNS-ответ: выданный адрес не работает, эталонный работает."
            }
            Self::IpBlocked => {
                "Адрес заблокирован по IP: DPI-обход по SNI здесь не поможет, нужен резервный туннель."
            }
            Self::SniReset => {
                "Соединение сбрасывается при TLS-рукопожатии — похоже на блокировку по SNI."
            }
            Self::SniTimeout => {
                "TLS/HTTP зависает после установки TCP-соединения — похоже на блокировку по SNI."
            }
            Self::TlsBlocked => {
                "TLS-соединение не устанавливается или подменяется (сертификат/перехват)."
            }
            Self::QuicBlocked => "TCP работает, но UDP/QUIC блокируется.",
            Self::Ipv6Broken => "IPv6 в этой сети не работает, при этом IPv4 работает.",
            Self::CaptivePortal => {
                "Похоже, Wi-Fi требует авторизации: откройте страницу портала и войдите в сеть."
            }
            Self::GeoOrAuth => {
                "Сайт сам ограничивает доступ (403/451/капча/гео) — это не блокировка DPI."
            }
            Self::Throttled => "Соединение работает, но скорость ниже порога.",
            Self::NoInternet => "Нет связи до интернета: проверьте кабель/Wi-Fi и шлюз.",
            Self::EngineFailed => "Движок обхода не запущен или завершился с ошибкой.",
            Self::Unknown => "Не удалось однозначно определить причину проблемы.",
        }
    }

    /// Рекомендации пользователю (короткие пункты, без секретов).
    pub fn actions_ru(&self) -> &'static [&'static str] {
        match self {
            Self::OkDirect => &["Ничего делать не нужно."],
            Self::DnsFailure => &[
                "Проверьте DNS-серверы и подключение к сети.",
                "Попробуйте включить DNS-щит (DoH).",
            ],
            Self::DnsSpoofed => &[
                "Включите DNS-щит (DoH) и повторите проверку.",
                "Если подмена сохраняется — используйте резервный туннель.",
            ],
            Self::IpBlocked => &[
                "Подключите резервный туннель (VPN/подписка).",
                "Не перебирайте DPI-стратегии: обход по SNI не поможет.",
            ],
            Self::SniReset => &[
                "Запустите подбор DPI-стратегии для сервиса.",
                "При неудаче используйте резервный туннель.",
            ],
            Self::SniTimeout => &[
                "Проверьте, что движок обхода запущен.",
                "Запустите подбор DPI-стратегии для сервиса.",
            ],
            Self::TlsBlocked => &[
                "Проверьте антивирус/прокси и системное время.",
                "Проверьте, не требует ли Wi-Fi авторизации (captive portal).",
            ],
            Self::QuicBlocked => &[
                "Включите политику QUIC «block_udp443».",
                "Повторите проверку YouTube/браузера после переключения.",
            ],
            Self::Ipv6Broken => &["Включите prefer_ipv4 для домена через DNS-щит."],
            Self::CaptivePortal => &[
                "Откройте портал авторизации Wi-Fi и войдите в сеть.",
                "После входа повторите проверку.",
            ],
            Self::GeoOrAuth => &[
                "Это ограничение сайта, а не блокировка DPI — обход не поможет.",
                "Проверьте доступ из другой сети/аккаунта.",
            ],
            Self::Throttled => &[
                "Попробуйте другую стратегию обхода.",
                "Сравните скорость через резервный туннель.",
            ],
            Self::NoInternet => &[
                "Проверьте кабель/Wi-Fi и активный интерфейс.",
                "Проверьте шлюз и DNS-серверы.",
            ],
            Self::EngineFailed => &[
                "Перезапустите службу/движок обхода.",
                "Проверьте журнал и раздел «Диагностика».",
            ],
            Self::Unknown => &[
                "Повторите диагностику.",
                "Проверьте подробности в разделе «Диагностика».",
            ],
        }
    }

    /// Рекомендации в виде структурированных действий для IPC/UI.
    pub fn suggested_actions(&self) -> Vec<SuggestedAction> {
        let kind = match self {
            Self::OkDirect => "none",
            Self::DnsFailure | Self::DnsSpoofed => "enable_dns_guard",
            Self::IpBlocked => "switch_to_backup",
            Self::SniReset | Self::SniTimeout => "pick_for_service",
            Self::TlsBlocked => "check_tls_intercept",
            Self::QuicBlocked => "set_quic_policy",
            Self::Ipv6Broken => "enable_prefer_ipv4",
            Self::CaptivePortal => "open_captive_portal",
            Self::GeoOrAuth => "none",
            Self::Throttled => "pick_for_service",
            Self::NoInternet => "check_link",
            Self::EngineFailed => "restart_engine",
            Self::Unknown => "repeat_diagnose",
        };
        self.actions_ru()
            .iter()
            .enumerate()
            .map(|(index, title)| SuggestedAction {
                id: format!("{}-{}", self.as_str(), index + 1),
                title: (*title).to_owned(),
                kind: kind.to_owned(),
                payload: None,
            })
            .collect()
    }
}

impl fmt::Display for BlockerClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Статус шага диагностики.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Проверка пройдена.
    Pass,
    /// Проверка прошла с замечанием.
    Warn,
    /// Проверка выявила проблему.
    Fail,
    /// Шаг пропущен (неприменим/недоступен).
    #[default]
    Skip,
}

impl StepStatus {
    /// Строковое имя статуса (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }

    /// Русская подпись статуса для человекочитаемого вывода.
    pub fn title_ru(&self) -> &'static str {
        match self {
            Self::Pass => "OK",
            Self::Warn => "ВНИМАНИЕ",
            Self::Fail => "ОШИБКА",
            Self::Skip => "ПРОПУЩЕНО",
        }
    }
}

impl fmt::Display for StepStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Один шаг диагностики (L0–L8, опционально L9 Telegram).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosisStep {
    /// Идентификатор шага (`l0_link`, `l1_internet`, `l2_dns_system`, …).
    pub id: String,
    /// Русское название шага.
    pub title: String,
    /// Статус выполнения.
    #[serde(default)]
    pub status: StepStatus,
    /// Класс проблемы, если шаг её выявил.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<BlockerClass>,
    /// Безопасное описание результата (без URL с токенами/секретов).
    #[serde(default)]
    pub detail: String,
    /// Задержка шага/ответа, мс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
}

/// Рекомендуемое действие по итогам диагностики.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedAction {
    /// Идентификатор действия.
    pub id: String,
    /// Текст действия для пользователя.
    pub title: String,
    /// Машинный вид (`enable_dns_guard`, `pick_for_service`, …).
    pub kind: String,
    /// Необязательный параметр действия (без секретов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
}

/// Элемент доказательной базы (IP/задержка/статус без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Что измерено.
    pub label: String,
    /// Безопасное значение.
    pub value: String,
}

/// Снимок маршрута/обхода на момент диагностики (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteSnapshot {
    /// Runtime-состояние ядра (`off`/`active`/`paused`/`safe_mode`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_state: Option<String>,
    /// Режим пользователя (`auto`/`dpi`/`off`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Активная стратегия DPI (если есть).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_strategy: Option<String>,
    /// Настроена ли подписка VPN.
    pub proxy_configured: bool,
    /// Состояние Telegram-моста (кратко).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_state: Option<String>,
    /// Политика QUIC (`fake`/`block_udp443`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_policy: Option<String>,
    /// Движок обхода в ошибке/не запущен при активном режиме.
    pub engine_failed: bool,
}

/// Полный результат диагностики (ответ IPC `diagnose`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosisReport {
    /// Идентификатор запуска (`diag-<метка времени>`).
    pub id: String,
    /// Цель: `service:<id>` или маскированный URL.
    pub target: String,
    /// Вид цели (`service` или `url`).
    #[serde(default)]
    pub target_kind: String,
    /// Время завершения проверки (RFC3339 UTC).
    pub checked_at: String,
    /// Время начала проверки (RFC3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Снимок маршрута/обхода.
    #[serde(default)]
    pub route: RouteSnapshot,
    /// Пройденные шаги L0–L8 (и L9 для Telegram).
    #[serde(default)]
    pub steps: Vec<DiagnosisStep>,
    /// Итоговый вердикт (класс блокировки).
    pub verdict: BlockerClass,
    /// Готовый текст вердикта для UI (без жаргона).
    pub verdict_text_ru: String,
    /// Рекомендуемые действия.
    #[serde(default)]
    pub actions: Vec<SuggestedAction>,
    /// Доказательства (IP, задержки, статусы) без секретов.
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Тайминги основного HTTP-запроса (`curl -w`), если удалось собрать.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<HttpTimings>,
}

impl DiagnosisReport {
    /// Собирает отчёт с готовыми текстом/действиями для класса `verdict`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_verdict(
        id: impl Into<String>,
        target: impl Into<String>,
        target_kind: impl Into<String>,
        started_at: Option<String>,
        checked_at: impl Into<String>,
        route: RouteSnapshot,
        steps: Vec<DiagnosisStep>,
        verdict: BlockerClass,
        evidence: Vec<Evidence>,
        timings: Option<HttpTimings>,
    ) -> Self {
        Self {
            id: id.into(),
            target: target.into(),
            target_kind: target_kind.into(),
            checked_at: checked_at.into(),
            started_at,
            route,
            steps,
            verdict,
            verdict_text_ru: verdict.verdict_ru().to_owned(),
            actions: verdict.suggested_actions(),
            evidence,
            timings,
        }
    }
}

/// Тип сетевого интерфейса (упрощённо).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    /// Проводной Ethernet.
    Ethernet,
    /// Wi-Fi.
    Wifi,
    /// Прочее (VPN/туннель/виртуальный и т.п.).
    #[default]
    Other,
}

/// Сведения об одном сетевом интерфейсе (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetInterface {
    /// Понятное имя интерфейса (`FriendlyName`).
    pub name: String,
    /// Описание адаптера.
    pub description: String,
    /// Тип интерфейса.
    pub kind: InterfaceKind,
    /// Интерфейс поднят (`IfOperStatusUp`).
    pub up: bool,
    /// IPv4-адреса интерфейса.
    pub ipv4: Vec<String>,
    /// IPv6-адреса интерфейса.
    pub ipv6: Vec<String>,
    /// MTU интерфейса.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// SSID текущей Wi-Fi-сети (только для Wi-Fi).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// SHA-256 BSSID текущей Wi-Fi-сети (`sha256:<hex>`), только для Wi-Fi.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bssid_hash: Option<String>,
    /// LUID интерфейса Windows (для привязки к маршруту/профилю сети).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub luid: Option<u64>,
    /// Длины префиксов IPv4-адресов (параллельно полю `ipv4`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_prefix_lengths: Vec<u8>,
}

/// Сводная сетевая информация хоста (read-only, без изменения системы).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemNetworkInfo {
    /// Список интерфейсов.
    pub interfaces: Vec<NetInterface>,
    /// Шлюзы по умолчанию IPv4.
    pub default_gateways_v4: Vec<String>,
    /// Шлюзы по умолчанию IPv6.
    pub default_gateways_v6: Vec<String>,
    /// DNS-серверы IPv4 активных адаптеров.
    pub dns_servers_v4: Vec<String>,
    /// DNS-серверы IPv6 активных адаптеров.
    pub dns_servers_v6: Vec<String>,
    /// OUI (`aa-bb-cc`) MAC-адреса шлюза IPv4 по ARP-таблице, если известен.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_oui_v4: Option<String>,
    /// LUID интерфейса основного маршрута IPv4 по умолчанию.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_route_luid_v4: Option<u64>,
}

impl SystemNetworkInfo {
    /// Есть ли поднятый интерфейс с хотя бы одним IP-адресом.
    pub fn has_up_interface(&self) -> bool {
        self.interfaces
            .iter()
            .any(|iface| iface.up && (!iface.ipv4.is_empty() || !iface.ipv6.is_empty()))
    }

    /// Имена поднятых интерфейсов.
    pub fn up_interface_names(&self) -> Vec<&str> {
        self.interfaces
            .iter()
            .filter(|iface| iface.up)
            .map(|iface| iface.name.as_str())
            .collect()
    }

    /// Первый шлюз по умолчанию IPv4 (если есть).
    pub fn primary_gateway_v4(&self) -> Option<&str> {
        self.default_gateways_v4.first().map(String::as_str)
    }

    /// Первый шлюз по умолчанию IPv6 (если есть).
    pub fn primary_gateway_v6(&self) -> Option<&str> {
        self.default_gateways_v6.first().map(String::as_str)
    }
}

/// Форматирует момент времени в RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) без внешних крейтов.
pub fn format_rfc3339_utc(time: SystemTime) -> String {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    };
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Перевод числа дней от 1970-01-01 в григорианскую дату (алгоритм Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn blocker_class_serde_names_and_texts() {
        let cases = [
            (BlockerClass::OkDirect, "ok_direct"),
            (BlockerClass::DnsFailure, "dns_failure"),
            (BlockerClass::DnsSpoofed, "dns_spoofed"),
            (BlockerClass::IpBlocked, "ip_blocked"),
            (BlockerClass::SniReset, "sni_reset"),
            (BlockerClass::SniTimeout, "sni_timeout"),
            (BlockerClass::TlsBlocked, "tls_blocked"),
            (BlockerClass::QuicBlocked, "quic_blocked"),
            (BlockerClass::Ipv6Broken, "ipv6_broken"),
            (BlockerClass::CaptivePortal, "captive_portal"),
            (BlockerClass::GeoOrAuth, "geo_or_auth"),
            (BlockerClass::Throttled, "throttled"),
            (BlockerClass::NoInternet, "no_internet"),
            (BlockerClass::EngineFailed, "engine_failed"),
            (BlockerClass::Unknown, "unknown"),
        ];
        for (class, name) in cases {
            assert_eq!(serde_json::to_value(class).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<BlockerClass>(json!(name)).unwrap(),
                class
            );
            assert_eq!(class.as_str(), name);
            assert!(!class.title_ru().is_empty());
            assert!(!class.verdict_ru().is_empty());
            let actions = class.suggested_actions();
            assert!(!actions.is_empty(), "нет рекомендаций для {name}");
            assert!(actions
                .iter()
                .all(|action| !action.title.is_empty() && !action.kind.is_empty()));
            assert_eq!(actions.len(), class.actions_ru().len());
        }
        assert_eq!(BlockerClass::default(), BlockerClass::Unknown);
    }

    #[test]
    fn report_roundtrip_and_old_json_without_optional_fields() {
        let report = DiagnosisReport::from_verdict(
            "diag-1",
            "service:youtube",
            "service",
            Some("2026-12-31T10:00:00Z".to_owned()),
            "2026-12-31T10:00:02Z",
            RouteSnapshot {
                core_state: Some("active".to_owned()),
                mode: Some("auto".to_owned()),
                active_strategy: Some("general".to_owned()),
                ..RouteSnapshot::default()
            },
            vec![DiagnosisStep {
                id: "l0_link".to_owned(),
                title: "Локальная сеть".to_owned(),
                status: StepStatus::Pass,
                class: None,
                detail: "интерфейс Wi-Fi поднят".to_owned(),
                latency_ms: Some(3),
            }],
            BlockerClass::OkDirect,
            vec![Evidence {
                label: "DNS".to_owned(),
                value: "192.0.2.1".to_owned(),
            }],
            Some(HttpTimings {
                total_ms: Some(95),
                ..HttpTimings::default()
            }),
        );
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["verdict"], "ok_direct");
        assert_eq!(value["steps"][0]["status"], "pass");
        assert_eq!(value["timings"]["total_ms"], 95);
        let back: DiagnosisReport = serde_json::from_value(value).unwrap();
        assert_eq!(back, report);

        // Минимальный старый JSON (без опциональных полей) валиден.
        let minimal: DiagnosisReport = serde_json::from_value(json!({
            "id": "diag-2",
            "target": "https://example.com",
            "checked_at": "2026-12-31T10:00:00Z",
            "verdict": "unknown",
            "verdict_text_ru": "?"
        }))
        .unwrap();
        assert_eq!(minimal.target_kind, "");
        assert!(minimal.steps.is_empty());
        assert!(minimal.evidence.is_empty());
        assert!(minimal.timings.is_none());
    }

    #[test]
    fn network_info_helpers() {
        let info = SystemNetworkInfo {
            interfaces: vec![
                NetInterface {
                    name: "Wi-Fi".to_owned(),
                    kind: InterfaceKind::Wifi,
                    up: true,
                    ipv4: vec!["192.168.1.5".to_owned()],
                    mtu: Some(1500),
                    ssid: Some("Home".to_owned()),
                    bssid_hash: Some("sha256:abc".to_owned()),
                    ..NetInterface::default()
                },
                NetInterface {
                    name: "Ethernet".to_owned(),
                    kind: InterfaceKind::Ethernet,
                    up: false,
                    ..NetInterface::default()
                },
            ],
            default_gateways_v4: vec!["192.168.1.1".to_owned()],
            ..SystemNetworkInfo::default()
        };
        assert!(info.has_up_interface());
        assert_eq!(info.up_interface_names(), vec!["Wi-Fi"]);
        assert_eq!(info.primary_gateway_v4(), Some("192.168.1.1"));
        assert_eq!(info.primary_gateway_v6(), None);
        let value = serde_json::to_value(&info).unwrap();
        assert_eq!(value["interfaces"][0]["kind"], "wifi");
        let back: SystemNetworkInfo = serde_json::from_value(value).unwrap();
        assert_eq!(back, info);
    }

    #[test]
    fn step_status_serde_and_time_format() {
        for (status, name) in [
            (StepStatus::Pass, "pass"),
            (StepStatus::Warn, "warn"),
            (StepStatus::Fail, "fail"),
            (StepStatus::Skip, "skip"),
        ] {
            assert_eq!(serde_json::to_value(status).unwrap(), json!(name));
            assert_eq!(
                serde_json::from_value::<StepStatus>(json!(name)).unwrap(),
                status
            );
        }
        assert_eq!(
            format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(1_798_365_600)),
            "2026-12-27T10:00:00Z"
        );
        assert_eq!(format_rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
    }
}
