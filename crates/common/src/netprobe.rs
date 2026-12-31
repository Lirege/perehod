//! Сетевые зонды M6.1 (T6.1.4): PMTU, трассировка маршрута и Wi‑Fi-метрики.
//!
//! Модуль чистый: без I/O, сети и WinAPI. Здесь лежат общие типы и контракты
//! бэкендов ([`PmtuBackend`], [`TracerouteBackend`], [`WifiInfo`]), а также
//! чистые помощники для Wi‑Fi (частота → диапазон/канал, скорость линка).
//! Алгоритмы (бинарный поиск PMTU, разбор `tracert -d`, сборка [`MtuResult`] и
//! [`RouteResult`]) — в `perehod_core::netprobe`; системные реализации —
//! в `perehod_win::netdiag` (`SystemPmtuBackend`, `SystemTracerouteBackend`,
//! `wifi_info`).
//!
//! [`MtuResult`]: perehod_common::metrics::MtuResult
//! [`RouteResult`]: perehod_common::metrics::RouteResult

use serde::{Deserialize, Serialize};

/// Накладные расходы IPv4 + ICMP echo (20 + 8 байт) при пересчёте
/// payload `ping -f -l` ↔ PMTU/MTU.
pub const IPV4_PMTU_OVERHEAD: u32 = 28;
/// Минимальный допустимый PMTU (IPv6-минимум, ниже не опускаемся).
pub const MIN_PMTU_BYTES: u32 = 1280;
/// Максимальный разумный PMTU для пробы (jumbo-кадры, байт).
pub const MAX_PMTU_BYTES: u32 = 9000;

/// Метрики текущего Wi‑Fi-подключения (read-only, без открытого MAC BSSID).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WifiInfo {
    /// Имя Wi‑Fi сети (SSID, UTF-8 lossy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// Хэш BSSID `sha256:<hex>` (MAC роутера в открытом виде не хранится).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bssid_hash: Option<String>,
    /// Качество сигнала 0..=100 %.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_percent: Option<u8>,
    /// Диапазон, ГГц: 2.4, 5.0 или 6.0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band_ghz: Option<f64>,
    /// Номер канала (2.4: 1–14, 5: 32–177, 6: 1–233).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<u32>,
    /// Скорость линка (max rx/tx), Мбит/с (округление до целого).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_speed_mbps: Option<u32>,
}

/// Переводит центральную частоту канала WLAN (кГц) в `(диапазон ГГц, канал)`.
///
/// Диапазоны: 2.4 ГГц — 2400..=2500 МГц (`2412 → канал 1`, `2437 → 6`,
/// `2484 → 14`), 5 ГГц — 5150..=5895 МГц (`5180 → 36`, `5745 → 149`),
/// 6 ГГц — 5925..=7125 МГц (`5955 → 1`). Неизвестная частота → `(None, None)`.
pub fn wifi_band_channel_from_khz(freq_khz: u32) -> (Option<f64>, Option<u32>) {
    let mhz = freq_khz / 1000;
    if (2400..=2500).contains(&mhz) {
        let channel = if mhz == 2484 {
            Some(14)
        } else if mhz >= 2412 {
            Some((mhz - 2407) / 5)
        } else {
            None
        };
        (Some(2.4), channel)
    } else if (5150..=5895).contains(&mhz) {
        (Some(5.0), Some((mhz - 5000) / 5))
    } else if (5925..=7125).contains(&mhz) {
        let channel = if mhz < 5955 {
            Some(1)
        } else {
            Some((mhz - 5950) / 5)
        };
        (Some(6.0), channel)
    } else {
        (None, None)
    }
}

/// Скорость линка Wi‑Fi в Мбит/с по `ulRxRate`/`ulTxRate` (кбит/с, WLAN API).
///
/// Берёт максимум из Rx/Tx, округляет до ближайшего Мбит/с; `0` → `None`.
pub fn wifi_link_speed_mbps(rx_kbps: u32, tx_kbps: u32) -> Option<u32> {
    let best = rx_kbps.max(tx_kbps);
    if best == 0 {
        None
    } else {
        Some((best.saturating_add(500) / 1000).max(1))
    }
}

/// Контракт PMTU-зонда (реализация — `win::netdiag::SystemPmtuBackend`, в
/// тестах — mock без сети).
pub trait PmtuBackend {
    /// Проверяет, проходит ли IPv4 ICMP echo с флагом DF и payload
    /// `payload_bytes` байт (без 28 байт IP+ICMP) до `host` за `timeout_ms`.
    ///
    /// `Ok(true)` — ответ получен (пакет прошёл); `Ok(false)` — не прошёл
    /// (фрагментация запрещена/таймаут/нет ответа); `Err` — проба невозможна
    /// (например, `ping.exe` недоступен).
    fn probe_icmp_df(
        &mut self,
        host: &str,
        payload_bytes: u32,
        timeout_ms: u32,
    ) -> Result<bool, String>;
}

/// Контракт трассировки маршрута (реализация — `win::netdiag::
/// SystemTracerouteBackend`, в тестах — mock).
pub trait TracerouteBackend {
    /// Возвращает сырой вывод `tracert -d` (русский/английский) для `target`
    /// с ограничением числа хопов и таймаута одного хопа.
    fn tracert(
        &mut self,
        target: &str,
        max_hops: u8,
        hop_timeout_ms: u32,
    ) -> Result<String, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_band_channel_table() {
        let cases: [(u32, Option<f64>, Option<u32>); 16] = [
            (2_412_000, Some(2.4), Some(1)),
            (2_437_000, Some(2.4), Some(6)),
            (2_462_000, Some(2.4), Some(11)),
            (2_472_000, Some(2.4), Some(13)),
            (2_484_000, Some(2.4), Some(14)),
            (5_180_000, Some(5.0), Some(36)),
            (5_200_000, Some(5.0), Some(40)),
            (5_745_000, Some(5.0), Some(149)),
            (5_825_000, Some(5.0), Some(165)),
            (5_955_000, Some(6.0), Some(1)),
            (5_975_000, Some(6.0), Some(5)),
            (7_115_000, Some(6.0), Some(233)),
            (2_412_000 - 50_000, None, None),
            (0, None, None),
            (3_700_000, None, None),
            (8_000_000, None, None),
        ];
        for (khz, band, channel) in cases {
            assert_eq!(
                wifi_band_channel_from_khz(khz),
                (band, channel),
                "freq_khz={khz}"
            );
        }
        // Нижняя граница 6 ГГц (5925 МГц) относится к 6 ГГц, канал 1.
        assert_eq!(wifi_band_channel_from_khz(5_925_000), (Some(6.0), Some(1)));
        // Края 2.4 ГГц ниже 2412 не дают канала.
        assert_eq!(wifi_band_channel_from_khz(2_400_000), (Some(2.4), None));
    }

    #[test]
    fn wifi_link_speed_rounding() {
        assert_eq!(wifi_link_speed_mbps(0, 0), None);
        assert_eq!(wifi_link_speed_mbps(866_700, 0), Some(867));
        assert_eq!(wifi_link_speed_mbps(0, 144_400), Some(144));
        assert_eq!(wifi_link_speed_mbps(433_300, 433_300), Some(433));
        assert_eq!(wifi_link_speed_mbps(1, 0), Some(1));
    }

    #[test]
    fn wifi_info_partial_json_and_roundtrip() {
        let empty: WifiInfo = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, WifiInfo::default());
        let info = WifiInfo {
            ssid: Some("HomeNet".into()),
            bssid_hash: Some("sha256:abcd".into()),
            signal_percent: Some(82),
            band_ghz: Some(5.0),
            channel: Some(36),
            link_speed_mbps: Some(867),
        };
        let value = serde_json::to_value(&info).unwrap();
        assert_eq!(value["ssid"], "HomeNet");
        assert_eq!(value["signal_percent"], 82);
        assert_eq!(value["band_ghz"], 5.0);
        assert_eq!(value["channel"], 36);
        assert_eq!(value["link_speed_mbps"], 867);
        assert_eq!(serde_json::from_value::<WifiInfo>(value).unwrap(), info);
    }
}
