//! Вспомогательные функции форматирования времени (UTC, RFC3339) без внешних крейтов.

use std::time::{SystemTime, UNIX_EPOCH};

/// Разбивает Unix-время в секундах на дату/время UTC.
fn civil_parts(seconds: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let hour = (seconds_of_day / 3600) as u32;
    let minute = ((seconds_of_day % 3600) / 60) as u32;
    let second = (seconds_of_day % 60) as u32;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute, second)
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

fn unix_seconds(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_millis()),
        Err(error) => (-(error.duration().as_secs() as i64), 0),
    }
}

/// Форматирует момент времени в RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339(time: SystemTime) -> String {
    let (seconds, _millis) = unix_seconds(time);
    let (year, month, day, hour, minute, second) = civil_parts(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Форматирует момент времени для строки лога: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn format_log_timestamp(time: SystemTime) -> String {
    let (seconds, millis) = unix_seconds(time);
    let (year, month, day, hour, minute, second) = civil_parts(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Компактная метка времени для имени файла отчёта: `YYYYMMDD-HHMMSS`.
pub fn format_file_timestamp(time: SystemTime) -> String {
    let (seconds, _millis) = unix_seconds(time);
    let (year, month, day, hour, minute, second) = civil_parts(seconds);
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn known_timestamps() {
        let t = UNIX_EPOCH + Duration::from_secs(1_798_365_600);
        assert_eq!(format_rfc3339(t), "2026-12-27T10:00:00Z");
        assert_eq!(format_log_timestamp(t), "2026-12-27T10:00:00.000Z");
        assert_eq!(format_file_timestamp(t), "20261227-100000");
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let with_millis = t + Duration::from_millis(123);
        assert_eq!(
            format_log_timestamp(with_millis),
            "2026-12-27T10:00:00.123Z"
        );
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_rfc3339(leap), "2000-02-29T00:00:00Z");
    }
}
