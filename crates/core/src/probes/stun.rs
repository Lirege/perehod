//! STUN (RFC 5389) Binding Request/Response: построение запроса и разбор ответа.
//!
//! Используется пробой `udp_stun` для оценки доступности UDP/STUN (голос Discord).
//! Транспорт передаёт сырые байты, поэтому формирование запроса и валидация ответа
//! тестируются без сети.
//!
//! Формат заголовка (20 байт): message type (u16 BE), message length (u16 BE),
//! magic cookie `0x2112A442` (u32 BE), transaction id (12 байт). Binding Request —
//! тип `0x0001`, без атрибутов (length = 0); Binding Success Response — `0x0101`.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Длина заголовка STUN-сообщения, байт.
pub const STUN_HEADER_LEN: usize = 20;
/// Длина transaction id, байт.
pub const STUN_TXID_LEN: usize = 12;
/// Magic cookie RFC 5389 (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// Message type: Binding Request (`0x0001`).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
/// Message type: Binding Success Response (`0x0101`).
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;

static TXID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ошибка разбора STUN-ответа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunError {
    /// Пакет короче заголовка STUN (20 байт).
    TooShort,
    /// Тип сообщения не Binding Success Response (`0x0101`).
    NotBindingSuccess {
        /// Фактический тип сообщения из заголовка.
        message_type: u16,
    },
    /// Неверный magic cookie.
    BadMagicCookie,
    /// Длина из заголовка не согласуется с фактическим размером пакета.
    LengthMismatch,
    /// Transaction id ответа не совпадает с отправленным запросом.
    TransactionIdMismatch,
}

impl fmt::Display for StunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("STUN-пакет короче заголовка"),
            Self::NotBindingSuccess { message_type } => {
                write!(f, "неожиданный тип STUN-сообщения: 0x{message_type:04x}")
            }
            Self::BadMagicCookie => f.write_str("неверный magic cookie STUN"),
            Self::LengthMismatch => f.write_str("длина STUN-сообщения не согласуется с пакетом"),
            Self::TransactionIdMismatch => f.write_str("transaction id STUN не совпадает"),
        }
    }
}

impl std::error::Error for StunError {}

/// Генерирует transaction id (12 байт) для STUN-запроса.
///
/// Используются `RandomState` стандартной библиотеки (ключи инициализируются ОС при
/// старте процесса), счётчик и время; криптостойкость не требуется — id нужен для
/// сопоставления запроса и ответа и защиты от случайного совпадения.
pub fn random_transaction_id() -> [u8; STUN_TXID_LEN] {
    let counter = TXID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let state = RandomState::new();
    let mut first = state.build_hasher();
    counter.hash(&mut first);
    nanos.hash(&mut first);
    let high = first.finish();
    let mut second = state.build_hasher();
    high.hash(&mut second);
    nanos.rotate_left(32).hash(&mut second);
    let low = second.finish();
    let mut txid = [0u8; STUN_TXID_LEN];
    txid[..8].copy_from_slice(&high.to_be_bytes());
    txid[8..].copy_from_slice(&low.to_be_bytes()[..4]);
    txid
}

/// Строит STUN Binding Request (20 байт) с заданным transaction id.
pub fn build_stun_binding_request(txid: &[u8; STUN_TXID_LEN]) -> [u8; STUN_HEADER_LEN] {
    let mut packet = [0u8; STUN_HEADER_LEN];
    packet[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    packet[8..STUN_HEADER_LEN].copy_from_slice(txid);
    packet
}

/// Строит Binding Request со случайным transaction id; возвращает (пакет, id).
pub fn build_stun_binding_request_random() -> ([u8; STUN_HEADER_LEN], [u8; STUN_TXID_LEN]) {
    let txid = random_transaction_id();
    (build_stun_binding_request(&txid), txid)
}

/// Строит минимальный Binding Success Response (20 байт, без атрибутов) для `txid`.
///
/// Используется в mock-транспорте и тестах; боевой парсер принимает и ответы
/// с атрибутами (например, XOR-MAPPED-ADDRESS).
pub fn build_stun_binding_success_response(txid: &[u8; STUN_TXID_LEN]) -> [u8; STUN_HEADER_LEN] {
    let mut packet = [0u8; STUN_HEADER_LEN];
    packet[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    packet[8..STUN_HEADER_LEN].copy_from_slice(txid);
    packet
}

/// Проверяет, что пакет — Binding Success Response на запрос с `expected_txid`.
///
/// Проверяются: минимальная длина 20 байт, тип `0x0101`, magic cookie, transaction id
/// и согласованность поля length с фактическим размером пакета (length кратен 4 и
/// `20 + length <= packet.len()`; атрибуты после заголовка допускаются).
pub fn parse_stun_binding_success(
    packet: &[u8],
    expected_txid: &[u8; STUN_TXID_LEN],
) -> Result<(), StunError> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(StunError::TooShort);
    }
    let message_type = u16::from_be_bytes([packet[0], packet[1]]);
    if message_type != STUN_BINDING_SUCCESS {
        return Err(StunError::NotBindingSuccess { message_type });
    }
    let declared_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if declared_len % 4 != 0 || STUN_HEADER_LEN + declared_len > packet.len() {
        return Err(StunError::LengthMismatch);
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunError::BadMagicCookie);
    }
    if packet[8..STUN_HEADER_LEN] != expected_txid[..] {
        return Err(StunError::TransactionIdMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_layout() {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let packet = build_stun_binding_request(&txid);
        assert_eq!(packet.len(), STUN_HEADER_LEN);
        assert_eq!(&packet[0..2], &[0x00, 0x01]);
        assert_eq!(&packet[2..4], &[0x00, 0x00]);
        assert_eq!(&packet[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&packet[8..20], &txid);
        assert_eq!(
            u16::from_be_bytes([packet[0], packet[1]]),
            STUN_BINDING_REQUEST
        );
        assert_eq!(
            u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
            STUN_MAGIC_COOKIE
        );
    }

    #[test]
    fn random_request_has_matching_txid_and_differs_between_calls() {
        let (first, first_txid) = build_stun_binding_request_random();
        let (second, second_txid) = build_stun_binding_request_random();
        assert_eq!(first.len(), STUN_HEADER_LEN);
        assert_eq!(&first[8..20], &first_txid);
        assert_eq!(&second[8..20], &second_txid);
        assert_ne!(first_txid, second_txid);
    }

    #[test]
    fn success_response_without_attributes_parses() {
        let txid = [7u8; STUN_TXID_LEN];
        let response = build_stun_binding_success_response(&txid);
        assert_eq!(parse_stun_binding_success(&response, &txid), Ok(()));
    }

    #[test]
    fn success_response_with_attributes_parses() {
        let txid = [9u8; STUN_TXID_LEN];
        let mut packet = build_stun_binding_success_response(&txid).to_vec();
        // Атрибут XOR-MAPPED-ADDRESS: type 0x0020, length 4, value 4 байта.
        let attribute: [u8; 8] = [0x00, 0x20, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF];
        packet.extend_from_slice(&attribute);
        packet[2..4].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(parse_stun_binding_success(&packet, &txid), Ok(()));
        // Лишние байты сверх заявленной длины не мешают разбору заголовка.
        packet.extend_from_slice(&[0u8; 4]);
        assert_eq!(parse_stun_binding_success(&packet, &txid), Ok(()));
    }

    #[test]
    fn parse_rejects_invalid_packets() {
        let txid = [3u8; STUN_TXID_LEN];
        let valid = build_stun_binding_success_response(&txid);

        assert_eq!(
            parse_stun_binding_success(&valid[..19], &txid),
            Err(StunError::TooShort)
        );
        assert_eq!(
            parse_stun_binding_success(&[], &txid),
            Err(StunError::TooShort)
        );

        let mut success = valid.to_vec();
        success[1] = 0x11; // 0x0111 — не Binding Success
        assert_eq!(
            parse_stun_binding_success(&success, &txid),
            Err(StunError::NotBindingSuccess {
                message_type: 0x0111
            })
        );

        let mut bad_cookie = valid;
        bad_cookie[4] = 0x00;
        assert_eq!(
            parse_stun_binding_success(&bad_cookie, &txid),
            Err(StunError::BadMagicCookie)
        );

        let mut wrong_txid = valid;
        wrong_txid[19] ^= 0xFF;
        assert_eq!(
            parse_stun_binding_success(&wrong_txid, &txid),
            Err(StunError::TransactionIdMismatch)
        );

        let mut bad_length = valid.to_vec();
        bad_length[2..4].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(
            parse_stun_binding_success(&bad_length, &txid),
            Err(StunError::LengthMismatch)
        );

        let mut unaligned_length = valid.to_vec();
        unaligned_length[2..4].copy_from_slice(&2u16.to_be_bytes());
        unaligned_length.extend_from_slice(&[0u8; 2]);
        assert_eq!(
            parse_stun_binding_success(&unaligned_length, &txid),
            Err(StunError::LengthMismatch)
        );
    }
}
