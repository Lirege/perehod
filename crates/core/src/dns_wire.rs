//! DNS wire-формат (RFC 1035) для DoH-клиента и DNS-бенчмарка M6.1 (T6.1.5):
//! кодирование запроса (`A`/`AAAA`), разбор ответа с поддержкой сжатия имён
//! (compression pointers), защита от петель/выхода за границы и ошибки без
//! паник на мусоре.
//!
//! Поддерживаются записи `A` (1), `AAAA` (28), `CNAME` (5); прочие типы
//! сохраняются как [`DnsRdata::Other`]. RCODE и флаг `TC` (truncated)
//! разбираются; `QR=0` (не ответ) — ошибка [`DnsWireError::NotResponse`].
//!
//! # Ограничения безопасности
//!
//! - длины имён/меток проверяются (≤ 255/63), указатели — в пределах пакета,
//!   число переходов по указателям ограничено [`MAX_DNS_POINTER_JUMPS`] с
//!   обнаружением циклов (`PointerLoop`);
//! - количество вопросов/ответов ограничено [`MAX_DNS_RECORDS`];
//! - `rdlength` и границы `rdata` проверяются на переполнение и выход за пакет;
//! - на любом мусоре возвращается ошибка [`DnsWireError`], паники исключены.

use std::net::{Ipv4Addr, Ipv6Addr};

use perehod_common::dns::DnsQueryType;
use thiserror::Error;

/// Длина заголовка DNS-пакета, байт.
pub const DNS_HEADER_LEN: usize = 12;
/// Тип записи `A` (IPv4).
pub const DNS_TYPE_A: u16 = 1;
/// Тип записи `CNAME`.
pub const DNS_TYPE_CNAME: u16 = 5;
/// Тип записи `AAAA` (IPv6).
pub const DNS_TYPE_AAAA: u16 = 28;
/// Класс `IN` (Internet).
pub const DNS_CLASS_IN: u16 = 1;
/// Бит `QR` флагов (1 — ответ).
pub const DNS_FLAG_QR: u16 = 0x8000;
/// Бит `TC` флагов (truncated).
pub const DNS_FLAG_TC: u16 = 0x0200;
/// Бит `RD` флагов (recursion desired).
pub const DNS_FLAG_RD: u16 = 0x0100;
/// Бит `RA` флагов (recursion available).
pub const DNS_FLAG_RA: u16 = 0x0080;
/// Бит `AA` флагов (authoritative answer).
pub const DNS_FLAG_AA: u16 = 0x0400;
/// Тип записи `OPT` (EDNS0, RFC 6891).
pub const DNS_TYPE_OPT: u16 = 41;
/// RCODE `NOERROR`.
pub const DNS_RCODE_NOERROR: u8 = 0;
/// RCODE `FORMERR`.
pub const DNS_RCODE_FORMERR: u8 = 1;
/// RCODE `SERVFAIL`.
pub const DNS_RCODE_SERVFAIL: u8 = 2;
/// RCODE `NXDOMAIN`.
pub const DNS_RCODE_NXDOMAIN: u8 = 3;
/// RCODE `NOTIMP`.
pub const DNS_RCODE_NOTIMP: u8 = 4;
/// RCODE `REFUSED`.
pub const DNS_RCODE_REFUSED: u8 = 5;
/// Максимальный размер UDP-полезной нагрузки EDNS0, который мы анонсируем.
pub const MAX_EDNS_UDP_SIZE: u16 = 1232;
/// Максимальная длина доменного имени в wire-формате, байт.
pub const MAX_DNS_NAME_LEN: usize = 255;
/// Максимальное число переходов по compression pointers при разборе имени.
pub const MAX_DNS_POINTER_JUMPS: usize = 32;
/// Максимальное число вопросов/ответов, которое разбирает парсер.
pub const MAX_DNS_RECORDS: usize = 512;

/// Ошибка кодирования/разбора DNS wire-пакета (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DnsWireError {
    /// Пакет короче DNS-заголовка (12 байт).
    #[error("DNS-пакет короче заголовка")]
    TooShort,
    /// Пакет не является ответом (`QR = 0`).
    #[error("DNS-пакет не является ответом")]
    NotResponse,
    /// Пакет обрезан (не хватает байт вопроса/ответа/rdata).
    #[error("DNS-пакет обрезан")]
    Truncated,
    /// Указатель сжатия за пределами пакета.
    #[error("некорректный указатель сжатия DNS")]
    BadPointer,
    /// Цикл или слишком длинная цепочка указателей сжатия.
    #[error("петля указателей сжатия DNS")]
    PointerLoop,
    /// Некорректная метка (зарезервированный тип/недопустимые байты).
    #[error("некорректная метка DNS")]
    InvalidLabel,
    /// Некорректное имя (слишком длинное и т.п.).
    #[error("некорректное имя DNS")]
    InvalidName,
    /// Некорректное имя хоста для запроса.
    #[error("некорректное имя хоста для DNS-запроса")]
    InvalidHost,
    /// Слишком много вопросов/ответов для разбора.
    #[error("слишком много записей DNS")]
    TooManyRecords,
    /// Некорректные данные записи (`rdlength` не соответствует типу).
    #[error("некорректные данные записи DNS")]
    BadRdata,
    /// Пакет не является запросом (`QR = 1`).
    #[error("DNS-пакет не является запросом")]
    NotQuery,
    /// Некорректное число вопросов (`QDCOUNT != 1`).
    #[error("некорректное число вопросов DNS")]
    InvalidQuestion,
}

/// Кодирует DNS-запрос с ID = 0 (RFC 8484: ID 0 удобен для DoH-кэширования) и
/// `RD = 1`, `QDCOUNT = 1`, один вопрос `QNAME/QTYPE/IN`.
pub fn encode_query(host: &str, qtype: DnsQueryType) -> Result<Vec<u8>, DnsWireError> {
    encode_query_with_id(0, host, qtype)
}

/// Кодирует DNS-запрос с заданным ID (для проверки эха ID в ответе).
pub fn encode_query_with_id(
    id: u16,
    host: &str,
    qtype: DnsQueryType,
) -> Result<Vec<u8>, DnsWireError> {
    let mut out = Vec::with_capacity(32 + host.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&DNS_FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(host, &mut out)?;
    out.extend_from_slice(&qtype.qtype().to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(out)
}

fn encode_name(host: &str, out: &mut Vec<u8>) -> Result<(), DnsWireError> {
    if host.is_empty() || host != host.trim() {
        return Err(DnsWireError::InvalidHost);
    }
    if !host.is_ascii() || host.contains("://") {
        return Err(DnsWireError::InvalidHost);
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 {
        return Err(DnsWireError::InvalidHost);
    }
    let mut wire_len = 1usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsWireError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(DnsWireError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DnsWireError::InvalidHost);
        }
        wire_len += 1 + label.len();
        if wire_len > MAX_DNS_NAME_LEN {
            return Err(DnsWireError::InvalidHost);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Разобранный DNS-запрос (локальный резолвер DNS-щита).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsQuestion {
    /// Идентификатор запроса.
    pub id: u16,
    /// Флаги заголовка запроса.
    pub flags: u16,
    /// Имя из вопроса (`QNAME`, без точки в конце).
    pub name: String,
    /// Тип записи (`QTYPE`).
    pub qtype: u16,
    /// Класс записи (`QCLASS`).
    pub qclass: u16,
    /// Сырые байты вопроса из запроса (имя + QTYPE + QCLASS) для эха.
    pub raw_question: Vec<u8>,
    /// Размер UDP-полезной нагрузки из EDNS OPT (если был), 512..=1232.
    pub edns_udp_size: Option<u16>,
}

impl DnsQuestion {
    /// Код операции (`OPCODE`, биты 11..14 заголовка).
    pub fn opcode(&self) -> u8 {
        u8::try_from((self.flags >> 11) & 0x0F).unwrap_or(0)
    }

    /// Установлен ли флаг `RD` (recursion desired).
    pub fn recursion_desired(&self) -> bool {
        self.flags & DNS_FLAG_RD != 0
    }
}

/// Разбирает DNS-запрос (`QR = 0`, `QDCOUNT = 1`) с защитой от мусора и
/// петель; при наличии EDNS0 OPT находит размер UDP-полезной нагрузки.
pub fn parse_query(packet: &[u8]) -> Result<DnsQuestion, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::TooShort);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & DNS_FLAG_QR != 0 {
        return Err(DnsWireError::NotQuery);
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount != 1 {
        return Err(DnsWireError::InvalidQuestion);
    }
    if usize::from(ancount) > MAX_DNS_RECORDS
        || usize::from(nscount) > MAX_DNS_RECORDS
        || usize::from(arcount) > MAX_DNS_RECORDS
    {
        return Err(DnsWireError::TooManyRecords);
    }
    let (name, mut pos) = read_name(packet, DNS_HEADER_LEN)?;
    let q_end = pos.checked_add(4).ok_or(DnsWireError::Truncated)?;
    if q_end > packet.len() {
        return Err(DnsWireError::Truncated);
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    let raw_question = packet[DNS_HEADER_LEN..q_end].to_vec();
    pos = q_end;
    for _ in 0..usize::from(ancount) + usize::from(nscount) {
        let (_, next) = read_name(packet, pos)?;
        pos = next;
        let fixed_end = pos.checked_add(10).ok_or(DnsWireError::Truncated)?;
        if fixed_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        pos = fixed_end
            .checked_add(rdlen)
            .ok_or(DnsWireError::Truncated)?;
        if pos > packet.len() {
            return Err(DnsWireError::Truncated);
        }
    }
    let mut edns_udp_size: Option<u16> = None;
    for _ in 0..usize::from(arcount) {
        let (_, next) = read_name(packet, pos)?;
        pos = next;
        let fixed_end = pos.checked_add(10).ok_or(DnsWireError::Truncated)?;
        if fixed_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let class = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        let rdata_end = fixed_end
            .checked_add(rdlen)
            .ok_or(DnsWireError::Truncated)?;
        if rdata_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        if rtype == DNS_TYPE_OPT && edns_udp_size.is_none() {
            edns_udp_size = Some(class.clamp(512, MAX_EDNS_UDP_SIZE));
        }
        pos = rdata_end;
    }
    Ok(DnsQuestion {
        id,
        flags,
        name,
        qtype,
        qclass,
        raw_question,
        edns_udp_size,
    })
}

/// Кодирует DNS-ответ на `request` с тем же ID/вопросом, RCODE и записями
/// ответа (A/AAAA/CNAME; записи `Other` пропускаются). `truncated` выставляет
/// флаг `TC`. При наличии EDNS OPT в запросе добавляет минимальный OPT
/// (payload 1232, без опций).
pub fn encode_response(
    request: &DnsQuestion,
    rcode: u8,
    answers: &[DnsAnswer],
    truncated: bool,
) -> Result<Vec<u8>, DnsWireError> {
    let encodable: Vec<&DnsAnswer> = answers
        .iter()
        .filter(|answer| !matches!(answer.rdata, DnsRdata::Other))
        .collect();
    if encodable.len() > MAX_DNS_RECORDS * 4 {
        return Err(DnsWireError::TooManyRecords);
    }
    let mut out = Vec::with_capacity(64 + request.raw_question.len() + encodable.len() * 24);
    let opcode_bits = request.flags & 0x7800;
    let mut flags = DNS_FLAG_QR | opcode_bits | DNS_FLAG_RA | u16::from(rcode & 0x0F);
    if request.flags & DNS_FLAG_RD != 0 {
        flags |= DNS_FLAG_RD;
    }
    if truncated {
        flags |= DNS_FLAG_TC;
    }
    out.extend_from_slice(&request.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let ancount = u16::try_from(encodable.len()).map_err(|_| DnsWireError::TooManyRecords)?;
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let include_opt = request.edns_udp_size.is_some();
    out.extend_from_slice(&(if include_opt { 1u16 } else { 0u16 }).to_be_bytes());
    if request.raw_question.is_empty() {
        encode_name(&request.name, &mut out)?;
        out.extend_from_slice(&request.qtype.to_be_bytes());
        out.extend_from_slice(&request.qclass.to_be_bytes());
    } else {
        out.extend_from_slice(&request.raw_question);
    }
    for answer in encodable {
        if answer.name.eq_ignore_ascii_case(&request.name) && !request.raw_question.is_empty() {
            out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        } else {
            encode_name_lenient(&answer.name, &mut out)?;
        }
        out.extend_from_slice(&answer.rtype.to_be_bytes());
        out.extend_from_slice(&answer.class.to_be_bytes());
        out.extend_from_slice(&answer.ttl.to_be_bytes());
        let rdlen_pos = out.len();
        out.extend_from_slice(&0u16.to_be_bytes());
        let rdata_start = out.len();
        match &answer.rdata {
            DnsRdata::A(ip) => out.extend_from_slice(&ip.octets()),
            DnsRdata::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
            DnsRdata::Cname(name) => encode_name_lenient(name, &mut out)?,
            DnsRdata::Other => {}
        }
        let rdlen = u16::try_from(out.len() - rdata_start).map_err(|_| DnsWireError::BadRdata)?;
        out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
    }
    if include_opt {
        out.push(0);
        out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&MAX_EDNS_UDP_SIZE.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(out)
}

/// Кодирует имя из разобранной записи без ограничений на символы меток
/// (разрешены `*`, `_` и т.п.); длина/пустые метки проверяются.
fn encode_name_lenient(host: &str, out: &mut Vec<u8>) -> Result<(), DnsWireError> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(DnsWireError::InvalidName);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsWireError::InvalidName);
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Разобранный DNS-ответ.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsResponse {
    /// Идентификатор запроса/ответа.
    pub id: u16,
    /// Флаги заголовка.
    pub flags: u16,
    /// RCODE (0 — NOERROR, 2 — SERVFAIL, 3 — NXDOMAIN, …).
    pub rcode: u8,
    /// Установлен флаг `TC` (ответ усечён).
    pub truncated: bool,
    /// `QDCOUNT` из заголовка.
    pub question_count: u16,
    /// `ANCOUNT` из заголовка.
    pub answer_count: u16,
    /// Разобранные записи ответа.
    pub answers: Vec<DnsAnswer>,
}

impl DnsResponse {
    /// IPv4-адреса из записей `A` (в порядке следования).
    pub fn a_records(&self) -> Vec<Ipv4Addr> {
        self.answers
            .iter()
            .filter_map(|answer| match answer.rdata {
                DnsRdata::A(ip) => Some(ip),
                _ => None,
            })
            .collect()
    }

    /// IPv6-адреса из записей `AAAA`.
    pub fn aaaa_records(&self) -> Vec<Ipv6Addr> {
        self.answers
            .iter()
            .filter_map(|answer| match answer.rdata {
                DnsRdata::Aaaa(ip) => Some(ip),
                _ => None,
            })
            .collect()
    }

    /// Имена из записей `CNAME`.
    pub fn cnames(&self) -> Vec<&str> {
        self.answers
            .iter()
            .filter_map(|answer| match &answer.rdata {
                DnsRdata::Cname(name) => Some(name.as_str()),
                _ => None,
            })
            .collect()
    }

    /// RCODE строкой (`NOERROR`, `SERVFAIL`, `NXDOMAIN`, …).
    pub fn rcode_name(&self) -> &'static str {
        rcode_name(self.rcode)
    }

    /// Успешный полный ответ: `NOERROR` и не усечён.
    pub fn is_success(&self) -> bool {
        self.rcode == 0 && !self.truncated
    }
}

/// Одна запись ответа DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Владелец записи (доменное имя).
    pub name: String,
    /// Тип записи (`A`/`AAAA`/`CNAME`/…).
    pub rtype: u16,
    /// Класс записи (обычно `IN` = 1).
    pub class: u16,
    /// TTL, секунды.
    pub ttl: u32,
    /// Разобранные данные записи.
    pub rdata: DnsRdata,
}

/// Данные записи DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRdata {
    /// IPv4-адрес (`A`).
    A(Ipv4Addr),
    /// IPv6-адрес (`AAAA`).
    Aaaa(Ipv6Addr),
    /// Каноническое имя (`CNAME`).
    Cname(String),
    /// Запись другого типа (не разбирается).
    Other,
}

/// Строковое имя RCODE (RFC 1035 + расширенные).
pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "RCODE",
    }
}

/// Разбирает DNS-ответ из wire-пакета.
///
/// Поддерживает compression pointers (с защитой от петель и выхода за
/// границы), записи `A`/`AAAA`/`CNAME`, RCODE и флаг `TC`. Не разбирает
/// секции authority/additional (они не нужны бенчмарку). На мусоре/обрезке
/// возвращает [`DnsWireError`], паники исключены.
pub fn parse_response(packet: &[u8]) -> Result<DnsResponse, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::TooShort);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & DNS_FLAG_QR == 0 {
        return Err(DnsWireError::NotResponse);
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    if usize::from(question_count) > MAX_DNS_RECORDS || usize::from(answer_count) > MAX_DNS_RECORDS
    {
        return Err(DnsWireError::TooManyRecords);
    }
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..question_count {
        let (_, next) = read_name(packet, pos)?;
        pos = next;
        let end = pos.checked_add(4).ok_or(DnsWireError::Truncated)?;
        if end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        pos = end;
    }
    let mut answers: Vec<DnsAnswer> = Vec::with_capacity(usize::from(answer_count).min(16));
    for _ in 0..answer_count {
        let (name, next) = read_name(packet, pos)?;
        pos = next;
        let fixed_end = pos.checked_add(10).ok_or(DnsWireError::Truncated)?;
        if fixed_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let class = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([
            packet[pos + 4],
            packet[pos + 5],
            packet[pos + 6],
            packet[pos + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        let rdata_start = fixed_end;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsWireError::Truncated)?;
        if rdata_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rdata = match rtype {
            DNS_TYPE_A => {
                if rdlen != 4 {
                    return Err(DnsWireError::BadRdata);
                }
                DnsRdata::A(Ipv4Addr::new(
                    packet[rdata_start],
                    packet[rdata_start + 1],
                    packet[rdata_start + 2],
                    packet[rdata_start + 3],
                ))
            }
            DNS_TYPE_AAAA => {
                if rdlen != 16 {
                    return Err(DnsWireError::BadRdata);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                DnsRdata::Aaaa(Ipv6Addr::from(octets))
            }
            DNS_TYPE_CNAME => {
                let (cname, consumed) = read_name(packet, rdata_start)?;
                if consumed != rdata_end {
                    return Err(DnsWireError::BadRdata);
                }
                DnsRdata::Cname(cname)
            }
            _ => DnsRdata::Other,
        };
        answers.push(DnsAnswer {
            name,
            rtype,
            class,
            ttl,
            rdata,
        });
        pos = rdata_end;
    }
    Ok(DnsResponse {
        id,
        flags,
        rcode: (flags & 0x000F) as u8,
        truncated: flags & DNS_FLAG_TC != 0,
        question_count,
        answer_count,
        answers,
    })
}

/// Читает доменное имя из пакета начиная с `start`; возвращает `(имя,
/// смещение сразу после имени в исходной позиции)`. Поддерживает указатели
/// сжатия, ограничивает длину имени и число переходов, обнаруживает циклы.
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited: Vec<usize> = Vec::new();
    let mut total_len = 1usize;
    loop {
        let byte = *packet.get(pos).ok_or(DnsWireError::Truncated)?;
        match byte & 0xC0 {
            0x00 => {
                if byte == 0 {
                    let end = next_offset.unwrap_or(pos + 1);
                    let name = if labels.is_empty() {
                        ".".to_owned()
                    } else {
                        labels.join(".")
                    };
                    return Ok((name, end));
                }
                let len = usize::from(byte);
                if len > 63 {
                    return Err(DnsWireError::InvalidLabel);
                }
                let label_start = pos + 1;
                let label_end = label_start
                    .checked_add(len)
                    .ok_or(DnsWireError::Truncated)?;
                if label_end > packet.len() {
                    return Err(DnsWireError::Truncated);
                }
                total_len = total_len
                    .checked_add(len + 1)
                    .ok_or(DnsWireError::InvalidName)?;
                if total_len > MAX_DNS_NAME_LEN {
                    return Err(DnsWireError::InvalidName);
                }
                let label_bytes = &packet[label_start..label_end];
                if !label_bytes
                    .iter()
                    .all(|b| b.is_ascii_graphic() && *b != b'.')
                {
                    return Err(DnsWireError::InvalidLabel);
                }
                labels.push(String::from_utf8_lossy(label_bytes).into_owned());
                pos = label_end;
            }
            0xC0 => {
                let second = *packet.get(pos + 1).ok_or(DnsWireError::Truncated)?;
                let pointer = (usize::from(byte & 0x3F) << 8) | usize::from(second);
                if pointer >= packet.len() {
                    return Err(DnsWireError::BadPointer);
                }
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_DNS_POINTER_JUMPS || visited.contains(&pointer) {
                    return Err(DnsWireError::PointerLoop);
                }
                visited.push(pointer);
                pos = pointer;
            }
            _ => return Err(DnsWireError::InvalidLabel),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qd.to_be_bytes());
        out.extend_from_slice(&an.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    fn push_question(pkt: &mut Vec<u8>, name: &str, qtype: u16) -> usize {
        let offset = pkt.len();
        pkt.extend_from_slice(&name_bytes(name));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        offset
    }

    fn push_answer_a(pkt: &mut Vec<u8>, name_ptr_offset: usize, ttl: u32, ip: [u8; 4]) {
        let pointer = 0xC000u16 | (name_ptr_offset as u16);
        pkt.extend_from_slice(&pointer.to_be_bytes());
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
    }

    fn a_response_fixture() -> Vec<u8> {
        let mut pkt = header(0x1234, 0x8180, 1, 2);
        let q_off = push_question(&mut pkt, "example.com", DNS_TYPE_A);
        push_answer_a(&mut pkt, q_off, 300, [93, 184, 216, 34]);
        push_answer_a(&mut pkt, q_off, 300, [93, 184, 216, 35]);
        pkt
    }

    #[test]
    fn encode_query_exact_bytes_a_and_aaaa() {
        let bytes = encode_query("example.com", DnsQueryType::A).unwrap();
        let expected: Vec<u8> = vec![
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        assert_eq!(bytes, expected);

        let aaaa = encode_query_with_id(0xBEEF, "example.com.", DnsQueryType::Aaaa).unwrap();
        assert_eq!(&aaaa[0..2], &[0xBE, 0xEF]);
        assert_eq!(&aaaa[2..4], &0x0100u16.to_be_bytes());
        assert_eq!(aaaa.len(), 12 + 13 + 4);
        assert_eq!(&aaaa[aaaa.len() - 4..], &[0x00, 0x1C, 0x00, 0x01]);
        // R-7: заголовок вопроса — QDCOUNT=1, остальные счётчики 0.
        assert_eq!(&aaaa[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn encode_query_rejects_bad_hosts() {
        for bad in [
            "",
            " example.com",
            "example.com ",
            "a..b",
            "-a.example.com",
            "a-.example.com",
            "a b.com",
            "пример.рф",
            "https://example.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.com", vec!["abcdefghij"; 30].join(".")),
            "a/b.com",
        ] {
            assert!(encode_query(bad, DnsQueryType::A).is_err(), "host={bad:?}");
        }
        assert!(encode_query("_sip._tcp.example.com", DnsQueryType::A).is_ok());
        assert!(encode_query("example.com", DnsQueryType::Aaaa).is_ok());
    }

    #[test]
    fn parse_a_response_with_compression() {
        let resp = parse_response(&a_response_fixture()).unwrap();
        assert_eq!(resp.id, 0x1234);
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.rcode_name(), "NOERROR");
        assert!(!resp.truncated);
        assert!(resp.is_success());
        assert_eq!(resp.question_count, 1);
        assert_eq!(resp.answer_count, 2);
        assert_eq!(resp.answers.len(), 2);
        assert_eq!(resp.answers[0].name, "example.com");
        assert_eq!(resp.answers[0].rtype, DNS_TYPE_A);
        assert_eq!(resp.answers[0].class, DNS_CLASS_IN);
        assert_eq!(resp.answers[0].ttl, 300);
        assert_eq!(
            resp.a_records(),
            vec![
                Ipv4Addr::new(93, 184, 216, 34),
                Ipv4Addr::new(93, 184, 216, 35)
            ]
        );
        assert!(resp.aaaa_records().is_empty());
        assert!(resp.cnames().is_empty());
    }

    #[test]
    fn parse_aaaa_response() {
        let mut pkt = header(0x0102, 0x8180, 1, 1);
        let q_off = push_question(&mut pkt, "example.com", DNS_TYPE_AAAA);
        let pointer = 0xC000u16 | (q_off as u16);
        pkt.extend_from_slice(&pointer.to_be_bytes());
        pkt.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        pkt.extend_from_slice(&ip.octets());
        let resp = parse_response(&pkt).unwrap();
        assert_eq!(resp.aaaa_records(), vec![ip]);
        assert!(resp.a_records().is_empty());
        assert_eq!(resp.answers[0].rtype, DNS_TYPE_AAAA);
    }

    #[test]
    fn parse_cname_and_compression_pointer_chain() {
        let mut pkt = header(0x2222, 0x8180, 1, 2);
        let q_off = push_question(&mut pkt, "www.example.com", DNS_TYPE_A);
        let example_off = q_off + 1 + 3; // после метки "www"
                                         // CNAME www.example.com -> example.com (указатель в rdata).
        let ptr_q = 0xC000u16 | (q_off as u16);
        pkt.extend_from_slice(&ptr_q.to_be_bytes());
        pkt.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&2u16.to_be_bytes());
        let ptr_example = 0xC000u16 | (example_off as u16);
        pkt.extend_from_slice(&ptr_example.to_be_bytes());
        // A для example.com (указатель на example.com).
        pkt.extend_from_slice(&ptr_example.to_be_bytes());
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[198, 51, 100, 7]);

        let resp = parse_response(&pkt).unwrap();
        assert_eq!(resp.cnames(), vec!["example.com"]);
        assert_eq!(resp.a_records(), vec![Ipv4Addr::new(198, 51, 100, 7)]);
        assert_eq!(resp.answers[0].name, "www.example.com");
        assert_eq!(resp.answers[1].name, "example.com");
        assert!(resp.is_success());
    }

    #[test]
    fn parse_nxdomain_servfail_and_truncated_flag() {
        let nx = parse_response(&header(1, 0x8183, 0, 0)).unwrap();
        assert_eq!(nx.rcode, 3);
        assert_eq!(nx.rcode_name(), "NXDOMAIN");
        assert!(!nx.is_success());
        assert!(nx.answers.is_empty());

        let servfail = parse_response(&header(2, 0x8182, 0, 0)).unwrap();
        assert_eq!(servfail.rcode, 2);
        assert_eq!(servfail.rcode_name(), "SERVFAIL");
        assert!(!servfail.is_success());

        let truncated = parse_response(&header(3, 0x8380, 0, 0)).unwrap();
        assert!(truncated.truncated);
        assert_eq!(truncated.rcode, 0);
        assert!(!truncated.is_success());

        assert_eq!(rcode_name(0), "NOERROR");
        assert_eq!(rcode_name(5), "REFUSED");
        assert_eq!(rcode_name(99), "RCODE");
    }

    #[test]
    fn parse_unknown_record_type_is_other() {
        let mut pkt = header(7, 0x8180, 0, 1);
        let name = name_bytes("example.com");
        pkt.extend_from_slice(&name);
        pkt.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&30u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[1, 2, 3, 4]);
        let resp = parse_response(&pkt).unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].rtype, 65);
        assert_eq!(resp.answers[0].rdata, DnsRdata::Other);
        assert!(resp.a_records().is_empty());
    }

    #[test]
    fn parse_errors_never_panic_on_garbage_and_truncation() {
        assert_eq!(parse_response(&[]).unwrap_err(), DnsWireError::TooShort);
        assert_eq!(
            parse_response(&[0u8; 11]).unwrap_err(),
            DnsWireError::TooShort
        );
        // Запрос (QR=0) не является ответом.
        let query = encode_query("example.com", DnsQueryType::A).unwrap();
        assert_eq!(
            parse_response(&query).unwrap_err(),
            DnsWireError::NotResponse
        );
        // Слишком много записей.
        assert_eq!(
            parse_response(&header(1, 0x8180, 0, 600)).unwrap_err(),
            DnsWireError::TooManyRecords
        );
        assert_eq!(
            parse_response(&[0xFFu8; 12]).unwrap_err(),
            DnsWireError::TooManyRecords
        );

        // Обрезанный A-ответ (нет 2 байт rdata).
        let full = a_response_fixture();
        assert_eq!(
            parse_response(&full[..full.len() - 2]).unwrap_err(),
            DnsWireError::Truncated
        );
        // Обрезка заголовка вопроса/имени.
        assert_eq!(
            parse_response(&full[..14]).unwrap_err(),
            DnsWireError::Truncated
        );

        // Петля указателей: имя ответа указывает само на себя.
        let mut loop_pkt = header(1, 0x8180, 0, 1);
        loop_pkt.extend_from_slice(&[0xC0, 0x0C]);
        loop_pkt.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            parse_response(&loop_pkt).unwrap_err(),
            DnsWireError::PointerLoop
        );

        // Указатель за пределы пакета.
        let mut bad_ptr = header(1, 0x8180, 0, 1);
        bad_ptr.extend_from_slice(&[0xC0, 0xFF]);
        bad_ptr.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            parse_response(&bad_ptr).unwrap_err(),
            DnsWireError::BadPointer
        );

        // Некорректный rdlength у A.
        let mut bad_rdata = header(1, 0x8180, 0, 1);
        bad_rdata.extend_from_slice(&name_bytes("example.com"));
        bad_rdata.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        bad_rdata.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bad_rdata.extend_from_slice(&10u32.to_be_bytes());
        bad_rdata.extend_from_slice(&3u16.to_be_bytes());
        bad_rdata.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            parse_response(&bad_rdata).unwrap_err(),
            DnsWireError::BadRdata
        );

        // Некорректный rdlength у AAAA.
        let mut bad_aaaa = header(1, 0x8180, 0, 1);
        bad_aaaa.extend_from_slice(&name_bytes("example.com"));
        bad_aaaa.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        bad_aaaa.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bad_aaaa.extend_from_slice(&10u32.to_be_bytes());
        bad_aaaa.extend_from_slice(&4u16.to_be_bytes());
        bad_aaaa.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_response(&bad_aaaa).unwrap_err(),
            DnsWireError::BadRdata
        );

        // Зарезервированный тип метки (0x40) и недопустимые байты метки.
        let mut bad_label = header(1, 0x8180, 1, 0);
        bad_label.push(0x40);
        bad_label.push(0);
        bad_label.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(
            parse_response(&bad_label).unwrap_err(),
            DnsWireError::InvalidLabel
        );
        let mut bad_chars = header(1, 0x8180, 1, 0);
        bad_chars.extend_from_slice(&[2, 0x01, 0x02, 0]);
        bad_chars.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(
            parse_response(&bad_chars).unwrap_err(),
            DnsWireError::InvalidLabel
        );

        // CNAME с лишним байтом после имени в rdata.
        let mut bad_cname = header(1, 0x8180, 0, 1);
        bad_cname.extend_from_slice(&name_bytes("a.example"));
        bad_cname.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        bad_cname.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bad_cname.extend_from_slice(&10u32.to_be_bytes());
        let cname_bytes = name_bytes("b.example");
        let rdlen = (cname_bytes.len() + 1) as u16;
        bad_cname.extend_from_slice(&rdlen.to_be_bytes());
        bad_cname.extend_from_slice(&cname_bytes);
        bad_cname.push(0);
        assert_eq!(
            parse_response(&bad_cname).unwrap_err(),
            DnsWireError::BadRdata
        );
    }

    #[test]
    fn mutations_do_not_panic() {
        // Детерминированные однобайтовые мутации валидного ответа: парсер
        // обязан вернуть Ok/Err без паник.
        let base = a_response_fixture();
        for index in 0..base.len() {
            for value in [0x00u8, 0x01, 0x3F, 0x40, 0x80, 0xC0, 0xFF] {
                let mut mutated = base.clone();
                mutated[index] = value;
                let _ = parse_response(&mutated);
            }
        }
    }
}
