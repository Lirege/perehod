//! Шифрование секретов средствами Windows DPAPI (machine scope).
//!
//! Использует `CryptProtectData`/`CryptUnprotectData` с флагами
//! `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`: расшифровать blob
//! может только код на этой же машине (в контексте машины), без запроса UI.
//! Временные буферы расшифровки обнуляются перед освобождением.

use std::ffi::c_void;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};

use crate::handle::win32_code;

/// Ошибки DPAPI.
///
/// `Display` не содержит исходных данных и указателей — только код ошибки
/// Windows либо признак повреждённого блоба.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DpapiError {
    /// Не удалось зашифровать данные.
    #[error("DPAPI: не удалось зашифровать данные (код Windows {0})")]
    Protect(u32),
    /// Не удалось расшифровать данные (повреждённый blob, другая машина/пользователь).
    #[error("DPAPI: не удалось расшифровать данные (код Windows {0})")]
    Unprotect(u32),
    /// Пустой или заведомо некорректный входной blob.
    #[error("DPAPI: пустой или повреждённый зашифрованный blob")]
    InvalidBlob,
    /// Размер входных данных не помещается в `u32` (лимит WinAPI).
    #[error("DPAPI: размер данных превышает допустимый предел")]
    TooLarge,
}

/// Шифрует данные в контексте машины (`CRYPTPROTECT_LOCAL_MACHINE`).
pub fn protect_machine(data: &[u8]) -> Result<Vec<u8>, DpapiError> {
    let input = input_blob(data)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    // SAFETY: input указывает на живой срез data; output — локальная
    // инициализированная структура, которую WinAPI заполнит выделенным
    // LocalAlloc буфером; описание/энтропия/промпт не передаются.
    let result =
        unsafe { CryptProtectData(&input, PCWSTR::null(), None, None, None, flags, &mut output) };
    if let Err(err) = result {
        return Err(DpapiError::Protect(win32_code(&err)));
    }
    // SAFETY: при успешном вызове output.pbData выделен DPAPI через LocalAlloc
    // и должен быть освобождён LocalFree; копируем во владеемый Vec и
    // обнуляем память перед освобождением.
    let bytes = unsafe { take_and_free_blob(output) };
    Ok(bytes)
}

/// Расшифровывает blob, зашифрованный [`protect_machine`] (machine scope).
///
/// Вызов выполняется без UI (`CRYPTPROTECT_UI_FORBIDDEN`).
pub fn unprotect_machine(blob: &[u8]) -> Result<Vec<u8>, DpapiError> {
    if blob.is_empty() {
        return Err(DpapiError::InvalidBlob);
    }
    let input = input_blob(blob)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input указывает на живой срез blob; output — локальная
    // инициализированная структура; описание не запрашивается (None),
    // промпт и дополнительная энтропия не используются.
    let result = unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if let Err(err) = result {
        return Err(DpapiError::Unprotect(win32_code(&err)));
    }
    // SAFETY: output.pbData выделен DPAPI (LocalAlloc) и содержит открытый
    // текст; копируем, обнуляем и освобождаем буфер.
    let bytes = unsafe { take_and_free_blob(output) };
    Ok(bytes)
}

fn input_blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, DpapiError> {
    let len = u32::try_from(data.len()).map_err(|_| DpapiError::TooLarge)?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr() as *mut u8,
    })
}

/// Копирует выходной blob в `Vec<u8>`, обнуляет и освобождает память `LocalFree`.
///
/// # Safety
/// `blob.pbData` должен быть либо null, либо валидным буфером, выделенным
/// `LocalAlloc`/DPAPI длиной `blob.cbData` байт, владение которым передаётся
/// функции.
unsafe fn take_and_free_blob(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let len = blob.cbData as usize;
    let bytes = if blob.pbData.is_null() || len == 0 {
        Vec::new()
    } else {
        // SAFETY: pbData валиден и указывает на len байт согласно контракту.
        std::slice::from_raw_parts(blob.pbData, len).to_vec()
    };
    if !blob.pbData.is_null() {
        // SAFETY: буфер выделен LocalAlloc и принадлежит нам; обнуляем его
        // (для unprotect там открытый текст) и освобождаем ровно один раз.
        unsafe {
            std::ptr::write_bytes(blob.pbData, 0, len);
            let _ = LocalFree(Some(HLOCAL(blob.pbData as *mut c_void)));
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_unprotect_roundtrip_machine_scope() {
        let secret = br#"{"url":"https://sub.example/token","uuid":"fixture-uuid"}"#;
        let blob = protect_machine(secret).expect("protect");
        assert_ne!(blob.as_slice(), secret.as_slice());
        assert!(blob.len() > secret.len());
        let plain = unprotect_machine(&blob).expect("unprotect");
        assert_eq!(plain.as_slice(), secret.as_slice());
    }

    #[test]
    fn protect_unprotect_empty_payload() {
        let blob = protect_machine(b"").expect("protect empty");
        assert_eq!(
            unprotect_machine(&blob).expect("unprotect empty"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn protect_is_nondeterministic() {
        let data = b"same input";
        let first = protect_machine(data).expect("protect 1");
        let second = protect_machine(data).expect("protect 2");
        assert_ne!(first, second, "DPAPI должен использовать свежую соль/IV");
        assert_eq!(unprotect_machine(&first).expect("u1"), data.to_vec());
        assert_eq!(unprotect_machine(&second).expect("u2"), data.to_vec());
    }

    #[test]
    fn corrupt_blob_returns_error_without_panicking() {
        let mut blob = protect_machine(b"payload").expect("protect");
        // Портим случайные байты внутри шифротекста.
        let mid = blob.len() / 2;
        blob[mid] ^= 0xFF;
        let res = unprotect_machine(&blob);
        assert!(matches!(res, Err(DpapiError::Unprotect(_))), "res={res:?}");
    }

    #[test]
    fn truncated_and_empty_blobs_fail() {
        let blob = protect_machine(b"payload").expect("protect");
        assert_eq!(unprotect_machine(&[]), Err(DpapiError::InvalidBlob));
        let truncated = &blob[..blob.len() / 2];
        assert!(matches!(
            unprotect_machine(truncated),
            Err(DpapiError::Unprotect(_))
        ));
        assert!(matches!(
            unprotect_machine(b"not a dpapi blob"),
            Err(DpapiError::Unprotect(_))
        ));
    }

    #[test]
    fn error_display_has_no_data_leak() {
        let msg = DpapiError::Unprotect(13).to_string();
        assert!(msg.contains("13"));
        assert!(!msg.contains("payload"));
    }
}
