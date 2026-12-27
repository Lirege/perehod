//! Внутренние RAII-обёртки и мелкие помощники для WinAPI.
//!
//! Модуль не публикуется: снаружи видны только безопасные обёртки из остальных
//! модулей крейта. Все handle закрываются в `Drop` через [`std::os::windows::io::OwnedHandle`].

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows::core::{Error as WinError, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent};

/// Преобразует строку в UTF-16 с завершающим нулём.
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Преобразует `OsStr` в UTF-16 с завершающим нулём.
pub(crate) fn os_to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Извлекает Win32-код из ошибки `windows`-крейта.
///
/// Для Win32 API обёртки возвращают `HRESULT` вида `0x8007xxxx`, поэтому
/// предпочитаем `WIN32_ERROR::from_error`; если ошибка не Win32 — возвращаем
/// сырой HRESULT как `u32` (без текста и указателей).
pub(crate) fn win32_code(err: &WinError) -> u32 {
    match WIN32_ERROR::from_error(err) {
        Some(code) => code.0,
        None => err.code().0 as u32,
    }
}

/// Возвращает код последней ошибки текущего потока.
pub(crate) fn last_error_code() -> u32 {
    // SAFETY: GetLastError не имеет предусловий, не выделяет ресурсов и
    // возвращает код последней ошибки потока.
    unsafe { GetLastError().0 }
}

/// Оборачивает валидный WinAPI-handle во владеющий `OwnedHandle`.
///
/// Возвращает `None` для `NULL` и `INVALID_HANDLE_VALUE`.
pub(crate) fn owned_from_handle(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.0.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: вызывающий передал валидный handle, владение которым переходит
    // к OwnedHandle; handle больше нигде не закрывается вручную.
    Some(unsafe { OwnedHandle::from_raw_handle(handle.0 as RawHandle) })
}

/// Возвращает WinAPI-handle для `OwnedHandle` (владение остаётся у обёртки).
pub(crate) fn handle_of(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

/// Автосброс/ручной сброс событие Windows с автоматическим закрытием.
pub(crate) struct OwnedEvent {
    handle: OwnedHandle,
}

impl OwnedEvent {
    /// Создаёт безымянное событие.
    pub(crate) fn new(manual_reset: bool, initial_state: bool) -> Result<Self, u32> {
        // SAFETY: передаём пустые атрибуты и имя (безымянное событие);
        // функция возвращает новый handle или ошибку.
        let raw = match unsafe { CreateEventW(None, manual_reset, initial_state, PCWSTR::null()) } {
            Ok(handle) => handle,
            Err(err) => return Err(win32_code(&err)),
        };
        match owned_from_handle(raw) {
            Some(handle) => Ok(Self { handle }),
            None => Err(last_error_code()),
        }
    }

    /// Сырой handle для передачи в WinAPI.
    pub(crate) fn raw(&self) -> HANDLE {
        handle_of(&self.handle)
    }

    /// Переводит событие в сигнальное состояние.
    pub(crate) fn set(&self) -> Result<(), u32> {
        // SAFETY: handle события валиден и жив, пока жив Self.
        unsafe { SetEvent(self.raw()) }.map_err(|err| win32_code(&err))
    }

    /// Сбрасывает событие в несигнальное состояние.
    pub(crate) fn reset(&self) -> Result<(), u32> {
        // SAFETY: handle события валиден и жив, пока жив Self.
        unsafe { ResetEvent(self.raw()) }.map_err(|err| win32_code(&err))
    }
}
