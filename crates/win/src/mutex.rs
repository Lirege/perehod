//! Single instance через именованный мьютекс Windows.
//!
//! Первый экземпляр создаёт мьютекс; повторный `CreateMutexW` с тем же именем
//! возвращает handle на существующий объект и выставляет `ERROR_ALREADY_EXISTS`.

use std::os::windows::io::{AsRawHandle, OwnedHandle};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Threading::CreateMutexW;

use crate::handle::{last_error_code, owned_from_handle, to_wide, win32_code};

/// Ошибка захвата single-instance мьютекса.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcquireError {
    /// Мьютекс с таким именем уже создан другим экземпляром.
    #[error("экземпляр уже запущен")]
    AlreadyRunning,
    /// Не удалось создать мьютекс (некорректное имя или ошибка ОС).
    #[error("не удалось создать мьютекс: код Windows {code}")]
    CreateFailed {
        /// Код ошибки Windows.
        code: u32,
    },
}

/// Владелец именованного мьютекса single instance.
///
/// Мьютекс освобождается при `Drop` (закрытие handle). Пока объект жив,
/// повторный [`SingleInstance::acquire`] с тем же именем вернёт
/// [`AcquireError::AlreadyRunning`].
pub struct SingleInstance {
    handle: OwnedHandle,
}

impl SingleInstance {
    /// Захватывает именованный мьютекс (префикс `Local\`/`Global\` — на усмотрение
    /// вызывающего; для службы обычно `Global\Perehod...`).
    pub fn acquire(name: &str) -> Result<Self, AcquireError> {
        if name.is_empty() || name.contains('\0') {
            return Err(AcquireError::CreateFailed { code: 0 });
        }
        let wide = to_wide(name);
        // SAFETY: передаём валидную UTF-16 строку с нулевым терминатором;
        // атрибуты по умолчанию, начальным владельцем не становимся.
        let raw = match unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) } {
            Ok(handle) => handle,
            Err(err) => {
                return Err(AcquireError::CreateFailed {
                    code: win32_code(&err),
                });
            }
        };
        // SAFETY: GetLastError сразу после успешного CreateMutexW сообщает,
        // существовал ли мьютекс (ERROR_ALREADY_EXISTS).
        let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let handle = owned_from_handle(raw).ok_or(AcquireError::CreateFailed {
            code: last_error_code(),
        })?;
        if already {
            // handle закрывается здесь же (Drop), чужой мьютекс не трогаем.
            return Err(AcquireError::AlreadyRunning);
        }
        Ok(Self { handle })
    }

    /// Сырой handle мьютекса (для передачи в WinAPI; владение остаётся у обёртки).
    pub fn raw_handle(&self) -> *mut std::ffi::c_void {
        self.handle.as_raw_handle()
    }
}

impl std::fmt::Debug for SingleInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleInstance").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_name(tag: &str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        format!(
            "Local\\perehod-win-test-{}-{}-{}",
            tag,
            std::process::id(),
            n
        )
    }

    #[test]
    fn second_acquire_fails_until_drop() {
        let name = unique_name("single");
        let first = SingleInstance::acquire(&name).expect("первый захват");
        let second = SingleInstance::acquire(&name);
        assert_eq!(second.err(), Some(AcquireError::AlreadyRunning));
        drop(first);
        let third = SingleInstance::acquire(&name).expect("захват после Drop");
        drop(third);
    }

    #[test]
    fn different_names_do_not_conflict() {
        let a = SingleInstance::acquire(&unique_name("a")).expect("a");
        let b = SingleInstance::acquire(&unique_name("b")).expect("b");
        drop(a);
        drop(b);
    }

    #[test]
    fn empty_name_is_rejected() {
        assert!(matches!(
            SingleInstance::acquire(""),
            Err(AcquireError::CreateFailed { .. })
        ));
    }
}
