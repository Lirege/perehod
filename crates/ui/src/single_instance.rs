//! Single instance UI и показ уже запущенного окна через именованное событие.
//!
//! Первый экземпляр `perehod-ui.exe` захватывает именованный мьютекс
//! [`UI_INSTANCE_MUTEX`] и создаёт auto-reset событие [`UI_SHOW_EVENT`].
//! Повторный запуск получает [`perehod_win::AcquireError::AlreadyRunning`],
//! открывает событие ([`ShowEvent::open_named`]) и сигналит его
//! ([`ShowEvent::signal`]), после чего завершается с кодом 0. Фоновый поток
//! первого экземпляра ([`ShowWatcher`]) ждёт событие, выставляет
//! `show_requested` и вызывает перерисовку egui, чтобы `PerehodApp::logic`
//! показал и сфокусировал скрытое в трее окно.

use std::ffi::OsStr;
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use perehod_win::{AcquireError, SingleInstance};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    SYNCHRONIZATION_ACCESS_RIGHTS, SYNCHRONIZATION_SYNCHRONIZE,
};

/// Имя именованного мьютекса single instance (в сессии текущего пользователя).
pub const UI_INSTANCE_MUTEX: &str = "Local\\PerehodUi";
/// Имя именованного auto-reset события «показать окно существующего экземпляра».
pub const UI_SHOW_EVENT: &str = "Local\\PerehodUiShow";

/// Ошибка работы с именованным событием показа окна.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowEventError {
    message: String,
}

impl ShowEventError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ShowEventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ShowEventError {}

/// Итог ожидания события.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Событие было в сигнальном состоянии (для auto-reset сброшено ядром).
    Signaled,
    /// Истёк таймаут ожидания.
    Timeout,
    /// Ожидание завершилось ошибкой.
    Failed,
}

fn to_wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn raw_handle_of(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

/// RAII-обёртка именованного auto-reset события Windows.
///
/// Handle закрывается в [`Drop`] (через `OwnedHandle`).
#[derive(Debug)]
pub struct ShowEvent {
    handle: OwnedHandle,
}

impl ShowEvent {
    /// Создаёт именованное auto-reset событие (или открывает уже созданное
    /// с тем же именем) в несигнальном состоянии.
    pub fn create_named(name: &str) -> Result<Self, ShowEventError> {
        if name.is_empty() || name.contains('\0') {
            return Err(ShowEventError::new("некорректное имя события"));
        }
        let wide = to_wide(name);
        // SAFETY: передаём валидную UTF-16 строку с нулевым терминатором;
        // атрибуты по умолчанию, manual-reset = false (auto-reset),
        // начальное состояние — несигнальное.
        let raw = match unsafe { CreateEventW(None, false, false, PCWSTR(wide.as_ptr())) } {
            Ok(handle) => handle,
            Err(err) => {
                return Err(ShowEventError::new(format!(
                    "не удалось создать событие {name}: {err}"
                )));
            }
        };
        // SAFETY: CreateEventW вернул валидный handle во владение;
        // проверяем, не вернул ли он NULL (на всякий случай).
        if raw.0.is_null() {
            return Err(ShowEventError::new(format!(
                "не удалось создать событие {name}: пустой handle"
            )));
        }
        // SAFETY: handle валиден и больше нигде не закрывается вручную.
        // Если событие уже существовало, CreateEventW всё равно вернул
        // handle на него — для нас это нормально.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw.0 as RawHandle) };
        Ok(Self { handle })
    }

    /// Открывает существующее именованное событие с правом на сигнал
    /// (`EVENT_MODIFY_STATE | SYNCHRONIZE`).
    pub fn open_named(name: &str) -> Result<Self, ShowEventError> {
        if name.is_empty() || name.contains('\0') {
            return Err(ShowEventError::new("некорректное имя события"));
        }
        let wide = to_wide(name);
        let access =
            SYNCHRONIZATION_ACCESS_RIGHTS(EVENT_MODIFY_STATE.0 | SYNCHRONIZATION_SYNCHRONIZE.0);
        // SAFETY: передаём валидную UTF-16 строку с нулевым терминатором и
        // запрашиваем минимально необходимые права.
        let raw = match unsafe { OpenEventW(access, false, PCWSTR(wide.as_ptr())) } {
            Ok(handle) => handle,
            Err(err) => {
                return Err(ShowEventError::new(format!(
                    "не удалось открыть событие {name}: {err}"
                )));
            }
        };
        if raw.0.is_null() {
            return Err(ShowEventError::new(format!(
                "не удалось открыть событие {name}: пустой handle"
            )));
        }
        // SAFETY: handle валиден и переходит во владение OwnedHandle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw.0 as RawHandle) };
        Ok(Self { handle })
    }

    /// Переводит событие в сигнальное состояние.
    pub fn signal(&self) -> Result<(), ShowEventError> {
        // SAFETY: handle события валиден, пока жив Self.
        unsafe { SetEvent(raw_handle_of(&self.handle)) }
            .map_err(|err| ShowEventError::new(format!("не удалось подать сигнал: {err}")))
    }

    /// Ждёт сигнал не дольше `timeout` (`None` — бесконечно).
    pub fn wait(&self, timeout: Option<Duration>) -> WaitOutcome {
        let millis = match timeout {
            None => windows::Win32::System::Threading::INFINITE,
            Some(duration) => duration.as_millis().min(u128::from(u32::MAX)) as u32,
        };
        // SAFETY: handle валиден, пока жив Self; ожидание не удерживает блокировки.
        let result = unsafe { WaitForSingleObject(raw_handle_of(&self.handle), millis) };
        if result == WAIT_OBJECT_0 {
            WaitOutcome::Signaled
        } else if result == WAIT_TIMEOUT {
            WaitOutcome::Timeout
        } else {
            WaitOutcome::Failed
        }
    }
}

/// Захватывает мьютекс single instance; если UI уже запущен — сигналит
/// существующему экземпляру показать окно и возвращает `Ok(None)`.
pub fn acquire_or_signal() -> Result<Option<SingleInstance>, AcquireError> {
    acquire_or_signal_named(UI_INSTANCE_MUTEX, UI_SHOW_EVENT)
}

fn acquire_or_signal_named(
    mutex_name: &str,
    event_name: &str,
) -> Result<Option<SingleInstance>, AcquireError> {
    match SingleInstance::acquire(mutex_name) {
        Ok(guard) => Ok(Some(guard)),
        Err(AcquireError::AlreadyRunning) => {
            if let Err(err) = ShowEvent::open_named(event_name).and_then(|event| event.signal()) {
                eprintln!("perehod-ui: экземпляр уже запущен, но показать окно не удалось: {err}");
            }
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Фоновый ожидатель события показа окна.
///
/// Поток ждёт событие короткими интервалами (чтобы корректно завершиться по
/// [`Drop`]), при сигнале выставляет `show_requested = true` и вызывает
/// перерисовку egui. `Drop` останавливает поток и сигналит событие, чтобы
/// разбудить `WaitForSingleObject` и сразу выполнить `join`.
pub struct ShowWatcher {
    event: Arc<ShowEvent>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ShowWatcher {
    /// Запускает фоновый поток ожидания события.
    pub fn spawn(
        event: Arc<ShowEvent>,
        show_requested: Arc<AtomicBool>,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_event = Arc::clone(&event);
        let thread_stop = Arc::clone(&stop);
        let spawned = std::thread::Builder::new()
            .name("perehod-ui-show".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match thread_event.wait(Some(Duration::from_millis(250))) {
                        WaitOutcome::Signaled => {
                            if thread_stop.load(Ordering::SeqCst) {
                                break;
                            }
                            show_requested.store(true, Ordering::SeqCst);
                            repaint();
                        }
                        WaitOutcome::Timeout => {}
                        WaitOutcome::Failed => break,
                    }
                }
            });
        let thread = match spawned {
            Ok(handle) => Some(handle),
            Err(err) => {
                eprintln!("perehod-ui: не удалось запустить поток показа окна: {err}");
                None
            }
        };
        Self {
            event,
            stop,
            thread,
        }
    }
}

impl Drop for ShowWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Будим поток ожидания, чтобы он сразу проверил stop и завершился.
        let _ = self.event.signal();
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                eprintln!("perehod-ui: поток показа окна завершился с паникой");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    fn unique_name(tag: &str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        format!(
            "Local\\perehod-ui-test-{}-{}-{}",
            tag,
            std::process::id(),
            n
        )
    }

    #[test]
    fn event_signal_and_wait_roundtrip() {
        let name = unique_name("event");
        let primary = ShowEvent::create_named(&name).expect("создание события");
        assert_eq!(
            primary.wait(Some(Duration::from_millis(5))),
            WaitOutcome::Timeout
        );
        let opener = ShowEvent::open_named(&name).expect("открытие события");
        opener.signal().expect("сигнал события");
        assert_eq!(
            primary.wait(Some(Duration::from_secs(1))),
            WaitOutcome::Signaled
        );
        // Событие auto-reset: после ожидания снова несигнальное.
        assert_eq!(
            primary.wait(Some(Duration::from_millis(5))),
            WaitOutcome::Timeout
        );
    }

    #[test]
    fn open_missing_event_fails() {
        let name = unique_name("missing");
        assert!(ShowEvent::open_named(&name).is_err());
        assert!(ShowEvent::create_named("").is_err());
        assert!(ShowEvent::create_named("bad\0name").is_err());
    }

    #[test]
    fn acquire_or_signal_signals_existing_instance() {
        let mutex = unique_name("mutex");
        let event_name = unique_name("show-event");
        let event = Arc::new(ShowEvent::create_named(&event_name).expect("событие"));

        let guard = acquire_or_signal_named(&mutex, &event_name)
            .expect("первый захват")
            .expect("первый экземпляр получает guard");
        // Второй «экземпляр» получает None и сигналит событие.
        let second = acquire_or_signal_named(&mutex, &event_name).expect("второй вызов");
        assert!(second.is_none());
        assert_eq!(
            event.wait(Some(Duration::from_secs(1))),
            WaitOutcome::Signaled
        );

        drop(guard);
        let again = acquire_or_signal_named(&mutex, &event_name).expect("захват после drop");
        assert!(again.is_some());
    }

    #[test]
    fn watcher_sets_flag_and_repaints_until_dropped() {
        let name = unique_name("watcher");
        let event = Arc::new(ShowEvent::create_named(&name).expect("событие"));
        let flag = Arc::new(AtomicBool::new(false));
        let repaints = Arc::new(AtomicU64::new(0));
        let repaint_flag = Arc::clone(&repaints);
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            repaint_flag.fetch_add(1, Ordering::SeqCst);
        });
        let watcher = ShowWatcher::spawn(Arc::clone(&event), Arc::clone(&flag), repaint);
        let opener = ShowEvent::open_named(&name).expect("открытие события");
        opener.signal().expect("сигнал");

        let deadline = Instant::now() + Duration::from_secs(2);
        while !flag.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(flag.load(Ordering::SeqCst), "флаг показа выставлен");
        assert!(
            repaints.load(Ordering::SeqCst) >= 1,
            "перерисовка запрошена"
        );

        // Сброс флага и повторный сигнал снова его выставляют.
        flag.store(false, Ordering::SeqCst);
        opener.signal().expect("повторный сигнал");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !flag.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(flag.load(Ordering::SeqCst));

        // Drop не должен зависать: поток будится сигналом и завершается.
        let started = Instant::now();
        drop(watcher);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
