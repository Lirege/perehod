//! Named pipe сервер/клиент и JSON-lines фрейминг.
//!
//! Канал: `\\.\pipe\perehod-daemon-v1` (имя задаётся вызывающим). Формат —
//! строки UTF-8, разделённые `\n` (допускается `\r\n`), длина строки без
//! разделителя — не более [`IPC_MAX_MESSAGE_BYTES`] (1 МиБ).
//!
//! Сервер:
//! - создаёт экземпляры pipe с ACL: SYSTEM и Administrators — полный доступ,
//!   интерактивные/аутентифицированные пользователи — чтение/запись без права
//!   создавать новые экземпляры (`FILE_CREATE_PIPE_INSTANCE` не выдан);
//! - первый экземпляр создаётся с `FILE_FLAG_FIRST_PIPE_INSTANCE` (защита от
//!   подмены сервера другим процессом);
//! - поддерживает несколько клиентов, per-client `send_to` и `broadcast`,
//!   события `Connected`/`Message`/`Disconnected` через колбэк-обработчик;
//! - весь ввод-вывод асинхронный (overlapped) с ожиданием на событиях — без
//!   busy-loop и без блокирующих чтений, которые нельзя прервать.
//!
//! Клиент: `PipeClient::connect`, `send_line`, `recv_line(timeout)`.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::fmt;
use std::os::windows::io::OwnedHandle;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use perehod_common::IPC_MAX_MESSAGE_BYTES;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF,
    ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, HLOCAL, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_SHARE_NONE, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
    WaitNamedPipeW, NAMED_PIPE_MODE, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::handle::{
    handle_of, last_error_code, owned_from_handle, to_wide, win32_code, OwnedEvent,
};

/// ACL канала: защищённый DACL (`D:P`).
///
/// - `SY`, `BA` — полный доступ (`FA`);
/// - `IU` (интерактивные) и `AU` (аутентифицированные) пользователи —
///   чтение/запись `0x12019B` = `FILE_GENERIC_READ | FILE_WRITE_DATA |
///   FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA`, **без** `FILE_APPEND_DATA` /
///   `FILE_CREATE_PIPE_INSTANCE` (0x4), поэтому обычный пользователь не может
///   создать подменный экземпляр сервера или клиента.
///
/// Дополнительно [`PipeServer::start`] добавляет ACE полного доступа для SID
/// текущего процесса-создателя: без `FILE_CREATE_PIPE_INSTANCE` создатель не из
/// SYSTEM/Administrators не смог бы создавать последующие экземпляры канала.
pub const PIPE_SECURITY_SDDL: &str =
    "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)(A;;0x12019b;;;AU)";

/// Маска доступа клиента: чтение + запись без права создания экземпляра (0x12019B).
const CLIENT_ACCESS_MASK: u32 =
    FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0 | FILE_WRITE_ATTRIBUTES.0 | FILE_WRITE_EA.0;

/// Размер буфера одного overlapped-чтения.
const READ_CHUNK_SIZE: usize = 8 * 1024;
/// Размер буфера named pipe (in/out).
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
/// Максимальный объём данных, ожидающих отправки одному клиенту (4 МиБ).
const MAX_PENDING_WRITE_BYTES: usize = 4 * 1024 * 1024;
/// Таймаут подключения клиента по умолчанию.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Идентификатор подключённого клиента (уникален в рамках сервера).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(pub u64);

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "client-{}", self.0)
    }
}

/// Идентичность клиента named pipe, снятая при подключении
/// (`GetNamedPipeClientProcessId`/`GetNamedPipeClientSessionId` + путь процесса).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// PID процесса-клиента.
    pub pid: u32,
    /// Id сессии Windows процесса-клиента (0 — системная сессия).
    pub session_id: u32,
    /// Полный путь к исполняемому файлу клиента (если удалось получить).
    pub image_path: Option<String>,
}

/// Снимает идентичность клиента с подключённого экземпляра pipe.
fn query_client_identity(pipe: HANDLE) -> Option<ClientIdentity> {
    let mut pid = 0u32;
    // SAFETY: pipe — валидный handle серверного экземпляра подключённого канала;
    // API пишет PID клиента в pid.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }.is_err() || pid == 0 {
        return None;
    }
    let mut session_id = 0u32;
    // SAFETY: pipe валиден; API пишет id сессии клиента (при ошибке остаётся 0).
    if unsafe { GetNamedPipeClientSessionId(pipe, &mut session_id) }.is_err() {
        session_id = 0;
    }
    let image_path = crate::process::process_image_path(pid);
    Some(ClientIdentity {
        pid,
        session_id,
        image_path,
    })
}

/// Ошибка фрейминга JSON-lines.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Строка превышает лимит размера сообщения.
    #[error("сообщение превышает лимит {limit} байт")]
    TooLarge {
        /// Лимит в байтах.
        limit: usize,
    },
    /// Строка содержит недопустимый символ перевода строки (при кодировании).
    #[error("строка содержит перевод строки")]
    NewlineInLine,
    /// Входные байты не являются валидным UTF-8.
    #[error("нарушена кодировка UTF-8")]
    InvalidUtf8,
}

/// Кодирует одну строку JSON-lines (`<line>\n`).
///
/// Отклоняет строки с `\n`/`\r` и длиннее [`IPC_MAX_MESSAGE_BYTES`].
pub fn encode_line(line: &str) -> Result<Vec<u8>, FrameError> {
    if line.contains('\n') || line.contains('\r') {
        return Err(FrameError::NewlineInLine);
    }
    if line.len() > IPC_MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge {
            limit: IPC_MAX_MESSAGE_BYTES,
        });
    }
    let mut out = Vec::with_capacity(line.len() + 1);
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    Ok(out)
}

/// Инкрементальный декодер JSON-lines: принимает произвольные куски байтов,
/// возвращает завершённые строки UTF-8.
///
/// Пустые строки пропускаются; завершающий `\r` перед `\n` отбрасывается.
/// При превышении лимита или невалидном UTF-8 возвращается ошибка, а буфер
/// очищается — соединение после такой ошибки следует закрыть.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    max_bytes: usize,
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Создаёт декодер с явным лимитом длины строки в байтах.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            buf: Vec::new(),
        }
    }

    /// Число буферизованных байт незавершённой строки.
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Лимит длины строки в байтах.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Добавляет порцию байтов и возвращает все полностью принятые строки.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, FrameError> {
        let mut lines = Vec::new();
        if chunk.is_empty() {
            return Ok(lines);
        }
        self.buf.extend_from_slice(chunk);
        let mut start = 0usize;
        loop {
            match self.buf[start..].iter().position(|&b| b == b'\n') {
                Some(rel) => {
                    let end = start + rel;
                    let mut payload_end = end;
                    if payload_end > start && self.buf[payload_end - 1] == b'\r' {
                        payload_end -= 1;
                    }
                    if payload_end - start > self.max_bytes {
                        self.buf.clear();
                        return Err(FrameError::TooLarge {
                            limit: self.max_bytes,
                        });
                    }
                    if payload_end > start {
                        let parsed =
                            std::str::from_utf8(&self.buf[start..payload_end]).map(str::to_owned);
                        match parsed {
                            Ok(line) => lines.push(line),
                            Err(_) => {
                                self.buf.clear();
                                return Err(FrameError::InvalidUtf8);
                            }
                        }
                    }
                    start = end + 1;
                }
                None => {
                    let pending = self.buf.len() - start;
                    if pending > self.max_bytes {
                        self.buf.clear();
                        return Err(FrameError::TooLarge {
                            limit: self.max_bytes,
                        });
                    }
                    break;
                }
            }
        }
        if start > 0 {
            self.buf.drain(..start);
        }
        Ok(lines)
    }
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new(IPC_MAX_MESSAGE_BYTES)
    }
}

/// Ошибки named pipe сервера/клиента.
#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    /// Ошибка фрейминга сообщения.
    #[error("ошибка кадра сообщения: {0}")]
    Frame(#[from] FrameError),
    /// Не удалось создать экземпляр named pipe.
    #[error("не удалось создать pipe {name}: код Windows {code}")]
    Create {
        /// Полное имя канала.
        name: String,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось подключиться к named pipe.
    #[error("не удалось подключиться к pipe {name}: код Windows {code}")]
    Connect {
        /// Полное имя канала.
        name: String,
        /// Код ошибки Windows.
        code: u32,
    },
    /// Не удалось построить дескриптор безопасности из SDDL.
    #[error("не удалось построить дескриптор безопасности pipe: код Windows {code}")]
    SecurityDescriptor {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Ошибка ввода-вывода named pipe.
    #[error("ошибка ввода-вывода pipe: код Windows {code}")]
    Io {
        /// Код ошибки Windows.
        code: u32,
    },
    /// Клиент не подключён (или уже отключился).
    #[error("клиент {0} не подключён")]
    NotConnected(ClientId),
    /// Очередь отправки клиента переполнена (клиент не читает данные).
    #[error("очередь отправки клиента {0} переполнена")]
    QueueFull(ClientId),
    /// Соединение закрыто.
    #[error("pipe закрыт")]
    Closed,
    /// Соединение разорвано другой стороной.
    #[error("pipe отключён")]
    Disconnected,
}

/// Событие сервера named pipe, передаваемое в обработчик.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeEvent {
    /// Новый клиент подключён (зарегистрирован до вызова обработчика).
    Connected(ClientId),
    /// Получена строка сообщения (без завершающего перевода строки).
    Message {
        /// Клиент-отправитель.
        client: ClientId,
        /// Строка сообщения (обычно JSON-конверт).
        line: String,
    },
    /// Клиент отключился (штатно, при ошибке кадра или закрытии сервера).
    Disconnected(ClientId),
}

/// Тип колбэка-обработчика событий сервера.
type EventHandler = dyn Fn(PipeEvent, &PipeServerHandle) + Send + Sync + 'static;

/// Внутреннее состояние сервера, разделяемое между потоками.
struct ServerInner {
    stop: OwnedEvent,
    stopping: AtomicBool,
    clients: Mutex<HashMap<u64, Arc<ClientSink>>>,
    next_id: AtomicU64,
    threads: Mutex<Vec<JoinHandle<()>>>,
    handler: Box<EventHandler>,
}

/// Очередь исходящих сообщений одного клиента и событие-будильник.
struct ClientSink {
    queue: Mutex<ClientQueue>,
    data_event: OwnedEvent,
    identity: Option<ClientIdentity>,
}

struct ClientQueue {
    items: VecDeque<Vec<u8>>,
    bytes: usize,
    disconnected: bool,
}

enum PushError {
    Disconnected,
    QueueFull,
}

impl ClientSink {
    fn new(identity: Option<ClientIdentity>) -> Result<Self, u32> {
        Ok(Self {
            queue: Mutex::new(ClientQueue {
                items: VecDeque::new(),
                bytes: 0,
                disconnected: false,
            }),
            // Ручной сброс: событие означает «очередь не пуста» и сбрасывается
            // только в `pop_line`, когда очередь опустела (автосброс терял
            // сигнал, если в очереди оставались ещё строки).
            data_event: OwnedEvent::new(true, false)?,
            identity,
        })
    }

    fn push_line(&self, data: Vec<u8>) -> Result<(), PushError> {
        let mut queue = lock_unpoisoned(&self.queue);
        if queue.disconnected {
            return Err(PushError::Disconnected);
        }
        if queue.bytes + data.len() > MAX_PENDING_WRITE_BYTES {
            return Err(PushError::QueueFull);
        }
        let was_empty = queue.items.is_empty();
        queue.bytes += data.len();
        queue.items.push_back(data);
        if was_empty {
            let _ = self.data_event.set();
        }
        Ok(())
    }

    fn pop_line(&self) -> Option<Vec<u8>> {
        let mut queue = lock_unpoisoned(&self.queue);
        let item = queue.items.pop_front()?;
        queue.bytes = queue.bytes.saturating_sub(item.len());
        if queue.items.is_empty() {
            // Сбрасываем будильник под тем же замком, чтобы не потерять
            // последующий push (он выставит событие после освобождения замка).
            let _ = self.data_event.reset();
        }
        Some(item)
    }

    fn mark_disconnected(&self) {
        let mut queue = lock_unpoisoned(&self.queue);
        queue.disconnected = true;
        queue.items.clear();
        queue.bytes = 0;
    }
}

/// Потокобезопасная ручка сервера для отправки сообщений из обработчика.
#[derive(Clone)]
pub struct PipeServerHandle {
    inner: Arc<ServerInner>,
}

impl PipeServerHandle {
    /// Отправляет строку (JSON) конкретному клиенту.
    ///
    /// Сообщение ставится в очередь и отправляется фоновым потоком клиента.
    pub fn send_to(&self, client: ClientId, line: &str) -> Result<(), PipeError> {
        let data = encode_line(line)?;
        let sink = {
            let map = lock_unpoisoned(&self.inner.clients);
            map.get(&client.0).cloned()
        };
        let Some(sink) = sink else {
            return Err(PipeError::NotConnected(client));
        };
        match sink.push_line(data) {
            Ok(()) => Ok(()),
            Err(PushError::Disconnected) => Err(PipeError::NotConnected(client)),
            Err(PushError::QueueFull) => Err(PipeError::QueueFull(client)),
        }
    }

    /// Ставит строку в очередь всем подключённым клиентам.
    ///
    /// Возвращает число клиентов, которым сообщение успешно поставлено в
    /// очередь (клиенты с переполненной очередью пропускаются).
    pub fn broadcast(&self, line: &str) -> Result<usize, PipeError> {
        let data = encode_line(line)?;
        let sinks: Vec<Arc<ClientSink>> = {
            let map = lock_unpoisoned(&self.inner.clients);
            map.values().cloned().collect()
        };
        let mut sent = 0usize;
        for sink in sinks {
            if sink.push_line(data.clone()).is_ok() {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Список идентификаторов подключённых клиентов.
    pub fn client_ids(&self) -> Vec<ClientId> {
        let map = lock_unpoisoned(&self.inner.clients);
        let mut ids: Vec<ClientId> = map.keys().map(|id| ClientId(*id)).collect();
        ids.sort_unstable();
        ids
    }

    /// Подключён ли клиент с данным идентификатором.
    pub fn is_connected(&self, client: ClientId) -> bool {
        let map = lock_unpoisoned(&self.inner.clients);
        map.contains_key(&client.0)
    }

    /// Число подключённых клиентов.
    pub fn client_count(&self) -> usize {
        let map = lock_unpoisoned(&self.inner.clients);
        map.len()
    }

    /// Идентичность клиента (PID/сессия/путь процесса), снятая при подключении.
    pub fn client_identity(&self, client: ClientId) -> Option<ClientIdentity> {
        let map = lock_unpoisoned(&self.inner.clients);
        map.get(&client.0).and_then(|sink| sink.identity.clone())
    }
}

impl fmt::Debug for PipeServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeServerHandle")
            .field("clients", &self.client_count())
            .finish_non_exhaustive()
    }
}

/// Сервер named pipe с фоновым потоком приёма подключений.
///
/// Каждый клиент обслуживается отдельным потоком (overlapped I/O). Остановка
/// сервера (`stop` или `Drop`) прерывает ожидающие операции, закрывает все
/// соединения и дожидается завершения потоков.
pub struct PipeServer {
    inner: Arc<ServerInner>,
    accept_thread: Option<JoinHandle<()>>,
}

impl PipeServer {
    /// Запускает сервер на канале `name` (полное имя `\\.\pipe\...` или короткое
    /// имя без префикса).
    ///
    /// Первый экземпляр pipe создаётся синхронно (ошибки ACL/имени/занятого
    /// канала возвращаются сразу); дальнейший приём подключений идёт в фоновом
    /// потоке. `handler` вызывается из потоков сервера и получает
    /// [`PipeServerHandle`] для ответов/рассылки.
    pub fn start<F>(name: &str, handler: F) -> Result<Self, PipeError>
    where
        F: Fn(PipeEvent, &PipeServerHandle) + Send + Sync + 'static,
    {
        let full_name = pipe_full_name(name);
        let owner_sid =
            current_user_sid_string().map_err(|code| PipeError::SecurityDescriptor { code })?;
        let sddl = format!(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})(A;;0x12019b;;;IU)(A;;0x12019b;;;AU)"
        );
        let sd = SecurityDescriptor::from_sddl(&sddl)?;
        let first_pipe = create_pipe_instance(&full_name, &sd, true)?;
        let stop = OwnedEvent::new(true, false).map_err(|code| PipeError::Io { code })?;
        let inner = Arc::new(ServerInner {
            stop,
            stopping: AtomicBool::new(false),
            clients: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            threads: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        });
        let accept_inner = inner.clone();
        let thread_name = format!("perehod-pipe-accept-{}", std::process::id());
        let accept_thread = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || accept_loop(accept_inner, full_name, first_pipe, sd))
            .map_err(|_| PipeError::Io { code: 0 })?;
        Ok(Self {
            inner,
            accept_thread: Some(accept_thread),
        })
    }

    /// Потокобезопасная ручка для отправки сообщений и рассылки событий.
    pub fn handle(&self) -> PipeServerHandle {
        PipeServerHandle {
            inner: self.inner.clone(),
        }
    }

    /// Работает ли сервер (не остановлен).
    pub fn is_running(&self) -> bool {
        !self.inner.stopping.load(Ordering::SeqCst)
    }

    /// Останавливает сервер: закрывает соединения и ждёт завершения потоков.
    ///
    /// Идемпотентно.
    pub fn stop(&mut self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
        let _ = self.inner.stop.set();
        {
            let mut map = lock_unpoisoned(&self.inner.clients);
            map.clear();
        }
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        let threads = {
            let mut guard = lock_unpoisoned(&self.inner.threads);
            std::mem::take(&mut *guard)
        };
        for thread in threads {
            let _ = thread.join();
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

impl fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeServer")
            .field("running", &self.is_running())
            .finish_non_exhaustive()
    }
}

/// Дескриптор безопасности канала (RAII, освобождается `LocalFree`).
struct SecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

// SAFETY: дескриптор безопасности — неизменяемый блок памяти, выделенный
// LocalAlloc; передача между потоками (в поток accept) безопасна, доступ к нему
// в CreateNamedPipeW только на чтение, владелец один.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, PipeError> {
        let wide = to_wide(sddl);
        let mut raw = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // SAFETY: wide — валидная UTF-16 строка SDDL с нулевым терминатором;
        // raw — локальная переменная, куда API запишет выделенный дескриптор.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut raw,
                None,
            )
        }
        .map_err(|err| PipeError::SecurityDescriptor {
            code: win32_code(&err),
        })?;
        if raw.0.is_null() {
            return Err(PipeError::SecurityDescriptor {
                code: last_error_code(),
            });
        }
        Ok(Self { raw })
    }

    fn as_ptr(&self) -> *mut c_void {
        self.raw.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.0.is_null() {
            // SAFETY: дескриптор выделен ConvertStringSecurityDescriptor... и
            // освобождается ровно один раз через LocalFree.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.raw.0)));
            }
        }
    }
}

fn pipe_full_name(name: &str) -> String {
    const PREFIX: &str = r"\\.\pipe\";
    if name.len() >= PREFIX.len() && name[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        name.to_string()
    } else {
        format!("{PREFIX}{name}")
    }
}

/// Возвращает строковый SID текущего пользователя (например, `S-1-5-18` для
/// SYSTEM или `S-1-5-21-...` для обычной учётной записи).
fn current_user_sid_string() -> Result<String, u32> {
    let mut raw_token = HANDLE(std::ptr::null_mut());
    // SAFETY: GetCurrentProcess возвращает псевдо-handle текущего процесса;
    // OpenProcessToken пишет handle токена с правом TOKEN_QUERY.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }
        .map_err(|err| win32_code(&err))?;
    let token = owned_from_handle(raw_token).ok_or_else(last_error_code)?;

    let mut needed = 0u32;
    // SAFETY: первый вызов с пустым буфером узнаёт требуемый размер
    // (ожидается ошибка ERROR_INSUFFICIENT_BUFFER с заполненным needed).
    let first = unsafe { GetTokenInformation(handle_of(&token), TokenUser, None, 0, &mut needed) };
    if let Err(err) = first {
        let code = win32_code(&err);
        if code != ERROR_INSUFFICIENT_BUFFER.0 || needed == 0 {
            return Err(code);
        }
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buffer = vec![0u64; words];
    // SAFETY: буфер имеет размер не меньше needed и выровнен; GetTokenInformation
    // заполняет его структурой TOKEN_USER.
    unsafe {
        GetTokenInformation(
            handle_of(&token),
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    }
    .map_err(|err| win32_code(&err))?;
    // SAFETY: буфер содержит валидную структуру TOKEN_USER с указателем на SID.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut raw_string = PWSTR(std::ptr::null_mut());
    // SAFETY: sid валиден; ConvertSidToStringSidW выделяет строку через LocalAlloc.
    unsafe { ConvertSidToStringSidW(sid, &mut raw_string) }.map_err(|err| win32_code(&err))?;
    if raw_string.0.is_null() {
        return Err(last_error_code());
    }
    // SAFETY: строка выделена LocalAlloc и завершена нулём; копируем её и
    // освобождаем буфер ровно один раз через LocalFree.
    let sid_string = unsafe {
        let mut len = 0usize;
        while *raw_string.0.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(raw_string.0, len));
        let _ = LocalFree(Some(HLOCAL(raw_string.0 as *mut c_void)));
        text
    };
    Ok(sid_string)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn create_pipe_instance(
    full_name: &str,
    sd: &SecurityDescriptor,
    first_instance: bool,
) -> Result<OwnedHandle, PipeError> {
    let wide = to_wide(full_name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: windows::core::BOOL(0),
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE.0;
    }
    let pipe_mode = NAMED_PIPE_MODE(
        PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0,
    );
    // SAFETY: wide — валидная строка имени pipe с нулевым терминатором;
    // SECURITY_ATTRIBUTES и дескриптор безопасности живы на время вызова;
    // CreateNamedPipeW возвращает HANDLE или INVALID_HANDLE_VALUE.
    let raw = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(open_mode),
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            Some(&sa as *const SECURITY_ATTRIBUTES),
        )
    };
    owned_from_handle(raw).ok_or_else(|| PipeError::Create {
        name: full_name.to_string(),
        code: last_error_code(),
    })
}

fn accept_loop(
    inner: Arc<ServerInner>,
    full_name: String,
    first_pipe: OwnedHandle,
    sd: SecurityDescriptor,
) {
    let mut next_pipe = Some(first_pipe);
    loop {
        if inner.stopping.load(Ordering::SeqCst) {
            break;
        }
        let pipe = match next_pipe.take() {
            Some(pipe) => pipe,
            None => match create_pipe_instance(&full_name, &sd, false) {
                Ok(pipe) => pipe,
                Err(_) => break,
            },
        };
        let connect_event = match OwnedEvent::new(true, false) {
            Ok(event) => event,
            Err(_) => break,
        };
        let mut ov = Box::new(OVERLAPPED::default());
        ov.hEvent = connect_event.raw();

        // SAFETY: handle pipe валиден; ov и connect_event живут до конца
        // ожидания подключения; overlapped-режим включён флагом OPENMODE.
        let mut connected = false;
        match unsafe { ConnectNamedPipe(handle_of(&pipe), Some(&mut *ov)) } {
            Ok(()) => connected = true,
            Err(err) => {
                let code = win32_code(&err);
                if code == ERROR_PIPE_CONNECTED.0 {
                    connected = true;
                } else if code == ERROR_IO_PENDING.0 {
                    let handles = [connect_event.raw(), inner.stop.raw()];
                    // SAFETY: оба handle валидны; ждём подключения клиента или
                    // сигнала остановки сервера.
                    let res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
                    if res == WAIT_OBJECT_0 {
                        let mut transferred = 0u32;
                        // SAFETY: операция ConnectNamedPipe завершена —
                        // получаем результат без ожидания.
                        match unsafe {
                            GetOverlappedResult(handle_of(&pipe), &*ov, &mut transferred, false)
                        } {
                            Ok(()) => connected = true,
                            Err(e) => {
                                let c = win32_code(&e);
                                if c == ERROR_PIPE_CONNECTED.0 {
                                    connected = true;
                                }
                            }
                        }
                    } else {
                        // Остановка сервера (или ошибка ожидания): отменяем
                        // подключение и дожидаемся завершения операции, чтобы
                        // безопасно закрыть handle/OVERLAPPED.
                        // SAFETY: отменяем нашу overlapped-операцию на pipe.
                        let _ = unsafe { CancelIoEx(handle_of(&pipe), Some(&*ov)) };
                        // SAFETY: ждём завершения отменённой/завершённой операции.
                        let _ = unsafe { WaitForSingleObject(connect_event.raw(), INFINITE) };
                        break;
                    }
                } else if code == ERROR_NO_DATA.0 {
                    // Клиент подключился и сразу закрылся — создаём новый экземпляр.
                    connected = false;
                }
            }
        }
        if !connected {
            continue;
        }

        let id = inner.next_id.fetch_add(1, Ordering::SeqCst);
        let identity = query_client_identity(handle_of(&pipe));
        let sink = match ClientSink::new(identity) {
            Ok(sink) => Arc::new(sink),
            Err(_) => continue,
        };
        {
            let mut map = lock_unpoisoned(&inner.clients);
            map.insert(id, sink.clone());
        }
        let handle = PipeServerHandle {
            inner: inner.clone(),
        };
        (inner.handler)(PipeEvent::Connected(ClientId(id)), &handle);

        let worker_inner = inner.clone();
        let worker_sink = sink.clone();
        let spawn_result = std::thread::Builder::new()
            .name(format!("perehod-pipe-client-{id}"))
            .spawn(move || {
                run_client(worker_inner, id, pipe, worker_sink);
            });
        match spawn_result {
            Ok(thread) => {
                let mut threads = lock_unpoisoned(&inner.threads);
                threads.push(thread);
            }
            Err(_) => {
                {
                    let mut map = lock_unpoisoned(&inner.clients);
                    map.remove(&id);
                }
                sink.mark_disconnected();
                if !inner.stopping.load(Ordering::SeqCst) {
                    (inner.handler)(PipeEvent::Disconnected(ClientId(id)), &handle);
                }
            }
        }
    }
}

fn emit_event(inner: &Arc<ServerInner>, event: PipeEvent) {
    let handle = PipeServerHandle {
        inner: inner.clone(),
    };
    (inner.handler)(event, &handle);
}

fn run_client(inner: Arc<ServerInner>, id: u64, pipe: OwnedHandle, sink: Arc<ClientSink>) {
    let _ = client_io_loop(&inner, id, &pipe, &sink);
    {
        let mut map = lock_unpoisoned(&inner.clients);
        if let Some(existing) = map.get(&id) {
            if Arc::ptr_eq(existing, &sink) {
                map.remove(&id);
            }
        }
    }
    sink.mark_disconnected();
    if !inner.stopping.load(Ordering::SeqCst) {
        emit_event(&inner, PipeEvent::Disconnected(ClientId(id)));
    }
}

enum IoArm {
    Completed,
    Pending,
    Failed(u32),
}

fn arm_read(pipe: &OwnedHandle, buf: &mut [u8], ov: &mut OVERLAPPED, ev: &OwnedEvent) -> IoArm {
    *ov = OVERLAPPED::default();
    ov.hEvent = ev.raw();
    let _ = ev.reset();
    // SAFETY: handle pipe валиден и открыт с FILE_FLAG_OVERLAPPED; буфер buf и
    // структура ov живут до завершения операции (ожидание/отмена гарантированы
    // вызывающим кодом); lpNumberOfBytesRead = None допустим для overlapped I/O.
    match unsafe { ReadFile(handle_of(pipe), Some(buf), None, Some(ov)) } {
        Ok(()) => IoArm::Completed,
        Err(err) => {
            let code = win32_code(&err);
            if code == ERROR_IO_PENDING.0 {
                IoArm::Pending
            } else {
                IoArm::Failed(code)
            }
        }
    }
}

fn arm_write(pipe: &OwnedHandle, buf: &[u8], ov: &mut OVERLAPPED, ev: &OwnedEvent) -> IoArm {
    *ov = OVERLAPPED::default();
    ov.hEvent = ev.raw();
    let _ = ev.reset();
    // SAFETY: handle pipe валиден и открыт с FILE_FLAG_OVERLAPPED; буфер buf и
    // структура ov живут до завершения операции.
    match unsafe { WriteFile(handle_of(pipe), Some(buf), None, Some(ov)) } {
        Ok(()) => IoArm::Completed,
        Err(err) => {
            let code = win32_code(&err);
            if code == ERROR_IO_PENDING.0 {
                IoArm::Pending
            } else {
                IoArm::Failed(code)
            }
        }
    }
}

fn complete_overlapped(pipe: &OwnedHandle, ov: &OVERLAPPED) -> Result<u32, u32> {
    let mut transferred = 0u32;
    // SAFETY: ov относится к операции на этом handle; bWait=false — операция
    // уже завершена (событие просигналило или ReadFile/WriteFile вернул успех).
    match unsafe { GetOverlappedResult(handle_of(pipe), ov, &mut transferred, false) } {
        Ok(()) => Ok(transferred),
        Err(err) => Err(win32_code(&err)),
    }
}

fn is_closed_code(code: u32) -> bool {
    code == ERROR_BROKEN_PIPE.0
        || code == ERROR_PIPE_NOT_CONNECTED.0
        || code == ERROR_NO_DATA.0
        || code == ERROR_HANDLE_EOF.0
        || code == ERROR_OPERATION_ABORTED.0
}

fn decode_and_emit(
    inner: &Arc<ServerInner>,
    id: u64,
    decoder: &mut FrameDecoder,
    bytes: &[u8],
) -> Result<(), PipeError> {
    let lines = decoder.push(bytes)?;
    for line in lines {
        emit_event(
            inner,
            PipeEvent::Message {
                client: ClientId(id),
                line,
            },
        );
    }
    Ok(())
}

fn client_io_loop(
    inner: &Arc<ServerInner>,
    id: u64,
    pipe: &OwnedHandle,
    sink: &Arc<ClientSink>,
) -> Result<(), PipeError> {
    let read_event = OwnedEvent::new(true, false).map_err(|code| PipeError::Io { code })?;
    let write_event = OwnedEvent::new(true, false).map_err(|code| PipeError::Io { code })?;
    let mut decoder = FrameDecoder::default();
    let mut read_buf = vec![0u8; READ_CHUNK_SIZE].into_boxed_slice();
    let mut read_ov = Box::new(OVERLAPPED::default());
    let mut write_ov = Box::new(OVERLAPPED::default());
    let mut read_pending = false;
    let mut write_pending = false;
    let mut read_done = false;
    // Текущее отправляемое сообщение: (байты, смещение уже записанного).
    let mut write_buf: Option<(Vec<u8>, usize)> = None;

    let loop_result: Result<(), PipeError> = (|| {
        loop {
            if inner.stopping.load(Ordering::SeqCst) {
                break;
            }

            // 1. Чтение: всегда держим одну overlapped-операцию в полёте.
            if !read_done && !read_pending {
                match arm_read(pipe, &mut read_buf, &mut read_ov, &read_event) {
                    IoArm::Pending => read_pending = true,
                    IoArm::Completed => {
                        match complete_overlapped(pipe, &read_ov) {
                            Ok(0) => {
                                read_done = true;
                            }
                            Ok(n) => {
                                decode_and_emit(inner, id, &mut decoder, &read_buf[..n as usize])?;
                            }
                            Err(code) if is_closed_code(code) => {
                                read_done = true;
                            }
                            Err(code) => return Err(PipeError::Io { code }),
                        }
                        // Синхронно завершённое чтение не оставляет pending-
                        // операции: возвращаемся к началу цикла, чтобы снова
                        // вооружить чтение (и обработать очередь записи).
                        continue;
                    }
                    IoArm::Failed(code) if is_closed_code(code) => {
                        read_done = true;
                    }
                    IoArm::Failed(code) => return Err(PipeError::Io { code }),
                }
            }

            // 2. Запись: берём следующее сообщение из очереди, если простаиваем.
            if write_buf.is_none() && !write_pending {
                if let Some(data) = sink.pop_line() {
                    write_buf = Some((data, 0));
                }
            }
            if !write_pending {
                if let Some((data, offset)) = write_buf.as_ref() {
                    if *offset >= data.len() {
                        write_buf = None;
                    } else {
                        let slice = &data[*offset..];
                        match arm_write(pipe, slice, &mut write_ov, &write_event) {
                            IoArm::Pending => write_pending = true,
                            IoArm::Completed => match complete_overlapped(pipe, &write_ov) {
                                Ok(n) => {
                                    if update_write_progress(&mut write_buf, n) {
                                        write_buf = None;
                                    }
                                }
                                Err(code) => {
                                    if is_closed_code(code) {
                                        break;
                                    }
                                    return Err(PipeError::Io { code });
                                }
                            },
                            IoArm::Failed(code) => {
                                if is_closed_code(code) {
                                    break;
                                }
                                return Err(PipeError::Io { code });
                            }
                        }
                    }
                }
            }

            // Если клиент закрыл свою сторону и все ответы отправлены — выходим.
            if read_done && write_buf.is_none() && !write_pending {
                break;
            }

            // 3. Ожидание события: stop, данные для записи, завершение чтения/записи.
            // `data_event` — level-triggered «очередь не пуста». Если сейчас уже идёт
            // запись (write_buf/write_pending), включать его в ожидание нельзя:
            // очередь может содержать ещё элементы, и событие останется сигнальным,
            // из-за чего WaitForMultipleObjects будет возвращать его немедленно и
            // никогда не обработает завершение записи/чтения (busy-loop).
            let can_take_next = write_buf.is_none() && !write_pending;
            let mut handles: Vec<HANDLE> = Vec::with_capacity(4);
            handles.push(inner.stop.raw());
            let data_index = if can_take_next {
                handles.push(sink.data_event.raw());
                Some(handles.len() - 1)
            } else {
                None
            };
            let read_index = if read_pending {
                handles.push(read_event.raw());
                Some(handles.len() - 1)
            } else {
                None
            };
            let write_index = if write_pending {
                handles.push(write_event.raw());
                Some(handles.len() - 1)
            } else {
                None
            };
            // SAFETY: все handle в срезе валидны, живут в этой функции/структурах
            // и не закрываются во время ожидания.
            let res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
            if res == WAIT_FAILED {
                return Err(PipeError::Io {
                    code: last_error_code(),
                });
            }
            let raw_index = res.0.wrapping_sub(WAIT_OBJECT_0.0);
            if res == WAIT_OBJECT_0 {
                // stop_event
                break;
            }
            if Some(raw_index as usize) == data_index {
                // data_event: цикл подхватит элемент очереди на шаге 2.
                continue;
            }
            if Some(raw_index as usize) == read_index {
                read_pending = false;
                match complete_overlapped(pipe, &read_ov) {
                    Ok(0) => read_done = true,
                    Ok(n) => {
                        decode_and_emit(inner, id, &mut decoder, &read_buf[..n as usize])?;
                    }
                    Err(code) if is_closed_code(code) => read_done = true,
                    Err(code) => return Err(PipeError::Io { code }),
                }
            } else if Some(raw_index as usize) == write_index {
                write_pending = false;
                match complete_overlapped(pipe, &write_ov) {
                    Ok(n) => {
                        if update_write_progress(&mut write_buf, n) {
                            write_buf = None;
                        }
                    }
                    Err(code) => {
                        if is_closed_code(code) {
                            break;
                        }
                        return Err(PipeError::Io { code });
                    }
                }
            } else {
                return Err(PipeError::Io { code: 0 });
            }
        }
        Ok(())
    })();

    // Перед освобождением буферов и OVERLAPPED обязательно отменяем и
    // дожидаемся завершения всех ожидающих операций.
    if read_pending {
        // SAFETY: отменяем конкретную overlapped-операцию на нашем handle.
        let _ = unsafe { CancelIoEx(handle_of(pipe), Some(&*read_ov)) };
        // SAFETY: ждём завершения отменённой/уже завершённой операции, чтобы
        // ядро не обращалось к буферу и OVERLAPPED после их освобождения.
        let _ = unsafe { WaitForSingleObject(read_event.raw(), INFINITE) };
    }
    if write_pending {
        // SAFETY: аналогично чтению — отменяем и дожидаемся записи.
        let _ = unsafe { CancelIoEx(handle_of(pipe), Some(&*write_ov)) };
        // SAFETY: ждём завершения записи до освобождения буфера.
        let _ = unsafe { WaitForSingleObject(write_event.raw(), INFINITE) };
    }
    loop_result
}

/// Обновляет смещение записи; возвращает `true`, если сообщение отправлено
/// полностью (или соединение закрыто).
fn update_write_progress(write_buf: &mut Option<(Vec<u8>, usize)>, written: u32) -> bool {
    let Some((data, offset)) = write_buf.as_mut() else {
        return true;
    };
    *offset = offset.saturating_add(written as usize);
    written == 0 || *offset >= data.len()
}

/// Клиент named pipe с overlapped-вводом-выводом и таймаутом чтения.
pub struct PipeClient {
    handle: OwnedHandle,
    io_event: OwnedEvent,
    decoder: FrameDecoder,
    pending_lines: VecDeque<String>,
    read_buf: Box<[u8]>,
    read_ov: Box<OVERLAPPED>,
    write_ov: Box<OVERLAPPED>,
    read_pending: bool,
    read_closed: bool,
}

impl PipeClient {
    /// Подключается к каналу с таймаутом по умолчанию (5 секунд).
    pub fn connect(name: &str) -> Result<Self, PipeError> {
        Self::connect_with_timeout(name, DEFAULT_CONNECT_TIMEOUT)
    }

    /// Подключается к каналу, ожидая появления свободного экземпляра не дольше
    /// `timeout`.
    pub fn connect_with_timeout(name: &str, timeout: Duration) -> Result<Self, PipeError> {
        let full_name = pipe_full_name(name);
        let wide = to_wide(&full_name);
        let deadline = Instant::now().checked_add(timeout);
        loop {
            // SAFETY: wide — валидная строка имени pipe; атрибуты не нужны,
            // handle открывается с FILE_FLAG_OVERLAPPED для таймаутов чтения.
            let opened = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    CLIENT_ACCESS_MASK,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_OVERLAPPED.0),
                    None,
                )
            };
            let raw = match opened {
                Ok(raw) => raw,
                Err(err) => {
                    let code = win32_code(&err);
                    let now = Instant::now();
                    let expired = deadline.is_some_and(|dl| now >= dl);
                    if code == ERROR_FILE_NOT_FOUND.0 {
                        if expired {
                            return Err(PipeError::Connect {
                                name: full_name,
                                code,
                            });
                        }
                        // Сервер мог ещё не создать экземпляр — ждём коротко,
                        // чтобы не крутить busy-loop.
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    if code == ERROR_PIPE_BUSY.0 {
                        if expired {
                            return Err(PipeError::Connect {
                                name: full_name,
                                code,
                            });
                        }
                        let remaining_ms = match deadline {
                            Some(dl) => {
                                let left = dl.saturating_duration_since(now);
                                let ms = left.as_millis().min(u128::from(u32::MAX - 1)) as u32;
                                ms.max(1)
                            }
                            None => 0xFFFF_FFFE,
                        };
                        // SAFETY: wide — валидная строка имени pipe; ожидаем
                        // освобождения экземпляра до remaining_ms.
                        let ok = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), remaining_ms) };
                        if !ok.as_bool() {
                            let last = last_error_code();
                            if last == ERROR_FILE_NOT_FOUND.0 {
                                continue;
                            }
                            return Err(PipeError::Connect {
                                name: full_name,
                                code: if last == 0 { code } else { last },
                            });
                        }
                        continue;
                    }
                    return Err(PipeError::Connect {
                        name: full_name,
                        code,
                    });
                }
            };
            let handle = owned_from_handle(raw).ok_or_else(|| PipeError::Connect {
                name: full_name.clone(),
                code: last_error_code(),
            })?;
            let io_event = OwnedEvent::new(true, false).map_err(|code| PipeError::Io { code })?;
            return Ok(Self {
                handle,
                io_event,
                decoder: FrameDecoder::default(),
                pending_lines: VecDeque::new(),
                read_buf: vec![0u8; READ_CHUNK_SIZE].into_boxed_slice(),
                read_ov: Box::new(OVERLAPPED::default()),
                write_ov: Box::new(OVERLAPPED::default()),
                read_pending: false,
                read_closed: false,
            });
        }
    }

    /// Отправляет одну строку (JSON) с завершающим `\n`.
    pub fn send_line(&mut self, line: &str) -> Result<(), PipeError> {
        let data = encode_line(line)?;
        self.write_all(&data)
    }

    /// Принимает одну строку, ожидая не дольше `timeout`.
    ///
    /// - `Ok(Some(line))` — получена строка;
    /// - `Ok(None)` — истёк таймаут (ожидающее чтение отменено, соединение
    ///   остаётся пригодным для следующих вызовов);
    /// - `Err(PipeError::Disconnected)` — другая сторона закрыла канал;
    /// - `Err(PipeError::Frame(..))` — нарушен фрейминг/UTF-8/лимит.
    pub fn recv_line(&mut self, timeout: Duration) -> Result<Option<String>, PipeError> {
        if let Some(line) = self.pending_lines.pop_front() {
            return Ok(Some(line));
        }
        if self.read_closed {
            return Err(PipeError::Disconnected);
        }
        let deadline = Instant::now().checked_add(timeout);
        loop {
            if !self.read_pending {
                match arm_read(
                    &self.handle,
                    &mut self.read_buf,
                    &mut self.read_ov,
                    &self.io_event,
                ) {
                    IoArm::Pending => self.read_pending = true,
                    IoArm::Completed => {
                        if self.finish_read()? {
                            if let Some(line) = self.pending_lines.pop_front() {
                                return Ok(Some(line));
                            }
                        }
                    }
                    IoArm::Failed(code) => {
                        if is_closed_code(code) {
                            self.read_closed = true;
                            return Err(PipeError::Disconnected);
                        }
                        return Err(PipeError::Io { code });
                    }
                }
            }

            if self.read_pending {
                let wait_ms = match deadline {
                    Some(dl) => {
                        let now = Instant::now();
                        if now >= dl {
                            0
                        } else {
                            let left = dl.saturating_duration_since(now);
                            let ms = left.as_millis().min(u128::from(u32::MAX - 1)) as u32;
                            ms.max(1)
                        }
                    }
                    None => INFINITE,
                };
                // SAFETY: io_event валиден; ожидаем завершения чтения или таймаута.
                let res = unsafe { WaitForSingleObject(self.io_event.raw(), wait_ms) };
                if res == WAIT_OBJECT_0 {
                    self.read_pending = false;
                    if self.finish_read()? {
                        if let Some(line) = self.pending_lines.pop_front() {
                            return Ok(Some(line));
                        }
                    }
                } else if res == WAIT_TIMEOUT {
                    self.cancel_pending_read();
                    return Ok(None);
                } else {
                    return Err(PipeError::Io {
                        code: last_error_code(),
                    });
                }
            }

            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Ok(None);
                }
            }
        }
    }

    /// Неблокирующая попытка принять строку (`timeout = 0`).
    pub fn try_recv_line(&mut self) -> Result<Option<String>, PipeError> {
        self.recv_line(Duration::ZERO)
    }

    /// Закрыто ли соединение (обнаружен EOF/обрыв).
    pub fn is_closed(&self) -> bool {
        self.read_closed
    }

    /// Обрабатывает завершённое чтение; возвращает `true`, если появились
    /// новые строки, `false` — если данных пока нет/строка не завершена.
    fn finish_read(&mut self) -> Result<bool, PipeError> {
        let transferred = match complete_overlapped(&self.handle, &self.read_ov) {
            Ok(n) => n,
            Err(code) if is_closed_code(code) => {
                self.read_closed = true;
                return Err(PipeError::Disconnected);
            }
            Err(code) => return Err(PipeError::Io { code }),
        };
        if transferred == 0 {
            self.read_closed = true;
            return Err(PipeError::Disconnected);
        }
        let before = self.pending_lines.len();
        let lines = self.decoder.push(&self.read_buf[..transferred as usize])?;
        self.pending_lines.extend(lines);
        Ok(self.pending_lines.len() > before)
    }

    fn cancel_pending_read(&mut self) {
        if !self.read_pending {
            return;
        }
        // SAFETY: отменяем конкретную overlapped-операцию чтения на нашем handle.
        let _ = unsafe { CancelIoEx(handle_of(&self.handle), Some(&*self.read_ov)) };
        // SAFETY: ждём завершения отменённой/уже завершённой операции, чтобы
        // переиспользовать буфер и OVERLAPPED при следующем чтении.
        let _ = unsafe { WaitForSingleObject(self.io_event.raw(), INFINITE) };
        self.read_pending = false;
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), PipeError> {
        let mut offset = 0usize;
        while offset < data.len() {
            *self.write_ov = OVERLAPPED::default();
            self.write_ov.hEvent = self.io_event.raw();
            let _ = self.io_event.reset();
            // SAFETY: handle открыт с FILE_FLAG_OVERLAPPED; срез data[offset..]
            // и OVERLAPPED живы до завершения операции (ожидаем/отменяем).
            let arm = match unsafe {
                WriteFile(
                    handle_of(&self.handle),
                    Some(&data[offset..]),
                    None,
                    Some(&mut *self.write_ov),
                )
            } {
                Ok(()) => IoArm::Completed,
                Err(err) => {
                    let code = win32_code(&err);
                    if code == ERROR_IO_PENDING.0 {
                        IoArm::Pending
                    } else {
                        IoArm::Failed(code)
                    }
                }
            };
            if let IoArm::Pending = arm {
                // SAFETY: io_event валиден; ждём завершения записи.
                let res = unsafe { WaitForSingleObject(self.io_event.raw(), INFINITE) };
                if res != WAIT_OBJECT_0 {
                    return Err(PipeError::Io {
                        code: if res == WAIT_TIMEOUT {
                            0
                        } else {
                            last_error_code()
                        },
                    });
                }
            } else if let IoArm::Failed(code) = arm {
                return Err(map_client_io_error(code));
            }
            match complete_overlapped(&self.handle, &self.write_ov) {
                Ok(n) => {
                    if n == 0 {
                        self.read_closed = true;
                        return Err(PipeError::Disconnected);
                    }
                    offset = offset.saturating_add(n as usize);
                }
                Err(code) => {
                    let err = map_client_io_error(code);
                    if matches!(err, PipeError::Disconnected) {
                        self.read_closed = true;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        self.cancel_pending_read();
    }
}

impl fmt::Debug for PipeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeClient")
            .field("closed", &self.read_closed)
            .finish_non_exhaustive()
    }
}

fn map_client_io_error(code: u32) -> PipeError {
    if is_closed_code(code) {
        PipeError::Disconnected
    } else {
        PipeError::Io { code }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;

    fn unique_pipe_name(tag: &str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        format!("perehod-win-test-pipe-{}-{}-{}", tag, std::process::id(), n)
    }

    #[test]
    fn encode_line_basic_and_errors() {
        assert_eq!(encode_line("{\"a\":1}").unwrap(), b"{\"a\":1}\n".to_vec());
        assert_eq!(encode_line("").unwrap(), b"\n".to_vec());
        assert_eq!(encode_line("a\nb"), Err(FrameError::NewlineInLine));
        assert_eq!(encode_line("a\rb"), Err(FrameError::NewlineInLine));
        let exact = "x".repeat(IPC_MAX_MESSAGE_BYTES);
        assert!(encode_line(&exact).is_ok());
        let too_big = "x".repeat(IPC_MAX_MESSAGE_BYTES + 1);
        assert_eq!(
            encode_line(&too_big),
            Err(FrameError::TooLarge {
                limit: IPC_MAX_MESSAGE_BYTES
            })
        );
    }

    #[test]
    fn decoder_handles_partial_crlf_and_multiple_lines() {
        let mut decoder = FrameDecoder::default();
        assert!(decoder.push(b"{\"a\":1}\r").unwrap().is_empty());
        assert_eq!(
            decoder.push(b"\n{\"b\":2}\n\n{\"c\":3").unwrap(),
            vec!["{\"a\":1}".to_string(), "{\"b\":2}".to_string()]
        );
        assert_eq!(decoder.pending_bytes(), 6);
        assert_eq!(decoder.push(b"}\n").unwrap(), vec!["{\"c\":3}".to_string()]);
        assert_eq!(decoder.pending_bytes(), 0);
        assert!(decoder.push(b"").unwrap().is_empty());
    }

    #[test]
    fn decoder_rejects_oversized_and_invalid_utf8() {
        let mut decoder = FrameDecoder::new(8);
        assert_eq!(
            decoder.push(b"123456789"),
            Err(FrameError::TooLarge { limit: 8 })
        );
        assert_eq!(decoder.pending_bytes(), 0);
        assert_eq!(
            decoder.push(b"123456789\n"),
            Err(FrameError::TooLarge { limit: 8 })
        );
        assert!(decoder.push(b"12345678\n").unwrap() == vec!["12345678".to_string()]);
        assert_eq!(
            decoder.push(&[0xFF, 0xFE, b'\n']),
            Err(FrameError::InvalidUtf8)
        );
        // После ошибки декодер снова пригоден для работы (буфер очищен).
        assert_eq!(decoder.push(b"ok\n").unwrap(), vec!["ok".to_string()]);
        // CRLF не съедает лимит: 8 байт + \r\n допустимы.
        let mut decoder8 = FrameDecoder::new(8);
        assert_eq!(
            decoder8.push(b"12345678\r\n").unwrap(),
            vec!["12345678".to_string()]
        );
    }

    fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut cond: F) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn client_identity_reports_current_process() {
        let name = unique_pipe_name("identity");
        let captured: Arc<Mutex<Option<ClientIdentity>>> = Arc::new(Mutex::new(None));
        let captured_handler = captured.clone();
        let server = PipeServer::start(&name, move |event, handle| {
            if let PipeEvent::Connected(client) = event {
                if let Some(identity) = handle.client_identity(client) {
                    *captured_handler.lock().unwrap_or_else(|e| e.into_inner()) = Some(identity);
                }
            }
        })
        .expect("запуск сервера");
        let mut client = PipeClient::connect(&name).expect("подключение клиента");
        client.send_line("hello").expect("send");
        assert!(wait_until(Duration::from_secs(5), || {
            captured.lock().unwrap_or_else(|e| e.into_inner()).is_some()
        }));
        let identity = captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .expect("идентичность клиента");
        assert_eq!(identity.pid, std::process::id());
        if let Some(expected_session) = crate::session::current_session_id() {
            assert_eq!(identity.session_id, expected_session);
        }
        let image = identity.image_path.expect("путь клиента");
        let current = std::env::current_exe().expect("current_exe");
        assert_eq!(
            image
                .trim_start_matches(r"\\?\")
                .replace('/', "\\")
                .to_lowercase(),
            current
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .replace('/', "\\")
                .to_lowercase()
        );
        drop(server);
    }

    #[test]
    fn server_client_echo_send_to_and_broadcast() {
        let name = unique_pipe_name("echo");
        let events: Arc<Mutex<Vec<PipeEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_for_handler = events.clone();
        let server = PipeServer::start(&name, move |event, handle| {
            events_for_handler
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(event.clone());
            if let PipeEvent::Message { client, line } = &event {
                if line == "ping-broadcast" {
                    let _ = handle.broadcast("{\"evt\":\"broadcast\"}");
                } else {
                    let _ = handle.send_to(*client, &format!("echo:{line}"));
                }
            }
        })
        .expect("запуск сервера");
        let server_handle = server.handle();

        let mut client = PipeClient::connect(&name).expect("подключение клиента 1");
        client.send_line("hello").expect("send");
        assert_eq!(
            client.recv_line(Duration::from_secs(5)).expect("recv"),
            Some("echo:hello".to_string())
        );

        // Второй клиент и broadcast.
        let mut client2 = PipeClient::connect(&name).expect("подключение клиента 2");
        assert!(wait_until(Duration::from_secs(5), || {
            server_handle.client_count() == 2
        }));
        client2.send_line("second").expect("send2");
        assert_eq!(
            client2.recv_line(Duration::from_secs(5)).expect("recv2"),
            Some("echo:second".to_string())
        );
        client.send_line("ping-broadcast").expect("send bcast");
        assert_eq!(
            client
                .recv_line(Duration::from_secs(5))
                .expect("recv bcast 1"),
            Some("{\"evt\":\"broadcast\"}".to_string())
        );
        assert_eq!(
            client2
                .recv_line(Duration::from_secs(5))
                .expect("recv bcast 2"),
            Some("{\"evt\":\"broadcast\"}".to_string())
        );

        // send_to несуществующего клиента.
        assert!(matches!(
            server_handle.send_to(ClientId(9999), "x"),
            Err(PipeError::NotConnected(ClientId(9999)))
        ));

        // Отключение клиента 2 → событие Disconnected.
        drop(client2);
        assert!(wait_until(Duration::from_secs(5), || {
            server_handle.client_count() == 1
        }));
        let disconnected_seen = wait_until(Duration::from_secs(5), || {
            events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|ev| matches!(ev, PipeEvent::Disconnected(id) if *id == ClientId(2)))
        });
        assert!(disconnected_seen, "событие Disconnected не пришло");

        // Таймаут чтения без данных не рвёт соединение.
        assert_eq!(
            client
                .recv_line(Duration::from_millis(80))
                .expect("timeout"),
            None
        );
        client
            .send_line("after-timeout")
            .expect("send after timeout");
        assert_eq!(
            client.recv_line(Duration::from_secs(5)).expect("recv"),
            Some("echo:after-timeout".to_string())
        );

        let ids = server_handle.client_ids();
        assert_eq!(ids, vec![ClientId(1)]);
        assert!(server_handle.is_connected(ClientId(1)));
        drop(server);
        // После остановки сервера клиент видит разрыв.
        assert!(matches!(
            client.recv_line(Duration::from_secs(5)),
            Err(PipeError::Disconnected)
        ));
    }

    #[test]
    fn server_handles_partial_and_coalesced_frames() {
        let name = unique_pipe_name("frames");
        let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let received_handler = received.clone();
        let server = PipeServer::start(&name, move |event, _handle| {
            if let PipeEvent::Message { line, .. } = event {
                received_handler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(line);
            }
        })
        .expect("server");
        let mut client = PipeClient::connect(&name).expect("connect");
        let payload = format!("{}\n{}\r\n", "a".repeat(100), "b".repeat(200));
        // Пишем двумя кусками через overlapped WriteFile, чтобы получить
        // частичный кадр на сервере.
        let bytes = payload.as_bytes();
        let (first, second) = bytes.split_at(30);
        raw_write(&mut client, first);
        std::thread::sleep(Duration::from_millis(30));
        raw_write(&mut client, second);
        assert!(wait_until(Duration::from_secs(5), || {
            received.lock().unwrap_or_else(|e| e.into_inner()).len() == 2
        }));
        {
            let lines = received.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(lines[0], "a".repeat(100));
            assert_eq!(lines[1], "b".repeat(200));
        }
        drop(server);
        assert!(matches!(
            client.recv_line(Duration::from_secs(2)),
            Err(PipeError::Disconnected)
        ));
    }

    #[test]
    fn server_disconnects_on_invalid_utf8_and_oversized_frame() {
        let name = unique_pipe_name("garbage");
        let messages: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let messages_handler = messages.clone();
        let server = PipeServer::start(&name, move |event, _handle| {
            if let PipeEvent::Message { line, .. } = event {
                messages_handler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(line);
            }
        })
        .expect("server");
        let handle = server.handle();

        // Невалидный UTF-8 → сервер разрывает соединение, сообщений нет.
        let mut bad = PipeClient::connect(&name).expect("connect bad");
        raw_write(&mut bad, &[0xFF, 0xFE, b'\n']);
        assert!(wait_until(Duration::from_secs(5), || {
            handle.client_count() == 0
        }));
        assert!(messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
        assert!(matches!(
            bad.recv_line(Duration::from_secs(2)),
            Err(PipeError::Disconnected)
        ));

        // Превышение лимита 1 МиБ → сервер разрывает соединение.
        let mut huge = PipeClient::connect(&name).expect("connect huge");
        assert!(wait_until(Duration::from_secs(5), || {
            handle.client_count() == 1
        }));
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..18 {
            // 18 * 64 КиБ = 1.125 МиБ > 1 МиБ без перевода строки.
            if raw_try_write(&mut huge, &chunk).is_err() {
                break;
            }
        }
        assert!(wait_until(Duration::from_secs(5), || {
            handle.client_count() == 0
        }));
        assert!(messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
        drop(server);
    }

    #[test]
    fn handler_can_queue_multiple_lines_for_same_client() {
        // Регрессия: несколько строк, поставленных в очередь одному клиенту из
        // обработчика (события + ответ), должны быть записаны без busy-loop на
        // level-triggered data_event.
        let name = unique_pipe_name("multi");
        let server = PipeServer::start(&name, move |event, handle| {
            if let PipeEvent::Message { client, line } = event {
                if line == "multi" {
                    for index in 0..5 {
                        let _ = handle.send_to(client, &format!("evt-{index}"));
                    }
                    let _ = handle.send_to(client, "resp");
                }
            }
        })
        .expect("server");
        let mut client = PipeClient::connect(&name).expect("connect");
        client.send_line("multi").expect("send");
        let mut received = Vec::new();
        for _ in 0..6 {
            let line = client
                .recv_line(Duration::from_secs(5))
                .expect("recv")
                .expect("строка не пришла вовремя");
            received.push(line);
        }
        assert_eq!(
            received,
            vec!["evt-0", "evt-1", "evt-2", "evt-3", "evt-4", "resp"]
        );
        drop(server);
    }

    #[test]
    fn server_rejects_duplicate_name() {
        let name = unique_pipe_name("squat");
        let _server = PipeServer::start(&name, |_, _| {}).expect("first server");
        // Второй сервер с тем же именем не должен создаться (FIRST_PIPE_INSTANCE).
        let second = PipeServer::start(&name, |_, _| {});
        assert!(
            matches!(second, Err(PipeError::Create { .. })),
            "second={second:?}"
        );
    }

    #[test]
    fn connect_to_missing_pipe_times_out() {
        let name = unique_pipe_name("missing");
        let started = Instant::now();
        let res = PipeClient::connect_with_timeout(&name, Duration::from_millis(80));
        assert!(matches!(res, Err(PipeError::Connect { .. })));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn recursive_stop_is_idempotent() {
        let name = unique_pipe_name("stop");
        let mut server = PipeServer::start(&name, |_, _| {}).expect("server");
        server.stop();
        server.stop();
        assert!(!server.is_running());
    }

    /// Записывает сырые байты в pipe-клиент через overlapped WriteFile.
    fn raw_write(client: &mut PipeClient, bytes: &[u8]) {
        let result = raw_try_write(client, bytes);
        assert!(result.is_ok(), "raw_write failed: {result:?}");
    }

    fn raw_try_write(client: &mut PipeClient, bytes: &[u8]) -> Result<(), u32> {
        let handle = handle_of(&client.handle);
        let ev = &client.io_event;
        let mut ov = Box::new(OVERLAPPED::default());
        ov.hEvent = ev.raw();
        let _ = ev.reset();
        let mut offset = 0usize;
        while offset < bytes.len() {
            *ov = OVERLAPPED::default();
            ov.hEvent = ev.raw();
            let _ = ev.reset();
            let res = unsafe { WriteFile(handle, Some(&bytes[offset..]), None, Some(&mut *ov)) };
            match res {
                Ok(()) => {}
                Err(err) => {
                    let code = win32_code(&err);
                    if code == ERROR_IO_PENDING.0 {
                        let w = unsafe { WaitForSingleObject(ev.raw(), 5000) };
                        if w != WAIT_OBJECT_0 {
                            return Err(code);
                        }
                    } else {
                        return Err(code);
                    }
                }
            }
            let mut n = 0u32;
            match unsafe { GetOverlappedResult(handle, &*ov, &mut n, false) } {
                Ok(()) => offset += n as usize,
                Err(err) => return Err(win32_code(&err)),
            }
        }
        Ok(())
    }
}
