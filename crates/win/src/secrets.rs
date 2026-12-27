//! Файловое хранилище секретов `secrets\subscriptions.bin` (и аналогичных):
//! записи шифруются DPAPI (machine scope), файл — только зашифрованные блобы.
//!
//! Формат (`docs/formats.md` §7.6):
//! `magic "PRHD" | version u16 = 1 | count u16 | [id_len u16, id utf8, blob_len u32, blob]...`
//! (все целые — little-endian). Повреждённая запись не роняет загрузку: она
//! попадает в `corrupted`, остальные записи доступны.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::dpapi::{protect_machine, unprotect_machine};

const MAGIC: &[u8; 4] = b"PRHD";
const FORMAT_VERSION: u16 = 1;

/// Ошибка файлового хранилища секретов (`Display` без секретов).
#[derive(Debug, Error)]
pub enum SecretsError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы: {0}")]
    Io(String),
    /// Некорректный формат файла (магия/версия/структура).
    #[error("некорректный формат хранилища секретов: {0}")]
    InvalidFormat(String),
    /// Ошибка DPAPI при шифровании.
    #[error("ошибка шифрования DPAPI: {0}")]
    Dpapi(String),
}

/// Результат загрузки всех записей.
#[derive(Debug, Default)]
pub struct LoadedSecrets {
    /// Расшифрованные записи `id -> plaintext` (в памяти; не логировать).
    pub records: BTreeMap<String, Vec<u8>>,
    /// Идентификаторы записей, которые не удалось расшифровать/разобрать.
    pub corrupted: Vec<String>,
}

/// Файловое DPAPI-хранилище секретов.
#[derive(Debug, Clone)]
pub struct SecretStore {
    path: PathBuf,
}

impl SecretStore {
    /// Создаёт хранилище по пути к файлу (файл может не существовать).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Путь к файлу хранилища.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_raw(&self) -> Result<BTreeMap<String, Vec<u8>>, SecretsError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeMap::new());
            }
            Err(error) => return Err(SecretsError::Io(error.to_string())),
        };
        parse_raw(&bytes)
    }

    fn write_raw(&self, records: &BTreeMap<String, Vec<u8>>) -> Result<(), SecretsError> {
        let bytes = serialize_raw(records)?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| SecretsError::Io(error.to_string()))?;
        }
        let mut temp = self.path.clone();
        let file_name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "secrets.bin".to_owned());
        temp.set_file_name(format!("{file_name}.tmp"));
        std::fs::write(&temp, &bytes).map_err(|error| SecretsError::Io(error.to_string()))?;
        if let Err(error) = std::fs::rename(&temp, &self.path) {
            let _ = std::fs::remove_file(&temp);
            return Err(SecretsError::Io(error.to_string()));
        }
        Ok(())
    }

    /// Загружает и расшифровывает все записи. Повреждённые DPAPI-блобы
    /// попадают в [`LoadedSecrets::corrupted`], а не прерывают загрузку.
    pub fn load_all(&self) -> Result<LoadedSecrets, SecretsError> {
        let raw = self.read_raw()?;
        let mut loaded = LoadedSecrets::default();
        for (id, blob) in raw {
            match unprotect_machine(&blob) {
                Ok(plain) => {
                    loaded.records.insert(id, plain);
                }
                Err(_) => loaded.corrupted.push(id),
            }
        }
        Ok(loaded)
    }

    /// Идентификаторы всех записей (включая повреждённые).
    pub fn ids(&self) -> Result<Vec<String>, SecretsError> {
        Ok(self.read_raw()?.into_keys().collect())
    }

    /// Расшифровывает одну запись (`None`, если записи нет; `Err(Dpapi)`,
    /// если блоб повреждён).
    pub fn get(&self, id: &str) -> Result<Option<Vec<u8>>, SecretsError> {
        let raw = self.read_raw()?;
        let Some(blob) = raw.get(id) else {
            return Ok(None);
        };
        unprotect_machine(blob)
            .map(Some)
            .map_err(|error| SecretsError::Dpapi(error.to_string()))
    }

    /// Шифрует и сохраняет запись `id` (перезаписывает существующую).
    pub fn put(&self, id: &str, plaintext: &[u8]) -> Result<(), SecretsError> {
        if id.is_empty() || id.len() > u16::MAX as usize || id.contains('\0') {
            return Err(SecretsError::InvalidFormat(
                "некорректный id записи".to_owned(),
            ));
        }
        let blob =
            protect_machine(plaintext).map_err(|error| SecretsError::Dpapi(error.to_string()))?;
        let mut raw = self.read_raw()?;
        raw.insert(id.to_owned(), blob);
        self.write_raw(&raw)
    }

    /// Удаляет запись; возвращает `true`, если запись была.
    pub fn remove(&self, id: &str) -> Result<bool, SecretsError> {
        let mut raw = self.read_raw()?;
        let removed = raw.remove(id).is_some();
        if removed {
            self.write_raw(&raw)?;
        }
        Ok(removed)
    }
}

fn parse_raw(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, SecretsError> {
    if bytes.is_empty() {
        return Ok(BTreeMap::new());
    }
    if bytes.len() < 8 {
        return Err(SecretsError::InvalidFormat(
            "слишком короткий файл".to_owned(),
        ));
    }
    if &bytes[0..4] != MAGIC {
        return Err(SecretsError::InvalidFormat("неверная сигнатура".to_owned()));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(SecretsError::InvalidFormat(format!(
            "неподдерживаемая версия {version}"
        )));
    }
    let count = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    let mut offset = 8usize;
    let mut records = BTreeMap::new();
    for _ in 0..count {
        if offset + 2 > bytes.len() {
            return Err(SecretsError::InvalidFormat("обрыв id_len".to_owned()));
        }
        let id_len = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        offset += 2;
        if offset + id_len + 4 > bytes.len() {
            return Err(SecretsError::InvalidFormat("обрыв записи".to_owned()));
        }
        let id = std::str::from_utf8(&bytes[offset..offset + id_len])
            .map_err(|_| SecretsError::InvalidFormat("id не UTF-8".to_owned()))?
            .to_owned();
        offset += id_len;
        let blob_len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        offset += 4;
        if offset + blob_len > bytes.len() {
            return Err(SecretsError::InvalidFormat("обрыв blob".to_owned()));
        }
        let blob = bytes[offset..offset + blob_len].to_vec();
        offset += blob_len;
        records.insert(id, blob);
    }
    if offset != bytes.len() {
        return Err(SecretsError::InvalidFormat(
            "лишние байты в конце".to_owned(),
        ));
    }
    Ok(records)
}

fn serialize_raw(records: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, SecretsError> {
    if records.len() > u16::MAX as usize {
        return Err(SecretsError::InvalidFormat(
            "слишком много записей".to_owned(),
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(records.len() as u16).to_le_bytes());
    for (id, blob) in records {
        let id_bytes = id.as_bytes();
        if id_bytes.len() > u16::MAX as usize {
            return Err(SecretsError::InvalidFormat("слишком длинный id".to_owned()));
        }
        out.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(id_bytes);
        let blob_len = u32::try_from(blob.len())
            .map_err(|_| SecretsError::InvalidFormat("слишком большой блоб".to_owned()))?;
        out.extend_from_slice(&blob_len.to_le_bytes());
        out.extend_from_slice(blob);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_store(tag: &str) -> (PathBuf, SecretStore) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("perehod-secrets-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("subscriptions.bin");
        (dir, SecretStore::new(&path))
    }

    #[test]
    fn put_get_remove_roundtrip_and_ciphertext_on_disk() {
        let (dir, store) = temp_store("roundtrip");
        assert!(store.get("missing").unwrap().is_none());
        let plain = b"{\"url\":\"https://sub.example.com/secret-token\"}";
        store.put("sub-1", plain).unwrap();
        assert_eq!(
            store.get("sub-1").unwrap().as_deref(),
            Some(plain.as_slice())
        );
        assert_eq!(store.ids().unwrap(), vec!["sub-1".to_owned()]);

        // На диске нет открытого текста.
        let raw = std::fs::read(store.path()).unwrap();
        assert!(!raw.windows(8).any(|window| window == b"secret-t"));
        assert_eq!(&raw[0..4], b"PRHD");

        // Перезапись и вторая запись.
        store.put("sub-1", b"new value").unwrap();
        store.put("sub-2", b"second").unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.records.len(), 2);
        assert!(loaded.corrupted.is_empty());
        assert_eq!(loaded.records["sub-1"], b"new value");

        assert!(store.remove("sub-1").unwrap());
        assert!(!store.remove("sub-1").unwrap());
        assert!(store.get("sub-1").unwrap().is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupted_blob_is_reported_not_fatal() {
        let (dir, store) = temp_store("corrupt");
        store.put("good", b"ok").unwrap();
        let mut raw = store.read_raw().unwrap();
        raw.insert(
            "broken".to_owned(),
            vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        );
        store.write_raw(&raw).unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.records.len(), 1);
        assert!(loaded.records.contains_key("good"));
        assert_eq!(loaded.corrupted, vec!["broken".to_owned()]);
        assert!(matches!(store.get("broken"), Err(SecretsError::Dpapi(_))));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_file_format_is_an_error() {
        let (dir, store) = temp_store("format");
        std::fs::write(store.path(), b"NOPE12345678").unwrap();
        assert!(matches!(
            store.load_all(),
            Err(SecretsError::InvalidFormat(_))
        ));
        std::fs::write(store.path(), b"PRHD").unwrap();
        assert!(matches!(
            store.load_all(),
            Err(SecretsError::InvalidFormat(_))
        ));
        // Обрыв записи.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PRHD");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&5u16.to_le_bytes());
        bytes.extend_from_slice(b"sub-1");
        std::fs::write(store.path(), &bytes).unwrap();
        assert!(matches!(
            store.load_all(),
            Err(SecretsError::InvalidFormat(_))
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }
}
