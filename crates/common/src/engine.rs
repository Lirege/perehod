//! Манифест движков (`engines.json`, схема 1), раскладка установки и проверки путей.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::InstallError;
use crate::paths::{perehod_program_data_dir, ENGINES_DIR_NAME, SCHEMA_VERSION};

fn default_engine_schema_version() -> u32 {
    SCHEMA_VERSION
}

/// Тип ассета движка.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveKind {
    /// Zip-архив (с `archive_root` или без).
    Zip,
    /// Сырой exe (кладётся как `entry`).
    Exe,
}

impl ArchiveKind {
    /// Строковое имя типа (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Exe => "exe",
        }
    }
}

/// Оверлей бинаря `winws2.exe` (например, Flowseal main v1.0.9 с поддержкой
/// applist) поверх базового zip-движка zapret.
///
/// Устанавливается в тот же каталог `engines/zapret/<version>/bin/winws2.exe`
/// после проверки размера и SHA-256; остальные файлы (Lua, списки, WinDivert)
/// остаются от базового архива. Если загрузка/проверка оверлея не удалась,
/// установщик оставляет базовый `winws2.exe` (fail-open).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Winws2Override {
    /// Версия бинаря (например, `1.0.9`).
    pub version: String,
    /// Коммит Flowseal, из которого взят бинарь.
    pub commit: String,
    /// Pinned HTTPS URL сырого `bin/winws2.exe`.
    pub url: String,
    /// Точный размер файла, байт.
    pub size: u64,
    /// SHA-256 нижнего регистра, 64 hex-символа.
    pub sha256: String,
}

impl Winws2Override {
    /// Проверяет, что `sha256` — 64 hex-символа нижнего регистра.
    pub fn has_valid_sha256(&self) -> bool {
        is_valid_sha256(&self.sha256)
    }
}

fn is_valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Запись движка в `engines.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEntry {
    /// Идентификатор (`zapret`, `sing-box`, `wintun`, `tg-ws-proxy`).
    pub id: String,
    /// Версия (SemVer/тег без `v`).
    pub version: String,
    /// Pinned HTTPS URL загрузки.
    pub url: String,
    /// Точный размер файла, байт.
    pub size: u64,
    /// SHA-256 нижнего регистра, 64 hex-символа.
    pub sha256: String,
    /// Краткая лицензия.
    pub license: String,
    /// Тип ассета (`zip`/`exe`).
    pub archive: ArchiveKind,
    /// Верхняя папка внутри архива (`null` для `exe`).
    pub archive_root: Option<String>,
    /// Каталог установки относительно `%ProgramData%\Perehod\` (`engines/<id>/<version>`).
    pub install_dir: String,
    /// Относительный путь точки входа внутри `install_dir`.
    pub entry: String,
    /// Репозиторий/сайт-источник.
    pub source: String,
    /// Commit тега, если есть.
    pub commit: Option<String>,
    /// Примечания/оговорки.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Опциональный оверлей `winws2.exe` (zapret; M6.2 T6.2.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winws2_override: Option<Winws2Override>,
}

impl EngineEntry {
    /// Проверяет, что `sha256` — 64 hex-символа нижнего регистра.
    pub fn has_valid_sha256(&self) -> bool {
        is_valid_sha256(&self.sha256)
    }

    /// Проверяет относительный путь `entry` (не пустой, не абсолютный, без `..` и `:`).
    pub fn has_safe_entry(&self) -> bool {
        is_safe_relative_path(&self.entry)
    }
}

fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !path.contains(':')
        && !path.split(['/', '\\']).any(|part| part == "..")
}

/// Корневая структура `assets/seed/engines.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineManifest {
    /// Версия схемы (1).
    #[serde(default = "default_engine_schema_version")]
    pub schema_version: u32,
    /// Дата обновления манифеста (`YYYY-MM-DD`).
    pub updated_at: String,
    /// Записи движков.
    #[serde(default)]
    pub engines: Vec<EngineEntry>,
}

impl EngineManifest {
    /// Находит движок по `id`.
    pub fn find(&self, id: &str) -> Option<&EngineEntry> {
        self.engines.iter().find(|entry| entry.id == id)
    }

    /// Базовая валидация манифеста (схема, уникальность id, sha256/размер/url/пути).
    pub fn validate(&self) -> Result<(), InstallError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(InstallError::InvalidManifest {
                reason: format!("schema_version={} (ожидается 1)", self.schema_version),
            });
        }
        if self.updated_at.trim().is_empty() {
            return Err(InstallError::InvalidManifest {
                reason: "пустой updated_at".to_owned(),
            });
        }
        let mut seen = std::collections::HashSet::new();
        for entry in &self.engines {
            if entry.id.trim().is_empty() || entry.version.trim().is_empty() {
                return Err(InstallError::InvalidManifest {
                    reason: "пустые id или version".to_owned(),
                });
            }
            if !seen.insert(entry.id.as_str()) {
                return Err(InstallError::InvalidManifest {
                    reason: format!("дублирующийся id {}", entry.id),
                });
            }
            if !entry.url.starts_with("https://") {
                return Err(InstallError::InvalidManifest {
                    reason: format!("url движка {} не https", entry.id),
                });
            }
            if entry.size == 0 {
                return Err(InstallError::InvalidManifest {
                    reason: format!("нулевой size движка {}", entry.id),
                });
            }
            if !entry.has_valid_sha256() {
                return Err(InstallError::InvalidManifest {
                    reason: format!("некорректный sha256 движка {}", entry.id),
                });
            }
            if entry.archive == ArchiveKind::Exe && entry.archive_root.is_some() {
                return Err(InstallError::InvalidManifest {
                    reason: format!("archive_root должен быть null для exe ({})", entry.id),
                });
            }
            validate_install_dir(entry)?;
            if !entry.has_safe_entry() {
                return Err(InstallError::InvalidEntryPath {
                    path: entry.entry.clone(),
                });
            }
            if let Some(overlay) = &entry.winws2_override {
                validate_winws2_override(entry, overlay)?;
            }
        }
        Ok(())
    }
}

fn validate_winws2_override(
    entry: &EngineEntry,
    overlay: &Winws2Override,
) -> Result<(), InstallError> {
    if entry.id != "zapret" || entry.archive != ArchiveKind::Zip {
        return Err(InstallError::InvalidManifest {
            reason: format!(
                "winws2_override допустим только для zip-движка zapret ({})",
                entry.id
            ),
        });
    }
    if overlay.version.trim().is_empty() {
        return Err(InstallError::InvalidManifest {
            reason: "winws2_override: пустая версия".to_owned(),
        });
    }
    if overlay.commit.trim().is_empty() {
        return Err(InstallError::InvalidManifest {
            reason: "winws2_override: пустой commit".to_owned(),
        });
    }
    if !overlay.url.starts_with("https://") {
        return Err(InstallError::InvalidManifest {
            reason: "winws2_override: url не https".to_owned(),
        });
    }
    if overlay.size == 0 {
        return Err(InstallError::InvalidManifest {
            reason: "winws2_override: нулевой size".to_owned(),
        });
    }
    if !overlay.has_valid_sha256() {
        return Err(InstallError::InvalidManifest {
            reason: "winws2_override: некорректный sha256".to_owned(),
        });
    }
    Ok(())
}

fn validate_install_dir(entry: &EngineEntry) -> Result<(), InstallError> {
    let expected = format!("{ENGINES_DIR_NAME}/{}/{}", entry.id, entry.version);
    let actual = entry.install_dir.replace('\\', "/");
    if actual != expected || !is_safe_relative_path(&actual) {
        return Err(InstallError::InvalidInstallDir {
            dir: entry.install_dir.clone(),
        });
    }
    Ok(())
}

/// Раскладка установки движков относительно каталога данных службы (`%ProgramData%\Perehod`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallLayout {
    data_root: PathBuf,
}

impl InstallLayout {
    /// Создаёт раскладку от каталога `%ProgramData%\Perehod`.
    pub fn new(data_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
        }
    }

    /// Создаёт раскладку от базового `%ProgramData%` (добавляет `Perehod`).
    pub fn from_program_data_base(program_data_base: &Path) -> Self {
        Self {
            data_root: perehod_program_data_dir(program_data_base),
        }
    }

    /// Корень данных службы (`%ProgramData%\Perehod`).
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// Корень установленных движков (`<data_root>\engines`).
    pub fn engines_root(&self) -> PathBuf {
        self.data_root.join(ENGINES_DIR_NAME)
    }

    /// Ожидаемый относительный каталог установки `engines/<id>/<version>`.
    pub fn expected_rel_dir(id: &str, version: &str) -> String {
        format!("{ENGINES_DIR_NAME}/{id}/{version}")
    }

    /// Каталог движка `<id>/<version>` под `engines`.
    pub fn engine_dir(&self, id: &str, version: &str) -> PathBuf {
        self.engines_root().join(id).join(version)
    }

    /// Проверяет, что `install_dir` записи равен `engines/<id>/<version>` и безопасен.
    pub fn validate_entry(&self, entry: &EngineEntry) -> Result<(), InstallError> {
        validate_install_dir(entry)?;
        if !entry.has_safe_entry() {
            return Err(InstallError::InvalidEntryPath {
                path: entry.entry.clone(),
            });
        }
        Ok(())
    }

    /// Каталог установки из записи манифеста (после проверки `install_dir`).
    pub fn engine_dir_for_entry(&self, entry: &EngineEntry) -> Result<PathBuf, InstallError> {
        validate_install_dir(entry)?;
        Ok(self.data_root.join(&entry.install_dir))
    }

    /// Полный путь к точке входа движка (после проверки путей).
    pub fn entry_path(&self, entry: &EngineEntry) -> Result<PathBuf, InstallError> {
        self.validate_entry(entry)?;
        Ok(self.data_root.join(&entry.install_dir).join(&entry.entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_entry() -> EngineEntry {
        EngineEntry {
            id: "zapret".to_owned(),
            version: "2.0.0".to_owned(),
            url: "https://example.com/zapret-2.0.0.zip".to_owned(),
            size: 100,
            sha256: "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70".to_owned(),
            license: "MIT".to_owned(),
            archive: ArchiveKind::Zip,
            archive_root: Some("zapret-2.0.0".to_owned()),
            install_dir: "engines/zapret/2.0.0".to_owned(),
            entry: "bin/winws2.exe".to_owned(),
            source: "https://example.com/repo".to_owned(),
            commit: Some("abc".to_owned()),
            notes: Some("note".to_owned()),
            winws2_override: None,
        }
    }

    #[test]
    fn manifest_validate_and_find() {
        let entry = sample_entry();
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![entry.clone()],
        };
        assert!(manifest.validate().is_ok());
        assert_eq!(manifest.find("zapret"), Some(&entry));
        assert_eq!(manifest.find("nope"), None);

        let mut bad = manifest.clone();
        bad.engines[0].sha256 = "ABC".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InstallError::InvalidManifest { .. })
        ));

        let mut bad = manifest.clone();
        bad.engines[0].install_dir = "engines/../evil".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InstallError::InvalidInstallDir { .. })
        ));

        let mut bad = manifest.clone();
        bad.engines[0].entry = "../evil.exe".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(InstallError::InvalidEntryPath { .. })
        ));

        let mut bad = manifest.clone();
        bad.schema_version = 2;
        assert!(matches!(
            bad.validate(),
            Err(InstallError::InvalidManifest { .. })
        ));

        let mut bad = manifest;
        bad.engines.push(sample_entry());
        assert!(matches!(
            bad.validate(),
            Err(InstallError::InvalidManifest { .. })
        ));
    }

    #[test]
    fn winws2_override_validation() {
        let mut entry = sample_entry();
        entry.winws2_override = Some(Winws2Override {
            version: "1.0.9".to_owned(),
            commit: "2f6ef759a704e86c94b7e3556de09cb519892f61".to_owned(),
            url: "https://example.invalid/bin/winws2.exe".to_owned(),
            size: 667136,
            sha256: "a".repeat(64),
        });
        let manifest = |entry: EngineEntry| EngineManifest {
            schema_version: 1,
            updated_at: "2027-01-02".to_owned(),
            engines: vec![entry],
        };
        manifest(entry.clone()).validate().unwrap();

        let mut bad_url = entry.clone();
        bad_url.winws2_override.as_mut().unwrap().url =
            "http://example.invalid/winws2.exe".to_owned();
        assert!(manifest(bad_url).validate().is_err());

        let mut bad_sha = entry.clone();
        bad_sha.winws2_override.as_mut().unwrap().sha256 = "ABC".to_owned();
        assert!(manifest(bad_sha).validate().is_err());

        let mut zero_size = entry.clone();
        zero_size.winws2_override.as_mut().unwrap().size = 0;
        assert!(manifest(zero_size).validate().is_err());

        let mut wrong_engine = entry.clone();
        wrong_engine.id = "sing-box".to_owned();
        wrong_engine.install_dir = "engines/sing-box/2.0.0".to_owned();
        assert!(manifest(wrong_engine).validate().is_err());

        let mut wrong_archive = entry;
        wrong_archive.archive = ArchiveKind::Exe;
        wrong_archive.archive_root = None;
        assert!(manifest(wrong_archive).validate().is_err());
    }

    #[test]
    fn install_layout_paths() {
        let layout = InstallLayout::from_program_data_base(Path::new(r"C:\PD"));
        assert_eq!(layout.data_root(), Path::new(r"C:\PD\Perehod"));
        assert_eq!(layout.engines_root(), Path::new(r"C:\PD\Perehod\engines"));
        assert_eq!(
            layout.engine_dir("zapret", "2.0.0"),
            Path::new(r"C:\PD\Perehod\engines\zapret\2.0.0")
        );
        assert_eq!(
            InstallLayout::expected_rel_dir("sing-box", "1.14.11"),
            "engines/sing-box/1.14.11"
        );

        let entry = sample_entry();
        assert_eq!(
            layout.engine_dir_for_entry(&entry).unwrap(),
            Path::new(r"C:\PD\Perehod\engines\zapret\2.0.0")
        );
        assert_eq!(
            layout.entry_path(&entry).unwrap(),
            Path::new(r"C:\PD\Perehod\engines\zapret\2.0.0\bin\winws2.exe")
        );
    }

    #[test]
    fn archive_kind_serde() {
        assert_eq!(
            serde_json::to_value(ArchiveKind::Zip).unwrap(),
            json!("zip")
        );
        assert_eq!(
            serde_json::to_value(ArchiveKind::Exe).unwrap(),
            json!("exe")
        );
    }

    #[test]
    fn install_error_codes() {
        let cases = [
            (InstallError::HashMismatch, "hash_mismatch"),
            (InstallError::SizeMismatch, "size_mismatch"),
            (InstallError::ArchiveUnsafe, "archive_unsafe"),
            (
                InstallError::UnsupportedArchive {
                    kind: "rar".to_owned(),
                },
                "unsupported_archive",
            ),
            (
                InstallError::MissingEntry {
                    path: "LICENSE".to_owned(),
                },
                "missing_entry",
            ),
            (
                InstallError::InvalidManifest {
                    reason: "x".to_owned(),
                },
                "invalid_manifest",
            ),
            (
                InstallError::InvalidInstallDir {
                    dir: "x".to_owned(),
                },
                "invalid_install_dir",
            ),
            (
                InstallError::InvalidEntryPath {
                    path: "x".to_owned(),
                },
                "invalid_entry_path",
            ),
            (InstallError::HttpTimeout, "http_timeout"),
            (InstallError::HttpTransport, "http_transport"),
            (InstallError::HttpStatus { status: 404 }, "http_status"),
            (
                InstallError::Io {
                    reason: "disk".to_owned(),
                },
                "io",
            ),
        ];
        for (error, code) in cases {
            assert_eq!(error.code(), code);
            assert!(!error.to_string().is_empty());
        }
    }
}
