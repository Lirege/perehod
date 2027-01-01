//! Установка внешних движков по seed-манифесту (`engines.json`) — режим
//! `perehod-daemon --install-engines`.
//!
//! Используется установщиком (`scripts/install.ps1`) и вручную владельцем для
//! загрузки/проверки pinned-версий (SHA-256) без запуска службы. Сеть нужна
//! только для скачивания по pinned HTTPS URL; без сети команда завершается
//! ошибкой и ничего не меняет.

use std::io::Write;
use std::path::Path;

use perehod_common::{EngineEntry, EngineManifest, InstallLayout};
use perehod_engines::install::{install_entry, Fetcher, InstallOutcome, SystemCurlFetcher};

/// Отбирает движки из манифеста по списку `only` (пустой список — все).
pub fn select_manifest(
    manifest: &EngineManifest,
    only: &[String],
) -> Result<EngineManifest, String> {
    if only.is_empty() {
        return Ok(manifest.clone());
    }
    let mut selected: Vec<EngineEntry> = Vec::new();
    for id in only {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        let Some(entry) = manifest.find(id) else {
            return Err(format!(
                "движок «{id}» отсутствует в манифесте (доступны: {})",
                manifest
                    .engines
                    .iter()
                    .map(|e| e.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        if !selected.iter().any(|e| e.id == entry.id) {
            selected.push(entry.clone());
        }
    }
    if selected.is_empty() {
        return Err("не выбрано ни одного движка".to_owned());
    }
    Ok(EngineManifest {
        schema_version: manifest.schema_version,
        updated_at: manifest.updated_at.clone(),
        engines: selected,
    })
}

/// Устанавливает движки из манифеста через переданный загрузчик, печатая ход
/// установки в `out`.
pub fn install_and_report(
    manifest: &EngineManifest,
    layout: &InstallLayout,
    fetcher: &mut dyn Fetcher,
    out: &mut dyn Write,
) -> Result<Vec<InstallOutcome>, String> {
    manifest
        .validate()
        .map_err(|error| format!("некорректный манифест движков: {error}"))?;
    let mut outcomes = Vec::new();
    for entry in &manifest.engines {
        let _ = writeln!(
            out,
            "Установка {} {} ({} байт, sha256 {})…",
            entry.id, entry.version, entry.size, entry.sha256
        );
        let outcome = install_entry(entry, fetcher, layout)
            .map_err(|error| format!("движок {} {}: {error}", entry.id, entry.version))?;
        let _ = writeln!(
            out,
            "  -> {} ({}){}",
            outcome.entry_path.display(),
            outcome.sha256,
            if outcome.already_installed {
                " [уже установлен]"
            } else {
                ""
            }
        );
        if let Some(version) = &outcome.winws2_override_version {
            let _ = writeln!(out, "  winws2.exe: оверлей {version}");
        }
        if let Some(warning) = &outcome.override_warning {
            let _ = writeln!(out, "  внимание: {warning}");
        }
        outcomes.push(outcome);
    }
    match perehod_engines::install::install_wintun_for_singbox(manifest, layout) {
        Ok(true) => {
            let _ = writeln!(out, "  wintun.dll скопирован рядом с sing-box.exe (TUN)");
        }
        Ok(false) => {}
        Err(error) => {
            return Err(format!(
                "не удалось подготовить wintun для sing-box: {error}"
            ))
        }
    }
    Ok(outcomes)
}

/// Читает `<seed_dir>/engines.json`, отбирает движки и устанавливает их в
/// `data_root` (обычно `%ProgramData%\\Perehod`) с реальным `curl.exe`.
pub fn install_engines_from_seed_dir(
    seed_dir: &Path,
    data_root: &Path,
    only: &[String],
    out: &mut dyn Write,
) -> Result<Vec<InstallOutcome>, String> {
    let manifest_path = seed_dir.join("engines.json");
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|error| format!("не удалось прочитать {}: {error}", manifest_path.display()))?;
    let manifest: EngineManifest = serde_json::from_str(&text)
        .map_err(|error| format!("некорректный {}: {error}", manifest_path.display()))?;
    let selected = select_manifest(&manifest, only)?;
    let layout = InstallLayout::new(data_root);
    let mut fetcher = SystemCurlFetcher::new();
    install_and_report(&selected, &layout, &mut fetcher, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::ArchiveKind;
    use perehod_engines::install::FetchError;
    use std::io::Cursor;
    use std::path::PathBuf;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "perehod-install-engines-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Загрузчик из локального каталога (в тестах сети нет).
    struct LocalFetcher {
        dir: PathBuf,
    }

    impl Fetcher for LocalFetcher {
        fn fetch(&mut self, url: &str, dest: &Path) -> Result<(), FetchError> {
            let name = url.rsplit('/').next().unwrap_or(url);
            let source = self.dir.join(name);
            let bytes = std::fs::read(&source).map_err(|error| FetchError::Transport {
                reason: format!("нет локального файла {}: {error}", source.display()),
            })?;
            std::fs::write(dest, bytes).map_err(|error| FetchError::Io {
                reason: error.to_string(),
            })
        }
    }

    fn make_zip(root: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, content) in files {
                writer
                    .start_file(format!("{root}/{name}"), options)
                    .unwrap();
                writer.write_all(content).unwrap();
            }
            writer.finish().unwrap();
        }
        buffer.into_inner()
    }

    fn entry_for(id: &str, version: &str, bytes: &[u8], entry: &str) -> EngineEntry {
        EngineEntry {
            id: id.to_owned(),
            version: version.to_owned(),
            url: format!("https://example.invalid/{id}-{version}.zip"),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            license: "MIT".to_owned(),
            archive: ArchiveKind::Zip,
            archive_root: Some(format!("{id}-{version}")),
            install_dir: format!("engines/{id}/{version}"),
            entry: entry.to_owned(),
            source: "https://example.invalid".to_owned(),
            commit: None,
            notes: None,
            winws2_override: None,
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(bytes);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn select_manifest_filters_and_rejects_unknown() {
        let manifest = perehod_common::EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![
                entry_for("a", "1.0", b"x", "a.exe"),
                entry_for("b", "2.0", b"y", "b.exe"),
            ],
        };
        let all = select_manifest(&manifest, &[]).unwrap();
        assert_eq!(all.engines.len(), 2);
        let only = select_manifest(&manifest, &["b".to_owned()]).unwrap();
        assert_eq!(only.engines.len(), 1);
        assert_eq!(only.engines[0].id, "b");
        let err = select_manifest(&manifest, &["nope".to_owned()]).unwrap_err();
        assert!(err.contains("nope"));
    }

    #[test]
    fn install_and_report_installs_zip_and_skips_second_time() {
        let dir = TempDir::new("zip");
        let fetch_dir = dir.path.join("fetch");
        std::fs::create_dir_all(&fetch_dir).unwrap();
        let bytes = make_zip(
            "demo-1.0",
            &[
                ("bin/demo.exe", b"MZ demo"),
                ("lists/list.txt", b"example.com\n"),
            ],
        );
        std::fs::write(fetch_dir.join("demo-1.0.zip"), &bytes).unwrap();
        let entry = EngineEntry {
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
            ..entry_for("demo", "1.0", &bytes, "bin/demo.exe")
        };
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![entry],
        };
        let layout = InstallLayout::new(dir.path.join("data"));
        let mut fetcher = LocalFetcher { dir: fetch_dir };
        let mut out = Vec::new();
        let outcomes = install_and_report(&manifest, &layout, &mut fetcher, &mut out).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].already_installed);
        assert!(outcomes[0].entry_path.exists());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Установка demo 1.0"), "{text}");
        assert!(text.contains("demo"), "{text}");

        let mut out2 = Vec::new();
        let outcomes2 = install_and_report(&manifest, &layout, &mut fetcher, &mut out2).unwrap();
        assert!(outcomes2[0].already_installed);
    }

    #[test]
    fn install_engines_from_seed_dir_reads_manifest_files() {
        let dir = TempDir::new("seed");
        let seed = dir.path.join("seed");
        let fetch = dir.path.join("fetch");
        std::fs::create_dir_all(&seed).unwrap();
        std::fs::create_dir_all(&fetch).unwrap();
        let bytes = make_zip("tiny-1.0", &[("tiny.exe", b"bin")]);
        std::fs::write(fetch.join("tiny-1.0.zip"), &bytes).unwrap();
        // Подменим URL на локальный файл через LocalFetcher (URL не используется).
        let entry = EngineEntry {
            url: "https://example.invalid/tiny-1.0.zip".to_owned(),
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
            ..entry_for("tiny", "1.0", &bytes, "tiny.exe")
        };
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![entry],
        };
        std::fs::write(
            seed.join("engines.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        let loaded: EngineManifest =
            serde_json::from_str(&std::fs::read_to_string(seed.join("engines.json")).unwrap())
                .unwrap();
        let selected = select_manifest(&loaded, &[]).unwrap();
        let layout = InstallLayout::new(dir.path.join("data"));
        let mut fetcher = LocalFetcher { dir: fetch };
        let mut out = Vec::new();
        let outcomes = install_and_report(&selected, &layout, &mut fetcher, &mut out).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].entry_path.exists());

        // Несуществующий seed-каталог — понятная ошибка.
        let missing = install_engines_from_seed_dir(
            &dir.path.join("nope"),
            &dir.path.join("data"),
            &[],
            &mut Vec::new(),
        );
        assert!(missing.is_err());
    }

    #[test]
    fn install_reports_bad_hash_for_engine() {
        let dir = TempDir::new("badhash");
        let fetch = dir.path.join("fetch");
        std::fs::create_dir_all(&fetch).unwrap();
        let bytes = make_zip("bad-1.0", &[("bad.exe", b"bin")]);
        std::fs::write(fetch.join("bad-1.0.zip"), &bytes).unwrap();
        let entry = EngineEntry {
            sha256: "0".repeat(64),
            size: bytes.len() as u64,
            ..entry_for("bad", "1.0", &bytes, "bad.exe")
        };
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![entry],
        };
        let layout = InstallLayout::new(dir.path.join("data"));
        let mut fetcher = LocalFetcher { dir: fetch };
        let err =
            install_and_report(&manifest, &layout, &mut fetcher, &mut Vec::new()).unwrap_err();
        assert!(err.contains("bad"), "{err}");
        // Ничего не установлено.
        assert!(!layout.engine_dir("bad", "1.0").exists());
    }
}
