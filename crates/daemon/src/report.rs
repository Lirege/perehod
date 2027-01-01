//! Сборка zip-отчёта `export_report` в `%ProgramData%\Perehod\reports\`.
//!
//! В архив попадают только безопасные данные: `state.json`, `config.json` (без
//! секретов), `diagnostics.json` (пробы, статус движка, версии ОС/демона, список
//! движков из seed `engines.json`) и хвост `daemon.log`; аддитивно —
//! `last_measurements.json` (если снимок есть) и `optimization.json`
//! (`{"schema_version":1,"records":[...]}` — последние ≤ 20 записей истории
//! оптимизаций, если история не пуста). Каждый текстовый файл дополнительно
//! проходит [`perehod_common::redact::redact_text`]. Секреты,
//! `proxy.log`/`TgWsProxy_data` и конфиги движков в отчёт не включаются.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use perehod_common::redact::redact_text;
use perehod_common::{
    Config, DiagnosticsResult, EngineManifest, EngineStatus, InstallLayout, MeasurementSnapshot,
    OptimizeRecord, ProbeRecord, State,
};
use serde::Serialize;
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::incidents::IncidentSummary;
use crate::util::format_file_timestamp;

/// Максимальный размер хвоста `daemon.log`, включаемого в отчёт (512 КиБ).
pub const REPORT_LOG_TAIL_BYTES: usize = 512 * 1024;

/// Ошибка сборки отчёта.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReportError {
    /// Ошибка файловой системы.
    #[error("ошибка файловой системы отчёта ({path}): {reason}")]
    Io {
        /// Путь, на котором произошла ошибка.
        path: String,
        /// Описание ошибки.
        reason: String,
    },
    /// Ошибка сериализации JSON.
    #[error("ошибка сериализации отчёта: {0}")]
    Json(String),
    /// Ошибка zip-архива.
    #[error("ошибка zip-архива отчёта: {0}")]
    Zip(String),
}

/// Запись о движке из seed для `diagnostics.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineReportEntry {
    /// Идентификатор движка (`zapret`, `sing-box`, ...).
    pub id: String,
    /// Версия из манифеста.
    pub version: String,
    /// Ожидаемый SHA-256 из манифеста.
    pub sha256: String,
    /// Относительный каталог установки.
    pub install_dir: String,
    /// Относительный путь точки входа.
    pub entry: String,
    /// Установлен ли движок на машине.
    pub installed: bool,
}

/// Данные для `diagnostics.json` и остальных файлов отчёта.
#[derive(Debug, Clone)]
pub struct ReportData {
    /// Время сборки отчёта (RFC3339 UTC).
    pub generated_at: String,
    /// Версия демона.
    pub daemon_version: String,
    /// Признак работы в режиме службы.
    pub service: bool,
    /// ОС (`std::env::consts::OS`).
    pub os: String,
    /// Архитектура (`std::env::consts::ARCH`).
    pub arch: String,
    /// Персистентное состояние.
    pub state: State,
    /// Текущая конфигурация (без секретов).
    pub config: Config,
    /// Диагностика (пробы, статус движка, сводка NetGuard).
    pub diagnostics: DiagnosticsResult,
    /// Список движков из seed `engines.json`.
    pub engines: Vec<EngineReportEntry>,
    /// Последние инциденты «чёрного ящика» (без секретов/хвоста лога).
    pub incidents: Vec<IncidentSummary>,
    /// Последний снимок замеров `metrics/latest.json` (если сохранён);
    /// включается в архив как `last_measurements.json` только при `Some`.
    pub last_measurements: Option<MeasurementSnapshot>,
    /// Последние записи истории оптимизаций (`OptimizeStore::last_records(20)`);
    /// включаются как `optimization.json` (`{"schema_version":1,"records":[...]}`)
    /// только при непустом списке.
    pub optimizations: Vec<OptimizeRecord>,
}

#[derive(Serialize)]
struct OptimizationReport<'a> {
    schema_version: u32,
    records: &'a [OptimizeRecord],
}

#[derive(Serialize)]
struct DiagnosticsReport<'a> {
    generated_at: &'a str,
    daemon_version: &'a str,
    service: bool,
    os: &'a str,
    arch: &'a str,
    engine_status: &'a EngineStatus,
    last_probes: &'a [ProbeRecord],
    netguard_snapshot_summary: Option<&'a str>,
    preflight_warnings: &'a [String],
    engines: &'a [EngineReportEntry],
    incidents: &'a [IncidentSummary],
}

/// Формирует список движков для отчёта из манифеста seed.
///
/// Для `zapret` признак установки берётся из разрешённого `engine_root`
/// (учитывает `dev.engine_root_override`), для остальных — проверяется наличие
/// точки входа в `%ProgramData%\Perehod\<install_dir>` (пути валидируются
/// [`InstallLayout`]).
pub fn engine_report_entries(
    manifest: Option<&EngineManifest>,
    data_root: &Path,
    zapret_installed: bool,
) -> Vec<EngineReportEntry> {
    let Some(manifest) = manifest else {
        return Vec::new();
    };
    let layout = InstallLayout::new(data_root);
    manifest
        .engines
        .iter()
        .map(|entry| {
            let installed = if entry.id == "zapret" {
                zapret_installed
            } else {
                layout
                    .entry_path(entry)
                    .map(|path| path.is_file())
                    .unwrap_or(false)
            };
            EngineReportEntry {
                id: entry.id.clone(),
                version: entry.version.clone(),
                sha256: entry.sha256.clone(),
                install_dir: entry.install_dir.clone(),
                entry: entry.entry.clone(),
                installed,
            }
        })
        .collect()
}

/// Записывает zip-отчёт в `reports_dir` и возвращает путь к созданному файлу.
///
/// Имя: `report-<YYYYMMDD-HHMMSS>.zip` (при совпадении — суффикс `-1`, `-2`, ...).
pub fn write_report(
    reports_dir: &Path,
    data: &ReportData,
    log_tail: &str,
    now: SystemTime,
) -> Result<PathBuf, ReportError> {
    fs::create_dir_all(reports_dir).map_err(|error| ReportError::Io {
        path: reports_dir.display().to_string(),
        reason: error.to_string(),
    })?;
    let stamp = format_file_timestamp(now);
    let mut path = reports_dir.join(format!("report-{stamp}.zip"));
    let mut suffix = 1u32;
    while path.exists() && suffix < 10_000 {
        path = reports_dir.join(format!("report-{stamp}-{suffix}.zip"));
        suffix += 1;
    }

    let state_json = serde_json::to_string_pretty(&data.state)
        .map_err(|error| ReportError::Json(error.to_string()))?;
    let config_json = serde_json::to_string_pretty(&data.config)
        .map_err(|error| ReportError::Json(error.to_string()))?;
    let diagnostics = DiagnosticsReport {
        generated_at: &data.generated_at,
        daemon_version: &data.daemon_version,
        service: data.service,
        os: &data.os,
        arch: &data.arch,
        engine_status: &data.diagnostics.engine_status,
        last_probes: &data.diagnostics.last_probes,
        netguard_snapshot_summary: data.diagnostics.netguard_snapshot_summary.as_deref(),
        preflight_warnings: &data.diagnostics.preflight_warnings,
        engines: &data.engines,
        incidents: &data.incidents,
    };
    let diagnostics_json = serde_json::to_string_pretty(&diagnostics)
        .map_err(|error| ReportError::Json(error.to_string()))?;

    let mut entries: Vec<(&str, String)> = vec![
        ("state.json", format!("{state_json}\n")),
        ("config.json", format!("{config_json}\n")),
        ("diagnostics.json", format!("{diagnostics_json}\n")),
        ("daemon.log", log_tail.to_owned()),
    ];
    if let Some(snapshot) = &data.last_measurements {
        let snapshot_json = serde_json::to_string_pretty(snapshot)
            .map_err(|error| ReportError::Json(error.to_string()))?;
        // Снимок ограничен MAX_LATEST_SNAPSHOT_BYTES (256 КиБ) при записи в store;
        // повторно проверяем размер, чтобы не раздувать архив.
        if snapshot_json.len() <= perehod_common::MAX_LATEST_SNAPSHOT_BYTES {
            entries.push(("last_measurements.json", format!("{snapshot_json}\n")));
        }
    }
    if !data.optimizations.is_empty() {
        let report = OptimizationReport {
            schema_version: 1,
            records: &data.optimizations,
        };
        let report_json = serde_json::to_string_pretty(&report)
            .map_err(|error| ReportError::Json(error.to_string()))?;
        entries.push(("optimization.json", format!("{report_json}\n")));
    }

    let result = (|| -> Result<(), ReportError> {
        let file = File::create(&path).map_err(|error| ReportError::Io {
            path: path.display().to_string(),
            reason: error.to_string(),
        })?;
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, content) in &entries {
            zip.start_file(*name, options)
                .map_err(|error| ReportError::Zip(error.to_string()))?;
            // Повторный redaction перед записью в архив (защита в глубину).
            let redacted = redact_text(content);
            zip.write_all(redacted.as_bytes())
                .map_err(|error| ReportError::Io {
                    path: path.display().to_string(),
                    reason: error.to_string(),
                })?;
        }
        let file = zip
            .finish()
            .map_err(|error| ReportError::Zip(error.to_string()))?;
        file.sync_all().map_err(|error| ReportError::Io {
            path: path.display().to_string(),
            reason: error.to_string(),
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&path);
    }
    result.map(|()| path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{DiagnosticsResult, EngineProcessStatus, Mode, ProbeResult};
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zip::ZipArchive;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "perehod-daemon-report-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_data() -> ReportData {
        ReportData {
            generated_at: "2026-12-27T10:00:00Z".to_owned(),
            daemon_version: "0.1.0".to_owned(),
            service: false,
            os: "windows".to_owned(),
            arch: "x86_64".to_owned(),
            state: State {
                last_mode: Mode::Off,
                ..State::default()
            },
            config: Config::default(),
            diagnostics: DiagnosticsResult {
                last_probes: vec![ProbeRecord {
                    service_id: "youtube".to_owned(),
                    probe: "web".to_owned(),
                    result: ProbeResult::Ok {
                        latency_ms: 120,
                        mbps: None,
                        timings: None,
                    },
                    at: Some("2026-12-27T09:59:00Z".to_owned()),
                }],
                engine_status: EngineStatus {
                    dpi: Some(EngineProcessStatus {
                        running: false,
                        pid: None,
                        version: Some("2.0.0".to_owned()),
                        detail: Some("движок не установлен".to_owned()),
                    }),
                    proxy: None,
                    telegram: None,
                },
                netguard_snapshot_summary: None,
                preflight_warnings: Vec::new(),
                incidents_recent: Vec::new(),
            },
            engines: vec![EngineReportEntry {
                id: "zapret".to_owned(),
                version: "2.0.0".to_owned(),
                sha256: "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70"
                    .to_owned(),
                install_dir: "engines/zapret/2.0.0".to_owned(),
                entry: "bin/winws2.exe".to_owned(),
                installed: false,
            }],
            incidents: Vec::new(),
            last_measurements: None,
            optimizations: Vec::new(),
        }
    }

    fn read_zip(path: &Path) -> Vec<(String, String)> {
        let file = File::open(path).expect("open zip");
        let mut archive = ZipArchive::new(file).expect("zip archive");
        let mut entries = Vec::new();
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).expect("zip entry");
            let mut text = String::new();
            entry.read_to_string(&mut text).expect("read entry");
            let name = entry.name().expect("zip entry name").into_owned();
            entries.push((name, text));
        }
        entries
    }

    #[test]
    fn report_zip_contains_expected_files_and_no_secrets() {
        let dir = TempDir::new("zip");
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let fake_hex = "00112233445566778899aabbccddeeff";
        let log_tail = format!(
            "2026-12-27T09:58:00.000Z INFO  perehod_daemon::test sub=https://sub.example.com/token-fixture-secret\n\
             2026-12-27T09:58:01.000Z WARN  perehod_daemon::test key incy://crypt1/AAECAwQFBgcICQoL\n\
             2026-12-27T09:58:02.000Z WARN  perehod_daemon::test tg tg://proxy?server=127.0.0.1&port=1443&secret=dd{fake_hex}\n\
             2026-12-27T09:58:03.000Z WARN  perehod_daemon::test secret={fake_hex} password=hunter2-fixture\n"
        );
        let data = sample_data();
        let path = write_report(&dir.path, &data, &log_tail, now).expect("report");
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "report-20261227-100000.zip"
        );
        assert!(path.starts_with(&dir.path));

        let entries = read_zip(&path);
        let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "state.json",
                "config.json",
                "diagnostics.json",
                "daemon.log"
            ]
        );

        let all_text: String = entries.iter().map(|(_, text)| text.as_str()).collect();
        for secret in [
            "token-fixture-secret",
            "AAECAwQFBgcICQoL",
            fake_hex,
            "hunter2-fixture",
            "tg://proxy?server",
        ] {
            assert!(!all_text.contains(secret), "секрет {secret} попал в отчёт");
        }
        let log_entry = entries
            .iter()
            .find(|(name, _)| name == "daemon.log")
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(log_entry.contains("••••"));
        assert!(log_entry.contains("09:58:03.000Z"));

        let state: State = serde_json::from_str(
            &entries
                .iter()
                .find(|(name, _)| name == "state.json")
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(state.last_mode, Mode::Off);

        let diagnostics: serde_json::Value = serde_json::from_str(
            &entries
                .iter()
                .find(|(name, _)| name == "diagnostics.json")
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(diagnostics["daemon_version"], "0.1.0");
        assert_eq!(diagnostics["os"], "windows");
        assert_eq!(diagnostics["engines"][0]["id"], "zapret");
        assert_eq!(diagnostics["last_probes"][0]["service_id"], "youtube");
        assert_eq!(diagnostics["engine_status"]["dpi"]["running"], false);
        assert!(diagnostics["config"] == serde_json::Value::Null);
    }

    #[test]
    fn report_includes_last_measurements_only_when_present() {
        let dir = TempDir::new("measurements");
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let mut data = sample_data();
        let mut run = perehod_common::MeasurementRunSummary::new(
            perehod_common::MeasurementKind::Quick,
            "2026-12-31T10:00:00Z",
            "np-12345678",
        );
        run.id = "run-1".to_owned();
        run.notes = vec!["секретов нет".to_owned()];
        data.last_measurements = Some(perehod_common::MeasurementSnapshot::new(
            "2026-12-31T10:00:01Z",
            run,
        ));
        let path = write_report(&dir.path, &data, "", now).expect("report");
        let entries = read_zip(&path);
        let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"last_measurements.json"), "{names:?}");
        let text = entries
            .iter()
            .find(|(name, _)| name == "last_measurements.json")
            .map(|(_, text)| text.as_str())
            .unwrap();
        let snapshot: perehod_common::MeasurementSnapshot =
            serde_json::from_str(text).expect("snapshot json");
        assert_eq!(snapshot.schema_version, 1);
        assert_eq!(snapshot.latest.id, "run-1");
        assert_eq!(snapshot.latest.kind, perehod_common::MeasurementKind::Quick);

        // Без снимка файл не добавляется.
        let data = sample_data();
        let path = write_report(&dir.path, &data, "", now).expect("report without");
        let names: Vec<String> = read_zip(&path).into_iter().map(|(name, _)| name).collect();
        assert!(!names.iter().any(|name| name == "last_measurements.json"));
    }

    #[test]
    fn report_includes_optimization_history_without_secrets() {
        use perehod_common::{
            OptimizeAction, OptimizeOutcome, OptimizeProposal, OptimizeProposalKind, OptimizeState,
            QuicPolicy, RiskLevel,
        };
        let dir = TempDir::new("optimization");
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let mut data = sample_data();
        data.optimizations = vec![OptimizeRecord {
            id: "opt-1-1".into(),
            proposal: OptimizeProposal {
                id: "prop-run-1-1".into(),
                kind: OptimizeProposalKind::QuicPolicy,
                title: "Переключить QUIC на TCP".into(),
                reason: "YouTube p50 620 мс".into(),
                expected_effect: "Ниже задержка".into(),
                risk: RiskLevel::Low,
                reversible: true,
                requires_confirm: false,
                before: serde_json::json!({"quic_policy": "fake"}),
                action: OptimizeAction::SetQuicPolicy {
                    policy: QuicPolicy::BlockUdp443,
                },
            },
            before_run_id: "run-1".into(),
            after_run_id: Some("run-2".into()),
            state: OptimizeState::Kept,
            outcome: Some(OptimizeOutcome::Kept),
            applied_at: "2026-12-31T10:00:00Z".into(),
            rollback_at: Some("2026-12-31T10:01:00Z".into()),
            finished_at: Some("2026-12-31T10:00:30Z".into()),
            error: None,
            effect_confirmed: Some(true),
            effect_summary: Some("YouTube p50 620.0 → 300.0 мс".into()),
        }];
        let path = write_report(&dir.path, &data, "", now).expect("report");
        let entries = read_zip(&path);
        let text = entries
            .iter()
            .find(|(name, _)| name == "optimization.json")
            .map(|(_, text)| text.as_str())
            .expect("optimization.json в отчёте");
        let value: serde_json::Value = serde_json::from_str(text).expect("json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["records"][0]["id"], "opt-1-1");
        assert_eq!(value["records"][0]["state"], "kept");
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("password"));
        assert!(!lower.contains("secret"));
        assert!(!text.contains("tg://"));
    }

    #[test]
    fn report_names_do_not_collide_within_same_second() {
        let dir = TempDir::new("collision");
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_798_365_600);
        let data = sample_data();
        let first = write_report(&dir.path, &data, "", now).expect("first");
        let second = write_report(&dir.path, &data, "", now).expect("second");
        assert_ne!(first, second);
        assert_eq!(
            second.file_name().unwrap().to_string_lossy(),
            "report-20261227-100000-1.zip"
        );
    }

    #[test]
    fn engine_entries_respect_override_and_layout() {
        let dir = TempDir::new("engines");
        let manifest = EngineManifest {
            schema_version: 1,
            updated_at: "2026-12-27".to_owned(),
            engines: vec![perehod_common::EngineEntry {
                id: "zapret".to_owned(),
                version: "2.0.0".to_owned(),
                url: "https://example.com/zapret.zip".to_owned(),
                size: 10,
                sha256: "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70"
                    .to_owned(),
                license: "MIT".to_owned(),
                archive: perehod_common::ArchiveKind::Zip,
                archive_root: None,
                install_dir: "engines/zapret/2.0.0".to_owned(),
                entry: "bin/winws2.exe".to_owned(),
                source: "https://example.com".to_owned(),
                commit: None,
                notes: None,
                winws2_override: None,
            }],
        };
        let entries = engine_report_entries(Some(&manifest), &dir.path, true);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].installed);
        let entries = engine_report_entries(Some(&manifest), &dir.path, false);
        assert!(!entries[0].installed);
        assert!(engine_report_entries(None, &dir.path, false).is_empty());
    }

    #[test]
    fn report_data_does_not_include_secret_fields() {
        let data = sample_data();
        let json = serde_json::to_string(&data.config).unwrap();
        assert!(!json.contains("password"));
        assert!(!json.contains("tg://"));
    }
}
