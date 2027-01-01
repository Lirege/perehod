//! Рантайм «Интернет-паспорта» (M6.2, T6.2.6): фоновый поток
//! `perehod-passport`, каталог целей из seed-сервисов и «Моих сайтов»,
//! классификация через `perehod-core::diagnose` (L0–L8), прогресс/события
//! `passport.*`, сохранение отчёта в кэш текущей сети.
//!
//! Бэкенд классификации инъектируется ([`PassportBackend`]); системная
//! реализация [`SystemPassportBackend`] использует `win::netdiag` и
//! `SystemDiagnoseTransport`, в тестах подменяется mock без сети.

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use perehod_common::{
    DiagnosisReport, PassportProgressEvent, PassportReport, PassportScanParams, RouteSnapshot,
};
use perehod_core::diagnose::{run_diagnosis, DiagnoseTarget, SystemDiagnoseTransport};
use perehod_core::orchestrator::{DpiEngine, ProbeExecutor, ProxyStub};
use perehod_core::passport::{build_catalog, passport_budget, run_passport, PassportScanContext};

use crate::app::DaemonShared;
use crate::diagnose_runtime::SystemNetDiagProvider;
use crate::runtime::DpiEngineDiagnostics;

/// Имя фонового потока паспорта.
pub const PASSPORT_JOB_THREAD_NAME: &str = "perehod-passport";
/// Этап классификации целей.
pub const STAGE_CLASSIFY: &str = "classify";
/// Этап завершения (в `PassportJobView`).
pub const STAGE_DONE: &str = "done";
/// Этап ошибки (в `PassportJobView`).
pub const STAGE_ERROR: &str = "error";
/// Минимальный интервал между событиями `passport.progress`, мс (~4 Гц).
pub const PROGRESS_MIN_INTERVAL_MS: u64 = 250;

/// Бэкенд классификации одной цели паспорта (инъектируется в `DaemonInit`).
pub trait PassportBackend: Send + Sync {
    /// Выполняет диагностику цели (L0–L8) и возвращает отчёт.
    ///
    /// `fast` — сокращённые таймауты/бюджет; `route` — снимок обхода на момент
    /// запуска паспорта. Ошибка — безопасное русское сообщение (без секретов).
    fn classify(
        &self,
        target: &perehod_common::PassportTargetSpec,
        fast: bool,
        route: &RouteSnapshot,
    ) -> Result<DiagnosisReport, String>;
}

/// Системный бэкенд: реальные `netdiag` + `SystemDiagnoseTransport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPassportBackend;

impl SystemPassportBackend {
    /// Создаёт системный бэкенд.
    pub fn new() -> Self {
        Self
    }
}

impl PassportBackend for SystemPassportBackend {
    fn classify(
        &self,
        target: &perehod_common::PassportTargetSpec,
        fast: bool,
        route: &RouteSnapshot,
    ) -> Result<DiagnosisReport, String> {
        let diagnose_target = match target.service_id.as_deref() {
            Some(service_id) => DiagnoseTarget::service(service_id, &target.url),
            None => DiagnoseTarget::url(&target.url),
        }
        .map_err(|error| error.to_string())?;
        let mut net = SystemNetDiagProvider::new();
        let mut transport = SystemDiagnoseTransport::new();
        let limits = perehod_core::passport::diagnose_limits(fast);
        Ok(run_diagnosis(
            &diagnose_target,
            route,
            &mut net,
            &mut transport,
            &limits,
        ))
    }
}

/// Выполняет фоновую задачу `passport.scan`: строит каталог, классифицирует
/// цели с прогрессом, сохраняет отчёт в кэш сети.
///
/// Возвращает готовый отчёт либо безопасное сообщение ошибки.
pub(crate) fn execute_passport_job<D, P, X>(
    shared: &Arc<DaemonShared<D, P, X>>,
    job_id: &str,
    params: PassportScanParams,
    started: Instant,
) -> Result<PassportReport, String>
where
    D: DpiEngine + DpiEngineDiagnostics + Send + 'static,
    P: ProbeExecutor + Send + 'static,
    X: ProxyStub + Send + 'static,
{
    let fast = params.fast;
    let (profile_id, network_label) = shared.current_network_info();
    let services = shared.service_defs().to_vec();
    let custom = if params.include_custom {
        shared.passport_custom_targets()
    } else {
        Vec::new()
    };
    let specs = build_catalog(&services, &custom, params.include_custom, fast);
    if specs.is_empty() {
        return Err("каталог целей паспорта пуст — нечего проверять".to_owned());
    }
    let route = shared.diagnose_route_snapshot();
    let backend = shared.passport_backend();
    let context = PassportScanContext {
        network_profile_id: profile_id.clone(),
        network_label: network_label.clone(),
        fast,
        backup_configured: route.proxy_configured,
        extra_notes: Vec::new(),
    };
    let mut last_emit_ms: Option<u64> = None;
    let mut last_sent: Option<(u32, u32)> = None;
    let mut progress = |done: usize, total: usize| {
        let total = u32::try_from(total).unwrap_or(u32::MAX);
        let done_u32 = u32::try_from(done).unwrap_or(total);
        let percent = if total == 0 {
            0
        } else {
            ((done_u32.min(total) as u64 * 100) / u64::from(total)) as u8
        };
        shared.update_passport_job_progress(
            job_id,
            STAGE_CLASSIFY,
            done_u32,
            total,
            percent.min(100),
        );
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let allowed = match last_emit_ms {
            None => true,
            Some(last) => elapsed_ms.saturating_sub(last) >= PROGRESS_MIN_INTERVAL_MS,
        };
        let changed = last_sent != Some((done_u32, total));
        if changed && (allowed || done_u32 == total) {
            shared.publish_passport_progress(&PassportProgressEvent {
                job_id: job_id.to_owned(),
                stage: STAGE_CLASSIFY.to_owned(),
                done: done_u32,
                total,
                percent: percent.min(100),
            });
            last_emit_ms = Some(elapsed_ms);
            last_sent = Some((done_u32, total));
        }
    };
    let report = run_passport(
        &specs,
        &context,
        SystemTime::now(),
        passport_budget(fast),
        |spec| backend.classify(spec, fast, &route),
        &mut progress,
    );
    drop(progress);
    shared
        .record_passport_report(&report)
        .map_err(|error| format!("не удалось сохранить паспорт: {}", error.message))?;
    tracing::info!(
        "passport: отчёт {} для сети {} — целей {}, ок {}, DPI {}, IP-блок {}, IPv6 {}",
        report.id,
        report.network_profile_id,
        report.summary.total,
        report.summary.direct_ok,
        report.summary.dpi_bypass,
        report.summary.blocked_ip,
        report.summary.broken_ipv6
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{BlockerClass, DiagnosisReport, PassportTargetSpec, RouteSnapshot};

    #[test]
    fn thread_and_stage_names_are_stable() {
        assert_eq!(PASSPORT_JOB_THREAD_NAME, "perehod-passport");
        assert_eq!(STAGE_CLASSIFY, "classify");
        assert_eq!(STAGE_DONE, "done");
        assert_eq!(STAGE_ERROR, "error");
        assert_eq!(PROGRESS_MIN_INTERVAL_MS, 250);
    }

    struct MockBackend {
        verdict: BlockerClass,
    }

    impl PassportBackend for MockBackend {
        fn classify(
            &self,
            target: &PassportTargetSpec,
            fast: bool,
            _route: &RouteSnapshot,
        ) -> Result<DiagnosisReport, String> {
            let _ = (target, fast);
            Ok(DiagnosisReport::from_verdict(
                "diag-mock",
                format!("service:{}", target.id),
                "service",
                None,
                "2026-12-31T10:00:00Z",
                RouteSnapshot::default(),
                Vec::new(),
                self.verdict,
                Vec::new(),
                None,
            ))
        }
    }

    #[test]
    fn mock_backend_trait_object_is_usable() {
        let backend: Arc<dyn PassportBackend> = Arc::new(MockBackend {
            verdict: BlockerClass::SniReset,
        });
        let spec = PassportTargetSpec {
            id: "youtube-web".to_owned(),
            name: "YouTube".to_owned(),
            service_id: Some("youtube".to_owned()),
            custom: false,
            target: "www.youtube.com".to_owned(),
            url: "https://www.youtube.com/".to_owned(),
            protected: false,
            key: true,
        };
        let report = backend
            .classify(&spec, true, &RouteSnapshot::default())
            .expect("mock отчет");
        assert_eq!(report.verdict, BlockerClass::SniReset);
        assert_eq!(report.target, "service:youtube-web");
    }
}
