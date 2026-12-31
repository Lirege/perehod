//! Рантайм диагностики `diagnose`: связывает ядро `perehod-core::diagnose`
//! с реальными сетевыми провайдерами (`perehod-win::netdiag`, системный
//! `curl.exe`/`std::net`) и позволяет подменить исполнителя в тестах.

use std::time::Duration;

use perehod_common::{DiagnosisReport, RouteSnapshot, SystemNetworkInfo};
use perehod_core::diagnose::{
    run_diagnosis, DiagnoseLimits, DiagnoseTarget, NetDiagProvider, SystemDiagnoseTransport,
};
use perehod_win::netdiag;

/// Провайдер сетевой информации поверх `perehod-win::netdiag` (read-only).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNetDiagProvider;

impl SystemNetDiagProvider {
    /// Создаёт системный провайдер.
    pub fn new() -> Self {
        Self
    }
}

impl NetDiagProvider for SystemNetDiagProvider {
    fn system_network(&mut self) -> SystemNetworkInfo {
        netdiag::system_network_info()
    }

    fn ping(&mut self, host: &str, timeout: Duration) -> Option<u32> {
        netdiag::icmp_ping(host, timeout)
    }
}

/// Исполнитель диагностики (инъектируется в `DaemonInit` для тестов/моков).
pub trait DiagnoseRunner: Send + Sync {
    /// Выполняет диагностику цели и возвращает готовый отчёт.
    fn run(&self, target: &DiagnoseTarget, route: &RouteSnapshot) -> DiagnosisReport;
}

/// Системный исполнитель: реальные `netdiag` + `SystemDiagnoseTransport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDiagnoseRunner;

impl SystemDiagnoseRunner {
    /// Создаёт системный исполнитель.
    pub fn new() -> Self {
        Self
    }
}

impl DiagnoseRunner for SystemDiagnoseRunner {
    fn run(&self, target: &DiagnoseTarget, route: &RouteSnapshot) -> DiagnosisReport {
        let mut net = SystemNetDiagProvider::new();
        let mut transport = SystemDiagnoseTransport::new();
        let limits = DiagnoseLimits::default();
        run_diagnosis(target, route, &mut net, &mut transport, &limits)
    }
}
