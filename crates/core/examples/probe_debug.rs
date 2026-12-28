//! Отладочный запуск проб (для ручной диагностики DPI): печатает результаты
//! проб `youtube` и `discord` через реальный `SystemTransport`.

use perehod_common::seed_services;
use perehod_core::probes::{ProbeEngine, SystemTransport};

fn main() {
    let services = seed_services();
    let mut engine = ProbeEngine::new(SystemTransport::new());
    for id in ["youtube", "discord"] {
        let Some(service) = services.iter().find(|s| s.id == id) else {
            continue;
        };
        for probe in &service.probes {
            let result = engine.run_probe(&service.id, probe);
            println!("{id}/{}: {result:?}", probe.name);
        }
    }
}
