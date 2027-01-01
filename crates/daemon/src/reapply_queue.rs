//! Очередь отложенного пере-применения активной DPI-стратегии (`ReapplyQueue`).
//!
//! Когда подбор стратегии (`pick_job`) уже идёт, изменение hostlist или политики
//! QUIC не должно теряться: запрос складывается в очередь и выполняется после
//! завершения подбора. Запросы схлопываются по ключу [`ReapplyKind`]: последний
//! запрос по тому же ключу заменяет предыдущий (**last wins**), сохраняя
//! позицию первого появления ключа (детерминированный порядок выполнения).

use std::time::Instant;

/// Вид изменения, требующего пере-применения активной стратегии.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReapplyKind {
    /// Изменения «Моих сайтов и приложений» (`custom_sites.*`).
    CustomSites,
    /// Смена политики QUIC (`set_quic_policy`).
    QuicPolicy,
    /// Смена DNS-политики (задел на DNS-щит).
    DnsPolicy,
    /// Смена per-app фильтра (`app_filter.set`, M6.2).
    AppFilter,
    /// Прочее изменение с произвольным ключом.
    Other(String),
}

impl ReapplyKind {
    /// Короткое имя ключа для логов и диагностики.
    pub fn as_str(&self) -> &str {
        match self {
            Self::CustomSites => "custom_sites",
            Self::QuicPolicy => "quic_policy",
            Self::DnsPolicy => "dns_policy",
            Self::AppFilter => "app_filter",
            Self::Other(key) => key.as_str(),
        }
    }
}

/// Накопленный запрос на пере-применение активной стратегии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapplyRequest {
    /// Ключ/вид изменения.
    pub kind: ReapplyKind,
    /// Причина последнего запроса (для лога и итогового `reason`).
    pub reason: String,
    /// Момент последнего запроса.
    pub requested_at: Instant,
    /// Сколько запросов схлопнуто в этот элемент (≥ 1; last wins).
    pub coalesced: u32,
}

/// Итог постановки запроса в очередь.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapplyEnqueue {
    /// Добавлен новый ключ.
    Added,
    /// Заменён предыдущий запрос с тем же ключом (last wins).
    Coalesced,
}

/// Очередь отложенного пере-применения.
///
/// Порядок детерминированный — порядок первого появления ключа; повторный запрос
/// того же ключа обновляет элемент на месте, не меняя порядок.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapplyQueue {
    pending: Vec<ReapplyRequest>,
}

impl ReapplyQueue {
    /// Создаёт пустую очередь.
    pub fn new() -> Self {
        Self::default()
    }

    /// Количество ожидающих ключей.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Пуста ли очередь.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Снимок ожидающих запросов в порядке выполнения.
    pub fn pending(&self) -> &[ReapplyRequest] {
        &self.pending
    }

    /// Ставит запрос в очередь (с текущим временем).
    ///
    /// Если ключ уже в очереди — причина и время заменяются на новые, счётчик
    /// `coalesced` увеличивается (позиция сохраняется).
    pub fn enqueue(&mut self, kind: ReapplyKind, reason: impl Into<String>) -> ReapplyEnqueue {
        self.enqueue_at(kind, reason, Instant::now())
    }

    /// То же, что [`ReapplyQueue::enqueue`], но с явным временем (для тестов).
    pub fn enqueue_at(
        &mut self,
        kind: ReapplyKind,
        reason: impl Into<String>,
        at: Instant,
    ) -> ReapplyEnqueue {
        let reason = reason.into();
        if let Some(existing) = self.pending.iter_mut().find(|request| request.kind == kind) {
            existing.reason = reason;
            existing.requested_at = at;
            existing.coalesced = existing.coalesced.saturating_add(1);
            ReapplyEnqueue::Coalesced
        } else {
            self.pending.push(ReapplyRequest {
                kind,
                reason,
                requested_at: at,
                coalesced: 1,
            });
            ReapplyEnqueue::Added
        }
    }

    /// Извлекает все накопленные запросы; очередь становится пустой.
    pub fn take_all(&mut self) -> Vec<ReapplyRequest> {
        std::mem::take(&mut self.pending)
    }

    /// Очищает очередь и возвращает удалённые запросы.
    pub fn clear(&mut self) -> Vec<ReapplyRequest> {
        std::mem::take(&mut self.pending)
    }

    /// Возвращает ранее извлечённые запросы в очередь (например, если запуск
    /// пере-применения вернул `Conflict`).
    ///
    /// Восстановленные запросы идут первыми в исходном порядке; если за время
    /// попытки запуска в очередь уже успел прийти свежий запрос с тем же ключом,
    /// побеждает более свежий (last wins), а счётчики схлопывания суммируются.
    pub fn restore(&mut self, requests: Vec<ReapplyRequest>) {
        let current = std::mem::take(&mut self.pending);
        let mut merged = requests;
        for request in current {
            if let Some(existing) = merged.iter_mut().find(|item| item.kind == request.kind) {
                existing.reason = request.reason;
                existing.requested_at = request.requested_at;
                existing.coalesced = existing.coalesced.saturating_add(request.coalesced);
            } else {
                merged.push(request);
            }
        }
        self.pending = merged;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn enqueue_keeps_first_appearance_order_and_last_wins() {
        let mut queue = ReapplyQueue::new();
        assert!(queue.is_empty());
        let t0 = Instant::now();
        assert_eq!(
            queue.enqueue_at(ReapplyKind::CustomSites, "custom_sites.add", t0),
            ReapplyEnqueue::Added
        );
        assert_eq!(
            queue.enqueue_at(
                ReapplyKind::QuicPolicy,
                "set_quic_policy",
                t0 + Duration::from_millis(1)
            ),
            ReapplyEnqueue::Added
        );
        // Повторный CustomSites заменяет причину на месте (порядок не меняется).
        assert_eq!(
            queue.enqueue_at(
                ReapplyKind::CustomSites,
                "custom_sites.update",
                t0 + Duration::from_millis(2)
            ),
            ReapplyEnqueue::Coalesced
        );
        assert_eq!(queue.len(), 2);
        let pending = queue.pending();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].kind, ReapplyKind::CustomSites);
        assert_eq!(pending[0].reason, "custom_sites.update");
        assert_eq!(pending[0].coalesced, 2);
        assert_eq!(pending[0].requested_at, t0 + Duration::from_millis(2));
        assert_eq!(pending[1].kind, ReapplyKind::QuicPolicy);
        assert_eq!(pending[1].reason, "set_quic_policy");
        assert_eq!(pending[1].coalesced, 1);

        let taken = queue.take_all();
        assert_eq!(taken.len(), 2);
        assert_eq!(taken[0].kind, ReapplyKind::CustomSites);
        assert_eq!(taken[1].kind, ReapplyKind::QuicPolicy);
        assert!(queue.is_empty());
    }

    #[test]
    fn other_kind_uses_key_and_is_distinct() {
        let mut queue = ReapplyQueue::new();
        queue.enqueue(ReapplyKind::Other("a".to_owned()), "reason-a1");
        queue.enqueue(ReapplyKind::Other("b".to_owned()), "reason-b");
        queue.enqueue(ReapplyKind::Other("a".to_owned()), "reason-a2");
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.pending()[0].kind.as_str(), "a");
        assert_eq!(queue.pending()[0].reason, "reason-a2");
        assert_eq!(queue.pending()[0].coalesced, 2);
        assert_eq!(queue.pending()[1].kind.as_str(), "b");
        let cleared = queue.clear();
        assert_eq!(cleared.len(), 2);
        assert!(queue.is_empty());
    }

    #[test]
    fn restore_returns_requests_in_front_and_merges_newer_incoming() {
        let t0 = Instant::now();
        let mut queue = ReapplyQueue::new();
        queue.enqueue_at(ReapplyKind::CustomSites, "old-custom", t0);
        queue.enqueue_at(ReapplyKind::QuicPolicy, "old-quic", t0);
        let taken = queue.take_all();
        // Пока пытались запустить, пришёл свежий запрос CustomSites.
        queue.enqueue_at(
            ReapplyKind::CustomSites,
            "new-custom",
            t0 + Duration::from_millis(5),
        );
        queue.restore(taken);
        assert_eq!(queue.len(), 2);
        let pending = queue.pending();
        // Позиция старого CustomSites сохраняется, но поля — от свежего запроса.
        assert_eq!(pending[0].kind, ReapplyKind::CustomSites);
        assert_eq!(pending[0].reason, "new-custom");
        assert_eq!(pending[0].coalesced, 2);
        assert_eq!(pending[1].kind, ReapplyKind::QuicPolicy);
        assert_eq!(pending[1].reason, "old-quic");
        assert_eq!(pending[1].coalesced, 1);
    }
}
