import Combine
import Foundation
import NetworkExtension

/// Управление VPN-конфигурацией PacketTunnelProvider через
/// NETunnelProviderManager (семейство NEVPNManager API): загрузка/создание
/// конфигурации, saveToPreferences + loadFromPreferences, старт/стоп туннеля и
/// наблюдение NEVPNStatus. Системный запрос разрешения на добавление VPN-
/// конфигурации iOS показывает сам при первом saveToPreferences/startVPNTunnel.
@MainActor
final class VPNManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?
    private var observers: [NSObjectProtocol] = []

    init() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.refreshStatus()
            }
        })
        observers.append(center.addObserver(forName: .NEVPNConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                await self?.reload()
            }
        })
    }

    func reload() async {
        do {
            let managers = try await Self.loadAll()
            manager = managers.first { item in
                (item.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroup.tunnelBundleIdentifier
            }
            refreshStatus()
        } catch {
            lastError = MobileCore.redactError(error)
        }
    }

    func refreshStatus() {
        let current = manager?.connection.status ?? .invalid
        if status != current {
            status = current
        }
    }

    /// Собирает/сохраняет VPN-конфигурацию (если нужно) и запускает туннель.
    /// Перед вызовом приложение должно записать config.json в App Group.
    func start() async throws {
        lastError = nil
        let manager = try await ensureManager()
        configure(manager)
        try await Self.save(manager)
        try await Self.reload(manager)
        refreshStatus()
        do {
            try manager.connection.startVPNTunnel()
        } catch {
            lastError = MobileCore.redactError(error)
            throw error
        }
        refreshStatus()
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
        refreshStatus()
    }

    private func ensureManager() async throws -> NETunnelProviderManager {
        if let existing = manager {
            return existing
        }
        let managers = try await Self.loadAll()
        if let found = managers.first(where: { item in
            (item.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroup.tunnelBundleIdentifier
        }) {
            manager = found
            return found
        }
        let created = NETunnelProviderManager()
        manager = created
        return created
    }

    private func configure(_ manager: NETunnelProviderManager) {
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroup.tunnelBundleIdentifier
        // Placeholder: туннель локальный (packet tunnel), внешнего сервера нет;
        // sing-box внутри расширения сам ходит к серверам подписки.
        proto.serverAddress = "Perehod"
        proto.providerConfiguration = ["appGroup": AppGroup.identifier]
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Perehod"
        manager.isEnabled = true
        // On-demand и полный перехват (includeAllNetworks) выключены:
        // маршрутизация fail-open задаётся route-правилами sing-box.
        manager.isOnDemandEnabled = false
        manager.onDemandRules = []
    }

    private static func loadAll() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<[NETunnelProviderManager], Error>) in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: managers ?? [])
                }
            }
        }
    }

    private static func save(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.saveToPreferences { error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }

    private static func reload(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.loadFromPreferences { error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
    }
}
