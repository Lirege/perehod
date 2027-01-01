import Combine
import Foundation
import NetworkExtension
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    @Published var subscription: SubscriptionInfo?
    @Published var services: [ServiceToggle] = []
    @Published var customDomains: [String] = []
    @Published var selectedServerTag: String?
    @Published var themeMode: ThemeMode = .system
    @Published var busy = false
    @Published var message: String?
    @Published var lastErrorMessage: String?
    @Published var clearInputToken = 0
    @Published var coreVersion = "…"

    private let repository = SubscriptionRepository()
    private let settings = SettingsStore()

    init() {
        let info = repository.loadSubscriptionInfo()
        subscription = info
        services = ServiceCatalog.services.map { service in
            ServiceToggle(service: service, enabled: settings.enabledServiceIds().contains(service.id))
        }
        customDomains = settings.customDomains
        let servers = info?.servers ?? []
        if let tag = settings.selectedServerTag, servers.contains(where: { $0.tag == tag }) {
            selectedServerTag = tag
        } else {
            selectedServerTag = servers.first?.tag
        }
        themeMode = settings.themeMode
        coreVersion = MobileCore.version() ?? "недоступно"
    }

    func importSubscription(_ input: String) {
        if busy { return }
        busy = true
        Task {
            let result = await repository.importSubscription(input)
            busy = false
            switch result {
            case .success(let info):
                subscription = info
                selectedServerTag = info.servers.first?.tag
                clearInputToken += 1
                message = "Подписка импортирована: серверов \(info.serversCount)"
            case .failure(let error):
                message = error.localizedDescription
            }
        }
    }

    func refreshSubscription() {
        if busy { return }
        busy = true
        Task {
            let result = await repository.refreshSubscription()
            busy = false
            switch result {
            case .success(let info):
                subscription = info
                if let tag = selectedServerTag, info.servers.contains(where: { $0.tag == tag }) {
                    // выбор сохраняется
                } else {
                    selectedServerTag = info.servers.first?.tag
                }
                message = "Подписка обновлена: серверов \(info.serversCount)"
            case .failure(let error):
                message = error.localizedDescription
            }
        }
    }

    func deleteSubscription(vpn: VPNManager) {
        if isVpnActive(vpn.status) {
            vpn.stop()
        }
        _ = repository.deleteSubscription()
        subscription = nil
        selectedServerTag = nil
        message = "Подписка удалена"
    }

    func toggleProtection(vpn: VPNManager) {
        if isVpnActive(vpn.status) {
            vpn.stop()
            lastErrorMessage = nil
            return
        }
        if subscription == nil {
            message = "Сначала импортируйте подписку во вкладке «Подписка»"
            return
        }
        if busy { return }
        busy = true
        lastErrorMessage = nil
        switch repository.buildConfigAndWrite() {
        case .success(let url):
            _ = url
            Task {
                do {
                    try await vpn.start()
                } catch {
                    let text = MobileCore.redactError(error)
                    lastErrorMessage = text
                    message = text
                }
                busy = false
            }
        case .failure(let error):
            busy = false
            lastErrorMessage = error.localizedDescription
            message = error.localizedDescription
        }
    }

    func isVpnActive(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .connected, .connecting, .reasserting, .disconnecting:
            return true
        default:
            return false
        }
    }

    func toggleService(id: String, enabled: Bool) {
        settings.setServiceEnabled(id: id, enabled: enabled)
        let enabledIds = settings.enabledServiceIds()
        services = ServiceCatalog.services.map { service in
            ServiceToggle(service: service, enabled: enabledIds.contains(service.id))
        }
    }

    func addCustomDomain(_ raw: String) -> Bool {
        guard let normalized = DomainRules.normalize(raw) else {
            message = "Укажите домен вида example.com (можно вставить ссылку https://…)"
            return false
        }
        if customDomains.contains(normalized) {
            message = "Домен \(normalized) уже добавлен"
            return false
        }
        if customDomains.count >= 200 {
            message = "Достигнут лимит: не больше 200 своих доменов"
            return false
        }
        customDomains.append(normalized)
        settings.customDomains = customDomains
        return true
    }

    func removeCustomDomain(_ domain: String) {
        customDomains.removeAll { $0 == domain }
        settings.customDomains = customDomains
    }

    func selectServer(_ tag: String) {
        guard subscription?.servers.contains(where: { $0.tag == tag }) == true else { return }
        selectedServerTag = tag
        settings.selectedServerTag = tag
    }

    func setTheme(_ mode: ThemeMode) {
        themeMode = mode
        settings.themeMode = mode
    }

    func clearMessage() {
        message = nil
    }
}
