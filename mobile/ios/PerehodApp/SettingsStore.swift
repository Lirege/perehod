import Foundation

/// Несекретные настройки (UserDefaults): тема, маршруты, выбранный сервер.
/// Секреты (серверы, ключ/URL подписки) хранятся только в KeychainStore.
final class SettingsStore {
    private let defaults = UserDefaults.standard

    var themeMode: ThemeMode {
        get {
            guard let raw = defaults.string(forKey: Keys.theme),
                  let mode = ThemeMode(rawValue: raw) else { return .system }
            return mode
        }
        set {
            defaults.set(newValue.rawValue, forKey: Keys.theme)
        }
    }

    func enabledServiceIds() -> Set<String> {
        guard let stored = defaults.stringArray(forKey: Keys.services) else {
            return ServiceCatalog.defaultEnabledIds
        }
        return Set(stored)
    }

    func setServiceEnabled(id: String, enabled: Bool) {
        var current = enabledServiceIds()
        if enabled {
            current.insert(id)
        } else {
            current.remove(id)
        }
        defaults.set(current.sorted(), forKey: Keys.services)
    }

    var customDomains: [String] {
        get {
            defaults.stringArray(forKey: Keys.customDomains) ?? []
        }
        set {
            defaults.set(newValue, forKey: Keys.customDomains)
        }
    }

    var selectedServerTag: String? {
        get {
            defaults.string(forKey: Keys.selectedServer)
        }
        set {
            if let value = newValue {
                defaults.set(value, forKey: Keys.selectedServer)
            } else {
                defaults.removeObject(forKey: Keys.selectedServer)
            }
        }
    }

    private enum Keys {
        static let theme = "theme_mode"
        static let services = "enabled_services"
        static let customDomains = "custom_domains"
        static let selectedServer = "selected_server_tag"
    }
}
