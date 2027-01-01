import Foundation

enum ThemeMode: String, CaseIterable, Hashable {
    case system
    case light
    case dark

    var title: String {
        switch self {
        case .system: return "Системная"
        case .light: return "Светлая"
        case .dark: return "Тёмная"
        }
    }
}

struct ServerInfo: Identifiable, Equatable {
    let name: String
    let proto: String
    let transport: String
    let security: String
    let tag: String

    var id: String { tag }

    var displayName: String {
        name.isEmpty ? "\(proto) \(tag)" : name
    }
}

struct SubscriptionUserInfo: Equatable {
    let upload: Int64
    let download: Int64
    let total: Int64
    let expire: Int64?
}

struct SubscriptionInfo: Equatable {
    let displayName: String
    let maskedSource: String
    let sourceKind: String
    let importedViaCrypt1: Bool
    let hideUrl: Bool
    let servers: [ServerInfo]
    let serversCount: Int
    let skippedCount: Int
    let updatedAt: String?
    let updateIntervalHours: Int?
    let userinfo: SubscriptionUserInfo?
}

struct RouteService: Identifiable, Equatable {
    let id: String
    let title: String
    let domains: [String]
}

struct ServiceToggle: Identifiable, Equatable {
    let service: RouteService
    let enabled: Bool

    var id: String { service.id }
}
