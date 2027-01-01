import Foundation

/// Общие константы приложения и расширения PacketTunnelProvider.
///
/// При смене Bundle ID / App Group значения нужно синхронно поменять в:
///   - mobile/ios/project.yml (PRODUCT_BUNDLE_IDENTIFIER обоих таргетов),
///   - mobile/ios/Config/PerehodApp.entitlements и PerehodTunnel.entitlements,
///   - этом файле.
/// Также App Group и оба App ID должны быть зарегистрированы в Apple Developer
/// Portal (App Groups + Network Extensions capability у расширения).
enum AppGroup {
    static let identifier = "group.com.lirege.perehod"
    static let tunnelBundleIdentifier = "com.lirege.perehod.tunnel"
    static let configFileName = "config.json"

    static var containerURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier)
    }

    static var configURL: URL? {
        containerURL?.appendingPathComponent(configFileName, isDirectory: false)
    }
}

enum AppInfo {
    static var version: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.9.0"
    }

    static var build: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "1"
    }
}
