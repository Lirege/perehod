import Foundation
import Libbox

/// Изолированная обёртка над libbox v1.14.11 (sing-box): однократный Setup с
/// путями внутри App Group, CommandServer + startOrReloadService/closeService,
/// pause/wake. API сверено с sing-box-for-apple (тег v1.14.11) и
/// docs/research/mobile-spike.md §2.3.
final class LibboxRuntime {
    private static var setupDone = false

    private weak var provider: PacketTunnelProvider?
    private var platformInterface: TunnelPlatformInterface?
    private var commandServer: LibboxCommandServer?

    init(provider: PacketTunnelProvider) {
        self.provider = provider
    }

    func start(configContent: String) throws {
        stop()
        guard let provider = provider else {
            throw PerehodError("PacketTunnelProvider недоступен")
        }
        try Self.setupIfNeeded()
        let iface = TunnelPlatformInterface(provider: provider)
        platformInterface = iface

        var serverError: NSError?
        guard let server = LibboxNewCommandServer(iface, iface, &serverError) else {
            if let serverError = serverError {
                throw serverError
            }
            throw PerehodError("Не удалось создать командный сервер ядра защиты")
        }
        do {
            try server.start()
        } catch {
            throw PerehodError(MobileCore.redactError(error))
        }
        commandServer = server

        // OverrideOptions по умолчанию: autoRedirect = false, per-app списки пусты
        // (per-app split на iOS недоступен; split routing задают route-правила).
        let options = LibboxOverrideOptions()
        do {
            try server.startOrReloadService(configContent, options: options)
        } catch {
            stop()
            throw PerehodError(MobileCore.redactError(error))
        }
    }

    /// Перезагружает конфиг в уже запущенном сервисе (без пересоздания
    /// CommandServer). Если сервис не запущен — запускает с нуля.
    func reload(configContent: String) throws {
        guard let server = commandServer else {
            try start(configContent: configContent)
            return
        }
        let options = LibboxOverrideOptions()
        do {
            try server.startOrReloadService(configContent, options: options)
        } catch {
            throw PerehodError(MobileCore.redactError(error))
        }
    }

    func stop() {
        if let server = commandServer {
            do {
                try server.closeService()
            } catch {
                // сервис мог не успеть стартовать
            }
            server.close()
        }
        commandServer = nil
        platformInterface = nil
    }

    func pause() {
        commandServer?.pause()
    }

    func wake() {
        commandServer?.wake()
    }

    private static func setupIfNeeded() throws {
        if setupDone { return }
        let fileManager = FileManager.default
        let container = AppGroup.containerURL
        let fallback = fileManager.temporaryDirectory
        var baseURL = container?.appendingPathComponent("libbox", isDirectory: true)
            ?? fallback.appendingPathComponent("perehod-libbox", isDirectory: true)
        let workURL = container?.appendingPathComponent("libbox-work", isDirectory: true)
            ?? fallback.appendingPathComponent("perehod-libbox-work", isDirectory: true)
        let tempURL = fallback.appendingPathComponent("perehod-libbox-tmp", isDirectory: true)
        try? fileManager.createDirectory(at: baseURL, withIntermediateDirectories: true, attributes: nil)
        try? fileManager.createDirectory(at: workURL, withIntermediateDirectories: true, attributes: nil)
        try? fileManager.createDirectory(at: tempURL, withIntermediateDirectories: true, attributes: nil)
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        try? baseURL.setResourceValues(excluded)

        let options = LibboxSetupOptions()
        options.basePath = baseURL.path
        options.workingPath = workURL.path
        options.tempPath = tempURL.path
        options.logMaxLines = 500
        // Отладочный вывод libbox не включаем, чтобы детали конфигурации
        // (включая секреты outbounds) не попадали в файлы/логи.
        options.debug = false
        options.crashReportSource = "PerehodNetworkExtension"
        options.appVersion = AppInfo.build
        options.appMarketingVersion = AppInfo.version
        // OOM-killer для NetworkExtension (лимит памяти расширения на iOS).
        options.oomKillerEnabled = true
        options.oomKillerDisabled = false
        options.powerReportEnabled = false
        options.platformMetadata = "{\"networkExtension\":{\"includeAllNetworks\":false,\"excludeLocalNetworks\":false,\"enforceRoutes\":false}}"

        var setupError: NSError?
        LibboxSetup(options, &setupError)
        if let setupError = setupError {
            throw PerehodError(MobileCore.redactError(setupError))
        }
        setupDone = true
    }
}
