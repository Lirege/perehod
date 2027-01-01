import Foundation
import NetworkExtension

/// NetworkExtension PacketTunnelProvider Perehod: читает config.json из App
/// Group container, поднимает libbox (sing-box) с TUN и маршрутами из конфига.
/// При любой ошибке старта туннель завершается ошибкой — система снимает VPN,
/// и интернет продолжает работать напрямую (fail-open).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var runtime: LibboxRuntime?
    private let stateLock = NSLock()
    private var stopping = false

    override func startTunnel(options: [String: NSObject]?) async throws {
        do {
            let config = try loadConfig()
            let libbox = LibboxRuntime(provider: self)
            try libbox.start(configContent: config)
            stateLock.lock()
            runtime = libbox
            stopping = false
            stateLock.unlock()
        } catch {
            // fail-open: система снимает VPN, трафик идёт напрямую.
            stateLock.lock()
            runtime?.stop()
            runtime = nil
            stateLock.unlock()
            throw PerehodError(MobileCore.redactError(error))
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        stateLock.lock()
        stopping = true
        let current = runtime
        runtime = nil
        stateLock.unlock()
        current?.stop()
    }

    override func handleAppMessage(_ messageData: Data) async -> Data? {
        let rawCommand = String(data: messageData, encoding: .utf8) ?? ""
        let command = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        switch command {
        case "status":
            stateLock.lock()
            let running = runtime != nil && !stopping
            stateLock.unlock()
            return Data((running ? "running" : "stopped").utf8)
        case "reload":
            do {
                let config = try loadConfig()
                stateLock.lock()
                let current = runtime
                stateLock.unlock()
                guard let current = current else {
                    return Data("error: защита не запущена".utf8)
                }
                reasserting = true
                defer { reasserting = false }
                try current.reload(configContent: config)
                return Data("ok".utf8)
            } catch {
                return Data("error: \(MobileCore.redactError(error))".utf8)
            }
        default:
            return Data("unknown".utf8)
        }
    }

    override func sleep() async {
        stateLock.lock()
        let current = runtime
        stateLock.unlock()
        current?.pause()
    }

    override func wake() {
        stateLock.lock()
        let current = runtime
        stateLock.unlock()
        current?.wake()
    }

    /// Вызывается из libbox (serviceStop), если сервис остановился сам:
    /// снимаем туннель, чтобы система вернула трафик напрямую (fail-open).
    func requestStopFromLibbox() {
        stateLock.lock()
        stopping = true
        stateLock.unlock()
        cancelTunnelWithError(nil)
    }

    private func loadConfig() throws -> String {
        guard let url = AppGroup.configURL else {
            throw PerehodError("App Group недоступен — проверьте entitlements и подпись приложения")
        }
        guard let data = try? Data(contentsOf: url) else {
            throw PerehodError("Конфигурация защиты не найдена — импортируйте подписку в приложении Perehod")
        }
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            throw PerehodError("Конфигурация защиты повреждена — импортируйте подписку заново")
        }
        return text
    }
}
