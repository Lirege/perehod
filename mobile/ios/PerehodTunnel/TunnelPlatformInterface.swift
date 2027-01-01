import Dispatch
import Foundation
import Libbox
import Network
import NetworkExtension

/// Реализация PlatformInterface libbox v1.14.11 для iOS (NetworkExtension).
///
/// Ключевые методы: openTun (NEPacketTunnelNetworkSettings: IPv4 172.19.0.1/30,
/// DNS 172.19.0.2, default route 0.0.0.0/0; IPv6 не включается — fail-open),
/// монитор интерфейсов через NWPathMonitor, getInterfaces. Неиспользуемые в
/// MVP функции (shell/root, SSH, bridge, neighbor monitor, уведомления)
/// честно возвращают «не поддерживается»/no-op — в конфиге Perehod нет
/// соответствующих правил и сервисов.
final class TunnelPlatformInterface: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
    private weak var provider: PacketTunnelProvider?
    private var nwMonitor: NWPathMonitor?
    private var lastNetworkPath: String?

    init(provider: PacketTunnelProvider) {
        self.provider = provider
        super.init()
    }

    // MARK: - TUN

    func openTun(_ options: LibboxTunOptionsProtocol?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options = options else {
            throw PerehodError("libbox не передал параметры TUN")
        }
        guard let ret0_ = ret0_ else {
            throw PerehodError("libbox не передал указатель для дескриптора TUN")
        }
        guard let provider = provider else {
            throw PerehodError("Расширение туннеля уже остановлено")
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let mtu = options.getMTU()
        settings.mtu = NSNumber(value: mtu > 0 ? mtu : 1500)

        var ipv4Addresses: [String] = []
        var ipv4Masks: [String] = []
        if let iterator = options.getInet4Address() {
            while iterator.hasNext() {
                if let prefix = iterator.next() {
                    ipv4Addresses.append(prefix.address())
                    ipv4Masks.append(prefix.mask())
                }
            }
        }
        if ipv4Addresses.isEmpty {
            // Резерв под шаблон mobile-core (172.19.0.1/30).
            ipv4Addresses = ["172.19.0.1"]
            ipv4Masks = ["255.255.255.252"]
        }
        let ipv4Settings = NEIPv4Settings(addresses: ipv4Addresses, subnetMasks: ipv4Masks)

        var includedRoutes: [NEIPv4Route] = []
        if let iterator = options.getInet4RouteAddress() {
            while iterator.hasNext() {
                if let prefix = iterator.next() {
                    includedRoutes.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                }
            }
        }
        if includedRoutes.isEmpty {
            includedRoutes.append(NEIPv4Route.default())
        }
        var excludedRoutes: [NEIPv4Route] = []
        if let iterator = options.getInet4RouteExcludeAddress() {
            while iterator.hasNext() {
                if let prefix = iterator.next() {
                    excludedRoutes.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                }
            }
        }
        ipv4Settings.includedRoutes = includedRoutes
        ipv4Settings.excludedRoutes = excludedRoutes
        settings.ipv4Settings = ipv4Settings
        // IPv6 намеренно не включаем: IPv6-трафик не заворачивается в VPN
        // и идёт напрямую (fail-open; см. docs/research/mobile-spike.md §3.3).

        if options.getAutoRoute() {
            let dnsMode = options.getDNSMode()
            if dnsMode == nil || dnsMode?.value != LibboxDNSModeDisabled {
                var dnsServers: [String] = []
                if let iterator = try? options.getDNSServerAddress() {
                    while iterator.hasNext() {
                        dnsServers.append(iterator.next())
                    }
                }
                if dnsServers.isEmpty {
                    dnsServers = ["172.19.0.2"]
                }
                settings.dnsSettings = NEDNSSettings(servers: dnsServers)
            }
        }

        let semaphore = DispatchSemaphore(value: 0)
        var settingsError: Error?
        provider.setTunnelNetworkSettings(settings) { error in
            settingsError = error
            semaphore.signal()
        }
        semaphore.wait()
        if let settingsError = settingsError {
            throw settingsError
        }

        if let tunFileDescriptor = provider.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32 {
            ret0_.pointee = tunFileDescriptor
            return
        }
        let loopFileDescriptor = LibboxGetTunnelFileDescriptor()
        if loopFileDescriptor != -1 {
            ret0_.pointee = loopFileDescriptor
            return
        }
        throw PerehodError("iOS не вернул дескриптор TUN-интерфейса")
    }

    func usePlatformAutoDetectControl() -> Bool {
        false
    }

    func autoDetectControl(_: Int32) throws {}

    func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?, sourcePort: Int32, destinationAddress: String?, destinationPort: Int32) throws -> LibboxConnectionOwner {
        throw PerehodError("определение владельца соединения на iOS недоступно")
    }

    // MARK: - Interface monitor

    func startDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {
        guard let listener = listener else { return }
        let monitor = NWPathMonitor()
        nwMonitor = monitor
        let semaphore = DispatchSemaphore(value: 0)
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            self.report(path, to: listener)
            semaphore.signal()
            monitor.pathUpdateHandler = { [weak self] path in
                guard let self = self else { return }
                self.report(path, to: listener)
            }
        }
        monitor.start(queue: DispatchQueue.global(qos: .utility))
        _ = semaphore.wait(timeout: .now() + .seconds(3))
    }

    func closeDefaultInterfaceMonitor(_: LibboxInterfaceUpdateListenerProtocol?) throws {
        nwMonitor?.cancel()
        nwMonitor = nil
        lastNetworkPath = nil
    }

    func getInterfaces() throws -> LibboxNetworkInterfaceIteratorProtocol {
        guard let monitor = nwMonitor else {
            return NetworkInterfaceArray([])
        }
        let path = monitor.currentPath
        if path.status == .unsatisfied {
            return NetworkInterfaceArray([])
        }
        var interfaces: [LibboxNetworkInterface] = []
        for item in path.availableInterfaces {
            let boxInterface = LibboxNetworkInterface()
            boxInterface.name = item.name
            boxInterface.index = Int32(item.index)
            switch item.type {
            case .wifi:
                boxInterface.type = LibboxInterfaceTypeWIFI
            case .cellular:
                boxInterface.type = LibboxInterfaceTypeCellular
            case .wiredEthernet:
                boxInterface.type = LibboxInterfaceTypeEthernet
            default:
                boxInterface.type = LibboxInterfaceTypeOther
            }
            interfaces.append(boxInterface)
        }
        return NetworkInterfaceArray(interfaces)
    }

    private func report(_ path: NWPath, to listener: LibboxInterfaceUpdateListenerProtocol) {
        let networkPath = describe(path)
        listener.updateNetworkPath(networkPath)
        if networkPath == lastNetworkPath {
            return
        }
        lastNetworkPath = networkPath
        if path.status != .satisfied {
            listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
            return
        }
        if let defaultInterface = path.availableInterfaces.first {
            listener.updateDefaultInterface(
                defaultInterface.name,
                interfaceIndex: Int32(defaultInterface.index),
                isExpensive: path.isExpensive,
                isConstrained: path.isConstrained
            )
        } else {
            listener.updateDefaultInterface(
                "",
                interfaceIndex: -1,
                isExpensive: path.isExpensive,
                isConstrained: path.isConstrained
            )
        }
    }

    private func describe(_ path: NWPath) -> String {
        var components: [String] = []
        switch path.status {
        case .satisfied:
            components.append("satisfied")
        case .unsatisfied:
            components.append("unsatisfied")
        case .requiresConnection:
            components.append("requiresConnection")
        @unknown default:
            components.append("unknown")
        }
        if !path.availableInterfaces.isEmpty {
            components.append("interfaces=" + path.availableInterfaces.map { "\($0.name)#\($0.index)/\($0.type)" }.joined(separator: ","))
        }
        if !path.gateways.isEmpty {
            components.append("gateways=" + path.gateways.map { "\($0)" }.sorted().joined(separator: ","))
        }
        if path.supportsIPv4 {
            components.append("ipv4")
        }
        if path.supportsIPv6 {
            components.append("ipv6")
        }
        if path.supportsDNS {
            components.append("dns")
        }
        if path.isExpensive {
            components.append("expensive")
        }
        if path.isConstrained {
            components.append("constrained")
        }
        return components.joined(separator: " ")
    }

    // MARK: - Platform flags

    func underNetworkExtension() -> Bool {
        true
    }

    func underAppStore() -> Bool {
        false
    }

    func includeAllNetworks() -> Bool {
        false
    }

    func clearDNSCache() {
        // Кэш DNS живёт внутри libbox и сбрасывается при перезапуске сервиса.
    }

    func readWIFIState() -> LibboxWIFIState? {
        nil
    }

    func readWIFISSID() -> String? {
        nil
    }

    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws {
        throw PerehodError("SSH-агент не поддерживается")
    }

    // MARK: - CommandServerHandler

    func serviceStop() throws {
        provider?.requestStopFromLibbox()
    }

    func serviceReload() throws {
        // Изменения конфигурации применяются через handleAppMessage("reload")
        // или при следующем запуске туннеля.
    }

    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        let status = LibboxSystemProxyStatus()
        status.available = false
        status.enabled = false
        return status
    }

    func setSystemProxyEnabled(_ isEnabled: Bool) throws {
        // Системный HTTP-прокси не используется: маршрутизация идёт через TUN.
    }

    func triggerNativeCrash() throws {
        throw PerehodError("triggerNativeCrash не поддерживается")
    }

    func writeDebugMessage(_ message: String?) {
        // Текст сообщений libbox может содержать детали конфигурации — не логируем.
    }

    func writeLog(_ message: String?) {
        // Логи libbox могут содержать детали конфигурации — не логируем.
    }

    func send(_ notification: LibboxNotification?) throws {
        // Уведомления libbox в MVP не используются.
    }

    func cancelNotification(_ identifier: String?, typeID _: Int32) throws {
        // см. send
    }

    func startNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {
        // На iOS neighbor monitor не используется.
    }

    func closeNeighborMonitor(_: LibboxNeighborUpdateListenerProtocol?) throws {
        // см. startNeighborMonitor
    }

    func registerMyInterface(_ name: String?) {
        // Имя TUN-интерфейса libbox узнаёт сам через getTunnelName.
    }

    func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? {
        nil
    }

    func systemCertificates() -> (any LibboxStringIteratorProtocol)? {
        nil
    }

    func usePlatformShell() -> Bool {
        false
    }

    func checkPlatformShell() throws {
        throw PerehodError("shell/root не поддерживается")
    }

    func openShellSession(_ user: LibboxPlatformUser?, command: String?, environ: (any LibboxStringIteratorProtocol)?, term: String?, rows: Int32, cols: Int32) throws -> any LibboxShellSessionProtocol {
        throw PerehodError("shell/root не поддерживается")
    }

    func readSystemSSHHostKey(_ error: NSErrorPointer) -> String {
        error?.pointee = NSError(
            domain: "PerehodTunnel",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "SSH-сервер не поддерживается"]
        )
        return ""
    }

    func lookupSFTPServer(_ error: NSErrorPointer) -> String {
        error?.pointee = NSError(
            domain: "PerehodTunnel",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "SFTP не поддерживается"]
        )
        return ""
    }

    func tailscaleHostname() -> String {
        "perehod-ios"
    }

    func usePlatformBridge() -> Bool {
        false
    }

    func createBridge(_ options: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol {
        throw PerehodError("bridge-режим не поддерживается")
    }

    func lookupUser(_ username: String?) throws -> LibboxPlatformUser {
        throw PerehodError("lookupUser не поддерживается")
    }
}

/// Итератор NetworkInterfaceIterator для PlatformInterface.getInterfaces.
private final class NetworkInterfaceArray: NSObject, LibboxNetworkInterfaceIteratorProtocol {
    private var iterator: IndexingIterator<[LibboxNetworkInterface]>
    private var nextValue: LibboxNetworkInterface?

    init(_ items: [LibboxNetworkInterface]) {
        self.iterator = items.makeIterator()
        super.init()
    }

    func hasNext() -> Bool {
        nextValue = iterator.next()
        return nextValue != nil
    }

    func next() -> LibboxNetworkInterface? {
        nextValue
    }
}
