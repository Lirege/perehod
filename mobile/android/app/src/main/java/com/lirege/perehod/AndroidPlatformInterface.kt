package com.lirege.perehod

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import android.system.OsConstants
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.InterfaceAddress
import java.net.NetworkInterface as JavaNetworkInterface
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface

/**
 * Реализация PlatformInterface libbox v1.14.11 для Android.
 *
 * Ключевые методы: openTun (через PerehodVpnService.establishTun),
 * autoDetectInterfaceControl (VpnService.protect), монитор интерфейсов
 * (NetworkTracker), платформенный DNS (PlatformLocalDns), определение
 * владельца соединения. Неиспользуемые в MVP функции (shell/root, USB/IP,
 * Tailscale, neighbor monitor) честно возвращают «не поддерживается» —
 * в конфиге Perehod нет соответствующих правил/сервисов.
 */
class AndroidPlatformInterface(
    context: Context,
    private val vpnService: PerehodVpnService,
) : PlatformInterface {
    private val appContext = context.applicationContext
    private val connectivity = appContext
        .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    override fun localDNSTransport(): LocalDNSTransport? = PlatformLocalDns

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        vpnService.protectSocket(fd)
    }

    override fun openTun(options: TunOptions): Int = vpnService.establishTun(options)

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val owner: ConnectionOwner
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = connectivity.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
            if (uid == Process.INVALID_UID) {
                throw IllegalStateException("владелец соединения не найден")
            }
            owner = ConnectionOwner().also { it.userId = uid }
        } else {
            owner = Libbox.findConnectionOwner(
                ipProtocol,
                sourceAddress,
                sourcePort,
                destinationAddress,
                destinationPort,
            )
        }
        val packages = try {
            appContext.packageManager.getPackagesForUid(owner.userId)?.filterNotNull() ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
        owner.userName = packages.firstOrNull() ?: ""
        owner.setAndroidPackageNames(StringArrayIterator(packages))
        return owner
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        NetworkTracker.start(appContext, listener)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        NetworkTracker.stop(appContext)
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val interfaces = ArrayList<LibboxNetworkInterface>()
        val javaInterfaces = ArrayList<JavaNetworkInterface>()
        try {
            val enumeration = JavaNetworkInterface.getNetworkInterfaces()
            if (enumeration != null) {
                while (enumeration.hasMoreElements()) {
                    javaInterfaces.add(enumeration.nextElement())
                }
            }
        } catch (e: Exception) {
            // список интерфейсов недоступен — вернём пустой (fail-open)
        }
        try {
            for (network in connectivity.allNetworks) {
                val caps = connectivity.getNetworkCapabilities(network) ?: continue
                val link = connectivity.getLinkProperties(network) ?: continue
                val name = link.interfaceName ?: continue
                val javaInterface = javaInterfaces.firstOrNull { it.name == name } ?: continue

                val boxInterface = LibboxNetworkInterface()
                boxInterface.name = name
                boxInterface.dnsServer = StringArrayIterator(
                    link.dnsServers.mapNotNull { it.hostAddress },
                )
                boxInterface.gateway = StringArrayIterator(
                    link.routes
                        .filter { it.destination.prefixLength == 0 }
                        .mapNotNull { it.gateway }
                        .filterNot { it.isAnyLocalAddress }
                        .mapNotNull { it.hostAddress },
                )
                boxInterface.type = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                boxInterface.index = javaInterface.index
                try {
                    boxInterface.mtu = javaInterface.mtu
                } catch (e: Exception) {
                    // mtu недоступен
                }
                boxInterface.addresses = StringArrayIterator(
                    javaInterface.interfaceAddresses.map { it.toPrefix() },
                )
                var flags = 0
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                }
                if (javaInterface.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
                if (javaInterface.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
                if (javaInterface.supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
                boxInterface.flags = flags
                boxInterface.metered =
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                interfaces.add(boxInterface)
            }
        } catch (e: Exception) {
            // не смогли перечислить сети — пустой список
        }
        return NetworkInterfaceArrayIterator(interfaces)
    }

    override fun underNetworkExtension(): Boolean = false

    override fun underAppStore(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun clearDNSCache() {
        // Кэш DNS живёт внутри libbox и сбрасывается при перезапуске сервиса.
    }

    override fun sendNotification(notification: io.nekohasekai.libbox.Notification) {
        // Внутренние уведомления libbox в MVP не используются: сервис показывает
        // собственное foreground-уведомление о состоянии защиты.
    }

    override fun cancelNotification(identifier: String, typeID: Int) {
        // см. sendNotification
    }

    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {
        throw UnsupportedOperationException("neighbor monitor не поддерживается")
    }

    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {
        // монитор не запускался
    }

    override fun registerMyInterface(name: String?) {
        // Имя TUN-интерфейса libbox узнаёт через getTunnelName; отдельный учёт не нужен.
    }

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() {
        throw UnsupportedOperationException("shell/root не поддерживается")
    }

    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        environ: StringIterator?,
        term: String?,
        rows: Int,
        cols: Int,
    ): ShellSession {
        throw UnsupportedOperationException("shell/root не поддерживается")
    }

    override fun lookupUser(username: String?): PlatformUser {
        throw UnsupportedOperationException("lookupUser не поддерживается")
    }

    override fun lookupSFTPServer(): String {
        throw UnsupportedOperationException("SFTP не поддерживается")
    }

    override fun readSystemSSHHostKey(): String {
        throw UnsupportedOperationException("SSH-сервер не поддерживается")
    }

    override fun tailscaleHostname(): String {
        return (Build.MODEL ?: "android").ifBlank { "android" }
    }

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: BridgeOptions?): BridgeSession {
        throw UnsupportedOperationException("bridge-режим не поддерживается")
    }

    private fun InterfaceAddress.toPrefix(): String {
        val addr = address
        return if (addr is Inet6Address) {
            val plain = java.net.InetAddress.getByAddress(addr.address).hostAddress
            "$plain/$networkPrefixLength"
        } else {
            "${addr.hostAddress}/$networkPrefixLength"
        }
    }
}

/** Итератор StringIterator для gomobile (libbox v1.14.11: Len/HasNext/Next). */
class StringArrayIterator(private val items: List<String>) : StringIterator {
    private var position = 0

    override fun len(): Int = items.size

    override fun hasNext(): Boolean = position < items.size

    override fun next(): String = items[position++]
}

/** Итератор NetworkInterfaceIterator для PlatformInterface.getInterfaces. */
class NetworkInterfaceArrayIterator(
    private val items: List<LibboxNetworkInterface>,
) : NetworkInterfaceIterator {
    private var position = 0

    override fun hasNext(): Boolean = position < items.size

    override fun next(): LibboxNetworkInterface = items[position++]
}
