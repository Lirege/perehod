package com.lirege.perehod

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.DnsResolver
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.system.ErrnoException
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.LocalDNSTransport
import java.net.InetAddress
import java.net.NetworkInterface as JavaNetworkInterface
import java.net.UnknownHostException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Отслеживание активной сети (не VPN) для монитора интерфейсов libbox и
 * платформенного DNS. Использует registerDefaultNetworkCallback + перебор
 * allNetworks, игнорируя транспорт VPN (чтобы не зациклиться на собственном TUN).
 */
object NetworkTracker {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var listener: InterfaceUpdateListener? = null

    @Volatile
    var defaultNetwork: Network? = null
        private set

    fun start(context: Context, newListener: InterfaceUpdateListener) {
        val cm = connectivityManager(context)
        listener = newListener
        if (callback == null) {
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    refresh(cm)
                }

                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    refresh(cm)
                }

                override fun onLost(network: Network) {
                    refresh(cm)
                }
            }
            callback = cb
            try {
                cm.registerDefaultNetworkCallback(cb, mainHandler)
            } catch (e: Exception) {
                callback = null
            }
        }
        refresh(cm)
    }

    fun stop(context: Context) {
        listener = null
        val cb = callback
        callback = null
        if (cb != null) {
            try {
                connectivityManager(context).unregisterNetworkCallback(cb)
            } catch (e: Exception) {
                // уже отменён
            }
        }
        defaultNetwork = null
    }

    private fun refresh(cm: ConnectivityManager) {
        val network = pickDefault(cm)
        defaultNetwork = network
        val currentListener = listener ?: return
        if (network == null) {
            mainHandler.post { currentListener.updateDefaultInterface("", -1, false, false) }
            return
        }
        val link = try {
            cm.getLinkProperties(network)
        } catch (e: Exception) {
            null
        }
        val name = link?.interfaceName
        if (name.isNullOrBlank()) {
            mainHandler.post { currentListener.updateDefaultInterface("", -1, false, false) }
            return
        }
        var index = -1
        try {
            val javaInterface = JavaNetworkInterface.getByName(name)
            if (javaInterface != null) index = javaInterface.index
        } catch (e: Exception) {
            // индекс неизвестен
        }
        val caps = try {
            cm.getNetworkCapabilities(network)
        } catch (e: Exception) {
            null
        }
        val expensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val constrained = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED) == false
        mainHandler.post {
            currentListener.updateDefaultInterface(name, index, expensive, constrained)
        }
    }

    private fun pickDefault(cm: ConnectivityManager): Network? {
        val candidates = ArrayList<Network>()
        try {
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                candidates.add(network)
            }
        } catch (e: Exception) {
            return null
        }
        for (network in candidates) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return network
        }
        if (candidates.isNotEmpty()) return candidates.first()
        return try {
            val active = cm.activeNetwork
            val caps = if (active != null) cm.getNetworkCapabilities(active) else null
            if (active != null && caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) active else null
        } catch (e: Exception) {
            null
        }
    }

    private fun connectivityManager(context: Context): ConnectivityManager {
        return context.applicationContext
            .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }
}

/**
 * Платформенный резолвер для DNS-сервера `local` в sing-box: на Android 10+
 * используется DnsResolver (rawQuery/query) на активной сети; на Android 8–9 —
 * Network.getAllByName. Fail-open: при ошибке возвращается SERVFAIL/NXDOMAIN.
 */
object PlatformLocalDns : LocalDNSTransport {
    private val executor: Executor = Executors.newCachedThreadPool()
    private const val TIMEOUT_SECONDS = 15L

    override fun raw(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    override fun exchange(ctx: ExchangeContext, message: ByteArray) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        exchangeQ(ctx, message)
    }

    private fun exchangeQ(ctx: ExchangeContext, message: ByteArray) {
        val network = NetworkTracker.defaultNetwork
        if (network == null) {
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        val finished = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        val signal = CancellationSignal()
        ctx.onCancel {
            signal.cancel()
            latch.countDown()
        }
        val callback = object : DnsResolver.Callback<ByteArray> {
            override fun onAnswer(answer: ByteArray, rcode: Int) {
                if (finished.compareAndSet(false, true)) {
                    if (rcode == 0) ctx.rawSuccess(answer) else ctx.errorCode(rcode)
                }
                latch.countDown()
            }

            override fun onError(error: DnsResolver.DnsException) {
                if (finished.compareAndSet(false, true)) {
                    val cause = error.cause
                    if (cause is ErrnoException) ctx.errnoCode(cause.errno) else ctx.errorCode(RCODE_SERVFAIL)
                }
                latch.countDown()
            }
        }
        try {
            DnsResolver.getInstance().rawQuery(
                network,
                message,
                DnsResolver.FLAG_NO_RETRY,
                executor,
                signal,
                callback,
            )
            await(latch)
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        } catch (e: Exception) {
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        }
    }

    override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
        val activeNetwork = NetworkTracker.defaultNetwork
        if (activeNetwork == null) {
            ctx.errorCode(RCODE_SERVFAIL)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            lookupQ(ctx, activeNetwork, network, domain)
            return
        }
        try {
            val addresses = activeNetwork.getAllByName(domain)
            ctx.success(addresses.joinToString("\n") { it.hostAddress ?: "" })
        } catch (e: UnknownHostException) {
            ctx.errorCode(RCODE_NXDOMAIN)
        } catch (e: Exception) {
            ctx.errorCode(RCODE_SERVFAIL)
        }
    }

    private fun lookupQ(ctx: ExchangeContext, activeNetwork: Network, network: String, domain: String) {
        val finished = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        val signal = CancellationSignal()
        ctx.onCancel {
            signal.cancel()
            latch.countDown()
        }
        val callback = object : DnsResolver.Callback<Collection<InetAddress>> {
            override fun onAnswer(answer: Collection<InetAddress>, rcode: Int) {
                if (finished.compareAndSet(false, true)) {
                    if (rcode == 0) {
                        val joined = answer.mapNotNull { it.hostAddress }.joinToString("\n")
                        ctx.success(joined)
                    } else {
                        ctx.errorCode(rcode)
                    }
                }
                latch.countDown()
            }

            override fun onError(error: DnsResolver.DnsException) {
                if (finished.compareAndSet(false, true)) {
                    val cause = error.cause
                    if (cause is ErrnoException) ctx.errnoCode(cause.errno) else ctx.errorCode(RCODE_SERVFAIL)
                }
                latch.countDown()
            }
        }
        try {
            val type = when {
                network.endsWith("4") -> DnsResolver.TYPE_A
                network.endsWith("6") -> DnsResolver.TYPE_AAAA
                else -> -1
            }
            if (type != -1) {
                DnsResolver.getInstance().query(
                    activeNetwork,
                    domain,
                    type,
                    DnsResolver.FLAG_NO_RETRY,
                    executor,
                    signal,
                    callback,
                )
            } else {
                DnsResolver.getInstance().query(
                    activeNetwork,
                    domain,
                    DnsResolver.FLAG_NO_RETRY,
                    executor,
                    signal,
                    callback,
                )
            }
            await(latch)
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        } catch (e: Exception) {
            if (finished.compareAndSet(false, true)) ctx.errorCode(RCODE_SERVFAIL)
        }
    }

    private fun await(latch: CountDownLatch) {
        try {
            latch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private const val RCODE_SERVFAIL = 2
    private const val RCODE_NXDOMAIN = 3
}
