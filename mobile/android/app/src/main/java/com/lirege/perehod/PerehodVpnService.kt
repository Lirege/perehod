package com.lirege.perehod

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.TunOptions
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * VpnService Perehod: foreground-уведомление, TUN через libbox PlatformInterface,
 * per-app через OverrideOptions, fail-open при остановке/отзыве/ошибке.
 */
class PerehodVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.lirege.perehod.action.START"
        const val ACTION_STOP = "com.lirege.perehod.action.STOP"
        private const val CHANNEL_ID = "perehod_vpn"
        private const val NOTIFICATION_ID = 1
        private const val FAILURE_NOTIFICATION_ID = 2

        fun start(context: Context) {
            val intent = Intent(context, PerehodVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, PerehodVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()
    private var runtime: LibboxRuntime? = null
    private var platformInterface: AndroidPlatformInterface? = null

    @Volatile
    private var fileDescriptor: ParcelFileDescriptor? = null

    @Volatile
    private var stopRequested = false

    @Volatile
    private var failed = false

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopRequested = true
                scope.launch { cleanupAndStop(updateState = true) }
                return START_NOT_STICKY
            }

            ACTION_START -> {
                val status = VpnState.status.value
                if (status is VpnStatus.Running || status is VpnStatus.Starting) {
                    return START_NOT_STICKY
                }
                stopRequested = false
                failed = false
                VpnState.set(VpnStatus.Starting)
                startAsForeground(
                    getString(R.string.notification_starting_title),
                    getString(R.string.notification_starting_text),
                )
                scope.launch { startProtection() }
                return START_NOT_STICKY
            }

            else -> {
                // Перезапуск процесса системой без явного согласия не поднимаем:
                // fail-open, интернет продолжает работать напрямую.
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    private fun startProtection() {
        try {
            val repository = SubscriptionRepository(applicationContext)
            val config = repository.buildConfig().getOrElse { error ->
                failAndStop(error.message ?: "Не удалось собрать конфигурацию")
                return
            }
            if (stopRequested) {
                cleanupAndStop(updateState = true)
                return
            }
            val setup = LibboxSetup.ensure(applicationContext)
            if (setup.isFailure) {
                failAndStop("Не удалось подготовить ядро защиты")
                return
            }
            val iface = AndroidPlatformInterface(applicationContext, this)
            val libbox = LibboxRuntime(iface, this)
            val settings = SettingsStore(applicationContext)
            val perApp = PerAppSelection(settings.perAppMode, settings.perAppPackages)

            val aborted = synchronized(lock) {
                if (stopRequested) {
                    true
                } else {
                    platformInterface = iface
                    runtime = libbox
                    false
                }
            }
            if (aborted) {
                cleanupAndStop(updateState = true)
                return
            }
            try {
                libbox.start(config, perApp)
            } catch (e: Throwable) {
                try {
                    libbox.stop()
                } catch (ignored: Throwable) {
                    // уже остановлен
                }
                synchronized(lock) {
                    runtime = null
                    platformInterface = null
                }
                failAndStop(safeError(e))
                return
            }
            if (stopRequested) {
                cleanupAndStop(updateState = true)
                return
            }
            VpnState.set(VpnStatus.Running)
            updateNotification(
                getString(R.string.notification_running_title),
                getString(R.string.notification_running_text),
            )
        } catch (e: Throwable) {
            failAndStop(safeError(e))
        }
    }

    /** Вызывается libbox на Go-потоке при создании TUN-инбаунда. */
    fun establishTun(options: TunOptions): Int {
        if (stopRequested) throw IllegalStateException("Сервис остановлен")
        if (prepare(this) != null) throw IllegalStateException("Нет разрешения VPN")

        val builder = Builder()
            .setSession("Perehod")
            .setMtu(if (options.mtu > 0) options.mtu else 1500)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        builder.allowBypass()

        var addedIPv4 = false
        val inet4 = options.inet4Address
        while (inet4.hasNext()) {
            val prefix = inet4.next()
            builder.addAddress(prefix.address(), prefix.prefix())
            addedIPv4 = true
        }
        if (!addedIPv4) {
            // Резерв под шаблон mobile-core (172.19.0.1/30), если libbox не передал адрес.
            builder.addAddress("172.19.0.1", 30)
        }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) {
            val prefix = inet6.next()
            builder.addAddress(prefix.address(), prefix.prefix())
        }

        if (options.autoRoute) {
            if (options.dnsMode.value != Libbox.DNSModeDisabled) {
                var addedDns = false
                val dns = options.dnsServerAddress
                while (dns.hasNext()) {
                    builder.addDnsServer(dns.next())
                    addedDns = true
                }
                if (!addedDns) builder.addDnsServer("172.19.0.2")
            }

            var addedRoute4 = false
            val route4 = options.inet4RouteRange
            while (route4.hasNext()) {
                val prefix = route4.next()
                builder.addRoute(prefix.address(), prefix.prefix())
                addedRoute4 = true
            }
            if (!addedRoute4) builder.addRoute("0.0.0.0", 0)

            val route6 = options.inet6RouteRange
            while (route6.hasNext()) {
                val prefix = route6.next()
                builder.addRoute(prefix.address(), prefix.prefix())
            }

            val include = options.includePackage
            while (include.hasNext()) {
                try {
                    builder.addAllowedApplication(include.next())
                } catch (e: Exception) {
                    // пакет мог быть удалён
                }
            }
            val exclude = options.excludePackage
            while (exclude.hasNext()) {
                try {
                    builder.addDisallowedApplication(exclude.next())
                } catch (e: Exception) {
                    // пакет мог быть удалён
                }
            }
        }

        val pfd = builder.establish()
            ?: throw IllegalStateException("Android не поднял VPN-интерфейс")
        fileDescriptor = pfd
        return pfd.fd
    }

    fun protectSocket(fd: Int) {
        try {
            protect(fd)
        } catch (e: Exception) {
            // protect не критичен для работы TUN
        }
    }

    internal fun requestStopFromLibbox() {
        stopRequested = true
        scope.launch { cleanupAndStop(updateState = true) }
    }

    private fun cleanupResources() {
        val currentRuntime: LibboxRuntime?
        synchronized(lock) {
            currentRuntime = runtime
            runtime = null
            platformInterface = null
        }
        if (currentRuntime != null) {
            try {
                currentRuntime.stop()
            } catch (e: Throwable) {
                // уже остановлен
            }
        }
        val pfd = fileDescriptor
        fileDescriptor = null
        if (pfd != null) {
            try {
                pfd.close()
            } catch (e: Exception) {
                // уже закрыт
            }
        }
        NetworkTracker.stop(applicationContext)
    }

    private fun cleanupAndStop(updateState: Boolean) {
        cleanupResources()
        if (updateState) {
            val status = VpnState.status.value
            if (status !is VpnStatus.Failed) {
                VpnState.set(VpnStatus.Stopped)
            }
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun failAndStop(message: String) {
        if (stopRequested) {
            cleanupAndStop(updateState = true)
            return
        }
        failed = true
        cleanupResources()
        VpnState.set(VpnStatus.Failed(message))
        showFailureNotification(message)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun safeError(error: Throwable): String {
        val raw = error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName
        val redacted = try {
            NativeCore.redact(raw)
        } catch (e: Throwable) {
            "ошибка запуска"
        }
        return redacted.replace('\n', ' ').take(300)
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, PerehodVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .addAction(0, getString(R.string.notification_stop_action), stopIntent)
            .build()
    }

    private fun startAsForeground(title: String, text: String) {
        val notification = buildNotification(title, text)
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    private fun updateNotification(title: String, text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(title, text))
    }

    private fun showFailureNotification(message: String) {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_failed_title))
            .setContentText(message.take(180))
            .setStyle(NotificationCompat.BigTextStyle().bigText(message.take(500)))
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .build()
        getSystemService(NotificationManager::class.java)
            .notify(FAILURE_NOTIFICATION_ID, notification)
    }

    override fun onRevoke() {
        // Система отозвала VPN (пользователь/другой VPN): трафик сразу идёт напрямую.
        stopRequested = true
        scope.launch { cleanupAndStop(updateState = true) }
    }

    override fun onDestroy() {
        stopRequested = true
        cleanupResources()
        val status = VpnState.status.value
        if (!failed && (status is VpnStatus.Running || status is VpnStatus.Starting)) {
            VpnState.set(VpnStatus.Stopped)
        }
        scope.cancel()
        super.onDestroy()
    }
}
