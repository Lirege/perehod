package com.lirege.perehod

import android.content.Context
import android.os.Build
import android.util.Log
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.io.File

data class PerAppSelection(
    val mode: PerAppMode,
    val packages: Set<String>,
)

/**
 * Однократная инициализация libbox (sing-box v1.14.11) в процессе приложения.
 * Пути — внутренние каталоги приложения (не внешнее хранилище).
 */
object LibboxSetup {
    private val lock = Any()

    @Volatile
    private var completed = false

    fun ensure(context: Context): Result<Unit> = synchronized(lock) {
        if (completed) return@synchronized Result.success(Unit)
        try {
            val app = context.applicationContext
            val baseDir = File(app.filesDir, "libbox").apply { mkdirs() }
            val workDir = File(app.filesDir, "libbox-work").apply { mkdirs() }
            val tempDir = File(app.cacheDir, "libbox-tmp").apply { mkdirs() }
            val metadata = "{\"os\":\"Android ${escapeJson(Build.VERSION.RELEASE)}\"," +
                "\"sdk\":${Build.VERSION.SDK_INT}," +
                "\"manufacturer\":\"${escapeJson(Build.MANUFACTURER)}\"," +
                "\"model\":\"${escapeJson(Build.MODEL)}\"}"
            val options = SetupOptions().apply {
                basePath = baseDir.path
                workingPath = workDir.path
                tempPath = tempDir.path
                fixAndroidStack = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                logMaxLines = 500
                // Отладочный вывод libbox не включаем, чтобы детали конфигурации
                // не попадали в файлы/логкат.
                debug = false
                crashReportSource = "perehod"
                appVersion = BuildConfig.VERSION_CODE.toString()
                appMarketingVersion = BuildConfig.VERSION_NAME
                oomKillerEnabled = false
                oomKillerDisabled = false
                powerReportEnabled = false
                platformMetadata = metadata
            }
            Libbox.setup(options)
            try {
                Libbox.setLocale("ru")
            } catch (e: Throwable) {
                // локаль не критична
            }
            completed = true
            Result.success(Unit)
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    private fun escapeJson(value: String?): String {
        return (value ?: "").replace("\\", "\\\\").replace("\"", "\\\"")
    }
}

/**
 * Обёртка над CommandServer libbox: запуск конфига (startOrReloadService),
 * передача per-app include/exclude через OverrideOptions и остановка.
 * API соответствует libbox v1.14.11 (io.nekohasekai.libbox).
 */
class LibboxRuntime(
    private val platformInterface: AndroidPlatformInterface,
    private val service: PerehodVpnService,
) : CommandServerHandler {
    private var commandServer: CommandServer? = null

    @Synchronized
    fun start(configContent: String, perApp: PerAppSelection) {
        val server = CommandServer(this, platformInterface)
        server.start()
        commandServer = server
        val options = OverrideOptions().apply {
            autoRedirect = false
            when (perApp.mode) {
                PerAppMode.INCLUDE -> if (perApp.packages.isNotEmpty()) {
                    includePackage = StringArrayIterator(
                        (perApp.packages + service.packageName).toList(),
                    )
                }

                PerAppMode.EXCLUDE -> if (perApp.packages.isNotEmpty()) {
                    excludePackage = StringArrayIterator(
                        (perApp.packages - service.packageName).toList(),
                    )
                }

                PerAppMode.OFF -> Unit
            }
        }
        server.startOrReloadService(configContent, options)
    }

    @Synchronized
    fun stop() {
        val server = commandServer ?: return
        commandServer = null
        try {
            server.closeService()
        } catch (e: Throwable) {
            // сервис мог не успеть стартовать
        }
        try {
            server.close()
        } catch (e: Throwable) {
            // gRPC-сервер мог уже остановиться
        }
    }

    override fun serviceStop() {
        service.requestStopFromLibbox()
    }

    override fun serviceReload() {
        // UI не использует CommandClient; изменения применяются при следующем запуске.
    }

    override fun getSystemProxyStatus(): SystemProxyStatus {
        return SystemProxyStatus().apply {
            available = false
            enabled = false
        }
    }

    override fun setSystemProxyEnabled(isEnabled: Boolean) {
        // Системный HTTP-прокси не используется: маршрутизация идёт через TUN.
    }

    override fun triggerNativeCrash() {
        throw UnsupportedOperationException("triggerNativeCrash не поддерживается")
    }

    override fun writeDebugMessage(message: String?) {
        // Текст сообщений libbox может содержать детали конфигурации — не логируем.
        if (BuildConfig.DEBUG && message != null) {
            Log.d("PerehodLibbox", "debug message: ${message.length} символов")
        }
    }

    override fun connectSSHAgent(): Int = -1
}
