package com.lirege.perehod

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

/**
 * Импорт подписки INCY (ключ incy://crypt1/… или HTTPS-ссылка), хранение
 * серверов/безопасного view в [SecureStore] и сборка мобильного JSON-конфига
 * sing-box 1.14.11 через [NativeCore] для libbox.
 *
 * Тело подписки и ключи не логируются и не попадают в сообщения об ошибках.
 */
class SubscriptionRepository(context: Context) {
    private val appContext = context.applicationContext
    private val secure = SecureStore(appContext)
    private val settings = SettingsStore(appContext)

    fun loadSubscriptionInfo(): SubscriptionInfo? {
        val view = secure.getString(KEY_VIEW) ?: return null
        return try {
            parseView(view)
        } catch (e: Exception) {
            null
        }
    }

    fun importSubscription(input: String): Result<SubscriptionInfo> {
        return try {
            importInternal(input, keepSelection = false)
        } catch (e: Throwable) {
            failure("Не удалось импортировать подписку")
        }
    }

    fun refreshSubscription(): Result<SubscriptionInfo> {
        val source = secure.getString(KEY_SOURCE)
            ?: return failure("Источник подписки не сохранён — импортируйте подписку заново")
        return try {
            importInternal(source, keepSelection = true)
        } catch (e: Throwable) {
            failure("Не удалось обновить подписку")
        }
    }

    fun deleteSubscription(): Boolean {
        return try {
            secure.remove(KEY_SERVERS, KEY_VIEW, KEY_SOURCE, KEY_SOURCE_TYPE)
            settings.selectedServerTag = null
            try {
                File(appContext.filesDir, CONFIG_FILE).delete()
            } catch (e: Exception) {
                // файл мог не существовать
            }
            true
        } catch (e: Throwable) {
            false
        }
    }

    /**
     * Собирает config.json для libbox из сохранённых серверов, маршрутов и
     * выбранного сервера (он перемещается первым, чтобы стать default селектора proxy).
     * Возвращает текст конфига (содержит секреты — не логировать).
     */
    fun buildConfig(): Result<String> {
        return try {
            buildConfigInternal()
        } catch (e: Throwable) {
            failure("Не удалось собрать конфигурацию защиты")
        }
    }

    private fun buildConfigInternal(): Result<String> {
        val serversText = secure.getString(KEY_SERVERS)
            ?: return failure("Подписка не импортирована")
        val serversArray = try {
            JSONArray(serversText)
        } catch (e: Exception) {
            return failure("Сохранённые серверы повреждены — импортируйте подписку заново")
        }
        if (serversArray.length() == 0) {
            return failure("В подписке нет серверов")
        }
        val orderedServers = reorderServers(serversArray, settings.selectedServerTag)

        val enabledIds = settings.enabledServiceIds()
        val proxyDomains = JSONArray()
        for (service in ServiceCatalog.services) {
            if (service.id in enabledIds) {
                for (domain in service.domains) proxyDomains.put(domain)
            }
        }
        val customDomains = JSONArray()
        for (domain in settings.customDomains) customDomains.put(domain)

        val options = JSONObject()
            .put("proxy_domains", proxyDomains)
            .put("custom_proxy_domains", customDomains)
        if ("telegram" !in enabledIds) {
            // Явно отключаем Telegram CIDR-правило, когда сервис выключен.
            options.put("telegram_cidrs", JSONArray())
        }
        val request = JSONObject()
            .put("servers", orderedServers)
            .put("options", options)

        val responseText = NativeCore.buildConfig(request.toString())
        val response = try {
            JSONObject(responseText)
        } catch (e: Exception) {
            return failure("Ядро вернуло некорректный конфиг")
        }
        if (response.has("ok") && !response.optBoolean("ok", true)) {
            return failure(response.optString("error", "Не удалось собрать конфиг"))
        }
        if (!response.has("inbounds") || !response.has("outbounds")) {
            return failure("Конфиг не содержит inbounds/outbounds")
        }
        val configText = response.toString()
        File(appContext.filesDir, CONFIG_FILE).writeText(configText, Charsets.UTF_8)
        return Result.success(configText)
    }

    private fun reorderServers(servers: JSONArray, selectedTag: String?): JSONArray {
        val index = selectedIndex(servers.length(), selectedTag)
        val result = JSONArray()
        if (index >= 0) result.put(servers.get(index))
        for (i in 0 until servers.length()) {
            if (i != index) result.put(servers.get(i))
        }
        return result
    }

    private fun selectedIndex(count: Int, tag: String?): Int {
        if (tag == null) return -1
        val match = SERVER_TAG_REGEX.find(tag) ?: return -1
        val number = match.groupValues[1].toIntOrNull() ?: return -1
        val index = number - 1
        return if (index in 0 until count) index else -1
    }

    private fun importInternal(input: String, keepSelection: Boolean): Result<SubscriptionInfo> {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return failure("Вставьте ключ incy://… или ссылку https://…")
        if (trimmed.length > MAX_INPUT_CHARS) return failure("Слишком длинная строка ключа/ссылки")

        val incyKey: String?
        val fetchUrl: String
        val sourceType: String
        if (trimmed.startsWith("incy://", ignoreCase = true)) {
            val decoded = try {
                JSONObject(NativeCore.decodeIncy(trimmed))
            } catch (e: Throwable) {
                return failure("Не удалось декодировать ключ (ядро недоступно)")
            }
            if (!decoded.optBoolean("ok", false)) {
                return failure(decoded.optString("error", "Некорректный ключ incy"))
            }
            val url = decoded.optString("url", "")
            if (!isValidHttpsUrl(url)) {
                return failure("Ключ указывает на недопустимый адрес подписки (нужен https://)")
            }
            incyKey = trimmed
            fetchUrl = url
            sourceType = SOURCE_INCY
        } else if (trimmed.startsWith("https://", ignoreCase = true)) {
            if (!isValidHttpsUrl(trimmed)) return failure("Некорректная ссылка подписки")
            incyKey = null
            fetchUrl = trimmed
            sourceType = SOURCE_URL
        } else if (trimmed.startsWith("http://", ignoreCase = true)) {
            return failure("Нужна защищённая ссылка https://")
        } else {
            return failure("Неизвестный формат: нужен ключ incy://crypt1/… или ссылка https://…")
        }

        val fetched = try {
            fetchSubscription(fetchUrl)
        } catch (e: BodyTooLargeException) {
            return failure("Ответ подписки больше 4 МБ")
        } catch (e: Exception) {
            return failure("Не удалось загрузить подписку: проверьте интернет и адрес")
        }

        val response = JSONObject()
            .put("url", fetched.url)
            .put("status", fetched.status)
            .put("headers", headersJson(fetched.headers))
            .put("body", fetched.body)
        val request = JSONObject()
        if (incyKey != null) request.put("incy_key", incyKey)
        request.put("response", response)

        val parsed = try {
            JSONObject(NativeCore.parseSubscription(request.toString()))
        } catch (e: Throwable) {
            return failure("Ядро разбора подписки недоступно")
        }
        if (!parsed.optBoolean("ok", false)) {
            return failure(parsed.optString("error", "Не удалось разобрать подписку"))
        }
        val view = parsed.optJSONObject("view")
            ?: return failure("Ответ ядра не содержит описания подписки")
        val servers = parsed.optJSONArray("servers")
            ?: return failure("Ответ ядра не содержит серверов")
        if (servers.length() == 0) return failure("В подписке нет поддерживаемых серверов")

        val info = parseView(view.toString())
        try {
            secure.putString(KEY_SERVERS, servers.toString())
            secure.putString(KEY_VIEW, view.toString())
            secure.putString(KEY_SOURCE, trimmed)
            secure.putString(KEY_SOURCE_TYPE, sourceType)
        } catch (e: Exception) {
            return failure("Не удалось сохранить подписку в защищённом хранилище")
        }
        val previousTag = if (keepSelection) settings.selectedServerTag else null
        settings.selectedServerTag = previousTag
            ?.takeIf { tag -> info.servers.any { it.tag == tag } }
            ?: info.servers.firstOrNull()?.tag
        return Result.success(info)
    }

    private fun parseView(viewJson: String): SubscriptionInfo {
        val obj = JSONObject(viewJson)
        val serversArray = obj.optJSONArray("servers") ?: JSONArray()
        val servers = ArrayList<ServerInfo>(serversArray.length())
        for (i in 0 until serversArray.length()) {
            val server = serversArray.optJSONObject(i) ?: continue
            servers.add(
                ServerInfo(
                    name = server.optString("name", ""),
                    protocol = server.optString("protocol", ""),
                    transport = server.optString("transport", ""),
                    security = server.optString("security", ""),
                    tag = server.optString("tag", ""),
                ),
            )
        }
        val userinfoObj = obj.optJSONObject("userinfo")
        val userinfo = userinfoObj?.let {
            SubscriptionUserInfo(
                upload = it.optLong("upload", 0L),
                download = it.optLong("download", 0L),
                total = it.optLong("total", 0L),
                expire = if (it.has("expire") && !it.isNull("expire")) it.optLong("expire", 0L) else null,
            )
        }
        val updatedAt = if (obj.has("updated_at") && !obj.isNull("updated_at")) obj.optString("updated_at") else null
        val updateInterval = if (obj.has("update_interval_hours") && !obj.isNull("update_interval_hours")) {
            obj.optInt("update_interval_hours")
        } else {
            null
        }
        val displayName = obj.optString("display_name", "").ifBlank { "Подписка" }
        return SubscriptionInfo(
            displayName = displayName,
            maskedSource = obj.optString("masked_source", ""),
            sourceKind = obj.optString("source_kind", ""),
            importedViaCrypt1 = obj.optBoolean("imported_via_crypt1", false),
            hideUrl = obj.optBoolean("hide_url", false),
            servers = servers,
            serversCount = obj.optInt("servers_count", servers.size),
            skippedCount = obj.optJSONArray("skipped")?.length() ?: 0,
            updatedAt = updatedAt,
            updateIntervalHours = updateInterval,
            userinfo = userinfo,
        )
    }

    private fun fetchSubscription(urlString: String): FetchedResponse {
        val url = URL(urlString)
        if (!url.protocol.equals("https", ignoreCase = true)) {
            throw IllegalArgumentException("Нужна ссылка https://")
        }
        var connection: HttpURLConnection? = null
        try {
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = true
                useCaches = false
                setRequestProperty("Accept", "*/*")
                setRequestProperty("User-Agent", "Perehod-Android/${BuildConfig.VERSION_NAME}")
                setRequestProperty("Accept-Encoding", "identity")
            }
            connection = conn
            val status = conn.responseCode
            val stream: InputStream? = if (status in 200..299) conn.inputStream else conn.errorStream
            val bytes = readLimited(stream, MAX_BODY_BYTES)
            val headers = LinkedHashMap<String, String>()
            for (name in FORWARDED_HEADERS) {
                val value = conn.getHeaderField(name)
                if (!value.isNullOrEmpty()) headers[name.lowercase()] = value
            }
            val body = bytes.toString(Charsets.UTF_8)
            return FetchedResponse(urlString, status, headers, body)
        } finally {
            connection?.disconnect()
        }
    }

    private fun readLimited(stream: InputStream?, limit: Int): ByteArray {
        if (stream == null) return ByteArray(0)
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        stream.use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > limit) throw BodyTooLargeException()
                output.write(buffer, 0, read)
            }
        }
        return output.toByteArray()
    }

    private fun headersJson(headers: Map<String, String>): JSONObject {
        val obj = JSONObject()
        for ((key, value) in headers) obj.put(key, value)
        return obj
    }

    private fun isValidHttpsUrl(raw: String): Boolean {
        if (raw.length > MAX_URL_CHARS) return false
        if (raw.any { it.isWhitespace() || it.code < 0x20 }) return false
        return try {
            val uri = URI(raw)
            uri.scheme.equals("https", ignoreCase = true) &&
                !uri.host.isNullOrBlank() &&
                uri.userInfo == null
        } catch (e: Exception) {
            false
        }
    }

    private fun failure(message: String): Result<SubscriptionInfo> =
        Result.failure(UserFacingException(message))

    private data class FetchedResponse(
        val url: String,
        val status: Int,
        val headers: Map<String, String>,
        val body: String,
    )

    private class BodyTooLargeException : Exception()

    companion object {
        private const val CONFIG_FILE = "config.json"
        private const val KEY_SERVERS = "servers_json"
        private const val KEY_VIEW = "view_json"
        private const val KEY_SOURCE = "source_input"
        private const val KEY_SOURCE_TYPE = "source_type"
        private const val SOURCE_INCY = "incy"
        private const val SOURCE_URL = "url"
        private const val MAX_INPUT_CHARS = 16 * 1024
        private const val MAX_URL_CHARS = 4096
        private const val MAX_BODY_BYTES = 4 * 1024 * 1024
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 20_000
        private val SERVER_TAG_REGEX = Regex("^srv-(\\d+)$")
        private val FORWARDED_HEADERS = listOf(
            "profile-title",
            "profile-name",
            "subscription-name",
            "subscription-userinfo",
            "profile-update-interval",
            "routing-geo-update-interval",
            "hide-url",
        )
    }
}
