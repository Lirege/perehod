package com.lirege.perehod

/**
 * Нормализация домена для «своих сайтов» (чистый Kotlin, тестируется на JVM).
 * Правила согласованы с crates/mobile-core/src/options.rs: без схемы (кроме
 * http/https), без учётных данных `@`, без пути/порта, без `*.`/`www.`,
 * ASCII-метки 1..63, домен <= 253, TLD >= 2 букв.
 */
object DomainRules {
    fun normalize(raw: String): String? {
        var value = raw.trim().lowercase()
        if (value.isEmpty() || value.length > 1024) return null

        val schemeIndex = value.indexOf("://")
        if (schemeIndex >= 0) {
            val scheme = value.substring(0, schemeIndex)
            if (scheme != "http" && scheme != "https") return null
            value = value.substring(schemeIndex + 3)
        }
        if (value.contains('@')) return null
        if (value.any { it.isWhitespace() || it.code < 0x20 }) return null

        val cut = value.indexOfFirst { it == '/' || it == '?' || it == '#' }
        if (cut >= 0) value = value.substring(0, cut)

        val colon = value.lastIndexOf(':')
        if (colon >= 0) {
            val port = value.substring(colon + 1)
            if (port.isEmpty() || !port.all { it in '0'..'9' }) return null
            value = value.substring(0, colon)
        }

        while (value.startsWith("*.")) value = value.substring(2)
        if (value.startsWith("www.") && value.drop(4).contains('.')) value = value.substring(4)
        while (value.endsWith('.')) value = value.dropLast(1)

        if (value.isEmpty() || value.length > 253) return null
        val labels = value.split('.')
        if (labels.size < 2) return null
        val tld = labels.last()
        if (tld.length < 2 || !tld.all { it in 'a'..'z' }) return null
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return null
            if (label.startsWith('-') || label.endsWith('-')) return null
            if (!label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }) return null
        }
        return value
    }
}
