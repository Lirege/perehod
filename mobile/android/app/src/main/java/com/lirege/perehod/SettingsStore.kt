package com.lirege.perehod

import android.content.Context

/**
 * Несекретные настройки (SharedPreferences): тема, маршруты, выбранный сервер,
 * per-app split. Секреты (серверы, ключ/URL подписки) хранятся только в [SecureStore].
 */
class SettingsStore(context: Context) {
    private val prefs = context.applicationContext
        .getSharedPreferences("perehod_settings", Context.MODE_PRIVATE)

    var themeMode: ThemeMode
        get() = when (prefs.getString(KEY_THEME, null)) {
            "light" -> ThemeMode.LIGHT
            "dark" -> ThemeMode.DARK
            else -> ThemeMode.SYSTEM
        }
        set(value) {
            prefs.edit().putString(KEY_THEME, value.name.lowercase()).apply()
        }

    fun enabledServiceIds(): Set<String> {
        val stored = prefs.getString(KEY_SERVICES, null)
        if (stored == null) return ServiceCatalog.defaultEnabledIds
        return stored.split(',').filter { it.isNotEmpty() }.toSet()
    }

    fun setServiceEnabled(id: String, enabled: Boolean) {
        val current = enabledServiceIds().toMutableSet()
        if (enabled) current.add(id) else current.remove(id)
        prefs.edit().putString(KEY_SERVICES, current.sorted().joinToString(",")).apply()
    }

    var customDomains: List<String>
        get() = prefs.getString(KEY_CUSTOM_DOMAINS, null)
            ?.split('\n')
            ?.filter { it.isNotBlank() }
            .orEmpty()
        set(value) {
            prefs.edit().putString(KEY_CUSTOM_DOMAINS, value.joinToString("\n")).apply()
        }

    var selectedServerTag: String?
        get() = prefs.getString(KEY_SELECTED_SERVER, null)
        set(value) {
            val editor = prefs.edit()
            if (value == null) editor.remove(KEY_SELECTED_SERVER) else editor.putString(KEY_SELECTED_SERVER, value)
            editor.apply()
        }

    var perAppMode: PerAppMode
        get() = when (prefs.getString(KEY_PER_APP_MODE, null)) {
            "include" -> PerAppMode.INCLUDE
            "exclude" -> PerAppMode.EXCLUDE
            else -> PerAppMode.OFF
        }
        set(value) {
            prefs.edit().putString(KEY_PER_APP_MODE, value.name.lowercase()).apply()
        }

    var perAppPackages: Set<String>
        get() = prefs.getStringSet(KEY_PER_APP_PACKAGES, emptySet())?.toSet() ?: emptySet()
        set(value) {
            prefs.edit().putStringSet(KEY_PER_APP_PACKAGES, value.toSet()).apply()
        }

    fun setPackageSelected(packageName: String, selected: Boolean) {
        val current = perAppPackages.toMutableSet()
        if (selected) current.add(packageName) else current.remove(packageName)
        perAppPackages = current
    }

    companion object {
        private const val KEY_THEME = "theme_mode"
        private const val KEY_SERVICES = "enabled_services"
        private const val KEY_CUSTOM_DOMAINS = "custom_domains"
        private const val KEY_SELECTED_SERVER = "selected_server_tag"
        private const val KEY_PER_APP_MODE = "per_app_mode"
        private const val KEY_PER_APP_PACKAGES = "per_app_packages"
    }
}
