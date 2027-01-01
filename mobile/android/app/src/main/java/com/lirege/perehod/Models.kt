package com.lirege.perehod

/** Ошибка, текст которой безопасно показать пользователю (без секретов). */
class UserFacingException(message: String) : Exception(message)

enum class ThemeMode { SYSTEM, LIGHT, DARK }

enum class PerAppMode { OFF, INCLUDE, EXCLUDE }

data class ServerInfo(
    val name: String,
    val protocol: String,
    val transport: String,
    val security: String,
    val tag: String,
)

data class SubscriptionUserInfo(
    val upload: Long,
    val download: Long,
    val total: Long,
    val expire: Long?,
)

data class SubscriptionInfo(
    val displayName: String,
    val maskedSource: String,
    val sourceKind: String,
    val importedViaCrypt1: Boolean,
    val hideUrl: Boolean,
    val servers: List<ServerInfo>,
    val serversCount: Int,
    val skippedCount: Int,
    val updatedAt: String?,
    val updateIntervalHours: Int?,
    val userinfo: SubscriptionUserInfo?,
)

data class RouteService(
    val id: String,
    val title: String,
    val domains: List<String>,
)

data class ServiceToggle(
    val service: RouteService,
    val enabled: Boolean,
)

data class AppEntry(
    val label: String,
    val packageName: String,
)
