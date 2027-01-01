package com.lirege.perehod

/**
 * Каталог сервисов для маршрутов «через резерв» (proxy). Домены соответствуют
 * assets/seed/services.json; по умолчанию включены те, что входят в мобильный
 * шаблон mobile-core (YouTube, Discord, Twitch, Telegram, Instagram).
 */
object ServiceCatalog {
    val services: List<RouteService> = listOf(
        RouteService(
            id = "youtube",
            title = "YouTube",
            domains = listOf("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com"),
        ),
        RouteService(
            id = "discord",
            title = "Discord",
            domains = listOf("discord.com", "discord.gg", "discord.media", "discordapp.net", "discordapp.com"),
        ),
        RouteService(
            id = "twitch",
            title = "Twitch",
            domains = listOf("twitch.tv", "ttvnw.net", "jtvnw.net"),
        ),
        RouteService(
            id = "telegram",
            title = "Telegram",
            domains = listOf("telegram.org", "telegram.me", "t.me", "telegram-cdn.org", "tdesktop.com"),
        ),
        RouteService(
            id = "instagram",
            title = "Instagram",
            domains = listOf("instagram.com", "cdninstagram.com", "fbcdn.net"),
        ),
        RouteService(
            id = "x",
            title = "X (Twitter)",
            domains = listOf("x.com", "twitter.com", "twimg.com", "t.co"),
        ),
        RouteService(
            id = "spotify",
            title = "Spotify",
            domains = listOf("spotify.com", "scdn.co", "spotifycdn.com"),
        ),
        RouteService(
            id = "whatsapp",
            title = "WhatsApp",
            domains = listOf("whatsapp.com", "whatsapp.net", "wa.me"),
        ),
        RouteService(
            id = "facebook",
            title = "Facebook",
            domains = listOf("facebook.com", "fb.com", "fbcdn.net", "fbsbx.com"),
        ),
        RouteService(
            id = "openai",
            title = "ChatGPT / OpenAI",
            domains = listOf("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"),
        ),
    )

    val defaultEnabledIds: Set<String> = setOf("youtube", "discord", "twitch", "telegram", "instagram")
}
