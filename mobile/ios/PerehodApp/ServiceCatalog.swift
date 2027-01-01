import Foundation

/// Каталог сервисов для маршрутов «через резерв» (proxy). Домены соответствуют
/// assets/seed/services.json и мобильному каталогу Android; по умолчанию
/// включены YouTube, Discord, Twitch, Telegram, Instagram.
enum ServiceCatalog {
    static let services: [RouteService] = [
        RouteService(
            id: "youtube",
            title: "YouTube",
            domains: ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com"]
        ),
        RouteService(
            id: "discord",
            title: "Discord",
            domains: ["discord.com", "discord.gg", "discord.media", "discordapp.net", "discordapp.com"]
        ),
        RouteService(
            id: "twitch",
            title: "Twitch",
            domains: ["twitch.tv", "ttvnw.net", "jtvnw.net"]
        ),
        RouteService(
            id: "telegram",
            title: "Telegram",
            domains: ["telegram.org", "telegram.me", "t.me", "telegram-cdn.org", "tdesktop.com"]
        ),
        RouteService(
            id: "instagram",
            title: "Instagram",
            domains: ["instagram.com", "cdninstagram.com", "fbcdn.net"]
        ),
        RouteService(
            id: "x",
            title: "X (Twitter)",
            domains: ["x.com", "twitter.com", "twimg.com", "t.co"]
        ),
        RouteService(
            id: "spotify",
            title: "Spotify",
            domains: ["spotify.com", "scdn.co", "spotifycdn.com"]
        ),
        RouteService(
            id: "whatsapp",
            title: "WhatsApp",
            domains: ["whatsapp.com", "whatsapp.net", "wa.me"]
        ),
        RouteService(
            id: "facebook",
            title: "Facebook",
            domains: ["facebook.com", "fb.com", "fbcdn.net", "fbsbx.com"]
        ),
        RouteService(
            id: "openai",
            title: "ChatGPT / OpenAI",
            domains: ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"]
        ),
    ]

    static let defaultEnabledIds: Set<String> = ["youtube", "discord", "twitch", "telegram", "instagram"]
}
