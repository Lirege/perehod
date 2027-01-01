import Foundation

/// Импорт подписки INCY (ключ incy://crypt1/… или HTTPS-ссылка), хранение
/// серверов/безопасного view/source в Keychain и сборка мобильного JSON-конфига
/// sing-box 1.14.11 через mobile-core (C ABI) в App Group container.
///
/// Тело подписки, ключи и серверы не логируются и не попадают в сообщения об
/// ошибках (ошибки ядра дополнительно прогоняются через redact).
final class SubscriptionRepository {
    private let keychain = KeychainStore()
    private let settings = SettingsStore()

    private enum Key {
        static let servers = "servers_json"
        static let view = "view_json"
        static let source = "source_input"
        static let sourceType = "source_type"
    }

    private enum Limits {
        static let maxInputChars = 16 * 1024
        static let maxUrlChars = 4096
        static let maxBodyBytes = 4 * 1024 * 1024
        static let connectTimeout: TimeInterval = 10
        static let readTimeout: TimeInterval = 20
        static let forwardedHeaders = [
            "profile-title",
            "profile-name",
            "subscription-name",
            "subscription-userinfo",
            "profile-update-interval",
            "routing-geo-update-interval",
            "hide-url",
        ]
    }

    private enum FetchFailure: Error {
        case invalidUrl
        case tooLarge
        case transport
    }

    private struct FetchedResponse {
        let url: String
        let status: Int
        let headers: [String: String]
        let body: String
    }

    func loadSubscriptionInfo() -> SubscriptionInfo? {
        guard let view = keychain.string(forKey: Key.view) else { return nil }
        return Self.parseView(view)
    }

    func importSubscription(_ input: String) async -> Result<SubscriptionInfo, PerehodError> {
        await importInternal(input, keepSelection: false)
    }

    func refreshSubscription() async -> Result<SubscriptionInfo, PerehodError> {
        guard let source = keychain.string(forKey: Key.source) else {
            return .failure(PerehodError("Источник подписки не сохранён — импортируйте подписку заново"))
        }
        return await importInternal(source, keepSelection: true)
    }

    @discardableResult
    func deleteSubscription() -> Bool {
        keychain.remove([Key.servers, Key.view, Key.source, Key.sourceType])
        settings.selectedServerTag = nil
        if let url = AppGroup.configURL {
            try? FileManager.default.removeItem(at: url)
        }
        return true
    }

    // MARK: - Import

    private func importInternal(_ input: String, keepSelection: Bool) async -> Result<SubscriptionInfo, PerehodError> {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .failure(PerehodError("Вставьте ключ incy://… или ссылку https://…"))
        }
        if trimmed.count > Limits.maxInputChars {
            return .failure(PerehodError("Слишком длинная строка ключа/ссылки"))
        }

        let incyKey: String?
        let fetchUrl: String
        let sourceType: String

        if trimmed.lowercased().hasPrefix("incy://") {
            guard let decodedText = MobileCore.decodeIncy(trimmed),
                  let decoded = MobileCore.jsonObject(decodedText) else {
                return .failure(PerehodError("Не удалось декодировать ключ (ядро недоступно)"))
            }
            if (decoded["ok"] as? Bool) != true {
                let error = MobileCore.redactedText((decoded["error"] as? String) ?? "Некорректный ключ incy")
                return .failure(PerehodError(error))
            }
            let url = (decoded["url"] as? String) ?? ""
            if !Self.isValidHttpsUrl(url) {
                return .failure(PerehodError("Ключ указывает на недопустимый адрес подписки (нужен https://)"))
            }
            incyKey = trimmed
            fetchUrl = url
            sourceType = "incy"
        } else if trimmed.lowercased().hasPrefix("https://") {
            if !Self.isValidHttpsUrl(trimmed) {
                return .failure(PerehodError("Некорректная ссылка подписки"))
            }
            incyKey = nil
            fetchUrl = trimmed
            sourceType = "url"
        } else if trimmed.lowercased().hasPrefix("http://") {
            return .failure(PerehodError("Нужна защищённая ссылка https://"))
        } else {
            return .failure(PerehodError("Неизвестный формат: нужен ключ incy://crypt1/… или ссылка https://…"))
        }

        let fetched: FetchedResponse
        do {
            fetched = try await fetchSubscription(urlString: fetchUrl)
        } catch FetchFailure.tooLarge {
            return .failure(PerehodError("Ответ подписки больше 4 МБ"))
        } catch {
            return .failure(PerehodError("Не удалось загрузить подписку: проверьте интернет и адрес"))
        }

        var request: [String: Any] = [:]
        if let incyKey = incyKey {
            request["incy_key"] = incyKey
        }
        request["response"] = [
            "url": fetched.url,
            "status": fetched.status,
            "headers": fetched.headers,
            "body": fetched.body,
        ] as [String: Any]

        guard let requestData = try? JSONSerialization.data(withJSONObject: request),
              let requestText = String(data: requestData, encoding: .utf8) else {
            return .failure(PerehodError("Не удалось подготовить запрос к ядру"))
        }
        guard let parsedText = MobileCore.parseSubscription(requestText),
              let parsed = MobileCore.jsonObject(parsedText) else {
            return .failure(PerehodError("Ядро разбора подписки недоступно"))
        }
        if (parsed["ok"] as? Bool) != true {
            let error = MobileCore.redactedText((parsed["error"] as? String) ?? "Не удалось разобрать подписку")
            return .failure(PerehodError(error))
        }
        guard let viewObject = parsed["view"] as? [String: Any],
              let serversArray = parsed["servers"] as? [[String: Any]] else {
            return .failure(PerehodError("Ответ ядра не содержит описания подписки"))
        }
        if serversArray.isEmpty {
            return .failure(PerehodError("В подписке нет поддерживаемых серверов"))
        }
        guard let viewData = try? JSONSerialization.data(withJSONObject: viewObject),
              let viewText = String(data: viewData, encoding: .utf8),
              let serversData = try? JSONSerialization.data(withJSONObject: serversArray),
              let serversText = String(data: serversData, encoding: .utf8),
              let info = Self.parseView(viewText) else {
            return .failure(PerehodError("Ответ ядра повреждён"))
        }

        let stored = keychain.set(serversText, forKey: Key.servers)
            && keychain.set(viewText, forKey: Key.view)
            && keychain.set(trimmed, forKey: Key.source)
            && keychain.set(sourceType, forKey: Key.sourceType)
        if !stored {
            return .failure(PerehodError("Не удалось сохранить подписку в связке ключей (Keychain)"))
        }

        if keepSelection, let previous = settings.selectedServerTag,
           info.servers.contains(where: { $0.tag == previous }) {
            // Выбранный сервер всё ещё есть в подписке — сохраняем выбор.
        } else {
            settings.selectedServerTag = info.servers.first?.tag
        }
        return .success(info)
    }

    // MARK: - Config

    /// Собирает config.json для libbox из сохранённых серверов, маршрутов и
    /// выбранного сервера и пишет его в App Group container. Файл содержит
    /// секреты — не логировать; исключён из резервных копий.
    func buildConfigAndWrite() -> Result<URL, PerehodError> {
        guard let serversText = keychain.string(forKey: Key.servers),
              let serversData = serversText.data(using: .utf8),
              let serversArray = (try? JSONSerialization.jsonObject(with: serversData)) as? [[String: Any]] else {
            return .failure(PerehodError("Подписка не импортирована или повреждена — импортируйте её заново"))
        }
        if serversArray.isEmpty {
            return .failure(PerehodError("В подписке нет серверов"))
        }
        let orderedServers = reorderServers(serversArray, selectedTag: settings.selectedServerTag)

        let enabledIds = settings.enabledServiceIds()
        var proxyDomains: [String] = []
        for service in ServiceCatalog.services where enabledIds.contains(service.id) {
            proxyDomains.append(contentsOf: service.domains)
        }
        var options: [String: Any] = [
            "proxy_domains": proxyDomains,
            "custom_proxy_domains": settings.customDomains,
        ]
        if !enabledIds.contains("telegram") {
            // Явно отключаем Telegram CIDR-правило, когда сервис выключен.
            options["telegram_cidrs"] = [String]()
        }
        let request: [String: Any] = [
            "servers": orderedServers,
            "options": options,
        ]
        guard let requestData = try? JSONSerialization.data(withJSONObject: request),
              let requestText = String(data: requestData, encoding: .utf8),
              let responseText = MobileCore.buildConfig(requestText),
              let responseData = responseText.data(using: .utf8),
              let responseObject = (try? JSONSerialization.jsonObject(with: responseData)) as? [String: Any] else {
            return .failure(PerehodError("Ядро вернуло некорректный конфиг"))
        }
        if let ok = responseObject["ok"] as? Bool, !ok {
            let error = MobileCore.redactedText((responseObject["error"] as? String) ?? "Не удалось собрать конфиг")
            return .failure(PerehodError(error))
        }
        if responseObject["inbounds"] == nil || responseObject["outbounds"] == nil {
            return .failure(PerehodError("Конфиг не содержит inbounds/outbounds"))
        }
        guard let url = AppGroup.configURL else {
            return .failure(PerehodError("App Group недоступен: проверьте entitlements и подпись приложения"))
        }
        do {
            let data = try JSONSerialization.data(withJSONObject: responseObject, options: [])
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: nil)
            try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var target = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? target.setResourceValues(values)
            return .success(url)
        } catch {
            return .failure(PerehodError("Не удалось сохранить конфигурацию защиты"))
        }
    }

    private func reorderServers(_ servers: [[String: Any]], selectedTag: String?) -> [[String: Any]] {
        guard let tag = selectedTag, tag.hasPrefix("srv-"), let number = Int(tag.dropFirst(4)) else {
            return servers
        }
        let index = number - 1
        if index <= 0 || index >= servers.count { return servers }
        var result = servers
        let chosen = result.remove(at: index)
        result.insert(chosen, at: 0)
        return result
    }

    // MARK: - Network

    private func fetchSubscription(urlString: String) async throws -> FetchedResponse {
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(), scheme == "https",
              let host = url.host, !host.isEmpty else {
            throw FetchFailure.invalidUrl
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = Limits.readTimeout
        configuration.timeoutIntervalForResource = 40
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpMaximumConnectionsPerHost = 1
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.timeoutInterval = Limits.readTimeout
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("Perehod-iOS/\(AppInfo.version)", forHTTPHeaderField: "User-Agent")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")

        let loaded: (Data, URLResponse)
        do {
            loaded = try await session.data(for: request)
        } catch {
            throw FetchFailure.transport
        }
        let data = loaded.0
        guard let http = loaded.1 as? HTTPURLResponse else {
            throw FetchFailure.transport
        }
        if http.expectedContentLength > Int64(Limits.maxBodyBytes) {
            throw FetchFailure.tooLarge
        }
        if data.count > Limits.maxBodyBytes {
            throw FetchFailure.tooLarge
        }
        var headers: [String: String] = [:]
        for name in Limits.forwardedHeaders {
            if let value = http.value(forHTTPHeaderField: name), !value.isEmpty {
                headers[name.lowercased()] = value
            }
        }
        guard let body = String(data: data, encoding: .utf8) else {
            throw FetchFailure.transport
        }
        return FetchedResponse(url: urlString, status: http.statusCode, headers: headers, body: body)
    }

    private static func isValidHttpsUrl(_ raw: String) -> Bool {
        if raw.count > Limits.maxUrlChars { return false }
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || CharacterSet.whitespacesAndNewlines.contains(scalar) {
                return false
            }
        }
        guard let components = URLComponents(string: raw) else { return false }
        guard let scheme = components.scheme?.lowercased(), scheme == "https" else { return false }
        guard let host = components.host, !host.isEmpty else { return false }
        if components.user != nil || components.password != nil { return false }
        return true
    }

    // MARK: - View parsing

    private static func parseView(_ viewJson: String) -> SubscriptionInfo? {
        guard let data = viewJson.data(using: .utf8),
              let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        let serversObjects = (object["servers"] as? [[String: Any]]) ?? []
        let servers = serversObjects.map { item in
            ServerInfo(
                name: (item["name"] as? String) ?? "",
                proto: (item["protocol"] as? String) ?? "",
                transport: (item["transport"] as? String) ?? "",
                security: (item["security"] as? String) ?? "",
                tag: (item["tag"] as? String) ?? ""
            )
        }
        var userinfo: SubscriptionUserInfo?
        if let ui = object["userinfo"] as? [String: Any] {
            let upload = (ui["upload"] as? NSNumber)?.int64Value ?? 0
            let download = (ui["download"] as? NSNumber)?.int64Value ?? 0
            let total = (ui["total"] as? NSNumber)?.int64Value ?? 0
            let expire: Int64? = (ui["expire"] is NSNull) ? nil : (ui["expire"] as? NSNumber)?.int64Value
            userinfo = SubscriptionUserInfo(upload: upload, download: download, total: total, expire: expire)
        }
        let updatedAt = object["updated_at"] as? String
        let updateIntervalHours = (object["update_interval_hours"] as? NSNumber)?.intValue
        let rawName = (object["display_name"] as? String) ?? ""
        let displayName = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        let skippedCount = (object["skipped"] as? [Any])?.count ?? 0
        let serversCount = (object["servers_count"] as? NSNumber)?.intValue ?? servers.count
        return SubscriptionInfo(
            displayName: displayName.isEmpty ? "Подписка" : displayName,
            maskedSource: (object["masked_source"] as? String) ?? "",
            sourceKind: (object["source_kind"] as? String) ?? "",
            importedViaCrypt1: (object["imported_via_crypt1"] as? Bool) ?? false,
            hideUrl: (object["hide_url"] as? Bool) ?? false,
            servers: servers,
            serversCount: serversCount,
            skippedCount: skippedCount,
            updatedAt: updatedAt,
            updateIntervalHours: updateIntervalHours,
            userinfo: userinfo
        )
    }
}
