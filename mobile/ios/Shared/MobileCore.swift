import Foundation

/// Ошибка с безопасным для показа пользователю текстом (без секретов).
struct PerehodError: LocalizedError {
    let message: String

    var errorDescription: String? { message }

    init(_ message: String) {
        self.message = message
    }
}

/// Вызов C ABI `crates/mobile-core` (`perehod_mobile_*`).
///
/// Заголовок `perehod_mobile.h` подключается через bridging header таргета;
/// строки C ABI — стандартный UTF-8, память освобождается только через
/// `perehod_mobile_free_string`.
enum MobileCore {
    static func version() -> String? {
        take(perehod_mobile_version())
    }

    static func decodeIncy(_ input: String) -> String? {
        take(perehod_mobile_decode_incy(input))
    }

    static func parseSubscription(_ inputJson: String) -> String? {
        take(perehod_mobile_parse_subscription(inputJson))
    }

    static func buildConfig(_ inputJson: String) -> String? {
        take(perehod_mobile_build_config(inputJson))
    }

    static func redactedText(_ text: String) -> String {
        take(perehod_mobile_redact(text)) ?? "ошибка"
    }

    /// Безопасное короткое описание ошибки: редактирует секреты и обрезает длину.
    static func redactError(_ error: Error) -> String {
        let redacted = redactedText(error.localizedDescription)
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let result = String(redacted.prefix(300))
        return result.isEmpty ? "ошибка запуска" : result
    }

    static func jsonObject(_ text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func take(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer = pointer else { return nil }
        defer { perehod_mobile_free_string(pointer) }
        return String(cString: pointer)
    }
}
