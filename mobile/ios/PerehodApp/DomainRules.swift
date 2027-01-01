import Foundation

/// Нормализация домена для «своих сайтов».
/// Правила согласованы с crates/mobile-core/src/options.rs (и Android DomainRules):
/// без схемы (кроме http/https), без учётных данных `@`, без пути/порта,
/// без `*.`/`www.`, ASCII-метки 1...63, домен <= 253, TLD >= 2 букв.
enum DomainRules {
    static func normalize(_ raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.isEmpty || value.count > 1024 { return nil }

        if let range = value.range(of: "://") {
            let scheme = String(value[value.startIndex..<range.lowerBound])
            if scheme != "http" && scheme != "https" { return nil }
            value = String(value[range.upperBound...])
        }
        if value.contains("@") { return nil }
        for scalar in value.unicodeScalars {
            if scalar.value < 0x20 || CharacterSet.whitespacesAndNewlines.contains(scalar) {
                return nil
            }
        }

        if let cut = value.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            value = String(value[..<cut])
        }

        if let colon = value.lastIndex(of: ":") {
            let port = String(value[value.index(after: colon)...])
            if port.isEmpty || !port.unicodeScalars.allSatisfy({ isAsciiDigit($0) }) { return nil }
            value = String(value[..<colon])
        }

        while value.hasPrefix("*.") { value.removeFirst(2) }
        if value.hasPrefix("www.") && value.dropFirst(4).contains(".") { value.removeFirst(4) }
        while value.hasSuffix(".") { value.removeLast() }

        if value.isEmpty || value.count > 253 { return nil }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if labels.count < 2 { return nil }
        guard let tld = labels.last else { return nil }
        if tld.count < 2 || !tld.unicodeScalars.allSatisfy({ isAsciiAlpha($0) }) { return nil }
        for label in labels {
            if label.isEmpty || label.count > 63 { return nil }
            if label.hasPrefix("-") || label.hasSuffix("-") { return nil }
            if !label.unicodeScalars.allSatisfy({ isAsciiLabelScalar($0) }) { return nil }
        }
        return value
    }

    private static func isAsciiAlpha(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value >= 97 && scalar.value <= 122
    }

    private static func isAsciiDigit(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value >= 48 && scalar.value <= 57
    }

    private static func isAsciiLabelScalar(_ scalar: Unicode.Scalar) -> Bool {
        isAsciiAlpha(scalar) || isAsciiDigit(scalar) || scalar.value == 45
    }
}
