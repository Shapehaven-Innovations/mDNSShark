import Foundation

public struct SearchQuery: Equatable, Sendable {
    public enum Field: String, Sendable { case host, method, status, port, header }

    public struct Term: Equatable, Sendable {
        public let field: Field?
        /// Lowercase.
        public let text: String

        public init(field: Field?, text: String) {
            self.field = field
            self.text = text
        }

        /// A complete IP address matches only itself, so 10.0.0.1 does not find 10.0.0.12; anything shorter matches as a part.
        public func matchesHost(_ host: String) -> Bool {
            let host = host.lowercased()
            guard Self.isAddress(text) else { return host.contains(text) }
            return host == text || (!text.contains("%") && host.prefix { $0 != "%" } == text)
        }

        public func matchesPort(_ port: Int) -> Bool { String(port) == text }

        private static func isAddress(_ text: String) -> Bool {
            let bare = String(text.prefix { $0 != "%" })
            var v4 = in_addr(), v6 = in6_addr()
            return inet_pton(AF_INET, bare, &v4) == 1 || inet_pton(AF_INET6, bare, &v6) == 1
        }
    }

    public var terms: [Term]

    /// Splits at whitespace. A known `field:` with nothing after it is ignored, so results do not blink while typing.
    public init(_ text: String) {
        terms = text.lowercased().split(whereSeparator: \.isWhitespace).compactMap { word in
            let parts = word.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, let field = Field(rawValue: String(parts[0])) else { return Term(field: nil, text: String(word)) }
            return parts[1].isEmpty ? nil : Term(field: field, text: String(parts[1]))
        }
    }
}

public enum ExchangeSearch {
    /// How much decoded body text per message the caller should index, in UTF-8 bytes.
    public static let bodyIndexLimit = 32_768

    /// Lowercase text that unprefixed terms search. `bodyText` may join both bodies, so twice the limit is kept.
    public static func indexText(for record: HTTPExchangeRecord, bodyText: String?) -> String {
        var lines = [record.request?.method, record.host, record.request?.target, record.response?.status.map(String.init)].compactMap { $0 }
        lines += headerLines(of: record)
        if let bodyText {
            let end = bodyText.utf8.index(bodyText.startIndex, offsetBy: 2 * bodyIndexLimit, limitedBy: bodyText.endIndex)
            lines.append(String(bodyText[..<(end ?? bodyText.endIndex)]))
        }
        return lines.joined(separator: "\n").lowercased()
    }

    /// Every term must match, as a substring without case. A port and a complete address match whole, and a status matches from its first digit, so "status:4" finds every 4xx.
    public static func matches(_ query: SearchQuery, record: HTTPExchangeRecord, indexText: String) -> Bool {
        query.terms.allSatisfy { term in
            switch term.field {
            case nil: return indexText.contains(term.text)
            case .host: return term.matchesHost(record.host)
            case .method: return record.request?.method?.lowercased().contains(term.text) ?? false
            case .port: return term.matchesPort(Int(record.destinationPort))
            case .header: return headerLines(of: record).contains { $0.lowercased().contains(term.text) }
            case .status: return matchesStatus(term.text, record: record)
            }
        }
    }

    private static func matchesStatus(_ text: String, record: HTTPExchangeRecord) -> Bool {
        var isFailed = false
        if case .failed = record.closeReason { isFailed = true }
        switch text {
        case "failed": return isFailed
        case "pending": return record.request != nil && record.response == nil && !isFailed
        default: return record.response?.status.map { String($0).hasPrefix(text) } ?? false
        }
    }

    private static func headerLines(of record: HTTPExchangeRecord) -> [String] {
        ((record.request?.headers ?? []) + (record.response?.headers ?? [])).map { "\($0.name): \($0.value)" }
    }
}
