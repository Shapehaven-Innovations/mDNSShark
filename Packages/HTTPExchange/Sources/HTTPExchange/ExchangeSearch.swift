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

    /// Every term must match, as a substring without case; a status matches from its first digit, so "status:4" finds every 4xx.
    public static func matches(_ query: SearchQuery, record: HTTPExchangeRecord, indexText: String) -> Bool {
        query.terms.allSatisfy { term in
            switch term.field {
            case nil: return indexText.contains(term.text)
            case .host: return record.host.lowercased().contains(term.text)
            case .method: return record.request?.method?.lowercased().contains(term.text) ?? false
            case .port: return String(record.destinationPort).contains(term.text)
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
