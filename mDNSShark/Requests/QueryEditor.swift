// mDNSShark/Requests/QueryEditor.swift
import Foundation
import HTTPExchange

/// One name and value of a query, decoded for display. It remembers its typed form, so untouched text goes back unchanged.
struct QueryRow: Equatable, Identifiable, Sendable {
    let id = UUID()
    var name: String
    var value: String
    var enabled = true
    private let typed: Typed?

    private struct Typed: Equatable, Sendable {
        let name: QueryText
        /// Nil for a name without "=".
        let value: QueryText?
    }

    init(name: String, value: String, enabled: Bool = true) {
        (self.name, self.value, self.enabled, typed) = (name, value, enabled, nil)
    }

    /// `pair` is one "name=value" as it stands in a URL.
    init(typed pair: Substring, enabled: Bool = true) {
        self.enabled = enabled
        let parts = pair.unicodeScalars.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map { QueryText(raw: String($0)) }
        typed = Typed(name: parts[0], value: parts.count > 1 ? parts[1] : nil)
        name = parts[0].shown
        value = parts.count > 1 ? parts[1].shown : ""
    }

    fileprivate var queryText: String? { enabled ? typedText : nil }

    /// The row as it would stand in the URL, also when it is off. Nil when the user left it or made it blank.
    var typedText: String? {
        guard let typed else { return name.isEmpty && value.isEmpty ? nil : QueryText.encode(name) + "=" + QueryText.encode(value) }
        let isUntouched = name == typed.name.shown && value == (typed.value?.shown ?? "")
        if name.isEmpty, value.isEmpty, !isUntouched { return nil }
        let newName = typed.name.edited(to: name)
        guard let typedValue = typed.value else { return value.isEmpty ? newName : newName + "=" + QueryText.encode(value) }
        return newName + "=" + typedValue.edited(to: value)
    }
}

/// A name or value as typed and as shown.
private struct QueryText: Equatable, Sendable {
    let raw: String
    let shown: String
    /// False when the escapes are not UTF-8, for example "caf%E9"; the raw text is shown and edited then.
    private let isDecoded: Bool

    init(raw: String) {
        let decoded = raw.removingPercentEncoding
        (self.raw, shown, isDecoded) = (raw, decoded ?? raw, decoded != nil)
    }

    /// Only the part between the unchanged start and end is encoded. A "+" typed there stays "+" when the old text had one, else "%2B".
    func edited(to text: String) -> String {
        let old = Array(shown.unicodeScalars), new = Array(text.unicodeScalars), pieces = rawPieces(of: old)
        let shorter = min(old.count, new.count)
        let start = (0..<shorter).first { old[$0] != new[$0] } ?? shorter
        let end = (0..<(shorter - start)).first { old[old.count - 1 - $0] != new[new.count - 1 - $0] } ?? shorter - start
        var middle = String.UnicodeScalarView()
        middle.append(contentsOf: new[start..<(new.count - end)])
        let extra = (raw.contains("+") ? "+" : "") + (isDecoded ? "" : "%")
        return pieces[..<start].joined() + Self.encode(String(middle), alsoAllowed: extra) + pieces[(old.count - end)...].joined()
    }

    /// The typed text of each shown character.
    private func rawPieces(of scalars: [UnicodeScalar]) -> [String] {
        guard isDecoded else { return scalars.map { String($0) } }
        var rest = Substring(raw).utf8
        return scalars.map { scalar in
            var length = 0
            // Each byte of the character was typed as itself or as "%XX".
            for _ in 0..<UTF8.width(scalar) { length += rest.dropFirst(length).first == 0x25 ? 3 : 1 }
            defer { rest = rest.dropFirst(length) }
            return String(Substring(rest.prefix(length)))
        }
    }

    static func encode(_ text: String, alsoAllowed: String = "") -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~" + alsoAllowed)
        return text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text
    }
}

/// Edits the query of a URL as rows. Works on the typed text, so half-written URLs and unusual encodings survive.
enum QueryEditor {
    enum BuildError: Error, Equatable {
        case target(RequestTargetPolicy.Verdict)
        case invalidMethod
        case invalidHeader(id: UUID, HeaderPolicy.ValidationError)
        case bodyNotAllowed(method: String)

        var message: String {
            switch self {
            case .target(let verdict): return RequestTargetPolicy.message(for: verdict) ?? "This request cannot be sent."
            case .invalidMethod: return "The method is not valid."
            case .invalidHeader: return "A header is not valid."
            case .bodyNotAllowed(let method): return "iOS does not send a body with \(method). Change the method or clear the body."
            }
        }
    }

    static func items(from urlString: String) -> [QueryRow] {
        (split(urlString).query ?? "").unicodeScalars.split(separator: "&").map { QueryRow(typed: Substring($0)) }
    }

    /// Rewrites only the query. Disabled and blank rows are left out, and adding one changes nothing.
    static func apply(_ rows: [QueryRow], to urlString: String) -> String {
        let pairs = rows.compactMap(\.queryText)
        if pairs == items(from: urlString).compactMap(\.queryText) { return urlString }
        let query = pairs.joined(separator: "&")
        let parts = split(urlString)
        return parts.base + (query.isEmpty ? "" : "?" + query) + parts.fragment
    }

    /// The only way from a draft to a request, so every check here also covers pasted and redirected drafts.
    static func buildRequest(_ draft: RequestDraft, blockedAddresses: Set<String>) throws -> URLRequest {
        let verdict = RequestTargetPolicy.verdict(urlString: draft.url, blockedAddresses: blockedAddresses)
        guard case .allowed = verdict, let target = RequestTargetPolicy.target(urlString: draft.url) else { throw BuildError.target(verdict) }
        let method = RequestMethod.normalized(draft.method)
        guard HeaderPolicy.validate(HeaderField(name: method, value: "")) == nil else { throw BuildError.invalidMethod }
        for header in draft.headers where header.enabled {
            if let error = HeaderPolicy.validate(header) { throw BuildError.invalidHeader(id: header.id, error) }
        }
        var request = URLRequest(url: target.url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        for (name, value) in HeaderPolicy.outgoing(draft.headers) { request.addValue(value, forHTTPHeaderField: name) }
        if let body = draft.body, !body.isEmpty {
            guard !BodyRule.refusesBody(method: method) else { throw BuildError.bodyNotAllowed(method: method) }
            request.httpBody = Data(body.utf8)
        }
        return request
    }

    /// Looks at single code points: a combining mark after a delimiter would hide it from a search by character.
    private static func split(_ url: String) -> (base: Substring, query: Substring?, fragment: Substring) {
        let scalars = url.unicodeScalars
        let end = scalars.firstIndex(of: "#") ?? url.endIndex
        guard let mark = scalars[..<end].firstIndex(of: "?") else { return (url[..<end], nil, url[end...]) }
        return (url[..<mark], url[scalars.index(after: mark)..<end], url[end...])
    }
}
