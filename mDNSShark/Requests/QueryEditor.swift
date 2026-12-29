// mDNSShark/Requests/QueryEditor.swift
import Foundation
import HTTPExchange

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

    static func items(from urlString: String) -> [HeaderField] {
        pairs(in: urlString).map { HeaderField(name: $0.name, value: $0.value) }
    }

    /// Rewrites only the query. A row that did not change keeps its typed encoding; disabled and blank rows are left out.
    static func apply(_ items: [HeaderField], to urlString: String) -> String {
        let rows = items.filter { $0.enabled && !($0.name.isEmpty && $0.value.isEmpty) }
        var typed = pairs(in: urlString)
        if rows.count == typed.count, zip(rows, typed).allSatisfy({ $0.name == $1.name && $0.value == $1.value }) { return urlString }
        let query = rows.map { row -> String in
            if let index = typed.firstIndex(where: { $0.name == row.name && $0.value == row.value }) { return typed.remove(at: index).raw }
            return encode(row.name) + "=" + encode(row.value)
        }.joined(separator: "&")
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

    // MARK: text

    private static func split(_ url: String) -> (base: Substring, query: Substring?, fragment: Substring) {
        let end = url.firstIndex(of: "#") ?? url.endIndex
        guard let mark = url[..<end].firstIndex(of: "?") else { return (url[..<end], nil, url[end...]) }
        return (url[..<mark], url[url.index(after: mark)..<end], url[end...])
    }

    private static func pairs(in url: String) -> [(name: String, value: String, raw: String)] {
        (split(url).query ?? "").split(separator: "&").map { raw in
            let parts = raw.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map { $0.removingPercentEncoding ?? String($0) }
            return (parts[0], parts.count > 1 ? parts[1] : "", String(raw))
        }
    }

    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    private static func encode(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? text }
}
