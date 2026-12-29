// mDNSShark/Requests/RequestPolicies.swift
import Foundation
import HTTPExchange

enum HeaderPolicy {
    /// iOS writes these itself, so a typed value is shown but never sent. Lowercase.
    static let reservedBySystem: Set<String> = [
        "host", "content-length", "connection", "proxy-authenticate", "proxy-authorization", "www-authenticate"
    ]
    static let mayBeReplaced: Set<String> = ["authorization"]
    enum Tag: Equatable { case setByIOS, mayBeReplaced, duplicate }

    /// One tag per row, the most important first; only enabled rows count as duplicates.
    static func tags(for headers: [HeaderField]) -> [UUID: Tag] {
        let counts = Dictionary(headers.filter { $0.enabled && !$0.name.isEmpty }.map { ($0.name.lowercased(), 1) }, uniquingKeysWith: +)
        var tags: [UUID: Tag] = [:]
        for header in headers {
            let name = header.name.lowercased()
            if reservedBySystem.contains(name) {
                tags[header.id] = .setByIOS
            } else if header.enabled, counts[name, default: 0] > 1 {
                tags[header.id] = .duplicate
            } else if mayBeReplaced.contains(name) {
                tags[header.id] = .mayBeReplaced
            }
        }
        return tags
    }

    /// Enabled rows that iOS lets the app set, in order.
    static func outgoing(_ headers: [HeaderField]) -> [(String, String)] {
        headers.filter { $0.enabled && !reservedBySystem.contains($0.name.lowercased()) }.map { ($0.name, $0.value) }
    }

    /// "auth" also covers Authorization and names such as X-Auth.
    static let secretNameFragments = ["key", "token", "secret", "password", "auth", "cookie", "session", "credential"]

    static func isSecretName(_ name: String) -> Bool {
        let name = name.lowercased()
        return secretNameFragments.contains { name.contains($0) }
    }

    typealias ValidationError = HTTPHeaderValidator.ValidationError

    static func validate(_ field: HeaderField) -> ValidationError? {
        HTTPHeaderValidator.validate(HTTPHeaderField(name: field.name, value: field.value))
    }
}

enum RedirectPolicy {
    /// Describe a body, so they go when the body goes.
    private static let bodyHeaders: Set<String> = ["content-type", "content-encoding", "content-language", "content-location"]

    /// The request that follows a 3xx and the header names withheld from a new origin. Nil when there is nothing to follow.
    static func next(from draft: RequestDraft, status: Int, location: String) -> (draft: RequestDraft, dropped: [String])? {
        let location = location.trimmingCharacters(in: .whitespacesAndNewlines)
        guard [301, 302, 303, 307, 308].contains(status), !location.isEmpty,
              let old = RequestTargetPolicy.target(urlString: draft.url),
              let new = RequestURL.parse(location, relativeTo: old.url).flatMap(RequestTargetPolicy.target(url:)),
              ["http", "https"].contains(new.scheme) else { return nil }
        var headers = draft.headers, method = draft.method, body = draft.body
        if status < 304 {
            // HEAD stays HEAD: a GET would fetch a body the user did not ask for.
            if RequestMethod.normalized(method) != "HEAD" { method = "GET" }
            if body != nil { headers.removeAll { bodyHeaders.contains($0.name.lowercased()) } }
            body = nil
        }
        var dropped: [String] = []
        if (old.scheme, old.host, old.port) != (new.scheme, new.host, new.port) {
            for name in headers.map(\.name) where HeaderPolicy.isSecretName(name) {
                if !dropped.contains(where: { $0.lowercased() == name.lowercased() }) { dropped.append(name) }
            }
            headers.removeAll { HeaderPolicy.isSecretName($0.name) }
        }
        return (RequestDraft(method: method, url: new.url.absoluteString, headers: headers, body: body, origin: .redirect(from: draft.id)), dropped)
    }
}

enum RequestMethod {
    private static let standard: Set<String> = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]

    /// iOS uppercases the standard names before sending, so the checks read them the same way; other names stay as typed.
    static func normalized(_ method: String) -> String {
        let upper = method.uppercased()
        return standard.contains(upper) ? upper : method
    }
}

/// Asks once per host before a method that can change data. Lives in memory, so a new launch asks again.
struct SendConfirmation {
    static let safeMethods: Set<String> = ["GET", "HEAD", "OPTIONS"]
    private var confirmedHosts: Set<String> = []

    func needsConfirmation(method: String, host: String) -> Bool {
        !Self.safeMethods.contains(RequestMethod.normalized(method)) && !confirmedHosts.contains(Self.key(host))
    }

    mutating func confirmed(host: String) { confirmedHosts.insert(Self.key(host)) }

    private static func key(_ host: String) -> String { RequestTargetPolicy.canonicalHost(host) ?? host.lowercased() }
}

enum BodyRule {
    /// iOS does not send a body with these.
    static func refusesBody(method: String) -> Bool { ["GET", "HEAD"].contains(RequestMethod.normalized(method)) }
}
