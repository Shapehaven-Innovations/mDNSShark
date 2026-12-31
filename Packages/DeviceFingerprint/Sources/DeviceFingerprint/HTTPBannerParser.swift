import Foundation

public struct HTTPBannerInfo: Equatable {
    public let server: String?
    public let title: String?
    public let authRealm: String?
    /// The numeric status of the response's first line ("HTTP/1.1 301 ..." gives 301), nil when there is no status line.
    public let statusCode: Int?
    /// The first line as received, "HTTP/1.1 401 Unauthorized". Also set when the code is none a standard knows.
    public var statusLine: String?
    /// The `Location:` header value exactly as received.
    public let location: String?
    /// True when the part of the page that was read has a password input.
    public let hasPasswordField: Bool
    /// Every header line in order, repeats included, under the name the device used.
    public var headers: [(name: String, value: String)] = []
    /// Every realm the login headers name; `authRealm` is the first.
    public var realms: [String] = []
    public var cookieNames: [String] = []
    public var generator: String?
    /// What the body holds beside the title, each part with its label.
    public var page: [(label: String, value: String)] = []

    public static func == (a: Self, b: Self) -> Bool {
        a.server == b.server && a.title == b.title && a.authRealm == b.authRealm && a.statusCode == b.statusCode && a.statusLine == b.statusLine && a.location == b.location
            && a.hasPasswordField == b.hasPasswordField && a.realms == b.realms && a.cookieNames == b.cookieNames && a.generator == b.generator
            && a.headers.elementsEqual(b.headers, by: ==) && a.page.elementsEqual(b.page, by: ==)
    }

    /// The `Location` of a 301, 302, 303, 307 or 308 answer, nil for any other.
    public var redirectLocation: String? { statusCode.map([301, 302, 303, 307, 308].contains) == true ? location : nil }

    /// What marks the answer as a login or admin page, nil when nothing does. An error page or a redirect is never one.
    public var loginSign: String? {
        guard let statusCode, statusCode == 200 || statusCode == 401 else { return nil }
        if hasPasswordField { return "Password field" }
        if let authRealm { return "Login prompt: \(authRealm)" }
        guard let title else { return nil }
        let words = title.lowercased().split { !$0.isLetter }
        let signs: Set<Substring> = ["admin", "administration", "administrator", "login", "logon", "signin", "router", "password"]
        return words.contains(where: signs.contains) || title.range(of: "\\b(log|sign) in\\b", options: [.regularExpression, .caseInsensitive]) != nil
            ? "Title: \(title)" : nil
    }

    public init(server: String?, title: String?, authRealm: String?, statusCode: Int? = nil, location: String? = nil, hasPasswordField: Bool = false) {
        self.server = server
        self.title = title
        self.authRealm = authRealm
        self.statusCode = statusCode
        self.location = location
        self.hasPasswordField = hasPasswordField
    }
}

/// Parses raw bytes read off an HTTP(S) TCP connection into whatever
/// identifying scraps can be pulled out: the `Server:` header, the HTML
/// `<title>`, and the `realm=` portion of a `WWW-Authenticate:` header
/// (router/IoT admin-UI login prompts frequently put the vendor/model there).
///
/// Input is untrusted bytes straight off the LAN: a device can send
/// anything, truncated mid-header, non-UTF8, or not HTTP at all. Every code
/// path here must degrade to nil fields rather than crash, same discipline
/// as `SSDPDeviceDescription.parse` and `guessFromBanner`.
public enum HTTPBannerParser {
    public static func parse(_ response: Data) -> HTTPBannerInfo? {
        guard !response.isEmpty else {
            return HTTPBannerInfo(server: nil, title: nil, authRealm: nil)
        }

        let parts = HTTPReplyParts(response)
        let head = Head(parts.head)
        var bytes = parts.body ?? Data()
        if head.isChunked, let joined = HTTPReplyParts.joined(bytes) { bytes = joined.data }
        let body = text(bytes)
        var info = HTTPBannerInfo(server: head.first("server"), title: extractTitle(body), authRealm: head.realms.first,
                                  statusCode: head.statusCode, location: head.first("location"),
                                  hasPasswordField: body.range(of: "type\\s*=\\s*[\"']?password", options: [.regularExpression, .caseInsensitive]) != nil)
        info.statusLine = head.statusLine
        info.headers = head.lines
        info.realms = head.realms
        for name in head.all("set-cookie").compactMap(cookieName) where !info.cookieNames.contains(name) { info.cookieNames.append(name) }
        if head.isHTML || (head.first("content-type") == nil && looksLikeHTML(body)) {
            let page = HTMLPage(body)
            info.generator = page.generator
            info.page = (page.generator.map { [("Generator", $0)] } ?? []) + page.headings.map { ("Heading", $0) } + page.metas.map { (metaPrefix + $0.name, $0.value) }
                + (page.text.isEmpty ? [] : [("Page text", page.text)]) + page.scripts.map { ("Script", $0) } + page.styles.map { ("Style", $0) }
                + page.paths.map { ("Path", $0) } + page.comments.map { ("Comment", $0) }
        } else if !bytes.isEmpty {
            info.page = [("Body", String(data: bytes, encoding: .utf8) ?? trimmedUTF8(bytes) ?? hex(bytes))]
        }
        return info
    }

    static let metaPrefix = "Meta "

    /// The name of the cookie a `Set-Cookie` value sets.
    public static func cookieName(_ value: String) -> String? {
        let name = value.prefix { $0 != ";" && $0 != "=" }.trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }

    /// Lower case with spaces, "ff fd 01".
    public static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined(separator: " ") }

    /// UTF-8, also when the read ended inside a character, else Latin-1, which never fails.
    public static func text(_ data: Data) -> String {
        String(data: data, encoding: .utf8) ?? trimmedUTF8(data) ?? String(data: data, encoding: .isoLatin1) ?? ""
    }

    private static func trimmedUTF8(_ data: Data) -> String? {
        (1...3).lazy.filter { $0 < data.count && data[data.endIndex - $0] >= 0x80 }.compactMap { String(data: data.dropLast($0), encoding: .utf8) }.first
    }

    private static func looksLikeHTML(_ body: String) -> Bool {
        body.range(of: "<(!doctype html|html|head|title|body|meta|script|h[1-6]|p|div|form|frameset)[\\s>]", options: [.regularExpression, .caseInsensitive]) != nil
    }

    /// The first line and headers of a reply, also of an SSDP one.
    public struct Head {
        /// "HTTP/1.1 200 OK" or "NOTIFY * HTTP/1.1", nil when the reply starts with anything else.
        public let statusLine: String?
        public let statusCode: Int?
        public private(set) var lines: [(name: String, value: String)] = []

        public init(_ data: Data) {
            let block = HTTPBannerParser.text(data)
            let first = block.split(whereSeparator: { $0 == "\r\n" || $0 == "\n" }).first?.trimmingCharacters(in: .whitespaces) ?? ""
            let isHTTP = first.uppercased().hasPrefix("HTTP/")
            statusLine = isHTTP || first.uppercased().hasPrefix("NOTIFY") ? first : nil
            // A code no standard knows is shown and never read as a login or a redirect.
            statusCode = isHTTP ? first.split(separator: " ").dropFirst().first.flatMap { Int($0) }.flatMap { (100...599).contains($0) ? $0 : nil } : nil
            for (index, raw) in block.split(whereSeparator: { $0 == "\r\n" || $0 == "\n" }).enumerated() {
                let line = raw.trimmingCharacters(in: .whitespaces)
                guard !line.isEmpty, !(index == 0 && statusLine != nil) else { continue }
                // An indented line continues the one before it.
                if raw.first == " " || raw.first == "\t", !lines.isEmpty {
                    lines[lines.count - 1].value += " " + line
                } else if let colon = line.firstIndex(of: ":"), colon != line.startIndex {
                    lines.append((line[..<colon].trimmingCharacters(in: .whitespaces), line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
                } else {
                    lines.append(("Header line", line))
                }
            }
        }

        /// Adds what a repeat of the reply has beside this one, with the latest `Date`, up to `limit` lines. Returns how many were left out.
        @discardableResult public mutating func add(_ other: Head, limit: Int = .max) -> Int {
            var known = Set(lines.map { "\($0.name.lowercased()):\($0.value)" }), dropped = 0
            for line in other.lines where known.insert("\(line.name.lowercased()):\(line.value)").inserted {
                if line.name.lowercased() == "date", let at = lines.firstIndex(where: { $0.name.lowercased() == "date" }) {
                    lines[at].value = line.value
                } else if lines.count < limit { lines.append(line) } else { dropped += 1 }
            }
            return dropped
        }

        /// Keeps the first `limit` lines. Returns how many were left out.
        public mutating func cut(to limit: Int) -> Int {
            let dropped = max(0, lines.count - limit)
            lines.removeLast(dropped)
            return dropped
        }

        public func all(_ name: String) -> [String] { lines.filter { $0.name.lowercased() == name && !$0.value.isEmpty }.map(\.value) }
        public func first(_ name: String) -> String? { all(name).first }

        var realms: [String] { all("www-authenticate").flatMap(HTTPBannerParser.realms) }
        var isChunked: Bool { all("transfer-encoding").contains { $0.lowercased().contains("chunked") } }
        var contentLength: Int? { first("content-length").flatMap(Int.init).flatMap { $0 >= 0 ? $0 : nil } }
        var isHTML: Bool { first("content-type")?.lowercased().contains("html") == true }
    }

    /// Every `realm="..."` or `realm=...` in a login header, which can offer several schemes.
    public static func realms(_ header: String) -> [String] {
        var found: [String] = [], rest = header[...]
        while let range = rest.range(of: "realm=", options: .caseInsensitive) {
            rest = rest[range.upperBound...]
            let isQuoted = rest.first == "\""
            if isQuoted { rest = rest.dropFirst() }
            // A quote that never closes takes what is left.
            let end = rest.firstIndex(of: isQuoted ? "\"" : ",") ?? rest.endIndex
            let value = rest[..<end].trimmingCharacters(in: .whitespaces)
            if !value.isEmpty { found.append(value) }
            rest = rest[end...]
        }
        return found
    }

    /// Pulls the content of an HTML `<title>` element, case-insensitively,
    /// tolerant of attributes on the tag and surrounding whitespace/newlines.
    /// Searches directly on the original string (rather than a separately
    /// lowercased copy) so indices never need translating between two
    /// strings that could in principle differ in length after case folding.
    private static func extractTitle(_ body: String) -> String? {
        guard let openRange = body.range(of: "<title", options: .caseInsensitive) else {
            return nil
        }
        guard let openEnd = body.range(of: ">", range: openRange.upperBound..<body.endIndex) else {
            return nil
        }
        guard let closeRange = body.range(of: "</title>", options: .caseInsensitive, range: openEnd.upperBound..<body.endIndex) else {
            return nil
        }
        let content = body[openEnd.upperBound..<closeRange.lowerBound]
        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

extension HTTPBannerInfo {
    /// Headers the app looks for by name, so their label is the app's.
    private static let known = ["Set-Cookie", "X-Powered-By", "WWW-Authenticate"]

    /// Everything the reply held, as shown under its port.
    public func facts(port: Int) -> [DeviceFact] {
        func fact(_ label: String, _ value: String?, _ part: DeviceFact.Part = .other, isDeviceLabel: Bool = false) -> DeviceFact? {
            DeviceFact(label: label, value: value, source: .portBanner, port: port, part: part, isDeviceLabel: isDeviceLabel)
        }
        var facts = [fact("Status", statusLine ?? statusCode.map(String.init)), fact("Server", server), fact("Title", title), fact("Realm", authRealm), fact(DeviceFact.loginPage, loginSign)]
        var showsServer = false
        for (name, value) in headers {
            // The first one is the "Server" row above.
            if !showsServer, name.lowercased() == "server", value == server { showsServer = true; continue }
            let known = Self.known.first { $0.lowercased() == name.lowercased() }
            facts.append(fact(known ?? name, value.isEmpty ? "(empty)" : value, .header, isDeviceLabel: known == nil))
        }
        facts += page.map { fact($0.label, $0.value, .page, isDeviceLabel: $0.label.hasPrefix(HTTPBannerParser.metaPrefix)) }
        return facts.compactMap { $0 }
    }
}

extension HTTPBannerParser.Head {
    /// An SSDP reply as shown. The four headers that differ in every reply are the app's, so the header limit does not count them.
    public var ssdpFacts: [DeviceFact] {
        let known = ["ST", "USN", "SERVER", "LOCATION"]
        return [DeviceFact(label: "Status", value: statusLine, source: .ssdpReply)].compactMap { $0 } + lines.compactMap { name, value in
            let label = value.isEmpty ? nil : known.first { $0 == name.uppercased() }
            return DeviceFact(label: label ?? name, value: value.isEmpty ? "(empty)" : value, source: .ssdpReply, part: label == nil ? .header : .other, isDeviceLabel: label == nil)
        }
    }
}
