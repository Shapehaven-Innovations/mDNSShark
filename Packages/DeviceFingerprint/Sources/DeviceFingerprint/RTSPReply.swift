import Foundation

/// The literal fields of an RTSP reply to our single OPTIONS request. Pure parsing: tolerant of short, binary or oversized input and never throws.
public struct RTSPReply: Equatable {
    /// The first line exactly as received, for example `RTSP/1.0 401 Unauthorized`.
    public let statusLine: String
    public let statusCode: Int?
    public let server: String?
    public let publicMethods: String?
    /// Every `WWW-Authenticate` line, in order, as received.
    public let wwwAuthenticate: [String]
    /// Every header line that is in none of the fields above, in order, under the name the device used.
    public var otherHeaders: [Header] = []
    /// What followed the headers, as hex when it is not text.
    public var body: String?

    public struct Header: Equatable {
        public let name: String
        public var value: String
    }

    /// Anything past this many bytes is ignored.
    public static let maxParsedBytes = HTTPReplyReader.maxBytes

    /// The one request this app sends to an RTSP port. Nothing else is ever written.
    public static func optionsRequest(ip: String, port: Int = 554) -> Data {
        let host = ip.contains(":") ? "[\(ip)]" : ip
        return Data("OPTIONS rtsp://\(host):\(port)/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".utf8)
    }

    public static func parse(_ data: Data) -> RTSPReply? {
        let data = Data(data.prefix(maxParsedBytes)), parts = HTTPReplyParts(data)
        // Without an empty line the parts hold no head, and all of it is headers.
        let hasEnd = !parts.head.isEmpty
        guard var reply = parse(headers: HTTPBannerParser.text(hasEnd ? parts.head : data)) else { return nil }
        if hasEnd, let body = parts.body, !body.isEmpty { reply.body = String(data: body, encoding: .utf8) ?? HTTPBannerParser.hex(body) }
        return reply
    }

    public static func parse(_ text: String) -> RTSPReply? { parse(Data(text.utf8)) }

    private static func parse(headers text: String) -> RTSPReply? {
        var lines = text
            .split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\r\n" || $0 == "\n" || $0 == "\r" })
            .map(String.init)
        guard let first = lines.first, first.hasPrefix("RTSP/") else { return nil }
        lines.removeFirst()
        let code = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true).dropFirst().first.flatMap { Int($0) }

        var headers: [Header] = []
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            // An indented line continues the one before it.
            if raw.first == " " || raw.first == "\t", !headers.isEmpty {
                headers[headers.count - 1].value += " " + line
            } else if let colon = line.firstIndex(of: ":"), colon != line.startIndex {
                headers.append(Header(name: line[..<colon].trimmingCharacters(in: .whitespaces), value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
            } else {
                headers.append(Header(name: "Header line", value: line))
            }
        }
        var server: String?, methods: String?
        var auth: [String] = [], others: [Header] = []
        for header in headers {
            switch header.name.lowercased() {
            case "server" where server == nil: server = header.value
            case "public" where methods == nil: methods = header.value
            case "www-authenticate": auth.append(header.value)
            default: others.append(header)
            }
        }
        return RTSPReply(statusLine: first, statusCode: code, server: server, publicMethods: methods, wwwAuthenticate: auth, otherHeaders: others)
    }

    /// The reply as one banner string for `guessFromBanner`: the status line plus each field present, joined with ` | `.
    public var bannerText: String {
        var parts = [statusLine]
        if let server { parts.append("Server: \(server)") }
        if let publicMethods { parts.append("Public: \(publicMethods)") }
        parts += wwwAuthenticate.map { "WWW-Authenticate: \($0)" }
        return parts.joined(separator: " | ")
    }
}
