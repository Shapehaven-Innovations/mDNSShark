import Foundation

public enum HARDetail: Sendable { case full, metadataOnly }

/// Writes the same HAR file piece by piece, so only one record is in memory at a time.
public struct HARStreamWriter {
    private let detail: HARDetail
    private let bodyText: (HTTPMessageRecord) -> String?
    private let output: (Data) throws -> Void
    private let encoder: JSONEncoder
    private var isFirst = true

    public init(detail: HARDetail, creatorVersion: String, bodyText: @escaping (HTTPMessageRecord) -> String?,
                output: @escaping (Data) throws -> Void) throws {
        self.detail = detail
        self.bodyText = bodyText
        self.output = output
        encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let comment = detail == .metadataOnly ? #""comment":"metadata only: header values, query values and bodies omitted","# : ""
        try output(Data((#"{"log":{"# + comment + #""creator":"#).utf8) + encoder.encode(HARCreator(version: creatorVersion))
            + Data(#","entries":["#.utf8))
    }

    /// A record without a request has no entry.
    public mutating func append(_ record: HTTPExchangeRecord) throws {
        guard let entry = HARWriter.entry(record, detail: detail, bodyText: bodyText) else { return }
        try output((isFirst ? Data() : Data(",".utf8)) + encoder.encode(entry))
        isFirst = false
    }

    public func finish() throws { try output(Data(#"],"version":"1.2"}}"#.utf8)) }
}

public enum HARWriter {
    /// A HAR 1.2 file with one entry per record that has a request.
    /// `bodyText` gives the decoded text of a body; when it returns nil the raw bytes are written, as text or base64.
    public static func data(records: [HTTPExchangeRecord], detail: HARDetail, creatorVersion: String,
                            bodyText: (HTTPMessageRecord) -> String?) throws -> Data {
        var file = Data()
        try withoutActuallyEscaping(bodyText) { bodyText in
            var writer = try HARStreamWriter(detail: detail, creatorVersion: creatorVersion, bodyText: bodyText) { file.append($0) }
            for record in records { try writer.append(record) }
            try writer.finish()
        }
        return file
    }

    static func entry(_ record: HTTPExchangeRecord, detail: HARDetail, bodyText: (HTTPMessageRecord) -> String?) -> HAREntry? {
        guard let message = record.request, case .request(let method, let target, let version) = message.startLine,
              let url = record.url else { return nil }
        let query = detail == .full ? queryString(target) : queryNames(target)
        let body = bodyFields(message, detail: detail, bodyText: bodyText)
        let request = HARRequest(
            method: method, url: detail == .full ? url : metadataURL(url), httpVersion: version, cookies: detail == .full ? requestCookies(message) : [],
            headers: headers(message, detail: detail), queryString: query,
            postData: message.bodyLength == 0 ? nil : HARPostData(mimeType: mimeType(message, detail: detail), text: body.text,
                                                                  encoding: body.encoding, comment: body.comment),
            headersSize: headersSize(message), bodySize: message.bodyLength)
        let timings = timings(record)
        return HAREntry(startedDateTime: ExchangeDate.string(from: record.startedAt), time: rounded(timings.send + timings.wait + timings.receive),
                        request: request, response: response(record.response, detail: detail, bodyText: bodyText), timings: timings)
    }

    private static func response(_ message: HTTPMessageRecord?, detail: HARDetail, bodyText: (HTTPMessageRecord) -> String?) -> HARResponse {
        // Status 0 is what browsers write for a request that got no answer.
        guard let message, case .response(let status, let reason, let version) = message.startLine else { return HARResponse() }
        let body = bodyFields(message, detail: detail, bodyText: bodyText)
        return HARResponse(
            status: status, statusText: reason, httpVersion: version, cookies: detail == .full ? responseCookies(message) : [],
            headers: headers(message, detail: detail),
            content: HARContent(size: message.bodyLength, mimeType: mimeType(message, detail: detail), text: body.text,
                                encoding: body.encoding, comment: body.comment),
            redirectURL: detail == .full ? message.headerValue("Location") ?? "" : "",
            headersSize: headersSize(message), bodySize: message.bodyLength)
    }

    // MARK: Bodies and headers

    private static func bodyFields(_ message: HTTPMessageRecord, detail: HARDetail,
                                   bodyText: (HTTPMessageRecord) -> String?) -> (text: String?, encoding: String?, comment: String?) {
        guard detail == .full, message.bodyLength > 0 else { return (nil, nil, nil) }
        guard let body = message.body else { return (nil, nil, "not recorded") }
        let comment = message.bodyTruncated ? "truncated" : nil
        if let text = bodyText(message) ?? HTTP1Syntax.exactUTF8(body) { return (text, nil, comment) }
        return (body.base64EncodedString(), "base64", comment)
    }

    private static func headers(_ message: HTTPMessageRecord, detail: HARDetail) -> [HARNameValue] {
        message.headers.map { HARNameValue(name: $0.name, value: detail == .full ? $0.value : "") }
    }

    /// Metadata only keeps the type itself, without parameters.
    private static func mimeType(_ message: HTTPMessageRecord, detail: HARDetail) -> String {
        guard let value = message.headerValue("Content-Type"), !value.isEmpty else { return "x-unknown" }
        return detail == .full ? value : trimmed(value.prefix { $0 != ";" })
    }

    /// Start line, header lines and the blank line, as they would be written with CRLF.
    private static func headersSize(_ message: HTTPMessageRecord) -> Int {
        let startLine: Int
        switch message.startLine {
        case .request(let method, let target, let version): startLine = method.utf8.count + target.utf8.count + version.utf8.count + 2
        case .response(_, let reason, let version): startLine = version.utf8.count + reason.utf8.count + 5
        }
        return message.headers.reduce(startLine + 4) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
    }

    // MARK: Query and cookies

    private static func queryString(_ target: String) -> [HARNameValue] {
        let withoutFragment = target.prefix { $0 != "#" }
        guard let mark = withoutFragment.firstIndex(of: "?") else { return [] }
        return withoutFragment[withoutFragment.index(after: mark)...].split(separator: "&").map { item in
            let pair = nameAndValue(item)
            return HARNameValue(name: pair.name.removingPercentEncoding ?? pair.name, value: pair.value.removingPercentEncoding ?? pair.value)
        }
    }

    /// Metadata only: the address without user info and fragment, with the query's names but none of its values.
    private static func metadataURL(_ url: String) -> String {
        let withoutFragment = url.prefix { $0 != "#" }
        var base = String(withoutFragment.prefix { $0 != "?" })
        if let scheme = base.range(of: "://") {
            let authority = base[scheme.upperBound...].prefix { $0 != "/" }
            if let at = authority.lastIndex(of: "@") { base.removeSubrange(scheme.upperBound...at) }
        }
        let names = rawQueryNames(withoutFragment)
        return names.isEmpty ? base : base + "?" + names.map { $0 + "=" }.joined(separator: "&")
    }

    private static func queryNames(_ target: String) -> [HARNameValue] {
        rawQueryNames(target.prefix { $0 != "#" }).map { HARNameValue(name: $0.removingPercentEncoding ?? $0, value: "") }
    }

    /// An item without "=" is left out, because it can be a bare token as well as a name.
    private static func rawQueryNames(_ text: Substring) -> [String] {
        guard let mark = text.firstIndex(of: "?") else { return [] }
        return text[text.index(after: mark)...].split(separator: "&").compactMap { item in
            item.firstIndex(of: "=").map { String(item[..<$0]) }
        }.filter { !$0.isEmpty }
    }

    private static func requestCookies(_ message: HTTPMessageRecord) -> [HARCookie] {
        message.headers.filter { $0.name.lowercased() == "cookie" }.flatMap { $0.value.split(separator: ";") }.compactMap { item in
            let pair = nameAndValue(item)
            return pair.name.isEmpty && pair.value.isEmpty ? nil : HARCookie(name: pair.name, value: pair.value)
        }
    }

    private static func responseCookies(_ message: HTTPMessageRecord) -> [HARCookie] {
        message.headers.filter { $0.name.lowercased() == "set-cookie" }.compactMap { header in
            let parts = header.value.split(separator: ";")
            guard let first = parts.first else { return nil }
            let pair = nameAndValue(first)
            var cookie = HARCookie(name: pair.name, value: pair.value)
            for part in parts.dropFirst() {
                let attribute = nameAndValue(part)
                switch attribute.name.lowercased() {
                case "path": cookie.path = attribute.value
                case "domain": cookie.domain = attribute.value
                case "expires": cookie.expires = httpDate(attribute.value).map(ExchangeDate.string(from:))
                case "httponly": cookie.httpOnly = true
                case "secure": cookie.secure = true
                default: break
                }
            }
            return cookie
        }
    }

    private static func nameAndValue(_ item: Substring) -> (name: String, value: String) {
        let parts = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        return (trimmed(parts[0]), parts.count == 2 ? trimmed(parts[1]) : "")
    }

    private static func trimmed(_ text: Substring) -> String { text.trimmingCharacters(in: .whitespaces) }

    /// HAR wants ISO 8601, so a date in another form is left out.
    private static func httpDate(_ text: String) -> Date? {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        for format in ["EEE, dd MMM yyyy HH:mm:ss zzz", "EEE, dd-MMM-yyyy HH:mm:ss zzz"] {
            formatter.dateFormat = format
            if let date = formatter.date(from: text) { return date }
        }
        return nil
    }

    // MARK: Timings

    /// HAR 1.2 requires send, wait and receive to be 0 or more, so unknown ones are 0 and named in the comment.
    private static func timings(_ record: HTTPExchangeRecord) -> HARTimings {
        let timing = record.timing
        let send = milliseconds(from: record.startedAt, to: timing.requestEndAt)
        let wait = milliseconds(from: timing.requestEndAt, to: timing.responseHeadAt)
        let receive = milliseconds(from: timing.responseHeadAt, to: timing.responseEndAt)
        let unknown = [("send", send), ("wait", wait), ("receive", receive)].filter { $0.1 == nil }.map(\.0)
        return HARTimings(send: send ?? 0, wait: wait ?? 0, receive: receive ?? 0,
                          comment: unknown.isEmpty ? nil : "unknown, written as 0: " + unknown.joined(separator: ", "))
    }

    private static func milliseconds(from start: Date?, to end: Date?) -> Double? {
        guard let start, let end else { return nil }
        return rounded(max(0, end.timeIntervalSince(start) * 1000))
    }

    private static func rounded(_ value: Double) -> Double { (value * 1000).rounded() / 1000 }
}
