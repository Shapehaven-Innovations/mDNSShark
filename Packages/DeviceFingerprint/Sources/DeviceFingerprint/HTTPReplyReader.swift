import Foundation

/// The head and body of a reply, split on the first empty line. The head is empty when the bytes are no HTTP.
struct HTTPReplyParts {
    var head: Data
    /// Nil while the head has not ended.
    var body: Data?

    init(_ data: Data) {
        let crlf = data.range(of: Data("\r\n\r\n".utf8)), lf = data.range(of: Data("\n\n".utf8))
        if let end = [crlf, lf].compactMap({ $0 }).min(by: { $0.lowerBound < $1.lowerBound }) {
            head = Data(data[data.startIndex..<end.lowerBound])
            body = Data(data[end.upperBound...])
        } else if Self.looksLikeHTTP(data) {
            head = data
        } else {
            head = Data()
            body = data
        }
    }

    /// Also true for a first piece as short as "HT".
    static func looksLikeHTTP(_ data: Data) -> Bool {
        let start = Data("HTTP/".utf8), piece = data.prefix(start.count)
        return piece.elementsEqual(start.prefix(piece.count))
    }

    /// The pieces of a chunked body joined, and whether its last one came. Nil when the framing is broken.
    static func joined(_ body: Data) -> (data: Data, isEnded: Bool)? {
        let bytes = [UInt8](body)
        var out = Data(), at = 0
        while let lineEnd = bytes[at...].firstIndex(of: 0x0A) {
            let line = (String(bytes: bytes[at..<lineEnd], encoding: .utf8) ?? "")
            let number = line.prefix { $0 != ";" }.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let size = UInt64(number, radix: 16) else { return nil }
            let start = lineEnd + 1
            if size == 0 { return (out, endsTrailer(bytes[start...])) }
            guard size <= UInt64(bytes.count - start) else { return (out + bytes[start...], false) }
            out.append(contentsOf: bytes[start..<start + Int(size)])
            at = start + Int(size)
            // The line break after a piece.
            if at < bytes.count, bytes[at] == 0x0D { at += 1 }
            if at < bytes.count, bytes[at] == 0x0A { at += 1 }
        }
        return (out, false)
    }

    /// An empty line ends the headers that may follow the last piece.
    private static func endsTrailer(_ bytes: ArraySlice<UInt8>) -> Bool {
        var line: [UInt8] = []
        for byte in bytes {
            guard byte == 0x0A else { line.append(byte); continue }
            if line.isEmpty || line == [0x0D] { return true }
            line = []
        }
        return false
    }
}

/// Collects one HTTP reply and says when there is nothing more to wait for, so the end of a slow page is not lost.
public struct HTTPReplyReader: Sendable {
    public static let maxBytes = 65_536
    /// Silence that ends a reply which does not say how long it is.
    public static let quiet: TimeInterval = 0.5

    /// `moreOrQuiet`: read on, but 0.5 s of silence ends it.
    public enum Need: Equatable, Sendable { case more, moreOrQuiet, done }
    public enum End: Equatable, Sendable { case complete, closedEarly, quiet, timedOut, cut }

    public private(set) var data = Data()
    /// The body length the reply announced.
    public private(set) var expectedBytes: Int?
    private var end: End?
    private var bodyBytes = 0

    public init() {}

    public mutating func add(_ chunk: Data, isComplete: Bool) -> Need {
        let room = Self.maxBytes - data.count
        data.append(chunk.prefix(room))
        let need = self.need()
        if need == .done { end = .complete } else if chunk.count > room || data.count == Self.maxBytes { end = .cut } else if isComplete {
            end = need == .more && HTTPReplyParts.looksLikeHTTP(data) && (expectedBytes != nil || isUnfinished) ? .closedEarly : .complete
        } else { return need }
        return .done
    }

    /// True when the head or a chunked body still lacks its end.
    private var isUnfinished = false

    private mutating func need() -> Need {
        let parts = HTTPReplyParts(data)
        isUnfinished = false
        guard let body = parts.body else { isUnfinished = true; return .more }
        guard !parts.head.isEmpty else { return .moreOrQuiet }
        bodyBytes = body.count
        let head = HTTPBannerParser.Head(parts.head)
        if head.statusCode == 204 || head.statusCode == 304 { return .done }
        if head.isChunked, let joined = HTTPReplyParts.joined(body) {
            isUnfinished = !joined.isEnded
            return joined.isEnded ? .done : .more
        }
        expectedBytes = head.isChunked ? nil : head.contentLength
        if let expectedBytes { return body.count >= expectedBytes ? .done : .more }
        guard head.isHTML else { return .moreOrQuiet }
        let text = HTTPBannerParser.text(body)
        return ["</title>", "</head>", "<body"].contains { text.range(of: $0, options: .caseInsensitive) != nil } ? .moreOrQuiet : .more
    }

    public mutating func stop(_ end: End) { self.end = end }

    /// Why the reply was not read to its end, nil when it was or when nothing came.
    public var incomplete: String? {
        guard !data.isEmpty else { return nil }
        let count = expectedBytes.map { ", \(DeviceFact.grouped(bodyBytes)) of \(DeviceFact.grouped($0)) bytes" } ?? ""
        switch end {
        case .complete, nil: return nil
        case .quiet: return "Ended after 0.5 s of silence"
        case .timedOut: return "Ended at the timeout" + count
        case .closedEarly: return "Closed early" + count
        case .cut: return "Cut at 64 KB" + (expectedBytes.map { " of \(DeviceFact.grouped($0 / 1_024)) KB" } ?? "")
        }
    }
}
