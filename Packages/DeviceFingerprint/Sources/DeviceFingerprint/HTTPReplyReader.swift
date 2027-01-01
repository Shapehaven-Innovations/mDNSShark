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
        var decoder = ChunkDecoder()
        decoder.add(body)
        return decoder.isBroken ? nil : (decoder.data, decoder.isEnded)
    }
}

/// Joins a chunked body as it arrives. It keeps its place, so a piece split anywhere is read once.
struct ChunkDecoder {
    private enum Place { case size, piece, afterPiece, afterReturn, trailer, ended, broken }

    private(set) var data = Data()
    private var place = Place.size
    private var line: [UInt8] = []
    /// What is still to come of the current piece.
    private var left: UInt64 = 0

    var isEnded: Bool { place == .ended }
    var isBroken: Bool { place == .broken }

    mutating func add(_ bytes: Data) {
        var at = bytes.startIndex
        while at < bytes.endIndex, !isEnded, !isBroken {
            if place == .piece {
                let count = Int(min(left, UInt64(bytes.endIndex - at)))
                data.append(bytes[at..<at + count])
                left -= UInt64(count)
                at += count
                if left == 0 { place = .afterPiece }
                continue
            }
            let byte = bytes[at]
            // The line break after a piece.
            if place == .afterPiece || place == .afterReturn {
                let isReturn = place == .afterPiece && byte == 0x0D
                place = isReturn ? .afterReturn : .size
                if isReturn || byte == 0x0A { at += 1 }
                continue
            }
            at += 1
            if byte == 0x0A { endLine() } else { line.append(byte) }
        }
    }

    private mutating func endLine() {
        defer { line = [] }
        // An empty line ends the headers that may follow the last piece.
        if place == .trailer { return place = line.isEmpty || line == [0x0D] ? .ended : .trailer }
        let number = (String(bytes: line, encoding: .utf8) ?? "").prefix { $0 != ";" }.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let size = UInt64(number, radix: 16) else { return place = .broken }
        left = size
        place = size == 0 ? .trailer : .piece
    }
}

/// Collects one HTTP or RTSP reply and says when there is nothing more to wait for, so the end of a slow page is not lost.
/// Every byte is looked at a fixed number of times, however small the pieces are.
public struct HTTPReplyReader: Sendable {
    public static let maxBytes = 65_536
    private let limit: Int
    /// Silence that ends a reply which does not say how long it is.
    public static let quiet: TimeInterval = 0.5

    /// `moreOrQuiet`: read on, but 0.5 s of silence ends it.
    public enum Need: Equatable, Sendable { case more, moreOrQuiet, done }
    public enum End: Equatable, Sendable { case complete, closedEarly, quiet, timedOut, cut }

    /// What the headers say about the body.
    private struct Body: Sendable {
        let start: Int
        let hasHeaders: Bool, isRTSP: Bool, isEmpty: Bool, isHTML: Bool
        let length: Int?
    }

    public private(set) var data = Data()
    /// The body length the reply announced.
    public private(set) var expectedBytes: Int?
    /// How many bytes were looked at, those read twice counted twice.
    private(set) var examinedBytes = 0
    private var end: End?
    private var body: Body?
    /// Nil when the body is not chunked or its framing is broken.
    private var chunks: ChunkDecoder?
    /// Where the search for the end of the headers and for the start of the page go on.
    private var headAt = 0, pageAt = 0
    private var hasPageStart = false

    public init(maxBytes: Int = HTTPReplyReader.maxBytes) { limit = maxBytes }

    /// The headers, and the body with its chunks joined.
    public var reply: (head: HTTPBannerParser.Head, body: Data) {
        let parts = HTTPReplyParts(data), head = HTTPBannerParser.Head(parts.head), body = parts.body ?? Data()
        return (head, head.isChunked ? HTTPReplyParts.joined(body)?.data ?? body : body)
    }

    public mutating func add(_ chunk: Data, isComplete: Bool) -> Need {
        let room = limit - data.count, start = data.count
        data.append(chunk.prefix(room))
        let need = self.need(from: start)
        if need == .done { end = .complete } else if chunk.count > room || data.count == limit { end = .cut } else if isComplete {
            end = need == .more && isReply && (expectedBytes != nil || body == nil || chunks != nil) ? .closedEarly : .complete
        } else { return need }
        return .done
    }

    /// Also true for a first piece as short as "HT".
    private var isReply: Bool { HTTPReplyParts.looksLikeHTTP(data) || Data("RTSP/".utf8).starts(with: data.prefix(5)) }

    /// `start` is where the new bytes begin.
    private mutating func need(from start: Int) -> Need {
        let isHeadNew = body == nil
        if isHeadNew { readHead() }
        guard let body else { return isReply ? .more : .moreOrQuiet }
        guard body.hasHeaders else { return .moreOrQuiet }
        if body.isEmpty { return .done }
        if chunks != nil {
            let new = data[(isHeadNew ? body.start : start)...]
            examinedBytes += new.count
            chunks?.add(new)
            if chunks?.isBroken == true { chunks = nil } else { return chunks?.isEnded == true ? .done : .more }
        }
        if let length = body.length { return data.count - body.start >= length ? .done : .more }
        if body.isRTSP { return .done }
        guard body.isHTML else { return .moreOrQuiet }
        findPageStart()
        return hasPageStart ? .moreOrQuiet : .more
    }

    /// Looks for the first empty line in the new bytes and reads the headers once, when it is there.
    private mutating func readHead() {
        while headAt < data.count {
            let at = headAt
            headAt += 1
            examinedBytes += 1
            guard data[at] == 0x0A, at > 0 else { continue }
            let length = data[at - 1] == 0x0A ? 2 : data[...at].suffix(4).elementsEqual([0x0D, 0x0A, 0x0D, 0x0A]) ? 4 : 0
            guard length > 0 else { continue }
            let headers = Data(data[..<(headAt - length)]), head = HTTPBannerParser.Head(headers), isRTSP = headers.starts(with: Data("RTSP/".utf8))
            // "100 Continue" comes before the answer itself.
            if let code = head.statusCode, code < 200, code != 101 {
                data = Data(data[headAt...])
                headAt = 0
                continue
            }
            expectedBytes = head.isChunked ? nil : head.contentLength
            body = Body(start: headAt, hasHeaders: !headers.isEmpty, isRTSP: isRTSP, isEmpty: head.statusCode == 204 || head.statusCode == 304, isHTML: head.isHTML, length: expectedBytes)
            if head.isChunked { chunks = ChunkDecoder() }
            pageAt = headAt
            return
        }
    }

    private static let pageStarts = ["</title>", "</head>", "<body"].map { Array($0.utf8) }

    /// Looks for the first of `pageStarts` that ends in the new bytes, in any case of its letters.
    private mutating func findPageStart() {
        while pageAt < data.count, !hasPageStart, let start = body?.start {
            let byte = data[pageAt]
            pageAt += 1
            examinedBytes += 1
            guard byte == UInt8(ascii: ">") || byte | 0x20 == UInt8(ascii: "y") else { continue }
            hasPageStart = Self.pageStarts.contains { mark in
                pageAt - start >= mark.count && zip(data[(pageAt - mark.count)..<pageAt], mark).allSatisfy { ((0x41...0x5A).contains($0) ? $0 | 0x20 : $0) == $1 }
            }
        }
    }

    public mutating func stop(_ end: End) { self.end = end }

    /// Why the reply was not read to its end, nil when it was or when nothing came.
    public var incomplete: String? {
        guard !data.isEmpty else { return nil }
        let count = expectedBytes.map { ", \(DeviceFact.grouped(data.count - (body?.start ?? 0))) of \(DeviceFact.grouped($0)) bytes" } ?? ""
        switch end {
        case .complete, nil: return nil
        case .quiet: return "Ended after 0.5 s of silence"
        case .timedOut: return "Ended at the timeout" + count
        case .closedEarly: return "Closed early" + count
        case .cut: return "Cut at \(limit / 1_024) KB" + (expectedBytes.map { " of \(DeviceFact.grouped($0 / 1_024)) KB" } ?? "")
        }
    }
}
