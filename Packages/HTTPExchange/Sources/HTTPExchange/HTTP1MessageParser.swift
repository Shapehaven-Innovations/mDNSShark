import Foundation

/// Incremental HTTP/1.1 parser for one direction of a connection.
/// Every byte is looked at once, and everything it keeps is bounded by the limits.
public struct HTTP1MessageParser: Sendable {
    public enum Role: Sendable { case request, response }

    public enum Event: Equatable, Sendable {
        case head(HTTPMessageRecord)
        case bodyProgress
        case complete(HTTPMessageRecord)
        /// The connection stopped being HTTP/1.1 after a complete message; later bytes are ignored.
        case upgraded
        /// Parsing ended; `finish` returns what was read of the current message.
        case notHTTP(ProtocolNote)
    }

    private enum State {
        case startLine, headers, chunkSize, chunkEnd, trailers
        case fixedBody(remaining: Int), chunkData(remaining: Int), untilClose
        case stopped
    }

    static let maxStartLineSearch = 8_192
    static let maxChunkLine = 4_096
    static let maxHeaderFields = 1_000
    private static let fieldOverhead = 64
    private static let http2Preface = Array("PRI * HTTP/2.0".utf8)
    private static let responsePrefix = Array("HTTP/1.".utf8)

    private let role: Role
    private let maxHead: Int
    private let maxBody: Int
    private let capturesBodies: Bool

    private var state = State.startLine
    private var line: [UInt8] = []
    /// Head or trailer bytes of the current message, counted against `maxHead`.
    private var sectionBytes = 0
    private var headerBytes = 0
    private var startLine: StartLine?
    private var headers: [HTTPHeaderField] = []
    private var openField: (name: String, value: [UInt8])?
    private var body = Data()
    private var bodyLength = 0
    private var bodyTruncated = false
    private var bodyDiscarded = false
    /// The current message began while `headsOnly` was on.
    private var bodySkipped = false
    /// While on, messages whose head ends now keep no body; a body already being read is not affected.
    package var headsOnly = false

    public init(role: Role, limits: ExchangeLimits) {
        self.role = role
        maxHead = limits.maxHead
        maxBody = max(0, role == .request ? limits.maxRequestBody : limits.maxResponseBody)
        capturesBodies = role == .request ? limits.captureRequestBodies : limits.captureResponseBodies
    }

    /// For responses, `requestMethod` is the method of the request being answered.
    /// It applies to every message whose head ends in these bytes.
    public mutating func feed(_ bytes: Data, requestMethod: String? = nil) -> [Event] {
        var events: [Event] = []
        var rest = bytes
        while !rest.isEmpty {
            let step = feedMessage(rest, requestMethod: requestMethod)
            events += step.events
            rest = rest.dropFirst(step.consumed)
        }
        return events
    }

    /// Like `feed`, but stops after the first complete message so the caller can change the method for the next one.
    package mutating func feedMessage(_ bytes: Data, requestMethod: String?) -> (events: [Event], consumed: Int) {
        var events: [Event] = []
        let consumed = bytes.withUnsafeBytes { raw -> Int in
            var index = 0
            var reportedProgress = false
            while index < raw.count {
                let available = raw.count - index
                let taken: Int
                switch state {
                case .stopped:
                    return raw.count
                case .startLine, .headers, .chunkSize, .chunkEnd, .trailers:
                    index += 1
                    if consumeLineByte(raw[index - 1], requestMethod: requestMethod, events: &events) { return index }
                    continue
                case .fixedBody(let remaining):
                    taken = min(remaining, available)
                    state = .fixedBody(remaining: remaining - taken)
                case .chunkData(let remaining):
                    taken = min(remaining, available)
                    state = remaining == taken ? .chunkEnd : .chunkData(remaining: remaining - taken)
                case .untilClose:
                    taken = available
                }
                appendBody(UnsafeRawBufferPointer(rebasing: raw[index..<(index + taken)]))
                index += taken
                if !reportedProgress {
                    events.append(.bodyProgress)
                    reportedProgress = true
                }
                if case .fixedBody(remaining: 0) = state {
                    completeMessage(&events)
                    return index
                }
            }
            return index
        }
        return (events, consumed)
    }

    /// Ends the direction and returns the unfinished message, if any.
    /// Only a body that runs until close can be complete, and only when `closedCleanly`.
    public mutating func finish(closedCleanly: Bool) -> HTTPMessageRecord? {
        var endedAtClose = false
        if case .untilClose = state { endedAtClose = closedCleanly }
        closeField()
        let message = snapshot(complete: endedAtClose)
        resetMessage()
        line = []
        state = .stopped
        return message
    }

    /// Bytes held for the current message, with an allowance per header field.
    package var bufferedBytes: Int {
        line.count + headerBytes + (openField?.value.count ?? 0) + headers.count * Self.fieldOverhead + body.count
    }

    /// Bytes arrived that never became a start line.
    package var hasPartialStartLine: Bool {
        if case .startLine = state { return !line.isEmpty && line != [0x0D] }
        return false
    }

    package var isStopped: Bool {
        if case .stopped = state { return true }
        return false
    }

    /// The current message as read so far.
    package var partialMessage: HTTPMessageRecord? { snapshot(complete: false) }

    /// Frees the body of the current message and only counts the rest of it.
    package mutating func discardCurrentBody() {
        body = Data()
        bodyDiscarded = true
    }

    // MARK: Lines

    /// Returns true when the byte completed a message.
    private mutating func consumeLineByte(_ byte: UInt8, requestMethod: String?, events: inout [Event]) -> Bool {
        if let note = limitNote(adding: byte) {
            stop(note, &events)
            return false
        }
        guard byte == 0x0A else {
            line.append(byte)
            return false
        }
        if line.last == 0x0D { line.removeLast() }
        let text = line
        line = []
        switch state {
        case .startLine:
            // Blank lines before a start line are allowed (RFC 9112 2.2).
            guard !text.isEmpty else { return false }
            startLine = role == .request ? HTTP1Syntax.requestLine(text) : HTTP1Syntax.statusLine(text)
            if startLine == nil { stop(.notHTTP1, &events) } else { state = .headers }
        case .headers:
            guard text.isEmpty else {
                consumeField(text, &events)
                return false
            }
            closeField()
            return endHead(requestMethod: requestMethod, &events)
        case .chunkSize:
            guard let size = HTTP1Syntax.chunkSize(text) else {
                stop(.framingError, &events)
                return false
            }
            sectionBytes = 0
            state = size == 0 ? .trailers : .chunkData(remaining: size)
        case .chunkEnd:
            state = .chunkSize
        case .trailers:
            guard text.isEmpty else {
                consumeField(text, &events)
                return false
            }
            closeField()
            completeMessage(&events)
            return true
        case .fixedBody, .chunkData, .untilClose, .stopped:
            break
        }
        return false
    }

    /// Checks one byte against the size limits and against what the first line may hold.
    private mutating func limitNote(adding byte: UInt8) -> ProtocolNote? {
        switch state {
        case .startLine:
            sectionBytes += 1
            if sectionBytes > maxHead { return .headTooLarge }
            if sectionBytes > Self.maxStartLineSearch { return .notHTTP1 }
            return byte == 0x0A || byte == 0x0D ? nil : startLineNote(adding: byte)
        case .headers, .trailers:
            sectionBytes += 1
            return sectionBytes > maxHead ? .headTooLarge : nil
        case .chunkSize:
            return line.count >= Self.maxChunkLine ? .framingError : nil
        case .chunkEnd:
            let expected = byte == 0x0A || (byte == 0x0D && line.isEmpty)
            return expected ? nil : .framingError
        case .fixedBody, .chunkData, .untilClose, .stopped:
            return nil
        }
    }

    /// Spots other protocols as early as possible, before a line ending arrives.
    private func startLineNote(adding byte: UInt8) -> ProtocolNote? {
        let position = line.count
        guard role == .request else {
            return position < Self.responsePrefix.count && byte != Self.responsePrefix[position] ? .notHTTP1 : nil
        }
        if position == Self.http2Preface.count - 1, byte == Self.http2Preface[position], line.elementsEqual(Self.http2Preface.dropLast()) {
            return .http2Preface
        }
        // The method is short, so looking back for its space stays cheap: once past it, target bytes are checked at the line end.
        let inMethod = position < 32 && !line.contains(0x20)
        let valid = !inMethod || HTTP1Syntax.isTokenByte(byte) || (byte == 0x20 && position > 0)
        return valid ? nil : .notHTTP1
    }

    // MARK: Header fields

    private mutating func consumeField(_ text: [UInt8], _ events: inout [Event]) {
        if text[0] == 0x20 || text[0] == 0x09, openField != nil {
            openField?.value.append(0x20)
            openField?.value.append(contentsOf: HTTP1Syntax.trimmed(text))
            return
        }
        closeField()
        guard headers.count < Self.maxHeaderFields else {
            stop(.headTooLarge, &events)
            return
        }
        openField = HTTP1Syntax.headerLine(text)
    }

    private mutating func closeField() {
        guard let field = openField else { return }
        let value = HTTP1Syntax.text(field.value)
        headerBytes += field.name.utf8.count + value.utf8.count
        headers.append(HTTPHeaderField(name: field.name, value: value))
        openField = nil
    }

    // MARK: Messages

    private mutating func endHead(requestMethod: String?, _ events: inout [Event]) -> Bool {
        guard let startLine else { return false }
        sectionBytes = 0
        bodySkipped = headsOnly
        if let head = snapshot(complete: false) { events.append(.head(head)) }
        if case .response(let status, _, _) = startLine {
            let method = requestMethod?.uppercased()
            let becomesTunnel = status == 101 || (method == "CONNECT" && (200..<300).contains(status))
            if becomesTunnel || status < 200 || status == 204 || status == 304 || method == "HEAD" {
                completeMessage(&events)
                if becomesTunnel {
                    events.append(.upgraded)
                    state = .stopped
                }
                return true
            }
        }
        switch HTTP1Syntax.framing(headers) {
        case .invalid:
            stop(.framingError, &events)
        case .chunked:
            state = .chunkSize
        case .length(let length) where length > 0:
            state = .fixedBody(remaining: length)
        case .none where role == .response:
            state = .untilClose
        case .none, .length:
            completeMessage(&events)
            return true
        }
        return false
    }

    private mutating func appendBody(_ bytes: UnsafeRawBufferPointer) {
        // Saturates, because a close-delimited body has no upper bound.
        let sum = bodyLength.addingReportingOverflow(bytes.count)
        bodyLength = sum.overflow ? Int.max : sum.partialValue
        guard capturesBodies, !bodySkipped, !bodyDiscarded else { return }
        let kept = min(bytes.count, maxBody - body.count)
        if kept > 0 { body.append(contentsOf: UnsafeRawBufferPointer(rebasing: bytes[..<kept])) }
        if kept < bytes.count { bodyTruncated = true }
    }

    private func snapshot(complete: Bool) -> HTTPMessageRecord? {
        guard let startLine else { return nil }
        return HTTPMessageRecord(startLine: startLine, headers: headers, body: capturesBodies && !bodySkipped ? body : nil, bodyLength: bodyLength,
                                 bodyTruncated: bodyTruncated, complete: complete)
    }

    private mutating func completeMessage(_ events: inout [Event]) {
        if let message = snapshot(complete: true) { events.append(.complete(message)) }
        resetMessage()
        state = .startLine
    }

    private mutating func resetMessage() {
        startLine = nil
        headers = []
        openField = nil
        headerBytes = 0
        sectionBytes = 0
        body = Data()
        bodyLength = 0
        bodyTruncated = false
        bodyDiscarded = false
        bodySkipped = false
    }

    private mutating func stop(_ note: ProtocolNote, _ events: inout [Event]) {
        closeField()
        line = []
        state = .stopped
        events.append(.notHTTP(note))
    }
}
