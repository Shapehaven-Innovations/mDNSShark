import Foundation

public struct SessionMeta: Sendable, Equatable {
    /// SNI, or the destination IP when the ClientHello had none.
    public let host: String
    public let destinationIP: String
    public let destinationPort: UInt16
    public let upstreamVerified: Bool

    public init(host: String, destinationIP: String, destinationPort: UInt16, upstreamVerified: Bool) {
        self.host = host
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.upstreamVerified = upstreamVerified
    }
}

/// Pairs the requests and responses of one connection. Not thread safe: use it from one serial queue.
public final class ExchangeAssembler {
    static let maxOpenExchanges = 128
    static let maxInterimStatuses = 16
    private static let exchangeOverhead = 256

    private struct OpenExchange {
        var record: HTTPExchangeRecord
        /// Bytes of the finished request; an unfinished one is counted by its parser.
        var requestBytes = 0
    }

    private let sessionNumber: UInt64
    private let meta: SessionMeta
    private let limits: ExchangeLimits
    private let now: @Sendable () -> Date

    private var requestParser: HTTP1MessageParser
    private var responseParser: HTTP1MessageParser
    /// Oldest first; the first one is the exchange being answered.
    private var open: [OpenExchange] = []
    /// Bytes of finished requests while recording, of every open message once stopped.
    private var heldBytes = 0
    private var nextIndex = 0
    private var requestStartedAt: Date?
    /// The exchange whose request is still arriving.
    private var arrivingRequestIndex: Int?
    private var stopped = false
    private var capExceeded = false
    private var finished = false

    public init(sessionNumber: UInt64, meta: SessionMeta, limits: ExchangeLimits, now: @escaping @Sendable () -> Date = Date.init) {
        self.sessionNumber = sessionNumber
        self.meta = meta
        self.limits = limits
        self.now = now
        requestParser = HTTP1MessageParser(role: .request, limits: limits)
        responseParser = HTTP1MessageParser(role: .response, limits: limits)
    }

    /// While on, messages that start now keep their head and length but no body, for when memory or storage is short.
    public var headsOnly = false {
        didSet {
            requestParser.headsOnly = headsOnly
            responseParser.headsOnly = headsOnly
        }
    }

    /// Bytes held for unfinished exchanges, for the caller's in-flight budget.
    public var bufferedBytes: Int {
        heldBytes + open.count * Self.exchangeOverhead + requestParser.bufferedBytes + responseParser.bufferedBytes
    }

    /// Returns completed exchanges, usually none.
    public func feedRequest(_ data: Data) -> [HTTPExchangeRecord] {
        let time = now()
        var rest = data
        while !stopped, !rest.isEmpty {
            if requestStartedAt == nil { requestStartedAt = time }
            let step = requestParser.feedMessage(rest, requestMethod: nil)
            rest = rest.dropFirst(step.consumed)
            for event in step.events { handleRequest(event, at: time) }
            stopIfOverBudget()
        }
        return []
    }

    public func feedResponse(_ data: Data) -> [HTTPExchangeRecord] {
        let time = now()
        var completed: [HTTPExchangeRecord] = []
        var rest = data
        while !stopped, !rest.isEmpty {
            // One message at a time, because the next one may answer a request with another method.
            let step = responseParser.feedMessage(rest, requestMethod: open.first?.record.request?.method)
            rest = rest.dropFirst(step.consumed)
            for event in step.events {
                if let record = handleResponse(event, at: time) { completed.append(record) }
            }
            stopIfOverBudget()
        }
        return completed
    }

    /// A chunk was dropped before it got here, so framing is lost and recording of this connection stops.
    public func markGap(direction: HTTPDirection, bytes: Int) {
        guard !stopped, bytes > 0 else { return }
        if open.isEmpty { openExchange(at: requestStartedAt ?? now()) }
        stopAtCap()
    }

    /// Flushes unfinished exchanges with the reason set. A close-delimited body is complete only for `.upstreamEnded`.
    public func finish(reason: CloseReason?) -> [HTTPExchangeRecord] {
        guard !finished else { return [] }
        finished = true
        if !stopped {
            let time = now()
            let closedCleanly = reason == .upstreamEnded
            // After a first request the connection is known to be HTTP, so a cut start line is only cut short.
            let sawPartialStartLine = nextIndex == 0 && requestParser.hasPartialStartLine
            endRequest(at: time, note: sawPartialStartLine ? .notHTTP1 : nil)
            endResponse(at: time, closedCleanly: closedCleanly, note: nil)
            stopRecording()
        }
        let records = open.map { exchange in
            var record = exchange.record
            record.closeReason = capExceeded ? .capExceeded : reason
            return record
        }
        open = []
        heldBytes = 0
        return records
    }

    // MARK: Requests

    private func handleRequest(_ event: HTTP1MessageParser.Event, at time: Date) {
        switch event {
        case .head(let message):
            openExchange(at: requestStartedAt ?? time)
            open[open.count - 1].record.request = message
            open[open.count - 1].record.timing.requestHeadAt = time
            arrivingRequestIndex = open[open.count - 1].record.indexInSession
        case .complete(let message):
            requestStartedAt = nil
            // The exchange is gone when its response finished before the request did.
            if let position = arrivingRequestPosition {
                open[position].record.request = message
                open[position].record.timing.requestEndAt = time
                open[position].requestBytes = Self.byteCount(message)
                heldBytes += open[position].requestBytes
            }
            arrivingRequestIndex = nil
        case .notHTTP(let note):
            endRequest(at: time, note: note)
            endResponse(at: time, closedCleanly: false, note: nil)
            stopRecording()
        case .bodyProgress, .upgraded:
            break
        }
    }

    private var arrivingRequestPosition: Int? {
        guard let index = arrivingRequestIndex else { return nil }
        return open.lastIndex { $0.record.indexInSession == index }
    }

    /// Stores the unfinished request, opening an exchange when its head never completed.
    private func endRequest(at time: Date, note: ProtocolNote?) {
        let alreadyEmitted = arrivingRequestIndex != nil && arrivingRequestPosition == nil
        let partial = requestParser.finish(closedCleanly: false)
        guard !alreadyEmitted, partial != nil || note != nil else { return }
        if arrivingRequestPosition == nil { openExchange(at: requestStartedAt ?? time) }
        let position = arrivingRequestPosition ?? open.count - 1
        if let partial { open[position].record.request = partial }
        if let note { open[position].record.protocolNote = note }
        arrivingRequestIndex = nil
    }

    // MARK: Responses

    private func handleResponse(_ event: HTTP1MessageParser.Event, at time: Date) -> HTTPExchangeRecord? {
        switch event {
        case .head(let message):
            if let status = message.status, status < 200, status != 101 {
                if !open.isEmpty, open[0].record.interimStatuses.count < Self.maxInterimStatuses {
                    open[0].record.interimStatuses.append(status)
                }
                return nil
            }
            if open.isEmpty {
                openExchange(at: time)
                open[0].record.protocolNote = .notHTTP1
            }
            open[0].record.response = message
            open[0].record.timing.responseHeadAt = time
            return nil
        case .complete(let message):
            guard let status = message.status, status >= 200 || status == 101 else { return nil }
            return emitFirst(with: message, at: time)
        case .notHTTP(let note):
            endRequest(at: time, note: nil)
            endResponse(at: time, closedCleanly: false, note: note)
            stopRecording()
            return nil
        case .upgraded:
            endRequest(at: time, note: nil)
            stopRecording()
            return nil
        case .bodyProgress:
            return nil
        }
    }

    private func emitFirst(with response: HTTPMessageRecord, at time: Date) -> HTTPExchangeRecord? {
        guard !open.isEmpty else { return nil }
        let exchange = open.removeFirst()
        heldBytes -= exchange.requestBytes
        var record = exchange.record
        record.response = response
        record.timing.responseEndAt = time
        if record.indexInSession == arrivingRequestIndex {
            record.request = requestParser.partialMessage
            requestParser.discardCurrentBody()
        }
        if response.status == 101 {
            let upgrades = [record.request?.headerValue("Upgrade"), response.headerValue("Upgrade")]
            let isWebSocket = upgrades.contains { $0?.lowercased().contains("websocket") == true }
            record.protocolNote = isWebSocket ? .websocketUpgrade : .notHTTP1
        }
        return record
    }

    private func endResponse(at time: Date, closedCleanly: Bool, note: ProtocolNote?) {
        // An unfinished interim response adds nothing, so only a final one is kept.
        var final: HTTPMessageRecord?
        if let partial = responseParser.finish(closedCleanly: closedCleanly), let status = partial.status, status >= 200 {
            final = partial
        }
        guard final != nil || note != nil else { return }
        if open.isEmpty {
            openExchange(at: time)
            open[0].record.protocolNote = .notHTTP1
        }
        if let final {
            open[0].record.response = final
            if final.complete { open[0].record.timing.responseEndAt = time }
        }
        if let note { open[0].record.protocolNote = note }
    }

    // MARK: Shared

    private func openExchange(at time: Date) {
        open.append(OpenExchange(record: HTTPExchangeRecord(
            sessionNumber: sessionNumber, indexInSession: nextIndex, host: meta.host, destinationIP: meta.destinationIP,
            destinationPort: meta.destinationPort, upstreamVerified: meta.upstreamVerified, startedAt: time)))
        nextIndex += 1
    }

    private func stopIfOverBudget() {
        guard !stopped, open.count >= Self.maxOpenExchanges || bufferedBytes > limits.inFlightBudget else { return }
        stopAtCap()
    }

    private func stopAtCap() {
        let time = now()
        capExceeded = true
        endRequest(at: time, note: nil)
        endResponse(at: time, closedCleanly: false, note: nil)
        stopRecording()
    }

    /// The parsers are empty now, so what they held is counted from the open records.
    private func stopRecording() {
        stopped = true
        heldBytes = open.reduce(0) { $0 + Self.byteCount($1.record.request) + Self.byteCount($1.record.response) }
    }

    private static func byteCount(_ message: HTTPMessageRecord?) -> Int {
        guard let message else { return 0 }
        return message.headers.reduce(message.body?.count ?? 0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 64 }
    }
}
