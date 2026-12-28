import Foundation

public enum HTTPDirection: String, Codable, Sendable { case request, response }

public enum StartLine: Codable, Sendable, Equatable {
    /// `version` is the literal text, for example "HTTP/1.1".
    case request(method: String, target: String, version: String)
    case response(status: Int, reason: String, version: String)

    // Never inlined: the Swift 6.3.3 optimizer crashes ("Found ownership error") when these are inlined into optional chains.
    @inline(never) var method: String? {
        if case .request(let method, _, _) = self { return method }
        return nil
    }

    @inline(never) var target: String? {
        if case .request(_, let target, _) = self { return target }
        return nil
    }

    @inline(never) var status: Int? {
        if case .response(let status, _, _) = self { return status }
        return nil
    }
}

public struct HTTPHeaderField: Codable, Sendable, Equatable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

public struct HTTPMessageRecord: Codable, Sendable, Equatable {
    public var startLine: StartLine
    /// Ordered, exact spelling, duplicates kept; trailers are appended.
    public var headers: [HTTPHeaderField]
    /// Raw bytes as sent, without chunk framing; nil when bodies were not captured.
    public var body: Data?
    /// The true length, even when the body was cut or not captured.
    public var bodyLength: Int
    public var bodyTruncated: Bool
    public var complete: Bool

    public init(startLine: StartLine, headers: [HTTPHeaderField], body: Data?, bodyLength: Int, bodyTruncated: Bool, complete: Bool) {
        self.startLine = startLine
        self.headers = headers
        self.body = body
        self.bodyLength = bodyLength
        self.bodyTruncated = bodyTruncated
        self.complete = complete
    }

    public var method: String? { startLine.method }

    public var target: String? { startLine.target }

    public var status: Int? { startLine.status }

    /// The first value for a header name, compared without case.
    public func headerValue(_ name: String) -> String? {
        let wanted = name.lowercased()
        return headers.first { $0.name.lowercased() == wanted }?.value
    }
}

public struct ExchangeTiming: Codable, Sendable, Equatable {
    public var requestHeadAt: Date?
    public var requestEndAt: Date?
    public var responseHeadAt: Date?
    public var responseEndAt: Date?

    public init(requestHeadAt: Date? = nil, requestEndAt: Date? = nil, responseHeadAt: Date? = nil, responseEndAt: Date? = nil) {
        self.requestHeadAt = requestHeadAt
        self.requestEndAt = requestEndAt
        self.responseHeadAt = responseHeadAt
        self.responseEndAt = responseEndAt
    }
}

public enum ProtocolNote: String, Codable, Sendable, Equatable {
    case notHTTP1, http2Preface, websocketUpgrade, headTooLarge, framingError
}

public enum CloseReason: Codable, Sendable, Equatable {
    case deviceClosed, upstreamEnded, tunnelStopped, capExceeded
    case failed(String)
}

public struct HTTPExchangeRecord: Codable, Identifiable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public let id: UUID
    /// The connection; monotonic per capture.
    public let sessionNumber: UInt64
    public let indexInSession: Int
    /// SNI, or the destination IP when the ClientHello had none.
    public let host: String
    public let destinationIP: String
    public let destinationPort: UInt16
    public let upstreamVerified: Bool
    /// First request byte, or session open for failures.
    public let startedAt: Date
    public var request: HTTPMessageRecord?
    public var response: HTTPMessageRecord?
    /// 1xx statuses seen before the final one.
    public var interimStatuses: [Int]
    public var timing: ExchangeTiming
    public var protocolNote: ProtocolNote?
    /// nil while the connection is open or when the close reported no reason.
    public var closeReason: CloseReason?

    public init(id: UUID = UUID(), sessionNumber: UInt64, indexInSession: Int, host: String, destinationIP: String,
                destinationPort: UInt16, upstreamVerified: Bool, startedAt: Date, request: HTTPMessageRecord? = nil,
                response: HTTPMessageRecord? = nil, interimStatuses: [Int] = [], timing: ExchangeTiming = ExchangeTiming(),
                protocolNote: ProtocolNote? = nil, closeReason: CloseReason? = nil) {
        self.schemaVersion = Self.currentSchemaVersion
        self.id = id
        self.sessionNumber = sessionNumber
        self.indexInSession = indexInSession
        self.host = host
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.upstreamVerified = upstreamVerified
        self.startedAt = startedAt
        self.request = request
        self.response = response
        self.interimStatuses = interimStatuses
        self.timing = timing
        self.protocolNote = protocolNote
        self.closeReason = closeReason
    }

    /// Refuses a newer schema before reading anything else, and ignores a note this version does not know.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        guard schemaVersion <= Self.currentSchemaVersion else {
            throw DecodingError.dataCorruptedError(forKey: .schemaVersion, in: container, debugDescription: "Newer schema")
        }
        id = try container.decode(UUID.self, forKey: .id)
        sessionNumber = try container.decode(UInt64.self, forKey: .sessionNumber)
        indexInSession = try container.decode(Int.self, forKey: .indexInSession)
        host = try container.decode(String.self, forKey: .host)
        destinationIP = try container.decode(String.self, forKey: .destinationIP)
        destinationPort = try container.decode(UInt16.self, forKey: .destinationPort)
        upstreamVerified = try container.decode(Bool.self, forKey: .upstreamVerified)
        startedAt = try container.decode(Date.self, forKey: .startedAt)
        request = try container.decodeIfPresent(HTTPMessageRecord.self, forKey: .request)
        response = try container.decodeIfPresent(HTTPMessageRecord.self, forKey: .response)
        interimStatuses = try container.decodeIfPresent([Int].self, forKey: .interimStatuses) ?? []
        timing = try container.decodeIfPresent(ExchangeTiming.self, forKey: .timing) ?? ExchangeTiming()
        protocolNote = try container.decodeIfPresent(String.self, forKey: .protocolNote).flatMap(ProtocolNote.init(rawValue:))
        closeReason = try container.decodeIfPresent(CloseReason.self, forKey: .closeReason)
    }
}

extension HTTPExchangeRecord {
    /// The full URL: the target itself when it is absolute, else `https://host/target`, with the port when it is not 443.
    public var url: String? {
        guard let target = request?.target else { return nil }
        if !target.hasPrefix("/"), target.contains("://") { return target }
        let name = host.contains(":") ? "[\(host)]" : host
        let origin = "https://" + name + (destinationPort == 443 ? "" : ":\(destinationPort)")
        if target == "*" { return origin }
        return origin + (target.hasPrefix("/") ? "" : "/") + target
    }
}
