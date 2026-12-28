import Foundation
@testable import HTTPExchange

func bytes(_ text: String) -> Data { Data(text.utf8) }

/// The same bytes as a slice whose startIndex is not zero, the shape network buffers often have.
func offsetSlice(_ data: Data) -> Data { (Data([1, 2, 3]) + data).dropFirst(3) }

func fields(_ pairs: [(String, String)]) -> [HTTPHeaderField] {
    pairs.map { HTTPHeaderField(name: $0.0, value: $0.1) }
}

func requestMessage(_ method: String = "GET", _ target: String = "/", headers: [(String, String)] = [],
                    body: Data? = Data(), bodyLength: Int? = nil, truncated: Bool = false) -> HTTPMessageRecord {
    HTTPMessageRecord(startLine: .request(method: method, target: target, version: "HTTP/1.1"), headers: fields(headers),
                      body: body, bodyLength: bodyLength ?? body?.count ?? 0, bodyTruncated: truncated, complete: true)
}

func responseMessage(_ status: Int = 200, _ reason: String = "OK", headers: [(String, String)] = [],
                     body: Data? = Data(), bodyLength: Int? = nil, truncated: Bool = false) -> HTTPMessageRecord {
    HTTPMessageRecord(startLine: .response(status: status, reason: reason, version: "HTTP/1.1"), headers: fields(headers),
                      body: body, bodyLength: bodyLength ?? body?.count ?? 0, bodyTruncated: truncated, complete: true)
}

let fixtureStart = Date(timeIntervalSince1970: 1_700_000_000.123)

func exchange(host: String = "api.example.com", port: UInt16 = 443, request: HTTPMessageRecord? = requestMessage(),
              response: HTTPMessageRecord? = responseMessage(), timing: ExchangeTiming = ExchangeTiming(),
              closeReason: CloseReason? = nil) -> HTTPExchangeRecord {
    HTTPExchangeRecord(sessionNumber: 7, indexInSession: 0, host: host, destinationIP: "203.0.113.5", destinationPort: port,
                       upstreamVerified: true, startedAt: fixtureStart, request: request, response: response,
                       timing: timing, closeReason: closeReason)
}

/// SplitMix64, so random tests repeat exactly.
struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
