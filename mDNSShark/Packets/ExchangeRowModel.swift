// mDNSShark/Packets/ExchangeRowModel.swift
import Foundation
import HTTPExchange

/// The texts of one request and its response, for the list row and the detail screen.
struct ExchangeRowModel: Equatable, Sendable {
    enum Tone: Equatable, Sendable { case good, caution, bad, neutral }

    let method: String?
    /// Host and target, without "https://".
    let address: String
    let status: String
    let tone: Tone
    /// The response's true size, also when its body was not recorded.
    let size: String?
    let time: String
    let isUnverified: Bool

    init(record: HTTPExchangeRecord) {
        method = record.request?.method
        let url = record.url ?? record.host
        address = url.hasPrefix("https://") ? String(url.dropFirst(8)) : url
        (status, tone) = Self.status(of: record)
        size = record.response.map { BodyPresentation.size($0.bodyLength) }
        time = record.startedAt.formatted(.dateTime.hour(.twoDigits(amPM: .omitted)).minute(.twoDigits).second(.twoDigits))
        // A failed connection was never verified either; its status already says so.
        isUnverified = !record.upstreamVerified && record.request != nil
    }

    var accessibilityLabel: String {
        [method, address, "status \(status)", size, time, isUnverified ? "certificate not verified" : nil]
            .compactMap { $0 }.joined(separator: ", ")
    }

    private static func status(of record: HTTPExchangeRecord) -> (String, Tone) {
        if let status = record.response?.status {
            switch status {
            case ..<300: return ("\(status)", .good)
            case ..<500: return ("\(status)", .caution)
            default: return ("\(status)", .bad)
            }
        }
        if case .failed = record.closeReason { return ("failed", .bad) }
        switch record.protocolNote {
        case .notHTTP1: return ("not HTTP/1.1", .neutral)
        case .http2Preface: return ("HTTP/2", .neutral)
        case .websocketUpgrade: return ("WebSocket", .neutral)
        case .headTooLarge: return ("headers too large", .neutral)
        case .framingError: return ("unreadable", .neutral)
        case nil: break
        }
        switch record.closeReason {
        case nil: return ("pending", .neutral)
        case .capExceeded: return ("not recorded", .neutral)
        default: return ("no response", .caution)
        }
    }
}

extension HTTPExchangeRecord {
    /// Why there is no request or response to read, in plain words; nil for an ordinary exchange.
    var explanation: String? {
        if case .failed(let reason) = closeReason {
            if request == nil {
                return "TLS handshake failed for \(host). Apps that pin their certificate refuse any inspecting proxy; this is expected. Add the host to the Bypass List so it works during capture. (\(reason))"
            }
            return "The connection failed: \(reason)"
        }
        switch protocolNote {
        case .notHTTP1: return "This connection does not use HTTP/1.1, so its content is not shown as requests."
        case .http2Preface: return "This connection uses HTTP/2, which is not read yet."
        case .websocketUpgrade: return "The connection became a WebSocket. Its messages are not recorded."
        case .headTooLarge: return "The headers were too large to record."
        case .framingError: return "The message did not follow HTTP/1.1, so recording stopped for this connection."
        case nil: break
        }
        if case .capExceeded = closeReason { return "Recording stopped: the capture fell behind." }
        guard request != nil, response == nil else { return nil }
        return closeReason == nil ? "No response yet when this was recorded." : "The connection closed before a response arrived."
    }
}

/// The TLS Bypass List as a rule: a listed domain covers its subdomains.
enum BypassRule {
    static func covers(_ host: String, in list: [String]) -> Bool {
        let host = host.lowercased()
        return list.contains { host == $0.lowercased() || host.hasSuffix("." + $0.lowercased()) }
    }

    static func adding(_ host: String, to list: [String]) -> [String] { covers(host, in: list) ? list : list + [host.lowercased()] }
}
