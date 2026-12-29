// mDNSShark/Requests/RequestModel.swift
import Foundation

struct HeaderField: Codable, Equatable, Identifiable, Sendable {
    var id = UUID()
    var name: String
    var value: String
    var enabled = true
}

enum RequestOrigin: Codable, Equatable, Sendable {
    case manual, device(ip: String, port: Int), capture(exchangeID: UUID), curl, redirect(from: UUID)
}

struct RequestDraft: Codable, Equatable, Identifiable, Sendable {
    var id = UUID()
    var name: String?
    var method: String
    /// As typed; only a query row edit rewrites part of it.
    var url: String
    var headers: [HeaderField] = []
    var body: String?
    /// Query rows the user turned off, as typed; the URL has no place for them.
    var turnedOffQuery: [String]?
    /// The saved request this one was opened from.
    var savedID: UUID?
    /// What could not be taken over from where the request came from.
    var note: String?
    var origin: RequestOrigin = .manual
    var createdAt = Date()
    var updatedAt = Date()

    /// Whether both would show and send the same; ids, dates, notes and blank header rows do not count.
    func hasSameContent(as other: RequestDraft) -> Bool {
        func rows(_ draft: RequestDraft) -> [[String]] {
            draft.headers.filter { !$0.name.isEmpty || !$0.value.isEmpty }.map { [$0.name, $0.value, $0.enabled ? "on" : "off"] }
        }
        return method == other.method && url == other.url && body == other.body && turnedOffQuery == other.turnedOffQuery && rows(self) == rows(other)
    }
}

/// Seconds; a part that did not happen, such as DNS for an IP address, is nil.
struct ResponseTiming: Codable, Equatable, Sendable {
    var total: TimeInterval?
    var dns: TimeInterval?
    var connect: TimeInterval?
    var tls: TimeInterval?
    var firstByte: TimeInterval?
}

struct ResponseRecord: Codable, Equatable, Sendable {
    var status: Int
    /// As iOS names it, for example "http/1.1" or "h2".
    var httpVersion: String?
    /// Sorted by name; iOS has already merged duplicates.
    var headers: [HeaderField]
    /// The first bytes, up to the sender's cap; `bodyLength` counts all of them after decoding, nil when unknown.
    var body: Data?
    var bodyLength: Int?
    var bodyTruncated: Bool
    /// Empty when iOS reported no metrics.
    var asSentHeaders: [HeaderField]
    var timing: ResponseTiming
    var serverCertificateSHA256: String?
    var finishedAt: Date
}

struct HistoryEntry: Codable, Equatable, Identifiable, Sendable {
    let id: UUID
    let sentAt: Date
    let request: RequestDraft
    /// Header names a followed redirect left behind.
    let withheld: [String]
    var response: ResponseRecord?
    let error: String?
    let captureStopped: Bool
}
