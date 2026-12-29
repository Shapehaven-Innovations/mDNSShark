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
    var origin: RequestOrigin = .manual
    var createdAt = Date()
    var updatedAt = Date()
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
    let response: ResponseRecord?
    let error: String?
    let captureStopped: Bool
}
