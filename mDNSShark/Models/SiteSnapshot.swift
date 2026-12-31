// mDNSShark/Models/SiteSnapshot.swift
// Shared into the PacketTunnel target (pbxproj exception set), which writes it to sites.json.
import Foundation

/// The sites one capture contacted.
struct SiteSnapshot: Codable, Equatable, Sendable {
    static let currentSchema = 1

    var schemaVersion = SiteSnapshot.currentSchema
    var captureStart: Date
    var writtenAt: Date
    var sites: [SiteEntry]
    /// Attempts left out because too many connections were open; a retry counts again.
    var droppedFlows: Int
    var sitesTruncated: Bool

    static func fileURL(in container: URL) -> URL { container.appendingPathComponent("sites.json") }
}

struct SiteEntry: Codable, Equatable, Identifiable, Sendable {
    enum NameSource: Codable, Equatable, Sendable {
        case sni, dns
        /// No single name is known. The names that resolved to the address, as received, at most four.
        case address(names: [String])
    }

    static let maxAddresses = 8
    static let maxPorts = 8

    var id: String { key }
    /// The host name, or the address when no single name is known.
    var key: String
    var nameSource: NameSource
    var addresses: [String]
    var ports: [UInt16]
    var connections = 0
    /// How many of the connections got this name from a DNS answer only.
    var dnsNamedConnections = 0
    var bytesOut: Int64 = 0
    var bytesIn: Int64 = 0
    var firstSeen: Date
    var lastSeen: Date
    /// The latest connection starts, for the repeat rule.
    var recentStarts: [Date] = []

    // Optional, because a file from an older version has none of these.
    /// Milliseconds of the latest TCP handshakes, oldest first.
    var roundTrips: [Int]?
    /// All measured handshakes, also those no longer in `roundTrips`.
    var measuredConnections: Int?
    /// Connections that were refused, reset by the server or never answered.
    var failedConnections: Int?

    static let maxRoundTrips = 100

    mutating func add(roundTrip: Int) {
        roundTrips = ((roundTrips ?? []) + [roundTrip]).suffix(Self.maxRoundTrips)
        measuredConnections = (measuredConnections ?? 0) + 1
    }
}
