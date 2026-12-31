// mDNSShark/Models/ConnectionEvent.swift
// Shared into the PacketTunnel target (pbxproj exception set), which writes one line per event to connections.log.
import Foundation

/// What iOS reported about one TCP connection between this phone and a server.
struct ConnectionEvent: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        case opened, refused, noAnswer, reset
        /// An opened connection ended; carries the bytes it sent.
        case finished
    }

    var kind: Kind
    var address: String
    var port: UInt16
    /// The port of the app's own connection, which tells this app's scan from other traffic.
    var devicePort: UInt16
    var startedAt: Date
    /// The site or DNS name, when there is exactly one.
    var name: String?
    /// Milliseconds of the TCP handshake.
    var roundTrip: Int?
    var sent: Int64?
    /// Part of `sent`.
    var retransmitted: Int64?

    static func fileURL(in container: URL) -> URL { container.appendingPathComponent("connections.log") }
}
