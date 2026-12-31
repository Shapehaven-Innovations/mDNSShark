// mDNSShark/Analysis/ConnectionStats.swift
import Foundation

/// The TCP connections of one capture, as iOS measured them. This app's own scan is left out.
struct ConnectionStats: Codable, Equatable {
    struct Failure: Equatable, Hashable {
        /// The site with its port, for example "example.com:443", or the address when the name is not known.
        let target: String
        let kind: ConnectionEvent.Kind
        var count = 0
    }

    private struct FailureKey: Codable, Hashable {
        let target: String
        let kind: ConnectionEvent.Kind
    }

    private(set) var opened = 0
    private(set) var refused = 0
    private(set) var reset = 0
    private(set) var noAnswer = 0
    /// Of connections that ended.
    private(set) var bytesSent: Int64 = 0
    /// Part of `bytesSent`.
    private(set) var bytesRetransmitted: Int64 = 0
    /// Connections per round trip in milliseconds.
    private var roundTrips: [Int: Int] = [:]
    private var failureCounts: [FailureKey: Int] = [:]

    var isEmpty: Bool { opened + refused + reset + noAnswer == 0 }

    /// Seconds.
    var medianRoundTrip: TimeInterval? {
        let total = roundTrips.values.reduce(0, +)
        guard total > 0 else { return nil }
        let sorted = roundTrips.sorted { $0.key < $1.key }
        func value(at place: Int) -> Int {
            var passed = 0
            for (milliseconds, count) in sorted {
                passed += count
                if place < passed { return milliseconds }
            }
            return 0
        }
        return Double(value(at: (total - 1) / 2) + value(at: total / 2)) / 2000
    }

    /// Most frequent first.
    var failures: [Failure] {
        failureCounts.map { Failure(target: $0.key.target, kind: $0.key.kind, count: $0.value) }
            .sorted { ($0.count, $1.target, $1.kind.rawValue) > ($1.count, $0.target, $0.kind.rawValue) }
    }

    mutating func add(_ events: [ConnectionEvent], ownScan: ScanTrafficFilter? = nil) {
        for event in events
        where ownScan?.hides(ip: event.address, port: Int(event.port), localPort: Int(event.devicePort), at: event.startedAt) != true {
            add(event)
        }
    }

    private mutating func add(_ event: ConnectionEvent) {
        switch event.kind {
        case .opened:
            opened += 1
            if let milliseconds = event.roundTrip { roundTrips[milliseconds, default: 0] += 1 }
            return
        case .finished:
            bytesSent += event.sent ?? 0
            bytesRetransmitted += event.retransmitted ?? 0
            return
        case .refused: refused += 1
        case .reset: reset += 1
        case .noAnswer: noAnswer += 1
        }
        failureCounts[FailureKey(target: "\(event.name ?? event.address):\(event.port)", kind: event.kind), default: 0] += 1
    }
}

/// The totals up to a place in connections.log. Kept in a file, because after a relaunch the app no longer knows
/// which connections were its own scan and could not leave them out again.
struct SavedConnectionStats: Codable {
    var captureStart: Date
    var offset: UInt64
    var stats: ConnectionStats

    static func fileURL(in container: URL) -> URL { container.appendingPathComponent("connection-stats.json") }

    /// Nil when the file belongs to another capture.
    static func load(in container: URL) -> SavedConnectionStats? {
        guard let data = try? Data(contentsOf: fileURL(in: container)), let saved = try? JSONDecoder().decode(Self.self, from: data),
              let start = CaptureFileProtection.captureStart(in: container), abs(start.timeIntervalSince(saved.captureStart)) < 2 else { return nil }
        return saved
    }

    static func save(_ stats: ConnectionStats, offset: UInt64, in container: URL) {
        guard let start = CaptureFileProtection.captureStart(in: container),
              let data = try? JSONEncoder().encode(Self(captureStart: start, offset: offset, stats: stats)) else { return }
        CaptureFileProtection.writeProtected(data, to: fileURL(in: container))
    }
}
