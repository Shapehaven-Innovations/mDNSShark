// mDNSShark/Analysis/DNSTimings.swift
import Foundation

/// One DNS message between this phone and a server. mDNS is left out.
struct DNSEvent: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case query
        case answer(code: Int)
        /// A reply the tunnel wrote itself; no server was asked.
        case localAnswer
    }

    let kind: Kind
    let id: Int
    let clientPort: Int
    let server: String
    let name: String
    let type: String
    let at: Date
}

extension DNSEvent {
    init?(_ packet: PacketModel) {
        guard packet.protocolName == "DNS", let source = packet.sourcePort, let destination = packet.destinationPort else { return nil }
        let bytes = HexDump.bytes(stored: packet.hexDump)
        guard let payload = PacketLayout(bytes)?.payload(bytes), let message = DNSMessage(Array(payload)) else { return nil }
        // A packet going the wrong way for its message is no lookup of this phone.
        guard message.isResponse == (packet.direction == .inbound) else { return nil }
        kind = !message.isResponse ? .query : packet.isLocalDNSAnswer ? .localAnswer : .answer(code: message.responseCode)
        id = message.id
        clientPort = message.isResponse ? destination : source
        server = packet.remoteIP
        name = message.question?.name ?? ""
        type = message.question?.type ?? ""
        at = packet.timestamp
    }
}

/// How fast DNS servers answered in one capture, and what failed. Events are added in capture order.
struct DNSTimings: Equatable {
    struct Lookup: Equatable {
        let name: String, type: String, server: String
        let at: Date
        let seconds: TimeInterval
    }

    struct Server: Equatable, Identifiable {
        var id: String { address }
        let address: String
        let queries: Int
        /// Nil when the server answered nothing.
        let median: TimeInterval?
    }

    struct Failure: Equatable {
        /// For example NXDOMAIN.
        let name: String, code: String
        let count: Int
    }

    static let maxSlowest = 20
    /// A query without an answer counts as unanswered after this long.
    static let answerWait: TimeInterval = 5

    private struct Key: Hashable {
        let id: Int, clientPort: Int
        let server: String
    }

    private struct FailureKey: Hashable { let name: String, code: Int }

    /// Every query sent to a server; a retry of the same query is not a new one.
    private(set) var queries = 0
    private(set) var failed = 0
    /// Slowest first, at most `maxSlowest`.
    private(set) var slowest: [Lookup] = []
    private var waiting: [Key: DNSEvent] = [:]
    /// Queries whose ID was used again for another question before an answer came.
    private var abandoned = 0
    private var latest: Date?
    /// Each list stays sorted.
    private var times: [TimeInterval] = []
    private var serverTimes: [String: [TimeInterval]] = [:]
    private var serverQueries: [String: Int] = [:]
    private var failureCounts: [FailureKey: Int] = [:]

    var median: TimeInterval? { Self.median(times) }

    /// Measured against the capture's last DNS message, so a query sent just before the end is not called unanswered.
    func unanswered(at end: Date? = nil) -> Int {
        guard let end = [end, latest].compactMap({ $0 }).max() else { return 0 }
        return abandoned + waiting.values.filter { end.timeIntervalSince($0.at) >= Self.answerWait }.count
    }

    /// Most queries first.
    var servers: [Server] {
        serverQueries.filter { $0.value > 0 }
            .map { Server(address: $0.key, queries: $0.value, median: Self.median(serverTimes[$0.key] ?? [])) }
            .sorted { ($0.queries, $1.address) > ($1.queries, $0.address) }
    }

    /// Most frequent first.
    var failures: [Failure] {
        failureCounts.map { Failure(name: $0.key.name, code: DNSMessage.codeName($0.key.code), count: $0.value) }
            .sorted { ($0.count, $1.name, $1.code) > ($1.count, $0.name, $0.code) }
    }

    mutating func add(_ events: [DNSEvent]) { events.forEach { add($0) } }

    mutating func add(_ event: DNSEvent) {
        latest = max(latest ?? event.at, event.at)
        let key = Key(id: event.id, clientPort: event.clientPort, server: event.server)
        switch event.kind {
        case .query:
            if let earlier = waiting[key] {
                // The time runs from the first try.
                if earlier.asksTheSame(as: event) { return }
                abandoned += 1
            }
            waiting[key] = event
            queries += 1
            serverQueries[event.server, default: 0] += 1
        case .localAnswer:
            guard let query = answered(event, key) else { return }
            queries -= 1
            serverQueries[query.server, default: 0] -= 1
        case .answer(let code):
            guard let query = answered(event, key) else { return }
            let seconds = max(0, event.at.timeIntervalSince(query.at))
            Self.insert(seconds, into: &times)
            Self.insert(seconds, into: &serverTimes[query.server, default: []])
            if code != 0 {
                failed += 1
                failureCounts[FailureKey(name: query.name.lowercased(), code: code), default: 0] += 1
            }
            let place = slowest.firstIndex { $0.seconds < seconds } ?? slowest.count
            guard place < Self.maxSlowest else { return }
            slowest.insert(Lookup(name: query.name, type: query.type, server: query.server, at: query.at, seconds: seconds), at: place)
            if slowest.count > Self.maxSlowest { slowest.removeLast() }
        }
    }

    /// The query this reply belongs to. A server may leave the question out of an error reply.
    private mutating func answered(_ reply: DNSEvent, _ key: Key) -> DNSEvent? {
        guard let query = waiting[key], reply.name.isEmpty || query.asksTheSame(as: reply) else { return nil }
        waiting[key] = nil
        return query
    }

    private static func insert(_ value: TimeInterval, into sorted: inout [TimeInterval]) {
        var low = 0, high = sorted.count
        while low < high {
            let middle = (low + high) / 2
            if sorted[middle] < value { low = middle + 1 } else { high = middle }
        }
        sorted.insert(value, at: low)
    }

    private static func median(_ sorted: [TimeInterval]) -> TimeInterval? {
        guard !sorted.isEmpty else { return nil }
        let middle = sorted.count / 2
        return sorted.count.isMultiple(of: 2) ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle]
    }
}

private extension DNSEvent {
    func asksTheSame(as other: DNSEvent) -> Bool { type == other.type && name.lowercased() == other.name.lowercased() }
}
