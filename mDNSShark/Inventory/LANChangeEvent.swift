import Foundation

enum LANChangeKind: String, Codable, CaseIterable {
    case firstSeen, returned, notSeen, portsChanged, certificateChanged
}

/// One difference between a scan and the ones before it.
struct LANChangeEvent: Codable, Equatable, Identifiable {
    var id = UUID()
    var kind: LANChangeKind
    var recordID: UUID
    /// The name at the time of the scan, for display only.
    var name: String
    var ip: String?
    /// When a device that did not answer was last heard.
    var lastSeen: Date?
    var opened: [Int]?
    var closed: [Int]?
    var port: Int?
    var previousSHA256: String?
    var currentSHA256: String?
    /// Whether the certificate's name or issuer changed too; nil when the earlier one was stored without them.
    var identityChanged: Bool?
}

/// What one scan found, kept so the next scan has something to be compared with.
struct LANScanEntry: Equatable {
    var startedAt: Date
    var updatedAt: Date
    var network: LANNetwork
    var wifi: WiFiNetwork?
    /// A shortened scan, which never counts for who is new, missing or back.
    var isShort = false
    /// Saved devices that answered and were identified by more than an address.
    var bound: [UUID]
    /// Every saved device this scan may have shown in some form; none of these is "not seen".
    var seen: [UUID]
    var snapshots: [UUID: LANProbeSnapshot]
    var events: [LANChangeEvent]

    /// True when a later scan can tell whether it ran on this same network.
    var hasAnchor: Bool { network.knownGatewayMAC != nil || !network.gatewayUDNs.isEmpty || wifi != nil }

    func isAnchored(to other: LANScanEntry) -> Bool { LANMatcher.anchored(network, wifi, other.network, other.wifi) }

    /// Moves everything about the records in `map` to the record each one maps to, which keeps its own probe answers.
    mutating func remapRecords(_ map: [UUID: UUID]) {
        func moved(_ ids: [UUID]) -> [UUID] {
            var seen = Set<UUID>()
            return ids.map { map[$0] ?? $0 }.filter { seen.insert($0).inserted }
        }
        bound = moved(bound)
        seen = moved(seen)
        for (old, new) in map {
            guard let snapshot = snapshots.removeValue(forKey: old), snapshots[new] == nil else { continue }
            snapshots[new] = snapshot
        }
        for index in events.indices { events[index].recordID = map[events[index].recordID] ?? events[index].recordID }
    }

    /// Drops everything about records that `keep` refuses.
    mutating func filterRecords(_ keep: (UUID) -> Bool) {
        bound.removeAll { !keep($0) }
        seen.removeAll { !keep($0) }
        snapshots = snapshots.filter { keep($0.key) }
        events.removeAll { !keep($0.recordID) }
    }
}

extension LANScanEntry: Codable {
    private enum CodingKeys: String, CodingKey { case startedAt, updatedAt, network, wifi, isShort, bound, seen, snapshots, events }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        startedAt = try c.decode(Date.self, forKey: .startedAt)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? startedAt
        network = try c.decode(LANNetwork.self, forKey: .network)
        wifi = try c.decodeIfPresent(WiFiNetwork.self, forKey: .wifi)
        isShort = try c.decodeIfPresent(Bool.self, forKey: .isShort) ?? false
        bound = try c.decodeIfPresent([UUID].self, forKey: .bound) ?? []
        seen = try c.decodeIfPresent([UUID].self, forKey: .seen) ?? []
        let named = try c.decodeIfPresent([String: LANProbeSnapshot].self, forKey: .snapshots) ?? [:]
        snapshots = Dictionary(named.compactMap { key, value in UUID(uuidString: key).map { ($0, value) } }, uniquingKeysWith: { first, _ in first })
        events = try c.decodeIfPresent([LANChangeEvent].self, forKey: .events) ?? []
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(startedAt, forKey: .startedAt)
        try c.encode(updatedAt, forKey: .updatedAt)
        try c.encode(network, forKey: .network)
        try c.encodeIfPresent(wifi, forKey: .wifi)
        if isShort { try c.encode(true, forKey: .isShort) }
        try c.encode(bound, forKey: .bound)
        try c.encode(seen, forKey: .seen)
        // Text keys make this a JSON object; UUID keys would be written as one flat list.
        try c.encode(Dictionary(uniqueKeysWithValues: snapshots.map { ($0.key.uuidString, $0.value) }), forKey: .snapshots)
        try c.encode(events, forKey: .events)
    }
}
