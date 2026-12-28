import Foundation

/// Compares one scan with the stored ones. Pure, and safe to run again for the same scan as late answers arrive.
enum LANChangeDiff {
    /// One scan as the inventory settled it.
    struct Scan {
        var startedAt: Date
        var network: LANNetwork
        var wifi: WiFiNetwork?
        var observations: [LANObservation]
        /// What each row was finally bound to, after rows that kept an earlier binding.
        var bindings: [UUID: LANBinding]
        var ambiguousCandidates: [UUID: [UUID]] = [:]
    }

    /// Fewer answers than this may only mean the network was down, so nothing is called "not seen".
    static let minimumAnswers = 2

    static func entry(for scan: Scan, records: [LANRecord], history: [LANScanEntry], now: Date = Date()) -> LANScanEntry {
        let byID = Dictionary(records.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        func tracked(_ id: UUID) -> LANRecord? { byID[id].flatMap { $0.isAddressEntry || $0.ownPhone == true ? nil : $0 } }

        var bound = Set<UUID>()
        var snapshots: [UUID: LANProbeSnapshot] = [:]
        for o in scan.observations where o.settled && o.answered && !o.isOwnPhone {
            guard case .record(let id)? = scan.bindings[o.rowID], tracked(id) != nil else { continue }
            bound.insert(id)
            if let probed = o.probed { snapshots[id] = snapshots[id].map { union($0, probed) } ?? probed }
        }
        var seen = bound.union(scan.ambiguousCandidates.values.joined())
        for binding in scan.bindings.values {
            switch binding {
            case .record(let id), .held(let id): seen.insert(id)
            case .ambiguous, .unmatched: break
            }
        }

        func sorted(_ ids: Set<UUID>) -> [UUID] { ids.filter { byID[$0] != nil }.sorted { $0.uuidString < $1.uuidString } }
        var entry = LANScanEntry(startedAt: scan.startedAt, updatedAt: now, network: scan.network, wifi: scan.wifi,
                                 bound: sorted(bound), seen: sorted(seen), snapshots: snapshots, events: [])
        let earlier = history.filter { $0.startedAt < scan.startedAt }
        let events = presence(entry, seen: seen, earlier: earlier, tracked: tracked)
            + entry.bound.flatMap { id in tracked(id).map { probeChanges($0, entry, earlier: earlier) } ?? [] }
        entry.events = ordered(events, reusing: history.first { $0.startedAt == scan.startedAt }?.events ?? [])
        return entry
    }

    // MARK: presence

    private static func presence(_ entry: LANScanEntry, seen: Set<UUID>, earlier: [LANScanEntry], tracked: (UUID) -> LANRecord?) -> [LANChangeEvent] {
        let anchored = earlier.filter { $0.isAnchored(to: entry) }
        // The first scan of a network has nothing to be compared with, so its devices are not "new".
        let knownNetwork = earlier.contains { LANMatcher.compatible($0.network, entry.network) && !differentWiFi($0, entry) }
        var events: [LANChangeEvent] = []
        for id in entry.bound {
            guard let record = tracked(id) else { continue }
            if record.firstSeen >= entry.startedAt {
                if knownNetwork { events.append(event(.firstSeen, record)) }
            } else if anchored.last(where: { e in e.events.contains { $0.recordID == id } })?.events.last(where: { $0.recordID == id })?.kind == .notSeen {
                events.append(event(.returned, record))
            }
        }
        if entry.bound.count >= minimumAnswers, let previous = anchored.last {
            for id in previous.bound where !seen.contains(id) {
                guard let record = tracked(id) else { continue }
                var missing = event(.notSeen, record)
                missing.lastSeen = record.lastSeen
                events.append(missing)
            }
        }
        return events
    }

    /// True only when both names are known; a missing one says nothing.
    private static func differentWiFi(_ a: LANScanEntry, _ b: LANScanEntry) -> Bool {
        guard let x = a.wifi?.ssid, let y = b.wifi?.ssid else { return false }
        return x != y && !a.isAnchored(to: b)
    }

    // MARK: ports and certificates

    /// Compares a device with its own last useful probe, so the network needs no router ID here.
    private static func probeChanges(_ record: LANRecord, _ entry: LANScanEntry, earlier: [LANScanEntry]) -> [LANChangeEvent] {
        guard let current = entry.snapshots[record.id] else { return [] }
        let past = earlier.reversed().lazy.filter { LANMatcher.compatible($0.network, entry.network) }.compactMap { $0.snapshots[record.id] }
        var events: [LANChangeEvent] = []
        // A probe that got no TCP answer (a sleeping device) is no baseline: every port would seem to open when it wakes.
        if current.tcpAnswered, let previous = past.first(where: \.tcpAnswered) {
            let open = Set(current.open), before = Set(previous.open)
            let opened = open.subtracting(before).intersection(previous.probedPorts).sorted()
            let closed = before.subtracting(open).intersection(current.probedPorts).sorted()
            if !opened.isEmpty || !closed.isEmpty {
                var changed = event(.portsChanged, record)
                changed.opened = opened
                changed.closed = closed
                events.append(changed)
            }
        }
        for (port, hash) in current.certificates.sorted(by: { $0.key < $1.key }) {
            guard let previous = past.compactMap({ $0.certificates[port] }).first, previous != hash else { continue }
            var changed = event(.certificateChanged, record)
            changed.port = port
            changed.previousSHA256 = previous
            changed.currentSHA256 = hash
            events.append(changed)
        }
        return events
    }

    private static func union(_ a: LANProbeSnapshot, _ b: LANProbeSnapshot) -> LANProbeSnapshot {
        LANProbeSnapshot(open: Set(a.open).union(b.open).sorted(), probedPorts: Set(a.probedPorts).union(b.probedPorts).sorted(),
                         certificates: a.certificates.merging(b.certificates) { first, _ in first }, tcpAnswered: a.tcpAnswered || b.tcpAnswered)
    }

    // MARK: events

    private static func event(_ kind: LANChangeKind, _ record: LANRecord) -> LANChangeEvent {
        LANChangeEvent(kind: kind, recordID: record.id, name: record.offlineTitle, ip: record.lastObserved.ip)
    }

    /// In kind order, then by name. An event the last pass already had keeps its id, so its row does not blink.
    private static func ordered(_ events: [LANChangeEvent], reusing old: [LANChangeEvent]) -> [LANChangeEvent] {
        let kinds = LANChangeKind.allCases
        func rank(_ e: LANChangeEvent) -> (Int, String, String, Int) {
            (kinds.firstIndex(of: e.kind) ?? 0, e.name.lowercased(), e.recordID.uuidString, e.port ?? 0)
        }
        return events.sorted { rank($0) < rank($1) }.map { event in
            var event = event
            if let same = old.first(where: { $0.kind == event.kind && $0.recordID == event.recordID && $0.port == event.port }) { event.id = same.id }
            return event
        }
    }
}
