import Foundation
import DeviceFingerprint

/// The session's peripheral rows. Pure value type; the view model owns one and publishes it.
struct BLEPeripheralSet: Equatable {
    private(set) var peripherals: [BLEPeripheral] = []
    private let parser: BLEAdvertisementParser
    /// False when no row can be one that only the system told about, so a frame need not look for one.
    private var mayHaveSystemRows = false

    init(parser: BLEAdvertisementParser = BLEAdvertisementParser()) { self.parser = parser }

    static func == (a: BLEPeripheralSet, b: BLEPeripheralSet) -> Bool { a.peripherals == b.peripherals }

    /// What one sighting did to the rows, so the view model can move its per-row bookkeeping.
    struct IngestResult {
        /// The row that now holds the sighting's identifier.
        var rowID: UUID
        /// A row split off because two identifiers of one row were heard at the same time, with when it was last heard.
        var splitOff: (rowID: UUID, identifier: UUID, lastSeen: Date)?
        /// A row removed because it turned out to be `rowID` under a new identifier.
        var absorbed: UUID?
        /// The identifiers the removed row held.
        var absorbedIdentifiers: Set<UUID> = []
        /// A row the system told about, removed because its device turned out to be `rowID`.
        var absorbedSystem: UUID?
    }

    /// CoreBluetooth reports 127 when no RSSI is available; anything above this is no reading.
    static let maxValidRSSI = 20
    /// The value a new row gets when its first sighting has no reading, so it sorts last and reads Far.
    static let noReadingFloor = -127
    /// An older identifier still heard this long after a newer one joined means two devices, not a rotation.
    static let splitGrace: TimeInterval = 2
    /// How long a row must be silent before a same-fingerprint row born after it is folded into it.
    static let quietThreshold: TimeInterval = 10
    /// How long a sensor value or battery level stays shown while the device sends only other frames.
    static let readingLifetime: TimeInterval = 300

    /// `parsed` is this frame on its own; it alone decides which row the sighting belongs to.
    @discardableResult
    mutating func ingest(_ sighting: BLESighting, parsed: BLEParsedAdvertisement) -> IngestResult {
        var result = place(sighting, parsed: parsed)
        result.absorbedSystem = adoptSystemRow(into: result.rowID)
        return result
    }

    private mutating func place(_ sighting: BLESighting, parsed: BLEParsedAdvertisement) -> IngestResult {
        if let index = peripherals.firstIndex(where: { $0.identifierTraces[sighting.identifier] != nil }) {
            return updateHeldRow(at: index, sighting, parsed: parsed)
        }
        if let address = parsed.stableAddress, let index = peripherals.firstIndex(where: { $0.parsed.stableAddress == address }) {
            apply(sighting, parsed: parsed, to: &peripherals[index])
            return IngestResult(rowID: peripherals[index].id)
        }
        if let fingerprint = BLEFingerprint(parsed: parsed) {
            let same = peripherals.indices.filter {
                !peripherals[$0].isSystemOnly && peripherals[$0].matches(fingerprint, companies: parsed.companies.map(\.id)) && !Self.areDifferent(peripherals[$0].parsed, parsed)
            }
            if same.count == 1 {
                apply(sighting, parsed: parsed, to: &peripherals[same[0]])
                return IngestResult(rowID: peripherals[same[0]].id)
            }
        }
        let valid = sighting.rssi <= Self.maxValidRSSI
        var history = RSSIRingBuffer()
        if valid { history.append(sighting.rssi) }
        let rssi = valid ? sighting.rssi : Self.noReadingFloor
        var heard = BLEHeardElements()
        heard.add(sighting.fields, at: sighting.at)
        let row = BLEPeripheral(id: UUID(),
                                identifierTraces: [sighting.identifier: IdentifierTrace(joinedAt: sighting.at, lastSeen: sighting.at, lastRSSI: rssi, hadCompany: parsed.companyID != nil, address: parsed.stableAddress,
                                                                                          connectedAt: sighting.isConnected ? sighting.at : nil, hasAdvertised: !sighting.isConnected)],
                                parsed: parsed, fields: heard.fields, rssi: rssi, rssiHistory: history,
                                firstSeen: sighting.at, lastSeen: sighting.at, agingAnchor: sighting.at,
                                markedStale: false, savedID: nil, deviceInfo: nil, readState: .idle,
                                heard: [sighting.identifier: heard], allHeard: heard,
                                connectedAt: sighting.isConnected ? sighting.at : nil, signalAt: valid ? sighting.at : nil)
        peripherals.append(row)
        Self.noteReadings(parsed, at: sighting.at, on: &peripherals[peripherals.count - 1])
        return IngestResult(rowID: row.id)
    }

    /// Two known addresses that differ are two devices, whatever their names say.
    private static func areDifferent(_ a: BLEParsedAdvertisement, _ b: BLEParsedAdvertisement) -> Bool {
        guard let a = a.stableAddress, let b = b.stableAddress else { return false }
        return a != b
    }

    private static func noteReadings(_ parsed: BLEParsedAdvertisement, at date: Date, on row: inout BLEPeripheral) {
        if parsed.sensor != nil { row.sensorAt = date }
        for value in parsed.sensor?.values ?? [] { row.valuesAt[value.label] = date }
        if parsed.earbudBattery != nil { row.batteryAt = date }
    }

    /// Splits off the newest identifier when an older one is still heard, then absorbs a row whose name just arrived.
    private mutating func updateHeldRow(at index: Int, _ sighting: BLESighting, parsed: BLEParsedAdvertisement) -> IngestResult {
        let splitOff = splitNewest(from: index, sighting, parsed: parsed)
        let before = peripherals[index].fingerprint
        apply(sighting, parsed: parsed, to: &peripherals[index])
        let rowID = peripherals[index].id
        let held = peripherals[index].parsed
        var others = held.stableAddress == nil ? [] : peripherals.indices.filter { $0 != index && peripherals[$0].parsed.stableAddress == held.stableAddress }
        if others.isEmpty, before == nil, let after = peripherals[index].fingerprint {
            others = peripherals.indices.filter {
                $0 != index && !peripherals[$0].isSystemOnly && peripherals[$0].matches(after, companies: held.companies.map(\.id)) && !Self.areDifferent(peripherals[$0].parsed, held)
            }
        }
        guard others.count == 1 else { return IngestResult(rowID: rowID, splitOff: splitOff) }
        let donor = peripherals[index]
        let survivor = others[0]
        absorb(donor, into: &peripherals[survivor], rejoinAt: donor.firstSeen)
        let survivorID = peripherals[survivor].id
        peripherals.remove(at: index)
        return IngestResult(rowID: survivorID, splitOff: splitOff, absorbed: donor.id, absorbedIdentifiers: donor.identifiers)
    }

    /// In a function of its own, so the copy of the row is gone before the sighting changes the row in place.
    private mutating func splitNewest(from index: Int, _ sighting: BLESighting, parsed: BLEParsedAdvertisement) -> (rowID: UUID, identifier: UUID, lastSeen: Date)? {
        let row = peripherals[index]
        let address = parsed.stableAddress ?? row.identifierTraces[sighting.identifier]?.address
        if let newest = row.newestIdentifier, newest != sighting.identifier, let trace = row.identifierTraces[newest],
           sighting.at >= trace.joinedAt.addingTimeInterval(Self.splitGrace),
           // One address under two identifiers is one device.
           address == nil || address != trace.address,
           // Identifiers whose frames differ on carrying a company ID are two frame types of one device, not two devices.
           // One that only iOS listed has sent no frame to compare.
           !trace.hasAdvertised || row.identifierTraces[sighting.identifier]?.hadCompany == trace.hadCompany {
            var history = RSSIRingBuffer()
            if trace.lastRSSI != Self.noReadingFloor { history.append(trace.lastRSSI) }
            let heard = row.heard[newest] ?? BLEHeardElements()
            var off = BLEPeripheral(id: UUID(), identifierTraces: [newest: trace], parsed: row.parsed, fields: row.fields,
                                    rssi: trace.lastRSSI, rssiHistory: history, firstSeen: trace.joinedAt,
                                    lastSeen: trace.lastSeen, agingAnchor: trace.lastSeen, markedStale: row.markedStale,
                                    savedID: nil, deviceInfo: nil, readState: .idle, heard: [newest: heard],
                                    signalAt: trace.hasAdvertised ? trace.lastSeen : nil)
            peripherals[index].identifierTraces[newest] = nil
            peripherals[index].heard[newest] = nil
            rebuild(&off)
            rebuild(&peripherals[index])
            peripherals.append(off)
            return (off.id, newest, trace.lastSeen)
        }
        return nil
    }

    /// Folds a row born after a quiet same-fingerprint row went silent into that quiet row; returns removed -> survivor.
    @discardableResult
    mutating func reconcileQuietRows(now: Date, quiet: TimeInterval = BLEPeripheralSet.quietThreshold) -> [UUID: UUID] {
        var folded: [UUID: UUID] = [:]
        var i = 0
        while i < peripherals.count {
            let quietRow = peripherals[i]
            guard !quietRow.isSystemOnly, let fingerprint = quietRow.fingerprint, now.timeIntervalSince(quietRow.lastSeen) >= quiet else {
                i += 1
                continue
            }
            let bornAfter = quietRow.lastSeen.addingTimeInterval(-Self.splitGrace)
            let successors = peripherals.indices.filter {
                $0 != i && !peripherals[$0].isSystemOnly && peripherals[$0].matches(fingerprint, companies: quietRow.parsed.companies.map(\.id)) && peripherals[$0].firstSeen >= bornAfter
                    && !Self.areDifferent(peripherals[$0].parsed, quietRow.parsed)
            }
            guard let j = successors.min(by: { peripherals[$0].firstSeen < peripherals[$1].firstSeen }) else {
                i += 1
                continue
            }
            let donor = peripherals[j]
            absorb(donor, into: &peripherals[i], rejoinAt: nil)
            for (removed, survivor) in folded where survivor == donor.id { folded[removed] = quietRow.id }
            folded[donor.id] = quietRow.id
            peripherals.remove(at: j)
            if j < i { i -= 1 }
        }
        return folded
    }

    /// The survivor keeps its id, first sighting and saved entry and takes the donor's identifiers and latest state.
    private func absorb(_ donor: BLEPeripheral, into survivor: inout BLEPeripheral, rejoinAt: Date?) {
        let donorNewest = donor.newestIdentifier
        for (identifier, var trace) in donor.identifierTraces {
            if let rejoinAt { trace.joinedAt = rejoinAt }
            survivor.identifierTraces[identifier] = trace
        }
        survivor.heard.merge(donor.heard) { $1 }
        survivor.lastJoined = donorNewest ?? survivor.lastJoined
        survivor.lastSeen = donor.lastSeen
        survivor.agingAnchor = donor.agingAnchor
        survivor.rssi = donor.rssi
        survivor.rssiHistory = donor.rssiHistory
        survivor.allHeard = Self.union(survivor)
        let held = survivor.allHeard.assembled
        survivor.fields = held.fields
        var parsed = parser.parse(held)
        (parsed.sensor, parsed.earbudBattery, parsed.stableAddress) = (donor.parsed.sensor, donor.parsed.earbudBattery, donor.parsed.stableAddress)
        // The donor may still carry a value older than the survivor's.
        if parsed.sensor?.format == survivor.parsed.sensor?.format {
            let kept = Set(survivor.parsed.sensor?.values.map(\.label) ?? [])
            parsed.sensor?.values.removeAll { value in
                guard kept.contains(value.label), let mine = survivor.valuesAt[value.label], let theirs = donor.valuesAt[value.label] else { return false }
                return mine > theirs
            }
        }
        Self.keepReadings(of: survivor, in: &parsed, at: donor.lastSeen)
        survivor.parsed = parsed
        survivor.sensorAt = [survivor.sensorAt, donor.sensorAt].compactMap { $0 }.max()
        survivor.batteryAt = [survivor.batteryAt, donor.batteryAt].compactMap { $0 }.max()
        survivor.valuesAt.merge(donor.valuesAt, uniquingKeysWith: max)
        survivor.markedStale = donor.markedStale
        survivor.connectedAt = [survivor.connectedAt, donor.connectedAt].compactMap { $0 }.max()
        survivor.signalAt = [survivor.signalAt, donor.signalAt].compactMap { $0 }.max()
        survivor.system += donor.system.filter { !survivor.system.contains($0) }
        survivor.systemAt = survivor.systemAt ?? donor.systemAt
        survivor.savedID = survivor.savedID ?? donor.savedID
        survivor.deviceInfo = survivor.deviceInfo ?? donor.deviceInfo
        // A read running on the donor still finishes onto this row, so the row keeps showing it.
        if donor.readState == .reading { survivor.readState = .reading }
    }

    /// Reads the row again from what its identifiers sent. Done only after a split, so a frame costs the same however many there are.
    private func rebuild(_ row: inout BLEPeripheral) {
        row.allHeard = Self.union(row)
        let held = row.allHeard.assembled
        row.fields = held.fields
        row.parsed = parser.parse(held)
        // The values may be the other device's; the next frame brings its own.
        (row.parsed.sensor, row.parsed.earbudBattery) = (nil, nil)
        row.connectedAt = row.identifierTraces.values.compactMap(\.connectedAt).max()
    }

    private static func union(_ row: BLEPeripheral) -> BLEHeardElements {
        let order = row.identifierTraces.sorted { ($0.value.lastSeen, $0.key.uuidString) < ($1.value.lastSeen, $1.key.uuidString) }
        return order.reduce(into: BLEHeardElements()) { all, trace in row.heard[trace.key].map { all.merge($0) } }
    }

    /// Records the sighting on the row.
    private func apply(_ sighting: BLESighting, parsed: BLEParsedAdvertisement, to row: inout BLEPeripheral) {
        let valid = sighting.rssi <= Self.maxValidRSSI
        let frameHasCompany = parsed.companyID != nil
        let frame = parsed
        let elements = BLEHeardElements.elements(of: sighting.fields)
        row.heard[sighting.identifier, default: BLEHeardElements()].add(elements, at: sighting.at)
        var parsed = row.parsed
        if row.allHeard.add(elements, at: sighting.at) {
            let held = row.allHeard.assembled
            row.fields = held.fields
            // Most devices send everything in every frame, and then this frame is the whole row.
            parsed = row.allHeard.elements.count == elements.count ? frame : parser.parse(held)
        }
        // Old readings are wrong, not only old, so these come from the frame and then from what is recent.
        (parsed.sensor, parsed.earbudBattery, parsed.stableAddress) = (frame.sensor, frame.earbudBattery, frame.stableAddress)
        Self.keepReadings(of: row, in: &parsed, at: sighting.at)
        Self.noteReadings(frame, at: sighting.at, on: &row)
        if var trace = row.identifierTraces[sighting.identifier] {
            trace.lastSeen = sighting.at
            if valid { trace.lastRSSI = sighting.rssi }
            trace.hadCompany = trace.hadCompany || frameHasCompany
            trace.address = frame.stableAddress ?? trace.address
            if sighting.isConnected { trace.connectedAt = sighting.at } else { trace.hasAdvertised = true }
            row.identifierTraces[sighting.identifier] = trace
        } else {
            row.identifierTraces[sighting.identifier] = IdentifierTrace(joinedAt: sighting.at, lastSeen: sighting.at,
                                                                        lastRSSI: valid ? sighting.rssi : sighting.isConnected ? Self.noReadingFloor : row.rssi,
                                                                        hadCompany: frameHasCompany, address: frame.stableAddress,
                                                                        connectedAt: sighting.isConnected ? sighting.at : nil, hasAdvertised: !sighting.isConnected)
            row.lastJoined = sighting.identifier
        }
        row.parsed = parsed
        if valid {
            row.rssi = sighting.rssi
            row.rssiHistory.append(sighting.rssi)
            row.signalAt = sighting.at
        }
        if sighting.isConnected { row.connectedAt = sighting.at }
        row.lastSeen = sighting.at
        row.agingAnchor = sighting.at
        row.markedStale = false
    }

    /// Carries values the frame lacks over from the row while they are recent.
    private static func keepReadings(of row: BLEPeripheral, in parsed: inout BLEParsedAdvertisement, at date: Date) {
        func isRecent(_ heard: Date?) -> Bool { heard.map { date.timeIntervalSince($0) < readingLifetime } ?? false }
        if parsed.stableAddress == nil { parsed.stableAddress = row.parsed.stableAddress }
        if isRecent(row.sensorAt), var old = row.parsed.sensor {
            old.values.removeAll { !isRecent(row.valuesAt[$0.label] ?? row.sensorAt) }
            parsed.sensor = parsed.sensor?.merged(over: old) ?? old
        }
        if parsed.earbudBattery == nil, isRecent(row.batteryAt) { parsed.earbudBattery = row.parsed.earbudBattery }
    }

    // MARK: Connections

    /// Forgets which devices were connected, so one that left is not called connected, and dims every row.
    mutating func beginScan() {
        markAllStale()
        for i in peripherals.indices where peripherals[i].connectedAt != nil {
            peripherals[i].connectedAt = nil
            for (id, trace) in peripherals[i].identifierTraces where trace.connectedAt != nil { peripherals[i].identifierTraces[id]?.connectedAt = nil }
        }
    }

    /// Replaces what the system told before. A device with the name of one row heard in this scan joins it, any other has its own row.
    mutating func setSystemConnections(_ connections: [SystemConnection], at date: Date) -> (held: [UUID], removed: [UUID]) {
        for i in peripherals.indices where !peripherals[i].isSystemOnly { (peripherals[i].system, peripherals[i].systemAt) = ([], nil) }
        // One headset has a route for each profile; two controllers of one name are two devices.
        var groups: [[SystemConnection]] = []
        for connection in connections {
            if connection.kind == .audio, let i = groups.firstIndex(where: { $0[0].kind == .audio && Self.isSameName(Self.shown($0[0].name), Self.shown(connection.name)) }) {
                if !groups[i].contains(connection) { groups[i].append(connection) }
            } else {
                groups.append([connection])
            }
        }
        var held: [UUID] = []
        for group in groups {
            let rows = heardRows(named: group[0].name).filter { peripherals[$0].system.isEmpty }
            let name = Self.shown(group[0].name)
            let own = peripherals.firstIndex { $0.isSystemOnly && !held.contains($0.id) && $0.system.first?.kind == group[0].kind && Self.isSameName($0.parsed.displayName, name) }
            let index = rows.count == 1 ? rows[0] : own ?? appendSystemRow(named: group[0].name, at: date)
            (peripherals[index].system, peripherals[index].systemAt) = (group, date)
            if peripherals[index].isSystemOnly {
                (peripherals[index].lastSeen, peripherals[index].agingAnchor, peripherals[index].markedStale) = (date, date, false)
                peripherals[index].allHeard.add(BLEAdvertisementFields(cachedName: group[0].name), at: date)
            }
            held.append(peripherals[index].id)
        }
        let removed = peripherals.filter { $0.isSystemOnly && !held.contains($0.id) }.map(\.id)
        peripherals.removeAll { removed.contains($0.id) }
        mayHaveSystemRows = peripherals.contains { $0.isSystemOnly }
        return (held, removed)
    }

    private static func isSameName(_ a: String?, _ b: String) -> Bool { a.map(baseName)?.caseInsensitiveCompare(baseName(b)) == .orderedSame }

    /// A headset can put "LE-" before its name on the Low Energy side: "LE-Bose QC Ultra Headphones".
    private static func baseName(_ name: String) -> String {
        (name.hasPrefix("LE-") || name.hasPrefix("LE_")) && name.count > 3 ? String(name.dropFirst(3)) : name
    }

    /// The form in which rows hold a name. Made once per search, because a search compares it with every row.
    private static func shown(_ name: String) -> String { BLEDisplayName.sanitized(name) ?? name }

    /// The Low Energy rows of that name heard or listed since the scan began.
    private func heardRows(named name: String) -> [Int] {
        let name = Self.shown(name)
        return peripherals.indices.filter { !peripherals[$0].isSystemOnly && !peripherals[$0].markedStale && Self.isSameName(peripherals[$0].parsed.displayName, name) }
    }

    private mutating func appendSystemRow(named name: String, at date: Date) -> Int {
        var heard = BLEHeardElements()
        heard.add(BLEAdvertisementFields(cachedName: name), at: date)
        peripherals.append(BLEPeripheral(id: UUID(), identifierTraces: [:], parsed: parser.parse(heard), fields: heard.fields, rssi: Self.noReadingFloor, rssiHistory: RSSIRingBuffer(),
                                         firstSeen: date, lastSeen: date, agingAnchor: date, markedStale: false, savedID: nil, deviceInfo: nil, readState: .idle, allHeard: heard))
        return peripherals.count - 1
    }

    /// An audio device or controller that now advertises is one row with its advertisement.
    private mutating func adoptSystemRow(into id: UUID) -> UUID? {
        guard mayHaveSystemRows, let index = peripherals.firstIndex(where: { $0.id == id }), let name = peripherals[index].parsed.displayName,
              heardRows(named: name).count == 1 else { return nil }
        let own = peripherals.indices.filter { peripherals[$0].isSystemOnly && Self.isSameName(peripherals[$0].parsed.displayName, name) }
        guard own.count == 1 else { return nil }
        let donor = peripherals[own[0]]
        peripherals[index].system += donor.system
        peripherals[index].systemAt = donor.systemAt
        peripherals[index].savedID = peripherals[index].savedID ?? donor.savedID
        peripherals.remove(at: own[0])
        return donor.id
    }

    mutating func markAllStale() {
        for i in peripherals.indices { peripherals[i].markedStale = true }
    }

    /// Moves every aging anchor forward so time spent away from a scan does not age rows; `lastSeen` is untouched.
    mutating func shiftAging(by interval: TimeInterval) {
        for i in peripherals.indices { peripherals[i].agingAnchor = peripherals[i].agingAnchor.addingTimeInterval(interval) }
    }

    /// Removes expired rows that are not saved and returns their ids.
    mutating func pruneExpired(now: Date) -> [UUID] {
        let removed = peripherals.filter { $0.savedID == nil && $0.lifecycle(now: now) == .expired }.map(\.id)
        if !removed.isEmpty { peripherals.removeAll { removed.contains($0.id) } }
        return removed
    }

    /// Removes unsaved rows already dimmed by age (unseen for `BLELifecycle.dimAfter`) and returns their ids; saved rows stay.
    mutating func pruneDimmedUnsaved(now: Date) -> [UUID] {
        let removed = peripherals.filter { $0.savedID == nil && now.timeIntervalSince($0.agingAnchor) >= BLELifecycle.dimAfter }.map(\.id)
        if !removed.isEmpty { peripherals.removeAll { removed.contains($0.id) } }
        return removed
    }

    /// Removes one unsaved row; a device that is still advertising comes back with its next sighting.
    mutating func removeUnsaved(_ id: UUID) -> Bool {
        guard let i = peripherals.firstIndex(where: { $0.id == id && $0.savedID == nil }) else { return false }
        peripherals.remove(at: i)
        return true
    }

    /// Applies `body` to the row with this id, if it is still held.
    mutating func update(_ id: UUID, _ body: (inout BLEPeripheral) -> Void) {
        guard let i = peripherals.firstIndex(where: { $0.id == id }) else { return }
        body(&peripherals[i])
    }

    mutating func setSavedID(_ savedID: UUID?, for id: UUID) {
        guard let i = peripherals.firstIndex(where: { $0.id == id }) else { return }
        peripherals[i].savedID = savedID
    }
}
