import Foundation
import DeviceFingerprint

/// The rows the Devices screen draws for one filter. Pure, so the section rules are tested without a view.
struct DevicesListPlan: Equatable {
    enum Row: Equatable, Identifiable {
        case lan(DiscoveredDevice)
        case peripheral(BLEPeripheral)
        case saved(BLESavedDevice)
        /// A saved LAN device that is not in the current scan.
        case savedLAN(LANRecord, maybeLive: Bool, otherNetwork: Bool)
        /// Something the latest scan found different.
        case change(LANChangeEvent)

        /// Prefixed so a LAN, live and saved id can never collide inside one `ForEach`.
        var id: String {
            switch self {
            case .change(let e): return "change-\(e.id.uuidString)"
            case .savedLAN(let r, _, _): return "savedlan-\(r.id.uuidString)"
            case .lan(let d): return "lan-\(d.id.uuidString)"
            case .peripheral(let p): return "ble-\(p.id.uuidString)"
            case .saved(let s): return "saved-\(s.id.uuidString)"
            }
        }
    }

    /// An empty title draws no header.
    struct Section: Equatable, Identifiable {
        var title: String
        var rows: [Row]
        /// Rows left out of `rows`, for the count in the header.
        var hidden = 0
        var id: String { title }
    }

    static let savedTitle = "Saved"
    static let onlineTitle = "Online"
    /// Not "Offline": a sleeping phone does not answer a scan either.
    static let notSeenTitle = "Not seen"
    static let otherNetworksTitle = "Other networks"
    static let changesTitle = "Changes since last scan"
    /// More than this would make a long block; the rest are one tap away in the history.
    static let shownChanges = 5

    /// Groups rows by the chosen order and keeps the incoming order inside a group, so with nothing saved the list is unchanged.
    static func lanSorted(_ devices: [DiscoveredDevice], order: LANViewOrder) -> [DiscoveredDevice] {
        devices.enumerated()
            .sorted { a, b in
                let ra = order.rank(for: a.element.saved), rb = order.rank(for: b.element.saved)
                return ra != rb ? ra < rb : a.offset < b.offset
            }
            .map(\.element)
    }

    /// Same grouping as the live rows, then most recently seen first.
    static func savedLANSorted(_ records: [LANRecord], order: LANViewOrder) -> [LANRecord] {
        records.map { (rank: order.rank(for: LANSaved(record: $0)), record: $0) }.sorted { a, b in
            if a.rank != b.rank { return a.rank < b.rank }
            return a.record.lastSeen != b.record.lastSeen ? a.record.lastSeen > b.record.lastSeen : a.record.id.uuidString < b.record.id.uuidString
        }
        .map(\.record)
    }

    var sections: [Section]
    /// Changes alone do not count: without devices the screen shows its empty state.
    var isEmpty: Bool { sections.allSatisfy { $0.rows.isEmpty || $0.title == Self.changesTitle } }

    static func make(filter: DevicesFilter, devices: [DiscoveredDevice], peripherals: [BLEPeripheral],
                     saved: [BLESavedDevice], now: Date, lanOrder: LANViewOrder = .default,
                     savedLAN: [LANRecord] = [], maybeLive: Set<UUID> = [], otherNetwork: Set<UUID> = [], changes: [LANChangeEvent] = []) -> DevicesListPlan {
        let live = peripherals.filter { $0.lifecycle(now: now) != .expired }
        // A saved entry whose live row is still listed is drawn once, as that live row.
        let savedOnly = saved.filter { entry in !live.contains { $0.savedID == entry.id } }
        let lanRows = lanSorted(devices, order: lanOrder).map(Row.lan)

        switch filter {
        case .lan:
            let sorted = savedLANSorted(savedLAN, order: lanOrder)
                .map { Row.savedLAN($0, maybeLive: maybeLive.contains($0.id), otherNetwork: otherNetwork.contains($0.id)) }
            let offline = sorted.filter { if case .savedLAN(_, _, true) = $0 { false } else { true } }
            let elsewhere = sorted.filter { if case .savedLAN(_, _, true) = $0 { true } else { false } }
            let changed = changes.prefix(shownChanges).map(Row.change)
            return DevicesListPlan(sections: [
                Section(title: onlineTitle, rows: lanRows),
                Section(title: notSeenTitle, rows: offline),
                Section(title: otherNetworksTitle, rows: elsewhere),
                Section(title: changesTitle, rows: changed, hidden: changes.count - changed.count)
            ].filter { !$0.rows.isEmpty })
        case .bluetooth:
            return DevicesListPlan(sections: [
                Section(title: "", rows: live.filter { $0.savedID == nil }.map(Row.peripheral)),
                Section(title: savedTitle, rows: live.filter { $0.savedID != nil }.map(Row.peripheral) + savedOnly.map(Row.saved)),
            ])
        }
    }
}

/// Which sections of the LAN list are folded, as one stored string.
struct FoldedSections: RawRepresentable, Equatable {
    static let storageKey = "foldedDeviceSections"
    static let `default` = FoldedSections(titles: [DevicesListPlan.notSeenTitle, DevicesListPlan.otherNetworksTitle, DevicesListPlan.changesTitle])

    private(set) var titles: Set<String>

    init(titles: Set<String>) { self.titles = titles }
    init(rawValue: String) { titles = Set(rawValue.split(separator: "|").map(String.init)) }
    var rawValue: String { titles.sorted().joined(separator: "|") }

    func contains(_ title: String) -> Bool { titles.contains(title) }
    mutating func toggle(_ title: String) { titles.formSymmetricDifference([title]) }
}

/// What the Bluetooth part of Devices can show, from authorization first and then the radio's power.
enum BluetoothAccessState: Equatable {
    case ready, undetermined, denied, restricted, poweredOff, unsupported

    static func from(authorization: BLEAuthorization, power: BLEPowerState) -> BluetoothAccessState {
        switch authorization {
        case .denied: return .denied
        case .restricted: return .restricted
        default: break
        }
        if power == .unsupported { return .unsupported }
        if power == .poweredOff { return .poweredOff }
        if authorization == .undetermined { return .undetermined }
        return .ready
    }
}
