import Foundation
import WidgetSnapshot

/// The devices the New Devices widget lists: what change history marks NEW on this network in the last 24 hours, also when they have left since.
enum NewDeviceBriefs {
    /// Newest first. `entries` is oldest first, as stored; `latest` says which network this is; `rows` maps a record to the live row that shows it.
    static func make(entries: [LANScanEntry], latest: LANScanEntry, records: [LANRecord], rows: [UUID: DiscoveredDevice],
                     now: Date, showsEnding: Bool) -> [DeviceBrief] {
        let byID = Dictionary(records.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var listed = Set<UUID>()
        var briefs: [DeviceBrief] = []
        for entry in entries.reversed() where Staleness.isNew(firstSeen: entry.startedAt, now: now) && LANChangeDiff.mayShareNetwork(entry, latest) {
            for event in entry.events where event.kind == .firstSeen {
                guard let record = byID[event.recordID], listed.insert(record.id).inserted else { continue }
                let row = rows[record.id]
                briefs.append(DeviceBrief(key: record.id.uuidString,
                                          name: row?.listName(showsEnding: showsEnding) ?? record.offlineTitle(showsEnding: showsEnding),
                                          ip: row?.ipAddress ?? record.lastObserved.ip ?? "", mac: row?.macAddress, isListed: row != nil,
                                          symbol: row?.shownIcon ?? record.offlineIcon, firstSeen: entry.startedAt, lastSeen: record.lastSeen))
            }
        }
        return Array(briefs.prefix(WidgetSnapshot.newDevicesLimit))
    }
}

extension LANInventory {
    /// Nil while change history cannot answer for this network, so the widget keeps what it had.
    func newDeviceBriefs(devices: [DiscoveredDevice], now: Date = Date(),
                         showsEnding: Bool = UserDefaults.standard.object(forKey: NameEnding.settingKey) as? Bool ?? NameEnding.settingDefault) -> [DeviceBrief]? {
        guard historyLoaded, historyNotice == nil else { return nil }
        if historyEntries.isEmpty { return [] }
        guard let latest = latestEntry else { return nil }
        var rows: [UUID: DiscoveredDevice] = [:]
        for device in devices {
            if case .record(let id)? = bindings[device.id], rows[id] == nil { rows[id] = device }
        }
        return NewDeviceBriefs.make(entries: historyEntries, latest: latest, records: records, rows: rows, now: now, showsEnding: showsEnding)
    }
}
