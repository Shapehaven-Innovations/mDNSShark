import Foundation

public struct NewDeviceRow: Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    /// Empty when the name is the address.
    public var ip: String
    public var symbol: String
    /// "4 min ago".
    public var seenText: String
    public var url: URL
    public var accessibilityLabel: String
}

/// Devices first found in the last 24 hours, newest first, each with when a scan last saw it.
public struct NewDevicesWidgetModel: Equatable, Sendable {
    public static let title = "New devices"
    public static let period = "In the last 24 hours"

    public var rows: [NewDeviceRow]
    /// "2", or "None".
    public var countText: String
    /// "new devices"; nil beside "None".
    public var unit: String?
    /// "2 new devices", for the lock screen.
    public var shortText: String
    public var ageText: String
    var spokenAge: String
    public var isStale: Bool
    public var isScanRunning: Bool

    public static func make(_ result: SnapshotDecodeResult<WidgetSnapshot>, now: Date,
                            isScanRunning: Bool) -> WidgetContentState<NewDevicesWidgetModel> {
        .from(result) { s in
            let rows = s.newDevices.compactMap { brief -> NewDeviceRow? in
                guard let lastSeen = brief.lastSeen, Staleness.isNew(firstSeen: brief.firstSeen, now: now) else { return nil }
                let ip = brief.ip == brief.name ? "" : brief.ip
                return NewDeviceRow(id: brief.key, name: brief.name, ip: ip, symbol: brief.symbol,
                                    seenText: SnapshotFormatting.shortAge(since: lastSeen, now: now), url: WidgetLink.device(brief),
                                    accessibilityLabel: [brief.name, ip, "last seen " + SnapshotFormatting.age(since: lastSeen, now: now)].filter { !$0.isEmpty }.joined(separator: ", "))
            }
            let full = s.newDevices.count >= WidgetSnapshot.newDevicesLimit
            let count = rows.isEmpty ? "None" : "\(rows.count)" + (full ? "+" : "")
            let unit = rows.count == 1 ? "new device" : "new devices"
            return NewDevicesWidgetModel(rows: rows, countText: count, unit: rows.isEmpty ? nil : unit,
                                         shortText: rows.isEmpty ? "No new devices" : "\(count) \(unit)",
                                         ageText: "Scanned " + SnapshotFormatting.shortAge(since: s.scannedAt, now: now),
                                         spokenAge: "scanned " + SnapshotFormatting.age(since: s.scannedAt, now: now),
                                         isStale: !Staleness.isFresh(scannedAt: s.scannedAt, now: now), isScanRunning: isScanRunning)
        }
    }

    /// "3 more", nil when `shown` rows are all of them.
    public func moreText(shown: Int) -> String? { rows.count > shown ? "\(rows.count - shown) more" : nil }

    /// The label of a widget that names `shown` devices.
    public func accessibilityLabel(shown: Int) -> String {
        let head = (isStale ? WidgetCopy.outOfDate + ". " : "") + shortText + " in the last 24 hours"
        let names = rows.prefix(shown).map(\.accessibilityLabel)
        return ([head] + names + [spokenAge]).joined(separator: ". ") + (isScanRunning ? WidgetCopy.scanRunningSuffix : "")
    }
}
