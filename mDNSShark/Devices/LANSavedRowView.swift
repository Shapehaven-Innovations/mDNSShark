// mDNSShark/Devices/LANSavedRowView.swift
import SwiftUI

/// A saved LAN device that is not in the current scan, laid out like the Bluetooth saved row.
struct LANSavedRowView: View {
    @AppStorage(NameEnding.settingKey) private var showsNameEndings = NameEnding.settingDefault
    let record: LANRecord
    /// True when a live row could be this record.
    var maybeLive = false
    /// True when the record was never seen on the current network; the row then shows its address range.
    var otherNetwork = false
    /// The approved mockup's value; the Bluetooth row dims to 0.4.
    static let dimmedIconOpacity = 0.55
    static let maybeLiveText = "May be a device above"

    static func lastSeenText(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let time = date.formatted(date: .omitted, time: .shortened)
        let days = calendar.dateComponents([.day], from: calendar.startOfDay(for: date), to: calendar.startOfDay(for: now)).day ?? 0
        switch days {
        case 0: return "Last seen today, \(time)"
        case 1: return "Last seen yesterday, \(time)"
        default: return "Last seen \(date.formatted(date: .abbreviated, time: .shortened))"
        }
    }

    var body: some View {
        // Only the icon dims, so the text keeps full contrast.
        DeviceRowLayout(icon: record.offlineIcon, iconColor: AppColors.info, iconOpacity: Self.dimmedIconOpacity, title: record.offlineTitle(showsEnding: showsNameEndings)) {
            Text(verbatim: Self.place(record, otherNetwork: otherNetwork))
        } third: {
            Text(maybeLive ? Self.maybeLiveText : Self.lastSeenText(record.lastSeen))
        }
    }

    /// The name on the network when a saved name replaces it, then the last address, or the address range on another network.
    static func place(_ record: LANRecord, otherNetwork: Bool) -> String {
        let address = otherNetwork ? record.subnetsText : record.lastObserved.ip ?? ""
        let parts = [record.offlineRawHost ?? "", address].filter { !$0.isEmpty }
        return parts.isEmpty ? "Address unknown" : parts.joined(separator: " · ")
    }
}

extension LANRecord {
    /// The address ranges this device was seen in, as recorded.
    var subnetsText: String { Set(identifiers.map(\.network.subnet)).filter { !$0.isEmpty }.sorted().joined(separator: ", ") }
}
