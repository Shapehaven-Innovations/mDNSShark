// mDNSShark/Devices/LANSavedRowView.swift
import SwiftUI

/// A saved LAN device that is not in the current scan, laid out like the Bluetooth saved row.
struct LANSavedRowView: View {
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
        HStack(spacing: 12) {
            // Only the icon dims, so the text keeps full contrast.
            Image(systemName: record.offlineIcon).font(.title2).foregroundColor(AppColors.info)
                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                .frame(width: 36)
                .opacity(Self.dimmedIconOpacity)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: record.offlineTitle).font(.body.weight(.semibold))
                if let host = record.offlineRawHost {
                    Text(verbatim: host).font(.body).foregroundColor(.secondary)
                }
                Text(maybeLive ? Self.maybeLiveText : Self.lastSeenText(record.lastSeen)).font(.body).foregroundColor(.secondary)
                if otherNetwork {
                    Text(verbatim: record.subnetsText).font(.body.monospaced()).foregroundColor(.secondary)
                }
            }
            Spacer()
            Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundColor(.secondary)
                .accessibilityHidden(true)
        }
        .padding(.vertical, 4)
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

extension LANRecord {
    /// The address ranges this device was seen in, as recorded.
    var subnetsText: String { Set(identifiers.map(\.network.subnet)).filter { !$0.isEmpty }.sorted().joined(separator: ", ") }
}
