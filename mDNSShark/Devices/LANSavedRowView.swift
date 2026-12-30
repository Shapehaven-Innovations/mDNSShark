// mDNSShark/Devices/LANSavedRowView.swift
import SwiftUI

/// A saved LAN device that is not in the current scan, laid out like the Bluetooth saved row.
struct LANSavedRowView: View {
    let record: LANRecord
    /// True when a live row could be this record.
    var maybeLive = false
    /// True when the record was never seen on the current network.
    var otherNetwork = false
    /// The approved mockup's value; the Bluetooth row dims to 0.4.
    static let dimmedIconOpacity = 0.55
    static let maybeLiveText = "May be a device above"

    var body: some View {
        HStack(spacing: 12) {
            // Only the icon dims, so the text keeps full contrast.
            Image(systemName: record.offlineIcon).font(.title2).foregroundColor(AppColors.info)
                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                .frame(width: 36)
                .opacity(Self.dimmedIconOpacity)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: record.offlineTitle).font(.headline)
                if let host = record.offlineRawHost {
                    Text(verbatim: host).font(.footnote).foregroundColor(.secondary)
                }
                Text(maybeLive ? Self.maybeLiveText : BLESavedDeviceRowView.notSeenText).font(.footnote).foregroundColor(.secondary)
                if otherNetwork {
                    Text(verbatim: record.subnetsText).font(.footnote.monospaced()).foregroundColor(.secondary)
                    AppBadge(text: "Other network", color: AppColors.Badge.neutral).padding(.top, 2)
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
