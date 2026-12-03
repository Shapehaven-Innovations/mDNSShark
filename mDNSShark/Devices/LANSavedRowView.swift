// mDNSShark/Devices/LANSavedRowView.swift
import SwiftUI

/// A saved LAN device that is not in the current scan, laid out like the Bluetooth saved row.
struct LANSavedRowView: View {
    let record: LANRecord
    /// True when an ambiguous live row could be this record.
    var maybeLive = false
    /// The approved mockup's value; the Bluetooth row dims to 0.4.
    static let dimmedIconOpacity = 0.55
    static let maybeLiveText = "May be a device above"

    var body: some View {
        CardView {
            HStack(spacing: 12) {
                // Only the icon dims, so the text keeps full contrast.
                Image(systemName: record.offlineIcon).font(.title2).foregroundColor(AppColors.info).frame(width: 32)
                    .opacity(Self.dimmedIconOpacity)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: record.offlineTitle).font(.headline).lineLimit(1)
                    if let host = record.offlineRawHost {
                        Text(verbatim: host).font(.caption).foregroundColor(.secondary).lineLimit(1)
                    }
                    Text(maybeLive ? Self.maybeLiveText : BLESavedDeviceRowView.notSeenText).font(.subheadline).foregroundColor(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundColor(.secondary)
                    .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
