// mDNSShark/Devices/DeviceCardView.swift
import SwiftUI

struct DeviceCardView: View {
    let device: DiscoveredDevice
    let issueCount: Int
    let badgeColor: Color
    var isOwnPhone = false

    var body: some View {
        CardView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Image(systemName: device.shownIcon).font(.title2).foregroundColor(badgeColor).frame(width: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(device.shownName).font(.headline)
                        if device.saved?.name != nil, device.hostname != device.ipAddress {
                            Text(verbatim: device.hostname).font(.caption).foregroundColor(.secondary)
                        }
                        HStack(spacing: 6) {
                            Text(device.ipAddress).font(.subheadline).foregroundColor(.secondary)
                            if device.isMarkedUnrecognized { AppBadge(text: "Unrecognized", color: AppColors.Badge.critical) }
                            if device.isOnLocalSubnet == false { AppBadge(text: "Other network", color: AppColors.Badge.neutral) }
                            if let skip = device.paymentVendorSkip { AppBadge(text: skip.badgeText, color: AppColors.Badge.neutral) }
                        }
                    }
                    Spacer()
                    AppBadge(text: issueCount == 0 ? "No findings" : "\(issueCount) \(issueCount == 1 ? "finding" : "findings")",
                             color: badgeColor)
                }
                Divider()
                // alignment: .leading: LazyVGrid defaults to .center, which
                // centers each cell's VStack independently within its column
                // using that VStack's own intrinsic width. MAC ("0c:ea:14:...",
                // 17 chars) and OS ("Linux (embedded, likely...)", wider pre-
                // truncation) share column 1 but have different intrinsic
                // widths, so they land at different x-offsets instead of a
                // shared left edge. .leading pins every cell flush to its
                // column's leading edge regardless of content width.
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], alignment: .leading, spacing: 8) {
                    cell("MAC",          device.macDisplay(isOwnPhone: isOwnPhone))
                    cell("Manufacturer", device.manufacturer ?? (device.hasLocallyAdministeredMAC ? "Unknown (private MAC)" : "Unknown"))
                    cell("Type",         device.shownType.label)
                    cell("OS",           device.displayInferredOS  ?? "Unknown")
                    cell("Open Ports",   device.openPorts.isEmpty ? "None" : "\(device.openPorts.count) detected")
                }
            }
        }
    }

    private func cell(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundColor(.secondary)
            Text(value).font(.subheadline.weight(.medium)).lineLimit(1)
        }
    }
}
