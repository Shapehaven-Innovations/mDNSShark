// mDNSShark/Devices/DeviceRowView.swift
import SwiftUI
import WidgetSnapshot

/// What one row of the LAN list says; the rest of the device is on its detail screen.
struct DeviceRowModel: Equatable {
    struct Mark: Equatable, Identifiable {
        let text: String
        let isCritical: Bool
        var id: String { text }
    }

    let icon: String
    let title: String
    /// "192.168.1.30" and "Synology NAS". A device known only by its address repeats it, so every row has three lines.
    let address: String
    let maker: String
    let mac: String
    /// True for a real address, which must stay on one line; the "MAC unknown" notes may wrap.
    let macIsAddress: Bool
    /// Notes that change how the row is read, for example a device the user marked Unrecognized.
    let marks: [Mark]
    let status: SecurityStatus
    let badge: String

    /// Found for the first time by the latest scan.
    let isNew: Bool

    static let badgeTexts = [FindingTerm.informational.count(10), FindingTerm.warning.count(10), FindingTerm.noFindings.label]

    init(device: DiscoveredDevice, findings: [SecurityFinding], isOwnPhone: Bool, isNew: Bool = false, showsNameEnding: Bool = true) {
        self.isNew = isNew
        icon = device.shownIcon
        title = device.listName(showsEnding: showsNameEnding)
        // The title already names the maker.
        let maker = device.makerName != nil ? "" : [device.manufacturer, Self.typeName(device.shownType)].compactMap { $0 }.joined(separator: " ")
        self.maker = maker
        address = title == device.ipAddress && !maker.isEmpty ? "" : device.ipAddress
        let shownMAC = device.macDisplay(isOwnPhone: isOwnPhone)
        switch shownMAC {
        case "Unknown": mac = "MAC unknown"
        case DiscoveredDevice.ownMACUnreadable: mac = "MAC not readable by iOS"
        default: mac = shownMAC
        }
        macIsAddress = device.macAddress != nil || (isOwnPhone && device.saved?.enteredMAC != nil)
        var marks: [Mark] = []
        if device.isMarkedUnrecognized { marks.append(Mark(text: "Unrecognized", isCritical: true)) }
        if device.isOnLocalSubnet == false { marks.append(Mark(text: "Other network", isCritical: false)) }
        self.marks = marks
        status = SecurityStatus.of(findings: findings, coverage: device.probeCoverage)
        badge = Self.badge(findings, status: status)
    }

    /// Counts the findings behind the status, which also gives the pill its colour.
    private static func badge(_ findings: [SecurityFinding], status: SecurityStatus) -> String {
        let own = findings.filter { $0.source != .vendorAdvisory }
        func open(_ severity: Severity) -> Int { own.filter { $0.severity == severity && $0.acceptedAt == nil }.count }
        switch status {
        case .critical: return status.term.count(open(.critical))
        case .warning:  return status.term.count(open(.warning))
        case .accepted: return status.term.count(own.filter { $0.severity >= .warning && $0.acceptedAt != nil }.count)
        case .informational: return own.isEmpty ? FindingTerm.advisory.count(findings.count) : status.term.count(own.count)
        case .noFindings, .pending, .notChecked: return status.label
        }
    }

    /// The type as it reads after a maker name; types that say nothing are left to the detail screen.
    private static func typeName(_ type: DeviceType) -> String? {
        switch type {
        case .unknown, .apple: return nil
        case .tv, .nas, .tablet, .smartHome: return type.label
        default: return type.label.lowercased()
        }
    }
}

struct DeviceRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let model: DeviceRowModel

    var body: some View {
        DeviceRowLayout(icon: model.icon, iconColor: model.status.color, title: model.title, badge: model.badge, badgeColor: model.status.badgeColor) {
            secondLine
        } third: {
            Text(verbatim: model.mac).monospaced().wholeValue(model.macIsAddress || !dynamicTypeSize.isAccessibilitySize)
        }
    }

    /// The address comes before the longer marks and the maker, so a full line never cuts it.
    private var secondLine: Text {
        var parts: [Text] = model.isNew ? [Text("New").fontWeight(.medium).foregroundStyle(AppColors.infoText)] : []
        if !model.address.isEmpty { parts.append(Text(verbatim: model.address)) }
        parts += model.marks.map { mark in
            let text = Text(verbatim: mark.text).fontWeight(.medium)
            return mark.isCritical ? text.foregroundStyle(AppColors.criticalText) : text
        }
        if !model.maker.isEmpty { parts.append(Text(verbatim: model.maker)) }
        return parts.dropFirst().reduce(parts.first ?? Text(verbatim: "")) { $0 + Text(verbatim: " · ") + $1 }
    }
}

/// The one shape of a device row: name and badge, then two lines. One line each, so all rows are equally high;
/// at accessibility sizes the lines wrap and the badge moves under them.
struct DeviceRowLayout<Second: View, Third: View>: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let icon: String
    let iconColor: Color
    var iconOpacity = 1.0
    let title: String
    var badge: String?
    var badgeColor = Color.clear
    @ViewBuilder let second: Second
    @ViewBuilder let third: Third

    var body: some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        AdaptiveRow(spacing: 12) {
            Image(systemName: icon).font(.title2).foregroundStyle(iconColor).opacity(iconOpacity)
                .frame(width: stacked ? nil : 36).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(verbatim: title).font(.body.weight(.semibold)).foregroundStyle(Color.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if !stacked { pill }
                }
                second
                third
            }
            .font(.body).foregroundStyle(.secondary)
            .lineLimit(stacked ? nil : 1)
            if stacked, badge != nil { pill }
        }
        .padding(.vertical, 4)
        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    /// Without a badge its height stays, so the row is as high as the others.
    @ViewBuilder private var pill: some View {
        if let badge {
            AppBadge(text: badge, color: badgeColor, sizedFor: DeviceRowModel.badgeTexts).fixedSize()
        } else {
            AppBadge(text: " ", color: .clear).frame(width: 0).hidden()
        }
    }
}
