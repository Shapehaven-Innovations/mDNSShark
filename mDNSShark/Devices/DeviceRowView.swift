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
    /// "192.168.1.30 · Synology NAS"; nil when it would only repeat the title.
    let detail: String?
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

    init(device: DiscoveredDevice, findings: [SecurityFinding], isOwnPhone: Bool, isNew: Bool = false) {
        self.isNew = isNew
        icon = device.shownIcon
        title = device.listName
        // The title already names the maker.
        let maker = device.makerName != nil ? "" : [device.manufacturer, Self.typeName(device.shownType)].compactMap { $0 }.joined(separator: " ")
        let parts = [title == device.ipAddress ? "" : device.ipAddress, maker].filter { !$0.isEmpty }
        detail = parts.isEmpty ? nil : parts.joined(separator: " · ")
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
        // At accessibility sizes the badge moves under the text, so nothing is squeezed.
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
                             : AnyLayout(HStackLayout(spacing: 12))
        layout {
            Image(systemName: model.icon).font(.title2).foregroundStyle(model.status.color)
                .frame(width: stacked ? nil : 36).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(verbatim: model.title).font(.body.weight(.semibold))
                    if model.isNew { Text("New").font(.body.weight(.medium)).foregroundStyle(AppColors.infoText).fixedSize() }
                }
                if let detail = model.detail { Text(verbatim: detail).font(.body).foregroundStyle(.secondary) }
                Text(verbatim: model.mac).font(.body.monospaced()).foregroundStyle(.secondary)
                    .wholeValue(model.macIsAddress && (stacked || !model.mac.contains(" ")))
                if !model.marks.isEmpty {
                    FlowLayout(spacing: 6) {
                        ForEach(model.marks) { mark in
                            AppBadge(text: mark.text, color: mark.isCritical ? AppColors.Badge.critical : AppColors.Badge.neutral)
                        }
                    }
                    .padding(.top, 2)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            AppBadge(text: model.badge, color: model.status.badgeColor, sizedFor: DeviceRowModel.badgeTexts).fixedSize()
        }
        .padding(.vertical, 4)
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}
