// mDNSShark/Security/FindingRowView.swift
import SwiftUI
import WidgetSnapshot

/// One finding in a list: what it is, on which device, and its vendor, port and weakness, one line each. The remediation is on its page.
struct FindingRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let finding: SecurityFinding
    /// All findings with this title, when the row stands for several devices.
    var group: [SecurityFinding] = []
    var showDeviceName = true

    var body: some View {
        AdaptiveRow(spacing: 12) {
            Image(systemName: finding.statusSymbol).foregroundStyle(finding.statusColor).frame(minWidth: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: finding.title).fontWeight(.semibold).foregroundStyle(.primary)
                if isNew || !text.device.isEmpty { deviceLine.foregroundStyle(.secondary) }
                if !text.vendor.isEmpty || !text.facts.isEmpty {
                    line(Text(verbatim: text.vendor), text.facts, separator: text.vendor.isEmpty ? "" : " · ").foregroundStyle(.secondary)
                }
            }
            .lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 1)
            .frame(maxWidth: .infinity, alignment: .leading)
            if !dynamicTypeSize.isAccessibilitySize {
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
        }
        .font(.body)
        .multilineTextAlignment(.leading)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(verbatim: spoken.filter { !$0.isEmpty }.joined(separator: ", ")))
    }

    private var spoken: [String] {
        [finding.statusLabel, finding.title, isNew ? SecurityListText.new : "", text.device, text.vendor, text.facts]
    }

    private var text: FindingRowText { FindingRowText(finding: finding, group: group, showDeviceName: showDeviceName) }

    private var deviceLine: some View {
        // Name and address apart, so a long name is cut before the address is.
        let parts = text.device.components(separatedBy: " · ")
        let new = isNew ? Text("New").fontWeight(.medium).foregroundStyle(AppColors.infoText) + Text(verbatim: text.device.isEmpty ? "" : " · ") : Text(verbatim: "")
        return line(new + Text(verbatim: parts.count > 1 ? parts.dropLast().joined(separator: " · ") : text.device), parts.count > 1 ? parts[parts.count - 1] : "")
    }

    /// Cuts `first` before `rest`; at accessibility sizes both wrap.
    @ViewBuilder private func line(_ first: Text, _ rest: String, separator: String = " · ") -> some View {
        if rest.isEmpty {
            first
        } else if dynamicTypeSize.isAccessibilitySize {
            first + Text(verbatim: separator + rest)
        } else {
            HStack(spacing: 0) {
                first
                Text(verbatim: separator + rest).layoutPriority(1)
            }
        }
    }

    private var isNew: Bool { finding.isNew || group.contains(where: \.isNew) }
}

/// What the lines under a finding's title say.
struct FindingRowText: Equatable {
    /// "nas · 192.168.1.30", or "3 devices" when the row stands for several findings.
    let device: String
    /// Every known vendor of the row's devices. Empty where the title or the page already names it.
    let vendor: String
    /// "port 80 · CWE-319"
    let facts: String

    init(finding: SecurityFinding, group: [SecurityFinding] = [], showDeviceName: Bool = true) {
        let all = group.isEmpty ? [finding] : group
        let devices = Set(all.map(\.deviceID)).count
        if all.count > 1 {
            device = devices == 1 ? "1 device" : "\(devices) devices"
        } else {
            device = showDeviceName ? finding.deviceName : ""
        }
        vendor = showDeviceName && finding.source != .vendorAdvisory ? Set(all.compactMap(\.vendor)).sorted().joined(separator: ", ") : ""
        let ports = Set(all.compactMap(\.port)).sorted().map(String.init)
        // Only when it is true for every finding the row stands for.
        let weakness = all.allSatisfy { $0.weakness == finding.weakness } ? finding.weakness?.label : nil
        facts = [ports.isEmpty ? nil : "\(ports.count == 1 ? "port" : "ports") \(ports.joined(separator: ", "))", weakness].compactMap { $0 }.joined(separator: " · ")
    }
}

extension SecurityFinding {
    private var isQuiet: Bool { source == .vendorAdvisory || acceptedAt != nil || severity == .informational }

    /// Shape as well as colour tells the severities apart.
    var statusSymbol: String {
        if acceptedAt != nil { return "checkmark.circle" }
        if isQuiet { return "info.circle" }
        return severity == .critical ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill"
    }

    var statusColor: Color { source == .vendorAdvisory || acceptedAt != nil ? .secondary : severity.color }
    var statusLabel: String { acceptedAt == nil ? label : "\(FindingTerm.accepted.label), \(label.lowercased())" }
}

/// Minimal left-to-right wrapping row - SwiftUI has no built-in flow
/// layout usable pre-iOS 16's `Layout` protocol version this app targets
/// elsewhere, so this wraps capsules onto new lines instead of clipping
/// or forcing horizontal scroll.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var rowWidth: CGFloat = 0, totalHeight: CGFloat = 0, rowHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if rowWidth + size.width > maxWidth, rowWidth > 0 {
                totalHeight += rowHeight + spacing
                rowWidth = 0
                rowHeight = 0
            }
            rowWidth += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
        totalHeight += rowHeight
        return CGSize(width: maxWidth, height: totalHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, rowHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x + size.width > bounds.maxX, x > bounds.minX {
                x = bounds.minX
                y += rowHeight + spacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: .unspecified)
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}
