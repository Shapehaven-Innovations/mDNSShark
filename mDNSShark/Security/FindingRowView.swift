// mDNSShark/Security/FindingRowView.swift
import SwiftUI
import WidgetSnapshot

/// One finding in a list: what it is and where, one line each. The remediation is on its page.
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
                if isNew || place != nil { secondLine.foregroundStyle(.secondary) }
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
        .accessibilityLabel(Text(verbatim: [finding.statusLabel, finding.title, isNew ? SecurityListText.new : nil, place].compactMap { $0 }.joined(separator: ", ")))
    }

    /// Name and the rest apart, so a long name is cut before the address and the port are.
    private var secondLine: some View {
        let parts = (place ?? "").components(separatedBy: " · ")
        let hasName = group.count <= 1 && showDeviceName && parts.count > 1
        // With a CWE number the line has no room for the address too; it is on the finding's page.
        let leavesOutAddress = !weakness.isEmpty && finding.deviceName.contains(" · ")
        let rest = (hasName ? Array(parts.dropFirst(leavesOutAddress ? 2 : 1)) : parts).joined(separator: " · ")
        let new = isNew ? Text("New").fontWeight(.medium).foregroundStyle(AppColors.infoText) + Text(verbatim: place == nil ? "" : " · ") : Text(verbatim: "")
        return Group {
            if hasName, !dynamicTypeSize.isAccessibilitySize {
                HStack(spacing: 0) {
                    new + Text(verbatim: parts[0])
                    Text(verbatim: " · \(rest)").layoutPriority(1)
                }
            } else {
                new + Text(verbatim: place ?? "")
            }
        }
    }

    private var isNew: Bool { finding.isNew || group.contains(where: \.isNew) }

    /// Only when it is true for every finding the row stands for.
    private var weakness: [String] {
        group.allSatisfy { $0.weakness == finding.weakness } ? [finding.weakness?.label].compactMap { $0 } : []
    }

    private var place: String? {
        if group.count > 1 {
            let ports = Set(group.compactMap(\.port)).sorted().map(String.init)
            let devices = Set(group.map(\.deviceID)).count
            return ([devices == 1 ? "1 device" : "\(devices) devices"] + (ports.isEmpty ? [] : ["\(ports.count == 1 ? "port" : "ports") \(ports.joined(separator: ", "))"]) + weakness).joined(separator: " · ")
        }
        let parts = [showDeviceName ? finding.deviceName : nil, finding.port.map { "port \($0)" }].compactMap { $0 } + weakness
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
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
