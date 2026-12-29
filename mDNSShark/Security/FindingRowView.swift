// mDNSShark/Security/FindingRowView.swift
import SwiftUI

struct FindingRowView: View {
    let finding: SecurityFinding
    var showDeviceName: Bool = true
    /// False only where the section title already names the severity.
    var showSeverity: Bool = true
    /// Inside a group that names the finding, the row names only its device.
    var isInGroup = false
    @State private var expanded = false
    @State private var expandedTierID: String?
    @State private var showAllInExpandedTier = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() } } label: {
                HStack(spacing: 12) {
                    AdaptiveRow(spacing: 12) {
                        Image(systemName: finding.deviceIcon).foregroundStyle(isAdvisory ? Color.secondary : finding.severity.color)
                            .frame(minWidth: 28).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: isInGroup ? finding.deviceName : finding.title).font(isInGroup ? .subheadline : .body).foregroundStyle(.primary)
                            if showSeverity {
                                Text(finding.label).font(.footnote.weight(.semibold))
                                    .foregroundStyle(isAdvisory ? Color.secondary : finding.severity.textColor)
                            }
                            if let place { Text(verbatim: place).font(.footnote).foregroundStyle(.secondary) }
                        }
                    }
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: expanded ? "chevron.up" : "chevron.down")
                        .font(.footnote.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
                }
                .tapTarget()
            }
            .buttonStyle(.plain)
            .accessibilityValue(expanded ? "Expanded" : "Collapsed")

            if expanded { details }
        }
    }

    private var isAdvisory: Bool { finding.source == .vendorAdvisory }

    /// "lobby-camera.local · 192.0.2.20 · port 554", without what the row or its section already says.
    private var place: String? {
        let parts = [showDeviceName && !isInGroup ? finding.deviceName : nil, finding.port.map { "port \($0)" }].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("What to do").font(.subheadline.weight(.semibold)).accessibilityAddTraits(.isHeader)
            ForEach(Array(finding.steps.enumerated()), id: \.offset) { _, step in
                // Not a Label, whose height a list row measures wrong at accessibility sizes.
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: step.symbol).foregroundStyle(AppColors.info).frame(minWidth: 24).accessibilityHidden(true)
                    Text(step.text).fixedSize(horizontal: false, vertical: true)
                }
                .font(.subheadline)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10))
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(finding.description).font(.subheadline).fixedSize(horizontal: false, vertical: true)
            if !finding.cveTiers.isEmpty { tierCapsules }
            steps
            Text("Source: \(finding.source == .portRule ? "Port scan" : finding.source.rawValue)").font(.footnote).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let url = finding.referenceURL {
                Link(destination: url) {
                    Text("View \(finding.cveID ?? "reference") →").font(.subheadline.weight(.medium)).tapTarget()
                }
                .foregroundStyle(AppColors.infoText)
            }
        }
        .buttonStyle(.borderless)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.bottom, 4)
    }

    /// Tappable, light-tinted severity capsules (never the raw CVE ID list
    /// inline - a vendor advisory can carry dozens of IDs) that expand to a
    /// per-CVE list, each row linking to its NVD detail page for the full
    /// description/CVSS/references, with a "show more" for tiers over 8.
    private var tierCapsules: some View {
        VStack(alignment: .leading, spacing: 6) {
            FlowLayout(spacing: 6) {
                ForEach(finding.cveTiers) { tier in
                    let tierColor = tier.severity.textColor
                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            expandedTierID = (expandedTierID == tier.id) ? nil : tier.id
                            showAllInExpandedTier = false
                        }
                    } label: {
                        Text(tier.label)
                            .font(.footnote.weight(.semibold))
                            .foregroundColor(tierColor)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(tierColor.opacity(0.15))
                            .overlay(
                                Capsule().strokeBorder(tierColor.opacity(expandedTierID == tier.id ? 0.6 : 0), lineWidth: 1)
                            )
                            .clipShape(Capsule())
                            .tapTarget()
                    }
                    .buttonStyle(.borderless)
                }
            }

            if let tierID = expandedTierID, let tier = finding.cveTiers.first(where: { $0.id == tierID }) {
                let cap = 8
                let shown = showAllInExpandedTier ? tier.entries : Array(tier.entries.prefix(cap))
                let remaining = tier.entries.count - shown.count

                VStack(alignment: .leading, spacing: 4) {
                    ForEach(shown) { entry in
                        let nvdURL = URL(string: "https://nvd.nist.gov/vuln/detail/\(entry.cveID)")
                        if let nvdURL {
                            Link(destination: nvdURL) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.cveID)
                                        .font(.footnote.monospaced().weight(.semibold))
                                        .wholeValue()
                                    Text(entry.title)
                                        .font(.footnote)
                                        .foregroundColor(.secondary)
                                }
                                .multilineTextAlignment(.leading)
                                .tapTarget()
                            }
                        }
                    }
                    if remaining > 0 {
                        Button {
                            withAnimation(.easeInOut(duration: 0.15)) { showAllInExpandedTier = true }
                        } label: {
                            Text("Show \(remaining) more →").font(.footnote.weight(.medium)).tapTarget()
                        }
                    }
                }
            }
        }
    }
}

/// One finding that several devices share; it opens to those devices.
struct FindingGroupRow: View {
    let title: String
    let findings: [SecurityFinding]
    let isOpen: Bool
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 12) {
                AdaptiveRow(spacing: 12) {
                    Image(systemName: icon).foregroundStyle(tint).frame(minWidth: 28).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: title).font(.body).foregroundStyle(.primary)
                        Text("\(Set(findings.map(\.deviceID)).count) devices").font(.footnote).foregroundStyle(.secondary)
                    }
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: isOpen ? "chevron.up" : "chevron.down")
                    .font(.footnote.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
            .tapTarget()
        }
        .buttonStyle(.plain)
        .accessibilityValue(isOpen ? "Expanded" : "Collapsed")
    }

    /// The devices' own icon when they agree on one.
    private var icon: String {
        let icons = Set(findings.map(\.deviceIcon))
        return icons.count == 1 ? icons.first ?? "square.stack" : "square.stack"
    }

    private var tint: Color {
        guard let first = findings.first, first.source != .vendorAdvisory else { return .secondary }
        return first.severity.color
    }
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
