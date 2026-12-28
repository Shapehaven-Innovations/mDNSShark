// mDNSShark/Security/FindingRowView.swift
import SwiftUI

struct FindingRowView: View {
    let finding: SecurityFinding
    var showDeviceName: Bool = true
    /// False only where the section title already names the severity.
    var showSeverity: Bool = true
    @State private var expanded = false
    @State private var expandedTierID: String?
    @State private var showAllInExpandedTier = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() } } label: {
                HStack(spacing: 12) {
                    AdaptiveRow(spacing: 12) {
                        Image(systemName: finding.deviceIcon).foregroundStyle(finding.severity.color)
                            .frame(minWidth: 28).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(finding.title).font(.body).foregroundStyle(.primary)
                            if showSeverity {
                                Text(finding.severity.label).font(.footnote.weight(.semibold)).foregroundStyle(finding.severity.textColor)
                            }
                            if showDeviceName {
                                Text(verbatim: finding.deviceName).font(.footnote).foregroundStyle(.secondary)
                            }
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

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(finding.description).font(.subheadline)
            if !finding.cveTiers.isEmpty { tierCapsules }
            Text("Recommendation").font(.subheadline.weight(.semibold))
            Text(finding.recommendation).font(.subheadline)
            Text("Source: \(finding.source.rawValue)").font(.footnote).foregroundStyle(.secondary)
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
