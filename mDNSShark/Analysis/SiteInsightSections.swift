// mDNSShark/Analysis/SiteInsightSections.swift
import SwiftUI

/// The sites with the most bytes; hidden while no site has any.
struct MostDataSection: View {
    @ObservedObject var store: SiteStore

    var body: some View {
        let sites = SiteInsights.mostData(store.snapshot?.sites ?? [])
        if let most = sites.first {
            let whole = Double(most.bytesIn + most.bytesOut)
            BoxSection {
                ForEach(sites) { site in
                    let total = SiteRowModel.size(site.bytesIn + site.bytesOut)
                    NavigationLink(value: SiteLink(key: site.key)) {
                        BarRow(name: site.key, isAddress: true, detail: total,
                               bar: ShareBar(received: Double(site.bytesIn) / whole, sent: Double(site.bytesOut) / whole))
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel(Text(verbatim: "\(site.key), \(total), received \(SiteRowModel.size(site.bytesIn)), sent \(SiteRowModel.size(site.bytesOut))"))
                    }
                }
            } header: {
                Text("Most data")
            } footer: {
                Text("Received and sent. Tap a site for its details.")
            }
        }
    }
}

/// Sites that connect on a timer or use port 80; hidden when there are none.
struct InsightsSection: View {
    /// More timers than this become one row.
    private static let maxRepeating = 3
    @ObservedObject var store: SiteStore

    var body: some View {
        let sites = store.snapshot?.sites ?? []
        let repeating = SiteInsights.repeating(sites), onPort80 = SiteInsights.onPort80(sites)
        if !repeating.isEmpty || !onPort80.isEmpty {
            BoxSection("Insights") {
                if repeating.count > Self.maxRepeating {
                    NavigationLink(value: SiteList.repeating) {
                        InsightRow(symbol: Self.timer, title: "\(repeating.count) sites on a timer", text: "Connect at a steady interval")
                    }
                } else {
                    ForEach(repeating, id: \.site.key) { item in
                        NavigationLink(value: SiteLink(key: item.site.key)) {
                            InsightRow(symbol: Self.timer, title: item.site.key, isAddress: true, text: "Connects \(RepeatDetector.text(period: item.period))")
                        }
                    }
                }
                if !onPort80.isEmpty {
                    NavigationLink(value: SiteList.port80) {
                        InsightRow(symbol: "lock.open.fill", title: "\(AnalysisText.count(onPort80.count, "internet site")) on port 80", text: "Normally not encrypted")
                    }
                }
            }
        }
    }

    private static let timer = "clock.arrow.circlepath"
}

private struct InsightRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let symbol: String
    let title: String
    var isAddress = false
    let text: String

    var body: some View {
        let isLarge = dynamicTypeSize.isAccessibilitySize
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            // The symbol takes room the text needs at the largest sizes.
            if !isLarge { Image(systemName: symbol).foregroundStyle(AppColors.warning).frame(width: 24) }
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: isAddress ? title.wrappingAsAddress(longerThan: isLarge ? 8 : 24) : title)
                    .font(.system(.body, design: isAddress ? .monospaced : .default).weight(.semibold))
                Text(verbatim: text).font(.body).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(title), \(text)"))
    }
}
