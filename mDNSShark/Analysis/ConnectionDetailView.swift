// mDNSShark/Analysis/ConnectionDetailView.swift
import SwiftUI

struct ConnectionsSection: View {
    let stats: ConnectionStats

    var body: some View {
        BoxSection {
            DetailRow(label: "Opened", value: stats.opened.formatted())
            if let median = stats.medianRoundTrip { DetailRow(label: "Median round trip", value: AnalysisText.answerTime(median)) }
            DetailRow(label: "Refused", value: stats.refused.formatted())
            DetailRow(label: "Reset by server", value: stats.reset.formatted())
            DetailRow(label: "No answer", value: stats.noAnswer.formatted())
            if stats.bytesSent > 0 { DetailRow(label: "Retransmitted", value: AnalysisText.retransmitted(stats)) }
            NavigationLink(value: ConnectionDetail()) { Text("Slowest and failed").font(.body) }
        } header: {
            InfoTitle("Connections", points: [
                "Measured by iOS on this phone's TCP connections.",
                "Retransmitted is data this phone had to send again, counted when a connection ends.",
                "What servers sent again is not visible here."
            ])
        }
    }
}

/// The page with the slowest round trips and the failed connections.
struct ConnectionDetail: Hashable {}

struct ConnectionDetailView: View {
    let stats: ConnectionStats
    @ObservedObject var store: SiteStore

    var body: some View {
        let slowest = SiteInsights.slowestRoundTrip(store.snapshot?.sites ?? []), failures = stats.failures
        List {
            if slowest.isEmpty, failures.isEmpty { BoxSection { Text("No measured or failed connections in this capture.").font(.body).foregroundStyle(.secondary) } }
            if !slowest.isEmpty {
                BoxSection("Slowest round trip") {
                    ForEach(slowest, id: \.site.key) { NameRow(name: $0.site.key, detail: AnalysisText.roundTripDetail($0.site, median: $0.median)) }
                }
            }
            if !failures.isEmpty {
                BoxSection("Failed") {
                    ForEach(failures, id: \.self) { NameRow(name: $0.target, detail: AnalysisText.failureDetail($0)) }
                }
            }
        }
        .boxList()
        .navigationTitle("Connections")
        .navigationBarTitleDisplayMode(.inline)
    }
}
