// mDNSShark/Analysis/SiteDetailView.swift
import SwiftUI

/// One contacted site. It follows the capture while it runs.
struct SiteDetailView: View {
    @ObservedObject var store: SiteStore
    let key: String

    var body: some View {
        List {
            if let entry = store.snapshot?.sites.first(where: { $0.key == key }) {
                content(entry, SiteRowModel(entry: entry))
            } else {
                BoxSection { Text("This site is not in the current capture.").foregroundStyle(.secondary) }
            }
        }
        .boxList()
        .navigationTitle("Site")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder private func content(_ entry: SiteEntry, _ model: SiteRowModel) -> some View {
        BoxSection {
            DetailRow(label: "Name", value: model.title, literal: true)
            DetailRow(label: "Name from", value: model.sourceText)
            if entry.nameSource == .sni, entry.dnsNamedConnections > 0 {
                DetailRow(label: "Named by DNS only", value: SiteRowModel.count(entry.dnsNamedConnections))
            }
            if let text = model.candidatesText { Text(verbatim: text).font(.body).foregroundStyle(.secondary) }
        }
        BoxSection("Traffic") {
            DetailRow(label: "Connections", value: "\(entry.connections)")
            DetailRow(label: "Sent", value: SiteRowModel.size(entry.bytesOut))
            DetailRow(label: "Received", value: SiteRowModel.size(entry.bytesIn))
        }
        if entry.medianRoundTrip != nil || entry.failedConnections != nil {
            BoxSection("Connection quality") {
                if let median = entry.medianRoundTrip { DetailRow(label: "Round trip, median", value: AnalysisText.answerTime(median)) }
                if let slowest = entry.slowestRoundTrip { DetailRow(label: "Round trip, slowest", value: AnalysisText.answerTime(slowest)) }
                DetailRow(label: "Failed", value: (entry.failedConnections ?? 0).formatted())
            }
        }
        BoxSection("Timing") {
            DetailRow(label: "First contact", value: Self.dateAndTime(entry.firstSeen))
            DetailRow(label: "Last contact", value: Self.dateAndTime(entry.lastSeen))
            if let text = model.repeatText { RepeatLabel(text: text) }
        }
        BoxSection("Addresses") {
            ForEach(entry.addresses, id: \.self) { Text(verbatim: $0).font(.body.monospacedDigit()).textSelection(.enabled) }
        }
        BoxSection("Ports") {
            Text(verbatim: entry.ports.map(String.init).joined(separator: ", ")).font(.body.monospacedDigit())
        }
        BoxSection("Recent connections") {
            ForEach(Array(entry.recentStarts.sorted(by: >).prefix(20).enumerated()), id: \.offset) { _, start in
                Text(verbatim: SiteRowModel.time(start)).font(.body.monospacedDigit())
            }
        }
    }

    private static func dateAndTime(_ date: Date) -> String {
        "\(date.formatted(date: .abbreviated, time: .omitted)), \(SiteRowModel.time(date))"
    }
}
