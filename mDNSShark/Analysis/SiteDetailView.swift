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
                Text("This site is not in the current capture.").foregroundStyle(.secondary)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Site")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder private func content(_ entry: SiteEntry, _ model: SiteRowModel) -> some View {
        Section {
            DetailRow(label: "Name", value: model.title, literal: true)
            DetailRow(label: "Name from", value: model.sourceText)
            if entry.nameSource == .sni, entry.dnsNamedConnections > 0 {
                DetailRow(label: "Named by DNS only", value: SiteRowModel.count(entry.dnsNamedConnections))
            }
            if let text = model.candidatesText { Text(verbatim: text).font(.subheadline).foregroundStyle(.secondary) }
        }
        Section("Traffic") {
            DetailRow(label: "Connections", value: "\(entry.connections)")
            DetailRow(label: "Sent", value: SiteRowModel.size(entry.bytesOut))
            DetailRow(label: "Received", value: SiteRowModel.size(entry.bytesIn))
        }
        Section("Timing") {
            DetailRow(label: "First contact", value: Self.dateAndTime(entry.firstSeen))
            DetailRow(label: "Last contact", value: Self.dateAndTime(entry.lastSeen))
            if let text = model.repeatText { RepeatLabel(text: text) }
        }
        Section("Addresses") {
            ForEach(entry.addresses, id: \.self) { Text(verbatim: $0).font(.subheadline.monospacedDigit()).textSelection(.enabled) }
        }
        Section("Ports") {
            Text(verbatim: entry.ports.map(String.init).joined(separator: ", ")).font(.subheadline.monospacedDigit())
        }
        Section("Recent connections") {
            ForEach(Array(entry.recentStarts.sorted(by: >).prefix(20).enumerated()), id: \.offset) { _, start in
                Text(verbatim: SiteRowModel.time(start)).font(.subheadline.monospacedDigit())
            }
        }
    }

    private static func dateAndTime(_ date: Date) -> String {
        "\(date.formatted(date: .abbreviated, time: .omitted)), \(SiteRowModel.time(date))"
    }
}
