// mDNSShark/Analysis/DNSDetailView.swift
import SwiftUI

/// The page with servers, failures and the slowest answers.
struct DNSDetail: Hashable {}

struct DNSDetailView: View {
    let dns: DNSTimings

    var body: some View {
        let servers = dns.servers, failures = dns.failures
        List {
            if servers.isEmpty { BoxSection { Text("No DNS queries in this capture.").font(.body).foregroundStyle(.secondary) } }
            if !servers.isEmpty {
                BoxSection("Servers asked") {
                    ForEach(servers) { NameRow(name: $0.address, detail: AnalysisText.serverDetail($0)) }
                }
            }
            if !failures.isEmpty {
                BoxSection("Failed") {
                    ForEach(failures, id: \.self) { NameRow(name: $0.name, detail: AnalysisText.failureDetail($0)) }
                }
            }
            if !dns.slowest.isEmpty {
                BoxSection("Slowest") {
                    ForEach(Array(dns.slowest.enumerated()), id: \.offset) { NameRow(name: $1.name, detail: AnalysisText.lookupDetail($1)) }
                }
            }
        }
        .boxList()
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// A name or address with one line about it.
struct NameRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let name: String
    let detail: String

    var body: some View {
        // The root zone has an empty name.
        let shown = name.isEmpty ? "." : name
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: shown.wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
                .font(.system(.body, design: .monospaced).weight(.semibold))
            Text(verbatim: detail).font(.body).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: AnalysisText.spoken(shown, detail)))
    }
}
