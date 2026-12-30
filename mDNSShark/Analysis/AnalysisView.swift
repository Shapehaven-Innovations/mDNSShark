// mDNSShark/Analysis/AnalysisView.swift
import SwiftUI

struct AnalysisView: View {
    @EnvironmentObject var analysisVM: AnalysisViewModel
    @EnvironmentObject private var captureManager: PacketCaptureManager

    var body: some View {
        NavigationStack {
            List {
                SitesSectionView(store: captureManager.sites, isCapturing: captureManager.isCapturing)
                Section {
                    trafficRow("Inbound", analysisVM.inboundBytes)
                    trafficRow("Outbound", analysisVM.outboundBytes)
                    DetailRow(label: "Total packets", value: analysisVM.totalPackets.formatted())
                    if analysisVM.ownScanPackets > 0 { DetailRow(label: "Own scan packets", value: analysisVM.ownScanPackets.formatted()) }
                    if analysisVM.decryptedRequests > 0 { DetailRow(label: "Decrypted requests", value: analysisVM.decryptedRequests.formatted()) }
                } header: {
                    Text("Network traffic")
                } footer: {
                    if analysisVM.ownScanPackets > 0 { Text("Inbound, outbound and protocols leave out this app's own scan.") }
                }
                Section("Protocols") {
                    if analysisVM.protocolDistribution.isEmpty {
                        Text("No data yet. Start a capture on Packets.").font(.subheadline).foregroundStyle(.secondary)
                    }
                    ForEach(analysisVM.protocolDistribution.sorted { $0.value > $1.value }, id: \.key) { name, share in
                        DetailRow(label: name, value: String(format: "%.0f%%", share))
                    }
                }
                if !analysisVM.recommendations.isEmpty {
                    Section("Security recommendations") {
                        ForEach(analysisVM.recommendations) { RecommendationRowView(rec: $0) }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 8, for: .scrollContent)
            .titleRow(.analysis)
            .navigationDestination(for: SiteLink.self) { SiteDetailView(store: captureManager.sites, key: $0.key) }
        }
    }

    private func trafficRow(_ label: String, _ bytes: Int64) -> some View {
        DetailRow(label: label, value: ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file))
    }
}
