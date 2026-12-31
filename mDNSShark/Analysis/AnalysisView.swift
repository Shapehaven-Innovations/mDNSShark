// mDNSShark/Analysis/AnalysisView.swift
import SwiftUI

struct AnalysisView: View {
    @EnvironmentObject var analysisVM: AnalysisViewModel
    @EnvironmentObject private var captureManager: PacketCaptureManager

    var body: some View {
        NavigationStack {
            List {
                if analysisVM.totalPackets + analysisVM.decryptedRequests > 0 { captureSection }
                // One step is a single block, not a graph.
                if analysisVM.timeline.buckets.count > 1, analysisVM.timeline.peakBytesPerSecond > 0 {
                    Section("Traffic over time") { TrafficChart(timeline: analysisVM.timeline) }
                }
                MostDataSection(store: captureManager.sites)
                InsightsSection(store: captureManager.sites)
                if captureManager.dns.queries > 0 { DNSSection(dns: captureManager.dns, captureEnd: analysisVM.timeline.end) }
                if !captureManager.connections.isEmpty { ConnectionsSection(stats: captureManager.connections) }
                if !analysisVM.protocols.isEmpty { protocolsSection }
                PortsSection(store: captureManager.sites, ports: analysisVM.ports)
                SitesSectionView(store: captureManager.sites, isCapturing: captureManager.isCapturing)
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 8, for: .scrollContent)
            .titleRow(.analysis)
            .navigationDestination(for: SiteLink.self) { SiteDetailView(store: captureManager.sites, key: $0.key) }
            .navigationDestination(for: SiteList.self) { SiteListView(store: captureManager.sites, list: $0) }
            .navigationDestination(for: DNSDetail.self) { _ in DNSDetailView(dns: captureManager.dns) }
            .navigationDestination(for: ConnectionDetail.self) { _ in
                ConnectionDetailView(stats: captureManager.connections, store: captureManager.sites)
            }
            .navigationDestination(for: PortList.self) { _ in PortListView(store: captureManager.sites) }
        }
    }

    private var captureSection: some View {
        Section {
            DetailRow(label: "Duration", value: AnalysisText.duration(analysisVM.timeline.duration))
            DetailRow(label: "Packets", value: analysisVM.totalPackets.formatted())
            DetailRow(label: "Received", value: SiteRowModel.size(analysisVM.inboundBytes))
            DetailRow(label: "Sent", value: SiteRowModel.size(analysisVM.outboundBytes))
            if let average = analysisVM.averageBytesPerSecond { DetailRow(label: "Average", value: "\(SiteRowModel.size(Int64(average)))/s") }
            if analysisVM.ownScanPackets > 0 { DetailRow(label: "Own scan packets", value: analysisVM.ownScanPackets.formatted()) }
            if analysisVM.decryptedRequests > 0 { DetailRow(label: "Decrypted requests", value: analysisVM.decryptedRequests.formatted()) }
        } header: {
            Text("This capture")
        } footer: {
            if analysisVM.ownScanPackets > 0 { Text("Received, sent, average, the graph, protocols and ports leave out this app's own scan.") }
        }
    }

    private var protocolsSection: some View {
        Section {
            ForEach(analysisVM.protocols) { item in
                let detail = "\(AnalysisText.count(item.packets, "packet")) · \(SiteRowModel.size(item.bytes))"
                BarRow(name: item.name, detail: detail, bar: ShareBar(received: analysisVM.share(of: item)))
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(Text(verbatim: AnalysisText.spoken(item.name, detail)))
            }
        } header: {
            Text("Protocols")
        } footer: {
            Text("Bars show the share of packets.")
        }
    }
}

private struct DNSSection: View {
    let dns: DNSTimings
    let captureEnd: Date?

    var body: some View {
        Section {
            DetailRow(label: "Queries", value: dns.queries.formatted())
            if let median = dns.median { DetailRow(label: "Median answer", value: AnalysisText.answerTime(median)) }
            if let slowest = dns.slowest.first { DetailRow(label: "Slowest answer", value: AnalysisText.answerTime(slowest.seconds)) }
            DetailRow(label: "Failed", value: dns.failed.formatted())
            DetailRow(label: "No answer", value: dns.unanswered(at: captureEnd).formatted())
            NavigationLink(value: DNSDetail()) { Text("Servers, failed and slowest").font(.body) }
        } header: {
            Text("DNS")
        } footer: {
            Text("Time from the query to its answer, as this phone saw it. Names asked over encrypted DNS are not visible here.")
        }
    }
}

/// The page with every contacted port.
struct PortList: Hashable {}

private struct PortsSection: View {
    private static let shown = 8
    @ObservedObject var store: SiteStore
    let ports: [AnalysisViewModel.PortTotal]

    var body: some View {
        if !ports.isEmpty {
            Section {
                PortRows(ports: Array(ports.prefix(Self.shown)), sites: store.snapshot?.sites ?? [])
                if ports.count > Self.shown {
                    NavigationLink(value: PortList()) { Text(verbatim: "All \(ports.count) ports").font(.body) }
                }
            } header: {
                Text("Ports contacted")
            } footer: {
                Text(PortRows.footer)
            }
        }
    }
}

private struct PortListView: View {
    @EnvironmentObject private var analysisVM: AnalysisViewModel
    @ObservedObject var store: SiteStore

    var body: some View {
        List {
            Section {
                if analysisVM.ports.isEmpty { Text("No ports in this capture.").font(.body).foregroundStyle(.secondary) }
                PortRows(ports: analysisVM.ports, sites: store.snapshot?.sites ?? [])
            } footer: {
                if !analysisVM.ports.isEmpty { Text(PortRows.footer) }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Ports contacted")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct PortRows: View {
    static let footer = "Tap a port to see its packets."
    @EnvironmentObject private var coordinator: AppCoordinator
    let ports: [AnalysisViewModel.PortTotal]
    let sites: [SiteEntry]

    var body: some View {
        ForEach(ports) { port in
            let name = AnalysisText.port(port.port)
            let detail = AnalysisText.portDetail(port, sites: sites.filter { $0.ports.contains { Int($0) == port.port } }.count)
            Button { coordinator.showPackets(port: port.port) } label: {
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: name).font(.body.weight(.semibold).monospacedDigit()).foregroundStyle(Color.primary)
                    Text(verbatim: detail).font(.body).foregroundStyle(Color.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .accessibilityLabel(Text(verbatim: AnalysisText.spoken(name, detail)))
        }
    }
}
