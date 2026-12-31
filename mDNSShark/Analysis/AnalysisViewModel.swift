// mDNSShark/Analysis/AnalysisViewModel.swift
import Foundation

@MainActor
final class AnalysisViewModel: ObservableObject {
    @Published var inboundBytes: Int64 = 0
    @Published var outboundBytes: Int64 = 0
    @Published var totalPackets: Int = 0
    /// Packets of this app's own scan, left out of the bytes and the protocol shares.
    @Published var ownScanPackets: Int = 0
    @Published var decryptedRequests: Int = 0

    /// Largest packet count first.
    @Published private(set) var protocols: [ProtocolTotal] = []
    /// Most bytes first.
    @Published private(set) var ports: [PortTotal] = []
    @Published private(set) var timeline = CaptureTimeline()

    struct ProtocolTotal: Equatable, Identifiable {
        var id: String { name }
        let name: String
        var packets = 0
        var bytes: Int64 = 0
    }

    /// One remote port this phone sent to.
    struct PortTotal: Equatable, Identifiable {
        var id: Int { port }
        let port: Int
        var bytes: Int64 = 0
        var addresses: Set<String> = []
    }

    /// Bytes per second over the whole capture; nil under one second.
    var averageBytesPerSecond: Double? {
        timeline.duration >= 1 ? Double(inboundBytes + outboundBytes) / timeline.duration : nil
    }

    /// The part of the counted packets that used this protocol, 0 to 1.
    func share(of item: ProtocolTotal) -> Double {
        let counted = totalPackets - ownScanPackets
        return counted > 0 ? Double(item.packets) / Double(counted) : 0
    }

    init() {}

    // Running totals, so each publish walks only the appended packets. seenCount and lastID detect a reset or replacement and force a recount.
    private var seenCount = 0
    private var lastID: UUID?
    private var protocolTotals: [String: ProtocolTotal] = [:]
    private var portTotals: [Int: PortTotal] = [:]

    // Decrypted requests duplicate bytes already counted as encrypted frames and have no pcap record, so only real frames count.
    func ingest(packets: [PacketModel], ownScan: ScanTrafficFilter? = nil) {
        let appendOnly = packets.count >= seenCount && (seenCount == 0 || packets[seenCount - 1].id == lastID)
        if !appendOnly {
            seenCount = 0; lastID = nil; protocolTotals = [:]; portTotals = [:]
            totalPackets = 0; inboundBytes = 0; outboundBytes = 0; ownScanPackets = 0; decryptedRequests = 0
        }
        var timeline = appendOnly ? self.timeline : CaptureTimeline()
        var frames = 0, scanFrames = 0, decrypted = 0
        var inbound: Int64 = 0
        var outbound: Int64 = 0
        for p in packets[seenCount...] {
            if p.isDecryptedRequest { decrypted += 1; continue }
            frames += 1
            if ownScan?.hides(p) == true { scanFrames += 1; timeline.extend(to: p.timestamp); continue }
            timeline.add(p)
            if p.direction == .inbound { inbound += Int64(p.length) } else if p.direction == .outbound { outbound += Int64(p.length) }
            protocolTotals[p.protocolName, default: ProtocolTotal(name: p.protocolName)].packets += 1
            protocolTotals[p.protocolName]?.bytes += Int64(p.length)
            countPort(p)
        }
        seenCount = packets.count
        lastID = packets.last?.id
        totalPackets += frames
        ownScanPackets += scanFrames
        decryptedRequests += decrypted
        inboundBytes += inbound
        outboundBytes += outbound
        self.timeline = timeline
        protocols = protocolTotals.values.sorted { ($0.packets, $1.name) > ($1.packets, $0.name) }
        ports = portTotals.values.sorted { ($0.bytes, $1.port) > ($1.bytes, $0.port) }
    }

    /// A port counts once the phone sent to it, so the random port of a device that announces itself is not listed.
    private func countPort(_ packet: PacketModel) {
        guard packet.captureSource == .tunnel,
              let port = packet.direction == .outbound ? packet.destinationPort : packet.sourcePort else { return }
        if packet.direction == .outbound {
            portTotals[port, default: PortTotal(port: port)].addresses.insert(packet.destinationIP)
        }
        portTotals[port]?.bytes += Int64(packet.length)
    }
}
