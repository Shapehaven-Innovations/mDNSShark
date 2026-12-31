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
    @Published var protocolDistribution: [String: Double] = [:]

    init() {}

    // Running totals, so each publish walks only the appended packets. seenCount and lastID detect a reset or replacement and force a recount.
    private var seenCount = 0
    private var lastID: UUID?
    private var protocolCounts: [String: Int] = [:]

    // Decrypted requests duplicate bytes already counted as encrypted frames and have no pcap record, so only real frames count.
    func ingest(packets: [PacketModel], ownScan: ScanTrafficFilter? = nil) {
        let appendOnly = packets.count >= seenCount && (seenCount == 0 || packets[seenCount - 1].id == lastID)
        if !appendOnly {
            seenCount = 0; lastID = nil; protocolCounts = [:]
            totalPackets = 0; inboundBytes = 0; outboundBytes = 0; ownScanPackets = 0; decryptedRequests = 0
        }
        var frames = 0, scanFrames = 0, decrypted = 0
        var inbound: Int64 = 0
        var outbound: Int64 = 0
        for p in packets[seenCount...] {
            if p.isDecryptedRequest { decrypted += 1; continue }
            frames += 1
            if ownScan?.hides(p) == true { scanFrames += 1; continue }
            if p.direction == .inbound { inbound += Int64(p.length) } else if p.direction == .outbound { outbound += Int64(p.length) }
            protocolCounts[p.protocolName, default: 0] += 1
        }
        seenCount = packets.count
        lastID = packets.last?.id
        totalPackets += frames
        ownScanPackets += scanFrames
        decryptedRequests += decrypted
        inboundBytes += inbound
        outboundBytes += outbound
        let total = Double(totalPackets - ownScanPackets)
        protocolDistribution = total > 0 ? protocolCounts.mapValues { Double($0) / total * 100.0 } : [:]
    }
}
