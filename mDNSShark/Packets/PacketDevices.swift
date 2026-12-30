// mDNSShark/Packets/PacketDevices.swift
import SwiftUI

/// Finds the scanned device at the other end of a packet. Addresses move between devices and networks, so a match needs a packet
/// captured near the scan, with no scan of another network in between.
struct PacketDevices {
    static let secondsAroundScan: TimeInterval = 3600

    private var byAddress: [String: DiscoveredDevice] = [:]
    private var covered: ClosedRange<Date>?

    init(devices: [DiscoveredDevice], scannedAt: Date?, ownKeys: Set<String> = [], otherNetworkScans: [Date] = []) {
        guard let scannedAt else { return }
        let from = scannedAt.addingTimeInterval(-Self.secondsAroundScan)
        let moved = otherNetworkScans.filter { $0 < scannedAt }.max() ?? from
        covered = max(from, moved)...scannedAt.addingTimeInterval(Self.secondsAroundScan)
        var shared = Set<String>()
        for device in devices where device.isOnLocalSubnet != false {
            for key in Set((device.addresses + [device.ipAddress]).map(LocalInterfaces.addressMatchKey)) where !ownKeys.contains(key) {
                if byAddress.updateValue(device, forKey: key) != nil { shared.insert(key) }
            }
        }
        // An address on two rows names neither.
        for key in shared { byAddress[key] = nil }
    }

    func device(of packet: PacketModel) -> DiscoveredDevice? {
        guard covered?.contains(packet.timestamp) == true else { return nil }
        return byAddress[LocalInterfaces.addressMatchKey(packet.remoteIP)]
    }
}

extension LANInventory {
    /// When other networks than the newest scan's were scanned.
    var otherNetworkScans: [Date] {
        guard let newest = historyEntries.last else { return [] }
        return historyEntries.filter { !LANMatcher.compatible($0.network, newest.network) }.map(\.startedAt)
    }
}

/// Opens Packets with only this device's packets. Shown when the capture has some.
struct ShowPacketsCard: View {
    @EnvironmentObject private var capture: PacketCaptureManager
    @EnvironmentObject private var coordinator: AppCoordinator
    let ip: String

    var body: some View {
        if capture.names.hasPackets(with: ip) {
            TitledCard(title: "Packets") {
                VStack(alignment: .leading, spacing: 4) {
                    Button { coordinator.showPackets(with: ip) } label: { Text("Show packets").font(.body.weight(.semibold)).tapTarget() }
                        .buttonStyle(.borderless)
                    Text("Packets between this iPhone and \(ip) in the last capture, and the mDNS announcements sent from it.")
                        .font(.body).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}
