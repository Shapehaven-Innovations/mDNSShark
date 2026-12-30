// mDNSShark/Packets/PacketDevices.swift
import Combine
import SwiftUI

/// Finds the scanned device at the other end of a packet. Addresses move between devices and networks, so only packets captured near
/// the scan match, and those from before it only when the scan before was on the same network.
struct PacketDevices: Equatable {
    struct Match: Equatable {
        let id: UUID
        let name: String
        let icon: String
    }

    static let secondsAroundScan: TimeInterval = 3600

    private var byAddress: [String: Match] = [:]
    private var covered: ClosedRange<Date>?

    init() {}

    init(devices: [DiscoveredDevice], scannedAt: Date?, ownKeys: Set<String> = [], sameNetworkBefore: Bool) {
        guard let scannedAt else { return }
        covered = (sameNetworkBefore ? scannedAt.addingTimeInterval(-Self.secondsAroundScan) : scannedAt)...scannedAt.addingTimeInterval(Self.secondsAroundScan)
        var shared = Set<String>()
        for device in devices where device.isOnLocalSubnet != false {
            let match = Match(id: device.id, name: device.shownName, icon: device.shownIcon)
            for key in Set((device.addresses + [device.ipAddress]).map(LocalInterfaces.addressMatchKey)) where !ownKeys.contains(key) {
                if byAddress.updateValue(match, forKey: key) != nil { shared.insert(key) }
            }
        }
        // An address on two rows names neither.
        for key in shared { byAddress[key] = nil }
    }

    func device(of packet: PacketModel) -> Match? {
        guard covered?.contains(packet.timestamp) == true else { return nil }
        return byAddress[LocalInterfaces.addressMatchKey(packet.remoteIP)]
    }
}

/// Keeps the matches current. Its own object, so a scan redraws the packet list only when a name in it can change.
@MainActor
final class PacketDevicesSource: ObservableObject {
    @Published private(set) var devices = PacketDevices()
    private var updates: AnyCancellable?

    init(scan: NetworkScanViewModel, inventory: LANInventory, capture: PacketCaptureManager) {
        updates = Publishers.CombineLatest3(scan.$devices, inventory.$historyEntries, capture.$isCapturing)
            .debounce(for: .milliseconds(500), scheduler: DispatchQueue.main)
            .sink { [weak self, weak scan, weak inventory] _ in
                guard let self, let scan, let inventory else { return }
                let new = Self.make(scan: scan, inventory: inventory)
                if new != devices { devices = new }
            }
    }

    static func make(scan: NetworkScanViewModel, inventory: LANInventory) -> PacketDevices {
        guard let scannedAt = scan.scanStartedAt else { return PacketDevices() }
        // Read live, not from the scan. The phone has moved since then, so new packets belong to another network.
        if let live = scan.ownAddressesProvider().primarySubnet?.cidr, live != scan.networkCIDR { return PacketDevices() }
        let previous = inventory.historyEntries.last { $0.startedAt < scannedAt }
        let network = inventory.network(forCIDR: scan.networkCIDR)
        let same = previous.flatMap { entry in network.map { LANMatcher.compatible(entry.network, $0) } } ?? false
        return PacketDevices(devices: scan.devices, scannedAt: scannedAt, ownKeys: scan.ownAddressMatchKeys, sameNetworkBefore: same)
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
