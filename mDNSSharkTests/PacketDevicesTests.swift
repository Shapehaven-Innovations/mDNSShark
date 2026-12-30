import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("Devices on packets") struct PacketDevicesTests {
    private let scan = Date(timeIntervalSince1970: 1_800_000_000)
    private let camera = DiscoveredDevice(hostname: "camera.local", ipAddress: "192.168.1.30", addresses: ["192.168.1.30", "fe80::1%en0"])

    private func packet(_ ip: String, after seconds: TimeInterval = 0, inbound: Bool = false) -> PacketModel {
        PacketModel(frameNumber: 1, timestamp: scan.addingTimeInterval(seconds), sourceIP: inbound ? ip : "100.64.0.1",
                    destinationIP: inbound ? "100.64.0.1" : ip, protocolName: "TCP", length: 40, info: "", hexDump: "",
                    direction: inbound ? .inbound : .outbound)
    }

    @Test func matchesTheRemoteEndInBothDirections() {
        let devices = PacketDevices(devices: [camera], scannedAt: scan, sameNetworkBefore: true)
        #expect(devices.device(of: packet("192.168.1.30"))?.id == camera.id)
        #expect(devices.device(of: packet("192.168.1.30", inbound: true))?.id == camera.id)
        #expect(devices.device(of: packet("fe80::1", inbound: true))?.id == camera.id)
        #expect(devices.device(of: packet("192.168.1.3")) == nil)
    }

    @Test func farFromTheScanNothingIsNamed() {
        let devices = PacketDevices(devices: [camera], scannedAt: scan, sameNetworkBefore: true)
        #expect(devices.device(of: packet("192.168.1.30", after: 3500)) != nil)
        #expect(devices.device(of: packet("192.168.1.30", after: 3700)) == nil)
        #expect(devices.device(of: packet("192.168.1.30", after: -3700)) == nil)
        #expect(PacketDevices(devices: [camera], scannedAt: nil, sameNetworkBefore: true).device(of: packet("192.168.1.30")) == nil)
    }

    @Test func afterAMovePacketsFromBeforeTheScanAreNotNamed() {
        let devices = PacketDevices(devices: [camera], scannedAt: scan, sameNetworkBefore: false)
        #expect(devices.device(of: packet("192.168.1.30", after: -1)) == nil)
        #expect(devices.device(of: packet("192.168.1.30", after: 1)) != nil)
    }

    @Test func nothingIsNamedOnceThePhoneIsOnAnotherNetwork() throws {
        func own(_ network: String) throws -> LocalInterfaces.OwnAddresses {
            LocalInterfaces.OwnAddresses(primary: [], all: [], primarySubnet: .init(network: try #require(LocalInterfaces.ipv4Value(network)), prefixLength: 24))
        }
        var now = try own("192.168.1.0")
        let vm = NetworkScanViewModel(ownAddresses: { now }, probe: { _, _ in })
        vm.seedScanStart(scan)
        vm.devices = [camera]
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("packet-devices-\(UUID().uuidString)/devices.json")
        let inventory = LANInventory(store: LANInventoryStore(fileURL: url), defaults: .isolated())
        #expect(vm.networkCIDR == "192.168.1.0/24")
        #expect(PacketDevicesSource.make(scan: vm, inventory: inventory).device(of: packet("192.168.1.30", after: 1))?.id == camera.id)
        now = try own("10.0.0.0")
        #expect(PacketDevicesSource.make(scan: vm, inventory: inventory).device(of: packet("192.168.1.30", after: 1)) == nil)
    }

    @Test func ownSharedAndForeignAddressesAreNotNamed() {
        #expect(PacketDevices(devices: [camera], scannedAt: scan, ownKeys: ["192.168.1.30"], sameNetworkBefore: true).device(of: packet("192.168.1.30")) == nil)
        let twin = DiscoveredDevice(hostname: "twin.local", ipAddress: "192.168.1.30")
        #expect(PacketDevices(devices: [camera, twin], scannedAt: scan, sameNetworkBefore: true).device(of: packet("192.168.1.30")) == nil)
        var away = camera
        away.isOnLocalSubnet = false
        #expect(PacketDevices(devices: [away], scannedAt: scan, sameNetworkBefore: true).device(of: packet("192.168.1.30")) == nil)
    }

    @Test func theCaptureKnowsWhichAddressesItHas() {
        var first = PacketNames(), second = PacketNames()
        first.add(packet("192.168.1.30"))
        second.add(packet("192.168.1.31", inbound: true))
        first.merge(second)
        #expect(first.hasPackets(with: "192.168.1.30") && first.hasPackets(with: "192.168.1.31"))
        #expect(!first.hasPackets(with: "192.168.1.3"))
    }

    @Test func showingPacketsKeepsTheTabItLeaves() {
        var navigation = TabNavigation(selected: .devices)
        navigation.showPackets(search: "host:192.168.1.30")
        #expect(navigation.selected == .packets && navigation.packetsSearch == "host:192.168.1.30")
        #expect(navigation.linkCount(.packets) == 1 && navigation.linkCount(.devices) == 0)
        navigation.packetsSearchShown()
        #expect(navigation.packetsSearch == nil)
    }
}
