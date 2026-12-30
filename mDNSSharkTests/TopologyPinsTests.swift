import Testing
import Foundation
@testable import mDNSShark

@Suite("Topology pins")
struct TopologyPinsTests {
    private let home = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")
    private let cafe = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:02")
    private let ip = "192.168.1.20"

    @Test("a pinned record is found at any address on any network, and its old address is not") func recordPin() {
        let id = UUID()
        var pins = TopologyPins(raw: "")
        pins.toggle(recordID: id, ip: ip, network: home)
        pins = TopologyPins(raw: pins.raw)
        #expect(pins.contains(recordID: id, ip: "10.0.0.9", network: cafe))
        #expect(!pins.contains(recordID: UUID(), ip: ip, network: home))
        #expect(!pins.contains(recordID: nil, ip: ip, network: home))
    }

    @Test("a row without a record is pinned by address on that network only") func addressPin() {
        var pins = TopologyPins(raw: "")
        pins.toggle(recordID: nil, ip: ip, network: home)
        pins = TopologyPins(raw: pins.raw)
        #expect(pins.contains(recordID: nil, ip: ip, network: home))
        #expect(!pins.contains(recordID: nil, ip: ip, network: cafe))
        #expect(!pins.contains(recordID: nil, ip: ip, network: nil))
        // The scan that ends next gives the row its record.
        #expect(pins.contains(recordID: UUID(), ip: ip, network: home))
    }

    @Test("toggling twice leaves nothing, also when the row gained a record in between") func unpin() {
        let id = UUID()
        var pins = TopologyPins(raw: "")
        pins.toggle(recordID: nil, ip: ip, network: home)
        pins.toggle(recordID: id, ip: ip, network: home)
        #expect(pins.isEmpty)
        pins.toggle(recordID: id, ip: ip, network: home)
        #expect(!pins.isEmpty)
        pins.toggle(recordID: id, ip: "10.0.0.9", network: cafe)
        #expect(pins.isEmpty && pins.raw.isEmpty)
    }

    @Test("plain addresses from older versions are dropped") func oldPins() {
        let pins = TopologyPins(raw: "192.168.1.20,192.168.1.21")
        #expect(pins.isEmpty)
        #expect(!pins.contains(recordID: nil, ip: ip, network: home))
    }

    @MainActor
    @Test("the network a row is pinned on is the last scan's while the address range is the same") func network() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("pins-\(UUID().uuidString)/devices.json")
        let inv = LANInventory(store: LANInventoryStore(fileURL: url), debounce: .seconds(60), defaults: .isolated())
        #expect(inv.network(forCIDR: "Unknown") == nil)
        let row = LANObservation(ip: ip, ipv4s: [ip], hostNames: ["desk.local"], seenAt: Date())
        inv.scanDidFinish(LANScanInput(observations: [row], network: home, macsHidden: false))
        #expect(inv.network(forCIDR: "192.168.1.0/24") == home)
        #expect(inv.network(forCIDR: "10.0.0.0/24") == LANNetwork(subnet: "10.0.0.0/24"))
        #expect(inv.recordID(forRow: row.rowID) == inv.records.first?.id && inv.recordID(forRow: UUID()) == nil)
    }
}
