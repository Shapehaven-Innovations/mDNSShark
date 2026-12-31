import Testing
import Foundation
@testable import mDNSShark

@Suite("Topology selection")
struct TopologySelectionTests {
    /// A router at .1 and `count` more devices, already in map order.
    private func network(_ count: Int) -> [DiscoveredDevice] {
        var router = DiscoveredDevice(hostname: "gate", ipAddress: "192.168.1.1")
        router.isDefaultGateway = true
        return [router] + (2..<(count + 2)).map {
            var d = DiscoveredDevice(hostname: "d\($0)", ipAddress: "192.168.1.\($0)")
            d.isDefaultGateway = false
            return d
        }
    }

    private func select(_ devices: [DiscoveredDevice], pins: Set<String> = [], matching: Set<String>? = nil) -> TopologySelection {
        TopologySelection(sorted: devices, isPinned: { pins.contains($0.ipAddress) },
                          matches: { matching?.contains($0.ipAddress) ?? true })
    }

    @Test("a filter reaches devices beyond the first ten, and the hub stays drawn")
    func filterCoversEveryDevice() {
        let map = select(network(42), matching: ["192.168.1.30", "192.168.1.40"])
        #expect(map.hub?.hostname == "gate")
        #expect(map.others.map(\.hostname) == ["d30", "d40"])
        #expect(map.countText == "2 devices")
    }

    @Test("without a filter the map draws the hub and ten devices and says how many there are")
    func countSaysWhatIsLeftOut() {
        let map = select(network(42))
        #expect(map.others.count == 10)
        #expect(map.countText == "11 of 43 devices")
        #expect(select(network(10)).countText == "11 devices")
    }

    @Test("the text counts matching devices only, so a hub that does not match is left out")
    func countWithFilter() {
        let map = select(network(42), matching: Set((20..<40).map { "192.168.1.\($0)" }))
        #expect(map.others.count == 10)
        #expect(map.countText == "10 of 20 devices")
    }

    @Test("pins that match come on top of the ten, pins that do not match are not drawn")
    func pins() {
        let map = select(network(42), pins: ["192.168.1.39", "192.168.1.5"], matching: Set((20..<40).map { "192.168.1.\($0)" }))
        #expect(map.others.first?.hostname == "d39")
        #expect(map.others.count == 11)
        #expect(!map.others.contains { $0.hostname == "d5" })
        #expect(map.countText == "11 of 20 devices")
    }

    @Test("a pinned hub is drawn once") func pinnedHub() {
        let map = select(network(3), pins: ["192.168.1.1"])
        #expect(map.hub?.hostname == "gate" && map.others.count == 3)
    }

    @Test("no match keeps the hub and says so") func noMatch() {
        let map = select(network(3), matching: [])
        #expect(map.hub?.hostname == "gate" && map.others.isEmpty)
        #expect(map.countText == "No devices")
        #expect(select([]).hub == nil && select([]).countText == "No devices"
                && select(network(0)).countText == "1 device")
    }
}
