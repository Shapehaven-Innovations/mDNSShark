// mDNSShark/Topology/TopologySelection.swift
import Foundation

/// Which devices the map draws: the hub always, then the pins that match the filter, then the first other matches up to the limit.
struct TopologySelection {
    let hub: DiscoveredDevice?
    let others: [DiscoveredDevice]
    /// "11 of 44 devices" when the map leaves matching devices out, else how many match. A hub that does not match is not counted.
    let countText: String

    init(sorted devices: [DiscoveredDevice], limit: Int = 10, isPinned: (DiscoveredDevice) -> Bool, matches: (DiscoveredDevice) -> Bool) {
        guard let hub = TopologyView.layout(devices).hub else {
            (self.hub, others, countText) = (nil, [], "No devices")
            return
        }
        let matching = devices.filter { $0.id != hub.id && matches($0) }
        let pinned = matching.filter(isPinned)
        let drawn = pinned + matching.filter { !isPinned($0) }.prefix(limit)
        // The hub goes first, so the ring keeps it as the hub.
        (self.hub, others) = TopologyView.layout([hub] + drawn)
        let hubCount = matches(hub) ? 1 : 0
        let total = matching.count + hubCount
        let count = drawn.count < matching.count ? "\(drawn.count + hubCount) of \(total)" : total == 0 ? "No" : "\(total)"
        countText = "\(count) \(total == 1 ? "device" : "devices")"
    }
}
