// mDNSShark/Topology/TopologySelection.swift
import Foundation

/// Which devices the map draws: the hub always, then the pins that match the filters, then the first other matches up to the limit.
struct TopologySelection {
    let hub: DiscoveredDevice?
    let others: [DiscoveredDevice]
    /// Said under the map when it leaves matching devices out, or when nothing matches.
    let note: String?

    init(sorted devices: [DiscoveredDevice], limit: Int = 10, isPinned: (DiscoveredDevice) -> Bool, matches: (DiscoveredDevice) -> Bool) {
        guard let hub = TopologyView.layout(devices).hub else {
            (self.hub, others, note) = (nil, [], nil)
            return
        }
        let matching = devices.filter { $0.id != hub.id && matches($0) }
        let pinned = matching.filter(isPinned)
        let drawn = pinned + matching.filter { !isPinned($0) }.prefix(limit)
        // The hub goes first, so the ring keeps it as the hub.
        (self.hub, others) = TopologyView.layout([hub] + drawn)
        let hubCount = matches(hub) ? 1 : 0
        let total = matching.count + hubCount
        if total == 0 {
            note = devices.count > 1 ? "No other devices match the current filter." : "No devices match the current filter."
        } else {
            note = drawn.count < matching.count ? "Showing \(drawn.count + hubCount) of \(total) devices" : nil
        }
    }
}
