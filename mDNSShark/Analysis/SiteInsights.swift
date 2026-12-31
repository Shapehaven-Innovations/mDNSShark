// mDNSShark/Analysis/SiteInsights.swift
import Foundation

/// What stands out among the sites of one capture. Each list is empty when its rule does not hold.
enum SiteInsights {
    /// Most received and sent bytes first.
    static func mostData(_ sites: [SiteEntry], limit: Int = 5) -> [SiteEntry] {
        let used = sites.filter { $0.bytesIn + $0.bytesOut > 0 }
        return Array(used.sorted { ($0.bytesIn + $0.bytesOut, $1.key) > ($1.bytesIn + $1.bytesOut, $0.key) }.prefix(limit))
    }

    /// Sites that connect on a timer, most often first.
    static func repeating(_ sites: [SiteEntry]) -> [(site: SiteEntry, period: TimeInterval)] {
        sites.compactMap { site in RepeatDetector.period(starts: site.recentStarts).map { (site: site, period: $0) } }
            .sorted { ($0.period, $0.site.key) < ($1.period, $1.site.key) }
    }

    /// Internet sites contacted on port 80. Devices on the local network are left out.
    static func onPort80(_ sites: [SiteEntry]) -> [SiteEntry] {
        sites.filter { $0.ports.contains(80) && $0.addresses.contains { !SSDPDescriptionFetcher.isLANLocalAddress($0) } }
            .sorted { $0.key < $1.key }
    }
}
