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

    /// Highest median round trip first.
    static func slowestRoundTrip(_ sites: [SiteEntry], limit: Int = 20) -> [(site: SiteEntry, median: TimeInterval)] {
        let measured = sites.compactMap { site in site.medianRoundTrip.map { (site: site, median: $0) } }
        return Array(measured.sorted { ($0.median, $1.site.key) > ($1.median, $0.site.key) }.prefix(limit))
    }

    /// Internet sites contacted on port 80. Devices on the local network are left out.
    static func onPort80(_ sites: [SiteEntry]) -> [SiteEntry] {
        sites.filter { $0.ports.contains(80) && $0.addresses.contains { !SSDPDescriptionFetcher.isLANLocalAddress($0) } }
            .sorted { $0.key < $1.key }
    }
}

extension SiteEntry {
    /// Seconds, from the latest handshakes.
    var medianRoundTrip: TimeInterval? {
        guard let sorted = roundTrips?.sorted(), !sorted.isEmpty else { return nil }
        return Double(sorted[(sorted.count - 1) / 2] + sorted[sorted.count / 2]) / 2000
    }

    var slowestRoundTrip: TimeInterval? { roundTrips?.max().map { Double($0) / 1000 } }
}
