import Foundation

/// Remembers which addresses and ports this app's scanner asked, so the Packets tab can hide that traffic.
/// Kept in memory only: probes from before this launch are unknown.
final class ScanTrafficLedger: @unchecked Sendable {
    static let shared = ScanTrafficLedger()
    /// About ten scans of a network with 50 devices.
    static let maxProbes = 16_384

    struct Probe: Equatable, Sendable {
        let ip: String
        let port: Int
        let at: Date
    }

    private let lock = NSLock()
    private var stored: [Probe] = []
    private var cached: ScanTrafficFilter?

    func record(ip: String, port: Int, at date: Date = Date()) {
        lock.withLock {
            stored.append(Probe(ip: ip, port: port, at: date))
            // Trimmed in large steps, because dropping one probe from the front moves all others.
            if stored.count >= 2 * Self.maxProbes { stored.removeFirst(stored.count - Self.maxProbes) }
            cached = nil
        }
    }

    /// For probes sent through URLSession.
    func record(_ url: URL) {
        guard let host = url.host else { return }
        record(ip: host, port: url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80))
    }

    /// The newest `maxProbes`, oldest first.
    func probes() -> [Probe] { lock.withLock { Array(stored.suffix(Self.maxProbes)) } }

    var hasProbes: Bool { lock.withLock { !stored.isEmpty } }

    /// Built again only after another probe, because the packet list asks for it on every update.
    func filter() -> ScanTrafficFilter {
        lock.withLock {
            if let cached { return cached }
            let filter = ScanTrafficFilter(probes: Array(stored.suffix(Self.maxProbes)))
            cached = filter
            return filter
        }
    }
}

/// Tells the scanner's own packets by address, port and time.
struct ScanTrafficFilter: Sendable {
    /// Longer than any probe's timeout.
    static let secondsAfterProbe: TimeInterval = 10

    private struct Target: Hashable {
        let ip: String
        let port: Int
    }

    private let times: [Target: [Date]]
    private let covered: ClosedRange<Date>?
    private let before: TimeInterval, after: TimeInterval

    init(probes: [ScanTrafficLedger.Probe], before: TimeInterval = 1, after: TimeInterval = ScanTrafficFilter.secondsAfterProbe) {
        // Packets carry IPv6 addresses without the interface suffix a scan target can have.
        times = Dictionary(grouping: probes) { Target(ip: String($0.ip.prefix { $0 != "%" }), port: $0.port) }.mapValues { $0.map(\.at) }
        let dates = probes.map(\.at)
        covered = dates.min().flatMap { first in dates.max().map { first.addingTimeInterval(-before)...$0.addingTimeInterval(after) } }
        self.before = before
        self.after = after
    }

    /// Discovery (mDNS, SSDP) is shared with the system, so DNS, mDNS and multicast packets are never hidden.
    func hides(_ packet: PacketModel) -> Bool {
        guard covered?.contains(packet.timestamp) == true, !packet.isDecryptedRequest,
              packet.protocolName != "DNS", packet.protocolName != "mDNS" else { return false }
        let isOutbound = packet.direction == .outbound
        guard let port = isOutbound ? packet.destinationPort : packet.sourcePort,
              let probed = times[Target(ip: isOutbound ? packet.destinationIP : packet.sourceIP, port: port)] else { return false }
        return probed.contains {
            let age = packet.timestamp.timeIntervalSince($0)
            return age >= -before && age <= after
        }
    }
}

/// The line above the packets.
enum PacketListHeader {
    static func text(isCapturing: Bool, shown: Int, decrypted: Int = 0, total: Int, hiddenScan: Int, isSearching: Bool) -> String {
        let packets = shown - decrypted
        let requests = decrypted == 0 ? "" : " · \(decrypted.formatted()) decrypted \(decrypted == 1 ? "request" : "requests")"
        let count = isSearching ? "\(shown.formatted()) of \(total.formatted()) entries match"
            : "\(isCapturing ? "Capturing" : "Capture stopped") · \(packets.formatted()) \(packets == 1 ? "packet" : "packets")\(requests)"
        return hiddenScan == 0 ? count : count + " · \(hiddenScan.formatted()) hidden (my scan)"
    }
}
